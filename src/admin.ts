import { randomUUID } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { audit, verifyChain } from './audit.js';
import type { EventBus } from './events.js';
import { HttpError, SECURITY_HEADERS, bearer, readJsonObject, send, sourceIp } from './http.js';
import type { GatewayDeps } from './mcp.js';
import { SCOPE_RE } from './scopes.js';
import { generateSecret, hashSecret, safeEqual } from './secrets.js';
import { assertSchemaCompiles } from './validation.js';

export interface AdminDeps extends GatewayDeps {
  events: EventBus;
}

const CLIENT_ID_RE = /^[a-z0-9][a-z0-9_-]{1,62}$/;
const UPSTREAM_ID_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const POLICY_PATTERN_RE = /^[a-z0-9*][a-z0-9*-]*\/[A-Za-z0-9_.*-]+$/;

function requireString(v: unknown, field: string, re?: RegExp): string {
  if (typeof v !== 'string' || !v.trim() || (re && !re.test(v))) throw new HttpError(400, `invalid ${field}`);
  return v.trim();
}

function optionalBool(v: unknown, field: string): boolean | undefined {
  if (v === undefined) return undefined;
  if (typeof v !== 'boolean') throw new HttpError(400, `${field} must be a boolean`);
  return v;
}

function scopesFrom(v: unknown): string[] {
  if (!Array.isArray(v) || v.some((s) => typeof s !== 'string' || !SCOPE_RE.test(s))) {
    throw new HttpError(400, 'allowed_scopes must be an array of "tool:<upstream>/<tool>" globs');
  }
  return v;
}

function validUrl(v: unknown): string {
  const s = requireString(v, 'url');
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    throw new HttpError(400, 'invalid url');
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new HttpError(400, 'url must be http(s)');
  return u.toString();
}

function schemaFrom(v: unknown): Record<string, unknown> | null {
  if (v === null || v === undefined) return null;
  if (typeof v !== 'object' || Array.isArray(v)) throw new HttpError(400, 'param_schema must be a JSON Schema object');
  try {
    assertSchemaCompiles(v);
  } catch (err) {
    throw new HttpError(400, `param_schema does not compile: ${(err as Error).message}`);
  }
  return v as Record<string, unknown>;
}

export function isAdmin(deps: AdminDeps, req: IncomingMessage): boolean {
  const t = bearer(req);
  return !!t && safeEqual(t, deps.config.adminToken);
}

export async function handleAdmin(deps: AdminDeps, req: IncomingMessage, res: ServerResponse, url: URL) {
  if (!isAdmin(deps, req)) {
    throw new HttpError(401, 'admin token required', { 'www-authenticate': 'Bearer realm="mcp-gateway-admin"' });
  }
  const { db } = deps;
  const method = req.method ?? 'GET';
  const parts = url.pathname.split('/').filter(Boolean).slice(2); // after /api/admin
  const hasId = ['clients', 'tokens', 'policies', 'upstreams'].includes(parts[0] ?? '');
  const route = `${method} /${parts.map((p, i) => (hasId && i === 1 ? ':id' : p)).join('/')}`;
  let id = '';
  try {
    id = parts[1] ? decodeURIComponent(parts[1]) : '';
  } catch {
    throw new HttpError(400, 'malformed path');
  }

  const record = (eventType: string, reason: string, extra: { clientId?: string; upstreamId?: string } = {}) =>
    audit(db, {
      requestId: randomUUID(),
      eventType,
      decision: 'info',
      reason,
      clientId: extra.clientId,
      upstreamId: extra.upstreamId,
      sourceIp: sourceIp(req),
    });

  switch (route) {
    case 'GET /events':
      return streamEvents(deps, req, res);

    case 'GET /state':
      return send(res, 200, await snapshot(deps));

    case 'GET /audit': {
      const limitRaw = url.searchParams.get('limit') ?? '100';
      const before = url.searchParams.get('before');
      if (!/^\d+$/.test(limitRaw) || (before !== null && !/^\d+$/.test(before))) {
        throw new HttpError(400, 'limit and before must be positive integers');
      }
      const limit = Math.min(Math.max(Number(limitRaw), 1), 1000);
      const { rows } = await db.query(
        `SELECT id, ts, request_id, event_type, client_id, token_jti, upstream_id, tool, decision, reason,
                params, latency_ms, source_ip, hash
           FROM audit_log WHERE ($2::bigint IS NULL OR id < $2) ORDER BY id DESC LIMIT $1`,
        [limit, before ? Number(before) : null],
      );
      return send(res, 200, { entries: rows });
    }

    case 'GET /audit/verify':
      return send(res, 200, await verifyChain(db));

    case 'POST /clients': {
      const body = await readJsonObject(req, 64 * 1024);
      const clientId = requireString(body.id, 'id', CLIENT_ID_RE);
      const name = requireString(body.name ?? clientId, 'name');
      const scopes = scopesFrom(body.allowed_scopes ?? []);
      const ttl = Number(body.max_token_ttl ?? 300);
      if (!Number.isInteger(ttl) || ttl < 10 || ttl > 3600) throw new HttpError(400, 'max_token_ttl must be 10..3600');
      const secret = generateSecret();
      const r = await db.query(
        `INSERT INTO clients (id, name, secret_hash, allowed_scopes, max_token_ttl) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (id) DO NOTHING`,
        [clientId, name, await hashSecret(secret), scopes, ttl],
      );
      if (!r.rowCount) throw new HttpError(409, 'client already exists');
      await record('admin.client.created', `scopes ${scopes.join(' ')}`, { clientId });
      return send(res, 201, { id: clientId, client_secret: secret });
    }

    case 'PATCH /clients/:id': {
      const body = await readJsonObject(req, 64 * 1024);
      const enabled = optionalBool(body.enabled, 'enabled');
      const scopes = body.allowed_scopes === undefined ? undefined : scopesFrom(body.allowed_scopes);
      const r = await db.query(
        `UPDATE clients SET enabled = coalesce($2, enabled), allowed_scopes = coalesce($3, allowed_scopes), updated_at = now()
          WHERE id = $1`,
        [id, enabled ?? null, scopes ?? null],
      );
      if (!r.rowCount) throw new HttpError(404, 'client not found');
      // Disabling a client or narrowing its ceiling kills its live tokens.
      if (enabled === false || scopes) await deps.tokens.revokeForClient(id);
      await record('admin.client.updated', JSON.stringify({ enabled, allowed_scopes: scopes }), { clientId: id });
      return send(res, 200, { ok: true });
    }

    case 'POST /clients/:id/rotate-secret': {
      const secret = generateSecret();
      const r = await db.query('UPDATE clients SET secret_hash = $2, updated_at = now() WHERE id = $1', [
        id,
        await hashSecret(secret),
      ]);
      if (!r.rowCount) throw new HttpError(404, 'client not found');
      const revoked = await deps.tokens.revokeForClient(id);
      await record('admin.client.secret_rotated', `revoked ${revoked} tokens`, { clientId: id });
      return send(res, 200, { id, client_secret: secret, revoked });
    }

    case 'POST /clients/:id/revoke-tokens': {
      const revoked = await deps.tokens.revokeForClient(id);
      await record('admin.tokens.revoked', `revoked ${revoked} tokens`, { clientId: id });
      return send(res, 200, { revoked });
    }

    case 'POST /tokens/:id/revoke': {
      if (!/^[0-9a-f-]{36}$/.test(id)) throw new HttpError(400, 'invalid jti');
      const { rows } = await db.query<{ client_id: string }>('SELECT client_id FROM tokens WHERE jti = $1', [id]);
      const ok = await deps.tokens.revoke(id);
      if (ok) await record('admin.token.revoked', `jti ${id}`, { clientId: rows[0]?.client_id });
      return send(res, ok ? 200 : 404, { revoked: ok });
    }

    case 'POST /policies': {
      const body = await readJsonObject(req, 128 * 1024);
      const p = {
        name: requireString(body.name, 'name'),
        description: typeof body.description === 'string' ? body.description : '',
        client_id: body.client_id ? requireString(body.client_id, 'client_id', CLIENT_ID_RE) : null,
        tool_pattern: requireString(body.tool_pattern, 'tool_pattern', POLICY_PATTERN_RE),
        effect: body.effect === 'deny' ? 'deny' : body.effect === 'allow' ? 'allow' : null,
        param_schema: schemaFrom(body.param_schema),
        rate_limit_per_min: body.rate_limit_per_min == null ? null : Number(body.rate_limit_per_min),
        priority: Number.isInteger(body.priority) ? body.priority : 100,
      };
      if (!p.effect) throw new HttpError(400, 'effect must be "allow" or "deny"');
      if (p.rate_limit_per_min !== null && !(Number.isInteger(p.rate_limit_per_min) && p.rate_limit_per_min > 0)) {
        throw new HttpError(400, 'rate_limit_per_min must be a positive integer');
      }
      const { rows } = await db.query<{ id: string }>(
        `INSERT INTO policies (name, description, client_id, tool_pattern, effect, param_schema, rate_limit_per_min, priority)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
        [p.name, p.description, p.client_id, p.tool_pattern, p.effect, p.param_schema && JSON.stringify(p.param_schema), p.rate_limit_per_min, p.priority],
      );
      await record('admin.policy.created', `${p.effect} ${p.tool_pattern} (${p.name})`, { clientId: p.client_id ?? undefined });
      return send(res, 201, { id: rows[0]!.id });
    }

    case 'PATCH /policies/:id': {
      const body = await readJsonObject(req, 128 * 1024);
      const enabled = optionalBool(body.enabled, 'enabled');
      const hasSchema = Object.hasOwn(body, 'param_schema');
      const schema = hasSchema ? schemaFrom(body.param_schema) : null;
      const r = await db.query(
        `UPDATE policies SET enabled = coalesce($2, enabled),
                             param_schema = CASE WHEN $3 THEN $4::jsonb ELSE param_schema END,
                             updated_at = now()
          WHERE id = $1`,
        [id, enabled ?? null, hasSchema, schema && JSON.stringify(schema)],
      );
      if (!r.rowCount) throw new HttpError(404, 'policy not found');
      await record('admin.policy.updated', `policy ${id}: ${JSON.stringify({ enabled, param_schema: hasSchema ? 'changed' : undefined })}`);
      return send(res, 200, { ok: true });
    }

    case 'DELETE /policies/:id': {
      const r = await db.query('DELETE FROM policies WHERE id = $1 RETURNING name', [id]);
      if (!r.rowCount) throw new HttpError(404, 'policy not found');
      await record('admin.policy.deleted', `policy ${id} (${r.rows[0].name})`);
      return send(res, 200, { ok: true });
    }

    case 'POST /upstreams': {
      const body = await readJsonObject(req, 64 * 1024);
      const upId = requireString(body.id, 'id', UPSTREAM_ID_RE);
      const authEnv = body.auth_env ? requireString(body.auth_env, 'auth_env', /^[A-Z][A-Z0-9_]{0,63}$/) : null;
      await db.query(
        `INSERT INTO upstreams (id, name, url, auth_env) VALUES ($1, $2, $3, $4)
         ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, url = EXCLUDED.url, auth_env = EXCLUDED.auth_env, updated_at = now()`,
        [upId, requireString(body.name ?? upId, 'name'), validUrl(body.url), authEnv],
      );
      await record('admin.upstream.saved', String(body.url), { upstreamId: upId });
      const up = (await deps.upstreams.get(upId))!;
      const tools = await deps.upstreams.discover(up).catch((err: Error) => err);
      return send(res, 201, tools instanceof Error ? { id: upId, discovery_error: tools.message } : { id: upId, tools: tools.length });
    }

    case 'PATCH /upstreams/:id': {
      const body = await readJsonObject(req, 64 * 1024);
      const enabled = optionalBool(body.enabled, 'enabled');
      const r = await db.query('UPDATE upstreams SET enabled = coalesce($2, enabled), updated_at = now() WHERE id = $1', [
        id,
        enabled ?? null,
      ]);
      if (!r.rowCount) throw new HttpError(404, 'upstream not found');
      await record('admin.upstream.updated', JSON.stringify({ enabled }), { upstreamId: id });
      return send(res, 200, { ok: true });
    }

    case 'POST /upstreams/:id/refresh': {
      const up = await deps.upstreams.get(id);
      if (!up) throw new HttpError(404, 'upstream not found');
      try {
        const tools = await deps.upstreams.discover(up);
        return send(res, 200, { tools: tools.length });
      } catch (err) {
        return send(res, 502, { error: (err as Error).message });
      }
    }

    case 'POST /lockdown': {
      const body = await readJsonObject(req, 1024);
      const enabled = optionalBool(body.enabled, 'enabled');
      if (enabled === undefined) throw new HttpError(400, 'enabled is required');
      await db.query("UPDATE gateway_settings SET value = $1, updated_at = now() WHERE key = 'lockdown'", [
        JSON.stringify(enabled),
      ]);
      let revoked = 0;
      if (enabled) {
        const r = await db.query('UPDATE tokens SET revoked_at = now() WHERE revoked_at IS NULL AND expires_at > now()');
        revoked = r.rowCount ?? 0;
      }
      await record(enabled ? 'admin.lockdown.engaged' : 'admin.lockdown.released', `revoked ${revoked} tokens`);
      return send(res, 200, { lockdown: enabled, revoked });
    }

    default:
      throw new HttpError(404, 'not found');
  }
}

async function snapshot({ db }: AdminDeps) {
  const [clients, upstreams, policies, tokens, settings, stats] = await Promise.all([
    db.query(`SELECT id, name, allowed_scopes, max_token_ttl, enabled, created_at FROM clients ORDER BY id`),
    db.query(`SELECT id, name, url, enabled, tools, last_seen_at, last_error FROM upstreams ORDER BY id`),
    db.query(`SELECT id, name, description, client_id, tool_pattern, effect, param_schema, rate_limit_per_min, priority, enabled
                FROM policies ORDER BY priority, id`),
    db.query(`SELECT jti, client_id, scopes, issued_at, expires_at FROM tokens
               WHERE revoked_at IS NULL AND expires_at > now() ORDER BY issued_at DESC LIMIT 200`),
    db.query(`SELECT key, value FROM gateway_settings`),
    db.query(`SELECT client_id, upstream_id, tool, decision, event_type, count(*)::int AS n
                FROM audit_log WHERE ts > now() - interval '15 minutes' AND event_type IN ('tool.call', 'tool.denied', 'tool.result')
               GROUP BY 1, 2, 3, 4, 5`),
  ]);
  return {
    now: new Date().toISOString(),
    settings: Object.fromEntries(settings.rows.map((r) => [r.key, r.value])),
    clients: clients.rows,
    upstreams: upstreams.rows.map((u) => ({
      ...u,
      tools: (u.tools as { name: string; description?: string; inputSchema?: unknown }[]).map((t) => ({
        name: t.name,
        description: t.description,
        inputSchema: t.inputSchema,
      })),
    })),
    policies: policies.rows,
    tokens: tokens.rows,
    stats: stats.rows,
  };
}

function streamEvents(deps: AdminDeps, req: IncomingMessage, res: ServerResponse) {
  res.writeHead(200, {
    ...SECURITY_HEADERS,
    'content-type': 'text/event-stream; charset=utf-8',
    connection: 'keep-alive',
    'x-accel-buffering': 'no',
  });
  res.write(': connected\n\n');
  const onEvent = (e: { channel: string; data: unknown }) => {
    res.write(`event: ${e.channel}\ndata: ${JSON.stringify(e.data)}\n\n`);
  };
  const keepAlive = setInterval(() => res.write(': ping\n\n'), 15000);
  deps.events.on('event', onEvent);
  req.on('close', () => {
    clearInterval(keepAlive);
    deps.events.off('event', onEvent);
  });
}
