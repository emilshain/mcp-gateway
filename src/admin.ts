import { randomUUID } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { audit, verifyChain } from './audit.js';
import type { Queryable } from './db.js';
import type { EventBus } from './events.js';
import { HttpError, SECURITY_HEADERS, bearer, readJsonObject, send, sourceIp } from './http.js';
import type { GatewayDeps } from './mcp.js';
import { loadPolicies, reachability } from './policy.js';
import { SCOPE_RE } from './scopes.js';
import { generateSecret, hashSecret, safeEqual } from './secrets.js';
import { capabilitiesOf, killSwitchEngaged } from './tokens.js';
import { assertSchemaCompiles } from './validation.js';

export interface AdminDeps extends GatewayDeps {
  events: EventBus;
}

const AGENT_ID_RE = /^[a-z0-9][a-z0-9_-]{1,62}$/;
const UPSTREAM_ID_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const POLICY_PATTERN_RE = /^[a-z0-9*][a-z0-9*-]*\/[A-Za-z0-9_.*-]+$/;
const UUID_RE = /^[0-9a-f-]{36}$/;

function requireString(v: unknown, field: string, re?: RegExp): string {
  if (typeof v !== 'string' || !v.trim() || (re && !re.test(v.trim()))) throw new HttpError(400, `invalid ${field}`);
  return v.trim();
}

function optionalBool(v: unknown, field: string): boolean | undefined {
  if (v === undefined) return undefined;
  if (typeof v !== 'boolean') throw new HttpError(400, `${field} must be a boolean`);
  return v;
}

function optionalPositiveInt(v: unknown, field: string, max = 1e9): number | null | undefined {
  if (v === undefined) return undefined;
  if (v === null || v === '') return null;
  const n = Number(v);
  if (!Number.isInteger(n) || n <= 0 || n > max) throw new HttpError(400, `${field} must be a positive integer`);
  return n;
}

function capabilitiesFrom(v: unknown): string[] {
  if (!Array.isArray(v) || v.some((s) => typeof s !== 'string' || !SCOPE_RE.test(s))) {
    throw new HttpError(400, 'capabilities must be an array of "tool:<upstream>/<tool>" globs');
  }
  return [...new Set(v as string[])];
}

function validUrl(v: unknown): string {
  const s = requireString(v, 'endpoint');
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    throw new HttpError(400, 'endpoint must be a URL');
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new HttpError(400, 'endpoint must be http(s)');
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

function approvalFrom(v: unknown): 'risk' | 'always' | 'never' | undefined {
  if (v === undefined) return undefined;
  if (v === 'risk' || v === 'always' || v === 'never') return v;
  throw new HttpError(400, 'approval must be "risk", "always" or "never"');
}

export function isAdmin(deps: AdminDeps, req: IncomingMessage): boolean {
  const t = bearer(req);
  return !!t && safeEqual(t, deps.config.adminToken);
}

async function setCapabilities(db: Queryable, agentId: string, caps: string[]) {
  await db.query('DELETE FROM scoped_capabilities WHERE agent_id = $1 AND NOT (capability = ANY($2))', [agentId, caps]);
  if (caps.length) {
    await db.query(
      `INSERT INTO scoped_capabilities (agent_id, capability) SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING`,
      [agentId, caps],
    );
  }
}

export async function engageKillSwitch(deps: AdminDeps, engaged: boolean) {
  await deps.db.query("UPDATE gateway_settings SET value = $1, updated_at = now() WHERE key = 'kill_switch'", [JSON.stringify(engaged)]);
  if (!engaged) return { revoked: 0, cancelled: 0, aborted: 0 };
  const [revoked, cancelled] = await Promise.all([deps.tokens.revokeAll(), deps.approvals.cancelAll('kill switch engaged')]);
  // Other instances abort their own in-flight calls when they hear the settings change.
  const aborted = deps.upstreams.abortAll('kill switch engaged');
  return { revoked, cancelled, aborted };
}

export async function handleAdmin(deps: AdminDeps, req: IncomingMessage, res: ServerResponse, url: URL) {
  if (!isAdmin(deps, req)) {
    throw new HttpError(401, 'admin token required', { 'www-authenticate': 'Bearer realm="mcp-gateway-admin"' });
  }
  const { db } = deps;
  const method = req.method ?? 'GET';
  const parts = url.pathname.split('/').filter(Boolean).slice(2); // after /api/admin
  const hasId = ['agents', 'tokens', 'policies', 'upstreams', 'approvals'].includes(parts[0] ?? '');
  const route = `${method} /${parts.map((p, i) => (hasId && i === 1 ? ':id' : p)).join('/')}`;
  let id = '';
  try {
    id = parts[1] ? decodeURIComponent(parts[1]) : '';
  } catch {
    throw new HttpError(400, 'malformed path');
  }
  const operator = `console (${sourceIp(req)})`;

  const record = (eventType: string, reason: string, extra: { agentId?: string; upstreamId?: string; approvalId?: string } = {}) =>
    audit(db, {
      requestId: randomUUID(),
      eventType,
      decision: 'info',
      reason,
      agentId: extra.agentId,
      upstreamId: extra.upstreamId,
      approvalId: extra.approvalId,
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
      const { rows } = await db.query(
        `SELECT id, ts, request_id, event_type, agent_id, token_jti, upstream_id, tool, risk, stage, decision, reason,
                params, latency_ms, tokens_in, tokens_out, approval_id, source_ip, hash
           FROM tool_audit_log WHERE ($2::bigint IS NULL OR id < $2) ORDER BY id DESC LIMIT $1`,
        [Math.min(Math.max(Number(limitRaw), 1), 1000), before ? Number(before) : null],
      );
      return send(res, 200, { entries: rows });
    }

    case 'GET /audit/verify':
      return send(res, 200, await verifyChain(db));

    // ---- agents and capabilities
    case 'POST /agents': {
      const body = await readJsonObject(req, 64 * 1024);
      const agentId = requireString(body.id, 'id', AGENT_ID_RE);
      const caps = capabilitiesFrom(body.capabilities ?? []);
      const ttl = optionalPositiveInt(body.max_token_ttl, 'max_token_ttl', 3600) ?? 300;
      if (ttl < 10) throw new HttpError(400, 'max_token_ttl must be 10..3600');
      const spendCap = optionalPositiveInt(body.spend_cap_per_hour, 'spend_cap_per_hour') ?? null;
      const secret = generateSecret();
      const client = await db.connect();
      try {
        await client.query('BEGIN');
        const r = await client.query(
          `INSERT INTO agents (id, name, secret_hash, max_token_ttl, spend_cap_per_hour) VALUES ($1, $2, $3, $4, $5)
           ON CONFLICT (id) DO NOTHING`,
          [agentId, requireString(body.name ?? agentId, 'name'), await hashSecret(secret), ttl, spendCap],
        );
        if (!r.rowCount) throw new HttpError(409, 'agent already exists');
        await setCapabilities(client, agentId, caps);
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        throw err;
      } finally {
        client.release();
      }
      await record('admin.agent.created', `capabilities ${caps.join(' ') || '(none)'}`, { agentId });
      return send(res, 201, { id: agentId, client_secret: secret });
    }

    case 'PATCH /agents/:id': {
      const body = await readJsonObject(req, 64 * 1024);
      const enabled = optionalBool(body.enabled, 'enabled');
      const caps = body.capabilities === undefined ? undefined : capabilitiesFrom(body.capabilities);
      const spendCap = optionalPositiveInt(body.spend_cap_per_hour, 'spend_cap_per_hour');
      const client = await db.connect();
      try {
        await client.query('BEGIN');
        const r = await client.query(
          `UPDATE agents SET enabled = coalesce($2, enabled),
                             spend_cap_per_hour = CASE WHEN $3 THEN $4::int ELSE spend_cap_per_hour END,
                             updated_at = now()
            WHERE id = $1`,
          [id, enabled ?? null, spendCap !== undefined, spendCap ?? null],
        );
        if (!r.rowCount) throw new HttpError(404, 'agent not found');
        if (caps) await setCapabilities(client, id, caps);
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        throw err;
      } finally {
        client.release();
      }
      // Disabling an agent or changing its ceiling kills its live tokens.
      if (enabled === false || caps) await deps.tokens.revokeForAgent(id);
      await record('admin.agent.updated', JSON.stringify({ enabled, capabilities: caps, spend_cap_per_hour: spendCap }), { agentId: id });
      return send(res, 200, { ok: true });
    }

    case 'GET /agents/:id/blast-radius':
      return send(res, 200, await blastRadius(deps, id));

    case 'POST /agents/:id/rotate-secret': {
      const secret = generateSecret();
      const r = await db.query('UPDATE agents SET secret_hash = $2, updated_at = now() WHERE id = $1', [id, await hashSecret(secret)]);
      if (!r.rowCount) throw new HttpError(404, 'agent not found');
      const revoked = await deps.tokens.revokeForAgent(id);
      await record('admin.agent.secret_rotated', `revoked ${revoked} tokens`, { agentId: id });
      return send(res, 200, { id, client_secret: secret, revoked });
    }

    case 'POST /agents/:id/revoke-tokens': {
      const revoked = await deps.tokens.revokeForAgent(id);
      await record('admin.tokens.revoked', `revoked ${revoked} tokens`, { agentId: id });
      return send(res, 200, { revoked });
    }

    case 'POST /tokens/:id/revoke': {
      if (!UUID_RE.test(id)) throw new HttpError(400, 'invalid jti');
      const { rows } = await db.query<{ agent_id: string }>('SELECT agent_id FROM access_tokens WHERE jti = $1', [id]);
      const ok = await deps.tokens.revoke(id);
      if (ok) await record('admin.token.revoked', `jti ${id}`, { agentId: rows[0]?.agent_id });
      return send(res, ok ? 200 : 404, { revoked: ok });
    }

    // ---- policy rules
    case 'POST /policies': {
      const body = await readJsonObject(req, 128 * 1024);
      const p = {
        name: requireString(body.name, 'name'),
        description: typeof body.description === 'string' ? body.description : '',
        agent_id: body.agent_id ? requireString(body.agent_id, 'agent_id', AGENT_ID_RE) : null,
        tool_pattern: requireString(body.tool_pattern, 'tool_pattern', POLICY_PATTERN_RE),
        effect: body.effect === 'deny' ? 'deny' : body.effect === 'allow' ? 'allow' : null,
        param_schema: schemaFrom(body.param_schema),
        rate_limit_per_min: optionalPositiveInt(body.rate_limit_per_min, 'rate_limit_per_min', 100_000) ?? null,
        approval: approvalFrom(body.approval) ?? 'risk',
        priority: Number.isInteger(body.priority) ? body.priority : 100,
      };
      if (!p.effect) throw new HttpError(400, 'effect must be "allow" or "deny"');
      const { rows } = await db.query<{ id: string }>(
        `INSERT INTO policy_rules (name, description, agent_id, tool_pattern, effect, param_schema, rate_limit_per_min, approval, priority)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
        [p.name, p.description, p.agent_id, p.tool_pattern, p.effect, p.param_schema && JSON.stringify(p.param_schema), p.rate_limit_per_min, p.approval, p.priority],
      );
      await record('admin.policy.created', `${p.effect} ${p.tool_pattern} (${p.name})`, { agentId: p.agent_id ?? undefined });
      return send(res, 201, { id: rows[0]!.id });
    }

    case 'PATCH /policies/:id': {
      const body = await readJsonObject(req, 128 * 1024);
      const enabled = optionalBool(body.enabled, 'enabled');
      const approval = approvalFrom(body.approval);
      const hasSchema = Object.hasOwn(body, 'param_schema');
      const schema = hasSchema ? schemaFrom(body.param_schema) : null;
      const r = await db.query(
        `UPDATE policy_rules SET enabled = coalesce($2, enabled), approval = coalesce($5, approval),
                                 param_schema = CASE WHEN $3 THEN $4::jsonb ELSE param_schema END, updated_at = now()
          WHERE id = $1`,
        [id, enabled ?? null, hasSchema, schema && JSON.stringify(schema), approval ?? null],
      );
      if (!r.rowCount) throw new HttpError(404, 'policy not found');
      await record('admin.policy.updated', `policy ${id}: ${JSON.stringify({ enabled, approval, param_schema: hasSchema ? 'changed' : undefined })}`);
      return send(res, 200, { ok: true });
    }

    case 'DELETE /policies/:id': {
      const r = await db.query('DELETE FROM policy_rules WHERE id = $1 RETURNING name', [id]);
      if (!r.rowCount) throw new HttpError(404, 'policy not found');
      await record('admin.policy.deleted', `policy ${id} (${r.rows[0].name})`);
      return send(res, 200, { ok: true });
    }

    // ---- upstreams
    case 'POST /upstreams': {
      const body = await readJsonObject(req, 512 * 1024);
      const upId = requireString(body.id, 'id', UPSTREAM_ID_RE);
      const kind = body.kind ?? 'mcp';
      if (!['mcp', 'rest', 'grpc'].includes(kind)) throw new HttpError(400, 'kind must be "mcp", "rest" or "grpc"');
      const endpoint = kind === 'grpc' ? requireString(body.endpoint, 'endpoint', /^[A-Za-z0-9.-]+:\d{1,5}$/) : validUrl(body.endpoint);
      const config = body.config ?? {};
      if (typeof config !== 'object' || Array.isArray(config)) throw new HttpError(400, 'config must be an object');
      const authEnv = body.auth_env ? requireString(body.auth_env, 'auth_env', /^[A-Z][A-Z0-9_]{0,63}$/) : null;
      await db.query(
        `INSERT INTO upstreams (id, name, kind, endpoint, auth_env, config) VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, kind = EXCLUDED.kind, endpoint = EXCLUDED.endpoint,
           auth_env = EXCLUDED.auth_env, config = EXCLUDED.config, updated_at = now()`,
        [upId, requireString(body.name ?? upId, 'name'), kind, endpoint, authEnv, JSON.stringify(config)],
      );
      await record('admin.upstream.saved', `${kind} ${endpoint}`, { upstreamId: upId });
      const up = (await deps.upstreams.get(upId))!;
      const tools = await deps.upstreams.discover(up).catch((err: Error) => err);
      return send(res, 201, tools instanceof Error ? { id: upId, discovery_error: tools.message } : { id: upId, tools: tools.length });
    }

    case 'PATCH /upstreams/:id': {
      const body = await readJsonObject(req, 64 * 1024);
      const enabled = optionalBool(body.enabled, 'enabled');
      const r = await db.query('UPDATE upstreams SET enabled = coalesce($2, enabled), updated_at = now() WHERE id = $1', [id, enabled ?? null]);
      if (!r.rowCount) throw new HttpError(404, 'upstream not found');
      await record('admin.upstream.updated', JSON.stringify({ enabled }), { upstreamId: id });
      return send(res, 200, { ok: true });
    }

    case 'POST /upstreams/:id/refresh': {
      const up = await deps.upstreams.get(id);
      if (!up) throw new HttpError(404, 'upstream not found');
      try {
        return send(res, 200, { tools: (await deps.upstreams.discover(up)).length });
      } catch (err) {
        return send(res, 502, { error: (err as Error).message });
      }
    }

    // ---- human-in-the-loop
    case 'GET /approvals': {
      const status = url.searchParams.get('status') ?? 'pending';
      if (!['pending', 'approved', 'rejected', 'expired', 'cancelled', 'all'].includes(status)) throw new HttpError(400, 'invalid status');
      const { rows } = await db.query(
        `SELECT * FROM approval_requests WHERE ($1 = 'all' OR status = $1) ORDER BY created_at DESC LIMIT 200`,
        [status],
      );
      return send(res, 200, { approvals: rows });
    }

    case 'POST /approvals/:id': {
      if (!UUID_RE.test(id)) throw new HttpError(400, 'invalid approval id');
      const body = await readJsonObject(req, 8 * 1024);
      const decision = body.decision === 'approve' ? 'approved' : body.decision === 'reject' ? 'rejected' : null;
      if (!decision) throw new HttpError(400, 'decision must be "approve" or "reject"');
      const note = typeof body.note === 'string' ? body.note.slice(0, 500) : undefined;
      const ok = await deps.approvals.decide(id, decision, operator, note);
      if (!ok) throw new HttpError(409, 'this request is no longer pending');
      return send(res, 200, { id, status: decision });
    }

    // ---- kill switch
    case 'POST /kill-switch': {
      const body = await readJsonObject(req, 1024);
      const engaged = optionalBool(body.engaged, 'engaged');
      if (engaged === undefined) throw new HttpError(400, 'engaged is required');
      const result = await engageKillSwitch(deps, engaged);
      await record(
        engaged ? 'admin.kill_switch.engaged' : 'admin.kill_switch.released',
        engaged ? `revoked ${result.revoked} tokens, cancelled ${result.cancelled} approvals, aborted ${result.aborted} calls` : 'traffic resumes',
      );
      return send(res, 200, { engaged, ...result });
    }

    default:
      throw new HttpError(404, 'not found');
  }
}

/**
 * Worst case for one agent: every tool a token it could mint might reach, with risk and
 * whether a human stands in the way. Arguments, limits and token narrowing only shrink it.
 */
export async function blastRadius(deps: AdminDeps, agentId: string) {
  const { rows } = await deps.db.query<{ enabled: boolean }>('SELECT enabled FROM agents WHERE id = $1', [agentId]);
  if (!rows[0]) throw new HttpError(404, 'agent not found');
  const [caps, policies, tools, kill] = await Promise.all([
    capabilitiesOf(deps.db, agentId),
    loadPolicies(deps.db, agentId),
    deps.upstreams.enabledTools(),
    killSwitchEngaged(deps.db),
  ]);
  const blocked = kill || !rows[0].enabled;
  const list = tools.map((t) => {
    const r = reachability(policies, caps, t.upstream_id, t);
    return { upstream_id: t.upstream_id, tool: t.name, risk: t.risk, reachable: !blocked && r.reachable, approval: r.approval, conditional: r.conditional };
  });
  const reach = list.filter((t) => t.reachable);
  return {
    agent_id: agentId,
    blocked: blocked ? (kill ? 'kill switch engaged' : 'agent disabled') : null,
    capabilities: caps,
    tools: list,
    summary: {
      total: list.length,
      reachable: reach.length,
      read: reach.filter((t) => t.risk === 'read').length,
      write: reach.filter((t) => t.risk === 'write').length,
      delete: reach.filter((t) => t.risk === 'delete').length,
      unattended_writes: reach.filter((t) => t.risk !== 'read' && t.approval !== 'required').length,
    },
  };
}

async function snapshot(deps: AdminDeps) {
  const { db } = deps;
  const [agents, caps, upstreams, tools, policies, tokens, settings, approvals, stats] = await Promise.all([
    db.query(`SELECT id, name, max_token_ttl, spend_cap_per_hour, enabled, created_at FROM agents ORDER BY id`),
    db.query(`SELECT agent_id, capability FROM scoped_capabilities ORDER BY capability`),
    db.query(`SELECT id, name, kind, endpoint, enabled, last_seen_at, last_error FROM upstreams ORDER BY id`),
    db.query(`SELECT upstream_id, name, description, input_schema, risk FROM upstream_tools ORDER BY upstream_id, name`),
    db.query(`SELECT id, name, description, agent_id, tool_pattern, effect, param_schema, rate_limit_per_min, approval, priority, enabled
                FROM policy_rules ORDER BY priority, id`),
    db.query(`SELECT jti, agent_id, scopes, issued_at, expires_at FROM access_tokens
               WHERE revoked_at IS NULL AND expires_at > now() ORDER BY issued_at DESC LIMIT 500`),
    db.query(`SELECT key, value FROM gateway_settings`),
    db.query(`SELECT id, agent_id, upstream_id, tool, risk, arguments, reason, created_at, expires_at
                FROM approval_requests WHERE status = 'pending' ORDER BY created_at`),
    db.query(`SELECT upstream_id, tool, count(*) FILTER (WHERE event_type = 'tool.call')::int AS calls,
                     round(avg(latency_ms) FILTER (WHERE event_type = 'tool.result'))::int AS avg_latency_ms,
                     coalesce(sum(coalesce(tokens_in, 0) + coalesce(tokens_out, 0)) FILTER (WHERE event_type = 'tool.result'), 0)::int AS tokens
                FROM tool_audit_log WHERE ts > now() - interval '15 minutes' AND upstream_id IS NOT NULL
               GROUP BY 1, 2`),
  ]);
  const spend = await Promise.all(agents.rows.map((a) => deps.limits.spendLastHour(a.id).catch(() => null)));
  return {
    now: new Date().toISOString(),
    settings: Object.fromEntries(settings.rows.map((r) => [r.key, r.value])),
    agents: agents.rows.map((a, i) => ({
      ...a,
      capabilities: caps.rows.filter((c) => c.agent_id === a.id).map((c) => c.capability),
      spend_last_hour: spend[i],
    })),
    upstreams: upstreams.rows.map((u) => ({ ...u, tools: tools.rows.filter((t) => t.upstream_id === u.id) })),
    policies: policies.rows,
    tokens: tokens.rows,
    approvals: approvals.rows,
    stats: stats.rows,
    approval_timeout_ms: deps.approvals.timeoutMs,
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
