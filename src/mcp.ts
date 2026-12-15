import { randomUUID } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { audit } from './audit.js';
import type { Config } from './config.js';
import type { Db } from './db.js';
import { HttpError, bearer, readBody, send, sourceIp } from './http.js';
import { evaluateCall, loadPolicies, toolVisible } from './policy.js';
import { exposedToolName, parseExposedToolName } from './scopes.js';
import { AuthError, BAD_CREDENTIALS, type Principal, type TokenService } from './tokens.js';
import { UpstreamError, type UpstreamRegistry } from './upstream.js';

const SUPPORTED_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26'];

interface RpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: any;
}

const rpcError = (id: RpcRequest['id'], code: number, message: string, data?: unknown) => ({
  jsonrpc: '2.0',
  id: id ?? null,
  error: { code, message, ...(data === undefined ? {} : { data }) },
});

export interface GatewayDeps {
  db: Db;
  config: Config;
  tokens: TokenService;
  upstreams: UpstreamRegistry;
}

export async function handleToken(deps: GatewayDeps, req: IncomingMessage, res: ServerResponse) {
  const requestId = randomUUID();
  const ip = sourceIp(req);
  const raw = await readBody(req, 16 * 1024);
  const type = req.headers['content-type'] ?? '';
  const form: Record<string, string> = type.includes('application/json')
    ? safeJson(raw)
    : Object.fromEntries(new URLSearchParams(raw));

  let clientId = form.client_id;
  let clientSecret = form.client_secret;
  const basic = /^Basic\s+(.+)$/i.exec(req.headers.authorization ?? '');
  if (basic) {
    const decoded = Buffer.from(basic[1]!, 'base64').toString('utf8');
    const i = decoded.indexOf(':');
    clientId = clientSecret = undefined;
    if (i > 0) {
      try {
        clientId = decodeURIComponent(decoded.slice(0, i));
        clientSecret = decodeURIComponent(decoded.slice(i + 1));
      } catch {
        clientId = clientSecret = undefined;
      }
    }
  }

  const fail = async (status: number, error: string, description: string) => {
    await audit(deps.db, {
      requestId,
      eventType: 'token.denied',
      decision: 'deny',
      reason: description,
      clientId: clientId && /^[a-z0-9_-]{1,63}$/.test(clientId) ? clientId : null,
      sourceIp: ip,
    });
    send(res, status, { error, error_description: description }, status === 401 ? { 'www-authenticate': 'Basic' } : {});
  };

  if (form.grant_type !== 'client_credentials') return fail(400, 'unsupported_grant_type', 'only client_credentials is supported');
  if (!clientId || !clientSecret) return fail(401, 'invalid_client', 'client credentials are required');

  if (await tooManyFailures(deps, clientId, ip)) {
    return fail(429, 'slow_down', 'too many failed authentication attempts; try again later');
  }

  const ttl = Number.parseInt(String(form.ttl ?? ''), 10);
  try {
    const issued = await deps.tokens.issue({
      clientId,
      clientSecret,
      scopes: String(form.scope ?? '').split(/\s+/).filter(Boolean),
      ttl: Number.isFinite(ttl) ? ttl : undefined,
      sourceIp: ip,
    });
    await audit(deps.db, {
      requestId,
      eventType: 'token.issued',
      decision: 'allow',
      reason: `ttl ${issued.expiresIn}s; scopes ${issued.scopes.join(' ')}`,
      clientId,
      tokenJti: issued.jti,
      sourceIp: ip,
    });
    send(res, 200, {
      access_token: issued.accessToken,
      token_type: 'Bearer',
      expires_in: issued.expiresIn,
      scope: issued.scopes.join(' '),
    });
  } catch (err) {
    if (!(err instanceof AuthError)) throw err;
    const status = err.code === 'invalid_client' ? 401 : err.code === 'lockdown' ? 503 : 400;
    return fail(status, err.code === 'lockdown' ? 'temporarily_unavailable' : err.code, err.message);
  }
}

const FAILURE_WINDOW = '5 minutes';
const MAX_FAILURES_PER_CLIENT_IP = 10;
const MAX_FAILURES_PER_IP = 30;

/** Brute-force guard, counted from the audit log so it holds across gateway instances. */
async function tooManyFailures(deps: GatewayDeps, clientId: string, ip: string): Promise<boolean> {
  const { rows } = await deps.db.query<{ by_client: number; by_ip: number }>(
    `SELECT count(*) FILTER (WHERE client_id = $1)::int AS by_client, count(*)::int AS by_ip
       FROM audit_log
      WHERE event_type = 'token.denied' AND source_ip = $2 AND reason = $3
        AND ts > now() - $4::interval`,
    [clientId, ip, BAD_CREDENTIALS, FAILURE_WINDOW],
  );
  const r = rows[0]!;
  return r.by_client >= MAX_FAILURES_PER_CLIENT_IP || r.by_ip >= MAX_FAILURES_PER_IP;
}

function safeJson(raw: string): Record<string, string> {
  try {
    const v = JSON.parse(raw);
    return v && typeof v === 'object' ? v : {};
  } catch {
    return {};
  }
}

export async function handleMcp(deps: GatewayDeps, req: IncomingMessage, res: ServerResponse) {
  if (req.method !== 'POST') {
    return send(res, 405, rpcError(null, -32000, 'only POST is supported'), { allow: 'POST' });
  }
  const requestId = randomUUID();
  const ip = sourceIp(req);

  const token = bearer(req);
  const challenge = { 'www-authenticate': 'Bearer realm="mcp-gateway", error="invalid_token"' };
  if (!token) {
    await audit(deps.db, { requestId, eventType: 'auth.denied', decision: 'deny', reason: 'missing bearer token', sourceIp: ip });
    return send(res, 401, rpcError(null, -32001, 'missing bearer token'), challenge);
  }
  let principal: Principal;
  try {
    principal = await deps.tokens.verify(token);
  } catch (err) {
    if (!(err instanceof AuthError)) throw err;
    await audit(deps.db, {
      requestId,
      eventType: 'auth.denied',
      decision: 'deny',
      reason: err.message,
      clientId: err.clientId,
      tokenJti: err.jti,
      sourceIp: ip,
    });
    return send(res, 401, rpcError(null, -32001, err.message), challenge);
  }

  let msg: RpcRequest;
  try {
    msg = JSON.parse(await readBody(req, deps.config.maxBodyBytes));
  } catch (err) {
    if (err instanceof HttpError) throw err;
    return send(res, 400, rpcError(null, -32700, 'parse error'));
  }
  const version = req.headers['mcp-protocol-version'];
  if (typeof version === 'string' && !SUPPORTED_VERSIONS.includes(version)) {
    return send(res, 400, rpcError(null, -32600, `unsupported MCP-Protocol-Version ${version}`));
  }
  if (Array.isArray(msg)) return send(res, 400, rpcError(null, -32600, 'JSON-RPC batching is not supported'));
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') {
    return send(res, 400, rpcError(null, -32600, 'invalid JSON-RPC request'));
  }
  // Responses to server-initiated requests: the gateway sends none, so they are accepted and ignored.
  if (msg.method === undefined && msg.id !== undefined && ('result' in msg || 'error' in msg)) {
    return send(res, 202, undefined);
  }
  if (typeof msg.method !== 'string') return send(res, 400, rpcError(null, -32600, 'invalid JSON-RPC request'));

  // Notifications get no body.
  if (msg.id === undefined) return send(res, 202, undefined);

  const result = await dispatch(deps, principal, msg, requestId, ip);
  send(res, 200, result);
}

async function dispatch(deps: GatewayDeps, principal: Principal, msg: RpcRequest, requestId: string, ip: string) {
  const ok = (result: unknown) => ({ jsonrpc: '2.0', id: msg.id, result });
  switch (msg.method) {
    case 'initialize': {
      const requested = msg.params?.protocolVersion;
      return ok({
        protocolVersion: SUPPORTED_VERSIONS.includes(requested) ? requested : SUPPORTED_VERSIONS[0],
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'mcp-gateway', title: 'Zero-Trust MCP Gateway', version: '1.0.0' },
        instructions: `Authenticated as ${principal.clientId}. Tools are namespaced "<upstream>__<tool>"; every call is policy-checked and audited.`,
      });
    }
    case 'ping':
      return ok({});
    case 'tools/list':
      return ok({ tools: await listTools(deps, principal) });
    case 'tools/call':
      return callTool(deps, principal, msg, requestId, ip);
    default:
      return rpcError(msg.id, -32601, `method ${msg.method} is not supported by the gateway`);
  }
}

async function listTools(deps: GatewayDeps, principal: Principal) {
  const policies = await loadPolicies(deps.db, principal.clientId);
  const out = [];
  for (const up of await deps.upstreams.all()) {
    if (!up.enabled) continue;
    for (const t of up.tools) {
      if (!toolVisible(policies, principal, up.id, t.name)) continue;
      out.push({
        ...t,
        name: exposedToolName(up.id, t.name),
        title: t.title ?? t.name,
        description: `[${up.name}] ${t.description ?? ''}`.trim(),
      });
    }
  }
  return out;
}

async function callTool(deps: GatewayDeps, principal: Principal, msg: RpcRequest, requestId: string, ip: string) {
  const name = msg.params?.name;
  const args = msg.params?.arguments ?? {};
  const parsed = typeof name === 'string' ? parseExposedToolName(name) : undefined;
  const base = { requestId, clientId: principal.clientId, tokenJti: principal.jti, sourceIp: ip, params: args };

  if (!parsed) {
    await audit(deps.db, { ...base, eventType: 'tool.denied', decision: 'deny', tool: String(name ?? ''), reason: 'malformed tool name' });
    return rpcError(msg.id, -32602, 'unknown tool');
  }
  const upstream = await deps.upstreams.get(parsed.upstreamId);
  const where = { upstreamId: upstream ? parsed.upstreamId : null, tool: parsed.tool };

  // Decide and record atomically. A per client+tool advisory lock serialises concurrent calls,
  // so rate-limit counts can't be raced, and the write-ahead audit row commits before the
  // call is forwarded. If the audit insert fails, the call never reaches the upstream.
  const conn = await deps.db.connect();
  let decision: Awaited<ReturnType<typeof evaluateCall>>;
  try {
    await conn.query('BEGIN');
    await conn.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`call|${principal.clientId}|${parsed.upstreamId}/${parsed.tool}`]);
    decision = await evaluateCall(conn, principal, upstream, parsed.tool, args);
    await audit(
      conn,
      decision.allow
        ? { ...base, ...where, eventType: 'tool.call', decision: 'allow', reason: decision.reason }
        : { ...base, ...where, eventType: 'tool.denied', decision: 'deny', reason: decision.reason },
    );
    await conn.query('COMMIT');
  } catch (err) {
    await conn.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    conn.release();
  }

  if (!decision.allow) {
    // Denials are reported as tool errors so the model can see why and adapt.
    return {
      jsonrpc: '2.0',
      id: msg.id,
      result: { isError: true, content: [{ type: 'text', text: `Gateway denied this call: ${decision.reason}` }] },
    };
  }

  const started = performance.now();
  try {
    const result = await deps.upstreams.client(upstream!).request('tools/call', { name: parsed.tool, arguments: args });
    await audit(deps.db, {
      ...base,
      ...where,
      params: undefined,
      eventType: 'tool.result',
      decision: result?.isError ? 'error' : 'allow',
      reason: result?.isError ? 'upstream reported tool error' : 'ok',
      latencyMs: Math.round(performance.now() - started),
    });
    return { jsonrpc: '2.0', id: msg.id, result };
  } catch (err) {
    const message = err instanceof UpstreamError ? err.message : 'upstream request failed';
    await audit(deps.db, {
      ...base,
      ...where,
      params: undefined,
      eventType: 'tool.result',
      decision: 'error',
      reason: message,
      latencyMs: Math.round(performance.now() - started),
    });
    return rpcError(msg.id, -32603, `upstream error: ${message}`);
  }
}
