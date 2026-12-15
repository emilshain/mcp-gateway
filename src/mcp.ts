import { randomUUID } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { ApprovalGate } from './approvals.js';
import { audit, type AuditEntry } from './audit.js';
import type { Config } from './config.js';
import type { Db } from './db.js';
import { HttpError, SECURITY_HEADERS, bearer, readBody, send, sourceIp } from './http.js';
import { estimateTokens, type Limits } from './limits.js';
import { evaluateCall, loadPolicies, reachability } from './policy.js';
import { exposedToolName, parseExposedToolName } from './scopes.js';
import { AuthError, BAD_CREDENTIALS, killSwitchEngaged, type Principal, type TokenService } from './tokens.js';
import { UpstreamError, type UpstreamRegistry } from './upstream.js';

export const SUPPORTED_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26'];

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

const toolError = (id: RpcRequest['id'], text: string) => ({
  jsonrpc: '2.0',
  id,
  result: { isError: true, content: [{ type: 'text', text }] },
});

export interface GatewayDeps {
  db: Db;
  config: Config;
  tokens: TokenService;
  upstreams: UpstreamRegistry;
  limits: Limits;
  approvals: ApprovalGate;
}

// ---------- /oauth/token ----------

export async function handleToken(deps: GatewayDeps, req: IncomingMessage, res: ServerResponse) {
  const requestId = randomUUID();
  const ip = sourceIp(req);
  const raw = await readBody(req, 16 * 1024);
  const type = req.headers['content-type'] ?? '';
  const form: Record<string, string> = type.includes('application/json') ? safeJson(raw) : Object.fromEntries(new URLSearchParams(raw));

  let agentId: string | undefined = form.client_id;
  let secret: string | undefined = form.client_secret;
  const basic = /^Basic\s+(.+)$/i.exec(req.headers.authorization ?? '');
  if (basic) {
    const decoded = Buffer.from(basic[1]!, 'base64').toString('utf8');
    const i = decoded.indexOf(':');
    agentId = secret = undefined;
    if (i > 0) {
      try {
        agentId = decodeURIComponent(decoded.slice(0, i));
        secret = decodeURIComponent(decoded.slice(i + 1));
      } catch {
        agentId = secret = undefined;
      }
    }
  }

  const fail = async (status: number, error: string, description: string) => {
    await audit(deps.db, {
      requestId,
      eventType: 'token.denied',
      decision: 'deny',
      stage: 'token',
      reason: description,
      agentId: agentId && /^[a-z0-9_-]{1,63}$/.test(agentId) ? agentId : null,
      sourceIp: ip,
    });
    send(res, status, { error, error_description: description }, status === 401 ? { 'www-authenticate': 'Basic' } : {});
  };

  if (form.grant_type !== 'client_credentials') return fail(400, 'unsupported_grant_type', 'only client_credentials is supported');
  if (!agentId || !secret) return fail(401, 'invalid_client', 'agent credentials are required');
  if (await deps.limits.loginBlocked(agentId, ip)) {
    return fail(429, 'slow_down', 'too many failed authentication attempts; try again later');
  }

  const ttl = Number.parseInt(String(form.ttl ?? ''), 10);
  try {
    const issued = await deps.tokens.issue({
      agentId,
      secret,
      scopes: String(form.scope ?? '').split(/\s+/).filter(Boolean),
      ttl: Number.isFinite(ttl) ? ttl : undefined,
      sourceIp: ip,
    });
    await audit(deps.db, {
      requestId,
      eventType: 'token.issued',
      decision: 'allow',
      stage: 'token',
      reason: `ttl ${issued.expiresIn}s; scopes ${issued.scopes.join(' ')}`,
      agentId,
      tokenJti: issued.jti,
      sourceIp: ip,
    });
    send(res, 200, { access_token: issued.accessToken, token_type: 'Bearer', expires_in: issued.expiresIn, scope: issued.scopes.join(' ') });
  } catch (err) {
    if (!(err instanceof AuthError)) throw err;
    if (err.message === BAD_CREDENTIALS) await deps.limits.recordLoginFailure(agentId, ip);
    const status = err.code === 'invalid_client' ? 401 : err.code === 'kill_switch' ? 503 : 400;
    return fail(status, err.code === 'kill_switch' ? 'temporarily_unavailable' : err.code, err.message);
  }
}

function safeJson(raw: string): Record<string, string> {
  try {
    const v = JSON.parse(raw);
    return v && typeof v === 'object' ? v : {};
  } catch {
    return {};
  }
}

// ---------- Response handling: plain JSON, or SSE while a call waits for approval ----------

class Reply {
  private streaming = false;
  private keepAlive: NodeJS.Timeout | undefined;
  private progressN = 0;

  constructor(
    private readonly res: ServerResponse,
    readonly acceptsSse: boolean,
    private readonly progressToken: string | number | undefined,
  ) {}

  /** Switch to an SSE response so the client sees why the call is waiting. */
  stream(message: string, total: number) {
    if (!this.acceptsSse || this.streaming) return;
    this.streaming = true;
    this.res.writeHead(200, {
      ...SECURITY_HEADERS,
      'content-type': 'text/event-stream; charset=utf-8',
      connection: 'keep-alive',
      'x-accel-buffering': 'no',
    });
    this.progress(message, total);
    this.keepAlive = setInterval(() => this.progress(message, total), 10_000);
  }

  private progress(message: string, total: number) {
    if (!this.streaming) return;
    if (this.progressToken === undefined) {
      this.res.write(': waiting for approval\n\n');
      return;
    }
    this.progressN += 1;
    const note = { jsonrpc: '2.0', method: 'notifications/progress', params: { progressToken: this.progressToken, progress: this.progressN, total, message } };
    this.res.write(`event: message\ndata: ${JSON.stringify(note)}\n\n`);
  }

  finish(payload: unknown) {
    clearInterval(this.keepAlive);
    if (this.res.writableEnded || this.res.destroyed) return;
    if (this.streaming) {
      this.res.write(`event: message\ndata: ${JSON.stringify(payload)}\n\n`);
      this.res.end();
    } else {
      send(this.res, 200, payload);
    }
  }
}

// ---------- /mcp ----------

export async function handleMcp(deps: GatewayDeps, req: IncomingMessage, res: ServerResponse) {
  if (req.method !== 'POST') {
    return send(res, 405, rpcError(null, -32000, 'only POST is supported'), { allow: 'POST' });
  }
  const requestId = randomUUID();
  const ip = sourceIp(req);

  const token = bearer(req);
  const challenge = { 'www-authenticate': 'Bearer realm="mcp-gateway", error="invalid_token"' };
  if (!token) {
    await audit(deps.db, { requestId, eventType: 'auth.denied', decision: 'deny', stage: 'token', reason: 'missing bearer token', sourceIp: ip });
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
      stage: 'token',
      reason: err.message,
      agentId: err.agentId,
      tokenJti: err.jti,
      sourceIp: ip,
    });
    return send(res, 401, rpcError(null, -32001, err.message), challenge);
  }

  let msg: any;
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
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0') return send(res, 400, rpcError(null, -32600, 'invalid JSON-RPC request'));
  // Responses to server-initiated requests: the gateway sends none, so they are accepted and ignored.
  if (msg.method === undefined && msg.id !== undefined && ('result' in msg || 'error' in msg)) return send(res, 202, undefined);
  if (typeof msg.method !== 'string') return send(res, 400, rpcError(null, -32600, 'invalid JSON-RPC request'));
  if (msg.id === undefined) return send(res, 202, undefined);

  const reply = new Reply(res, String(req.headers.accept ?? '').includes('text/event-stream'), msg.params?._meta?.progressToken);
  const payload = await dispatch(deps, { principal, bearer: token, msg, requestId, ip, reply, res });
  reply.finish(payload);
}

interface CallCtx {
  principal: Principal;
  bearer: string;
  msg: RpcRequest;
  requestId: string;
  ip: string;
  reply: Reply;
  res: ServerResponse;
}

async function dispatch(deps: GatewayDeps, ctx: CallCtx) {
  const { msg, principal } = ctx;
  const ok = (result: unknown) => ({ jsonrpc: '2.0', id: msg.id, result });
  switch (msg.method) {
    case 'initialize': {
      const requested = msg.params?.protocolVersion;
      return ok({
        protocolVersion: SUPPORTED_VERSIONS.includes(requested) ? requested : SUPPORTED_VERSIONS[0],
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'mcp-gateway', title: 'Zero-Trust MCP & Tool Gateway', version: '2.0.0' },
        instructions:
          `Authenticated as ${principal.agentId}. Tools are namespaced "<upstream>__<tool>"; every call is policy-checked and audited. ` +
          'Write and delete tools may wait for a human to approve them; pass a progressToken to see why a call is waiting.',
      });
    }
    case 'ping':
      return ok({});
    case 'tools/list':
      return ok({ tools: await listTools(deps, principal) });
    case 'tools/call':
      return callTool(deps, ctx);
    default:
      return rpcError(msg.id, -32601, `method ${msg.method} is not supported by the gateway`);
  }
}

async function listTools(deps: GatewayDeps, principal: Principal) {
  const policies = await loadPolicies(deps.db, principal.agentId);
  const out = [];
  for (const t of await deps.upstreams.enabledTools()) {
    const reach = reachability(policies, principal.scopes, t.upstream_id, t);
    if (!reach.reachable) continue;
    const mcpAnnotations = (t.binding?.annotations ?? {}) as Record<string, unknown>;
    out.push({
      name: exposedToolName(t.upstream_id, t.name),
      title: t.title ?? t.name,
      description: `[${t.upstream_name}] ${t.description}${reach.approval === 'required' ? ' (each call waits for human approval)' : ''}`.trim(),
      inputSchema: t.input_schema,
      annotations: { ...mcpAnnotations, readOnlyHint: t.risk === 'read', destructiveHint: t.risk === 'delete' },
      _meta: { 'mcp-gateway/risk': t.risk, 'mcp-gateway/approval': reach.approval },
    });
  }
  return out;
}

async function callTool(deps: GatewayDeps, ctx: CallCtx) {
  const { msg, principal, requestId, ip } = ctx;
  const name = msg.params?.name;
  const args = msg.params?.arguments ?? {};
  const parsed = typeof name === 'string' ? parseExposedToolName(name) : undefined;
  const base: AuditEntry = { requestId, eventType: '', decision: 'info', agentId: principal.agentId, tokenJti: principal.jti, sourceIp: ip };

  if (!parsed) {
    await audit(deps.db, { ...base, eventType: 'tool.denied', decision: 'deny', stage: 'schema', tool: String(name ?? ''), params: args, reason: 'malformed tool name' });
    return rpcError(msg.id, -32602, 'unknown tool');
  }
  const upstream = await deps.upstreams.get(parsed.upstreamId);
  const tool = upstream ? await deps.upstreams.tool(upstream.id, parsed.tool) : undefined;
  const where = { upstreamId: upstream ? upstream.id : null, tool: parsed.tool, risk: tool?.risk ?? null };

  const decision = await evaluateCall({ db: deps.db, limits: deps.limits }, principal, upstream, tool, parsed.tool, args);
  if (!decision.allow) {
    await audit(deps.db, { ...base, ...where, params: args, eventType: 'tool.denied', decision: 'deny', stage: decision.stage, reason: decision.reason });
    // Denials are tool errors so the model can read why and adapt.
    return toolError(msg.id, `Gateway denied this call: ${decision.reason}`);
  }

  let approvalId: string | undefined;
  if (decision.needsApproval) {
    approvalId = await deps.approvals.open({
      requestId,
      agentId: principal.agentId,
      upstreamId: upstream!.id,
      tool: parsed.tool,
      risk: tool!.risk,
      args,
      reason: decision.reason,
    });
    await audit(deps.db, {
      ...base,
      ...where,
      params: args,
      approvalId,
      eventType: 'approval.requested',
      decision: 'pending',
      stage: 'approval',
      reason: `${tool!.risk} call waits for a human (${decision.reason})`,
    });

    const total = Math.round(deps.approvals.timeoutMs / 1000);
    ctx.reply.stream(`Waiting for a human to approve this ${tool!.risk} call (approval ${approvalId}, up to ${total} s).`, total);
    const hangup = new AbortController();
    const onClose = () => {
      if (!ctx.res.writableEnded) hangup.abort();
    };
    ctx.res.on('close', onClose);
    const outcome = await deps.approvals.wait(approvalId, hangup.signal);
    ctx.res.off('close', onClose);

    const by = outcome.decidedBy ? ` by ${outcome.decidedBy}` : '';
    const note = outcome.note ? `: ${outcome.note}` : '';
    await audit(deps.db, {
      ...base,
      ...where,
      approvalId,
      eventType: `approval.${outcome.outcome}`,
      decision: outcome.outcome === 'approved' ? 'allow' : 'deny',
      stage: 'approval',
      reason: `${outcome.outcome}${by}${note}`,
    });
    if (outcome.outcome !== 'approved') return toolError(msg.id, `Gateway denied this call: approval ${outcome.outcome}${by}${note}`);

    // Zero trust: during the wait the token may have been revoked, the agent disabled or the
    // kill switch thrown. Check again before anything reaches the upstream.
    try {
      await deps.tokens.recheckAfterApproval(principal);
    } catch (err) {
      const reason = `approved, but ${(err as Error).message} while waiting`;
      await audit(deps.db, { ...base, ...where, approvalId, eventType: 'tool.denied', decision: 'deny', stage: 'token', reason });
      return toolError(msg.id, `Gateway denied this call: ${reason}`);
    }
    if (await killSwitchEngaged(deps.db)) {
      await audit(deps.db, { ...base, ...where, approvalId, eventType: 'tool.denied', decision: 'deny', stage: 'token', reason: 'kill switch engaged while waiting' });
      return toolError(msg.id, 'Gateway denied this call: the kill switch is engaged');
    }
  }

  // Write-ahead audit: if this insert fails, the call never reaches the upstream.
  const tokensIn = estimateTokens(args);
  await audit(deps.db, {
    ...base,
    ...where,
    params: args,
    approvalId,
    tokensIn,
    eventType: 'tool.call',
    decision: 'allow',
    stage: approvalId ? 'approval' : 'policy',
    reason: approvalId ? `${decision.reason}; approved` : decision.reason,
  });

  const started = performance.now();
  try {
    const result = await deps.upstreams.call(upstream!, tool!, args);
    const tokensOut = estimateTokens(result?.structuredContent ?? result?.content);
    await deps.limits.recordSpend(principal.agentId, tokensIn + tokensOut).catch(() => {});
    await audit(deps.db, {
      ...base,
      ...where,
      approvalId,
      tokensIn,
      tokensOut,
      eventType: 'tool.result',
      decision: result?.isError ? 'error' : 'allow',
      stage: 'upstream',
      reason: result?.isError ? 'upstream reported a tool error' : 'ok',
      latencyMs: Math.round(performance.now() - started),
    });
    return { jsonrpc: '2.0', id: msg.id, result };
  } catch (err) {
    const aborted = (err as Error)?.name === 'AbortError' || /kill switch/i.test(String((err as Error)?.message));
    const message = aborted ? 'cancelled by the kill switch' : err instanceof UpstreamError ? err.message : 'upstream request failed';
    await deps.limits.recordSpend(principal.agentId, tokensIn).catch(() => {});
    await audit(deps.db, {
      ...base,
      ...where,
      approvalId,
      tokensIn,
      eventType: 'tool.result',
      decision: 'error',
      stage: 'upstream',
      reason: message,
      latencyMs: Math.round(performance.now() - started),
    });
    return rpcError(msg.id, -32603, `upstream error: ${message}`);
  }
}
