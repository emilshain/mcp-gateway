import type { Db } from './db.js';

export const PROTOCOL_VERSION = '2025-06-18';

export interface ToolDef {
  name: string;
  title?: string;
  description?: string;
  inputSchema: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
}

export interface UpstreamRow {
  id: string;
  name: string;
  url: string;
  auth_env: string | null;
  enabled: boolean;
  tools: ToolDef[];
}

interface JsonRpcResponse {
  jsonrpc: '2.0';
  id?: string | number | null;
  result?: any;
  error?: { code: number; message: string; data?: unknown };
}

export class UpstreamError extends Error {
  constructor(
    message: string,
    readonly rpcError?: { code: number; message: string; data?: unknown },
  ) {
    super(message);
  }
}

/** Minimal MCP Streamable HTTP client (JSON or SSE responses, session header aware). */
export class McpHttpClient {
  private sessionId: string | undefined;
  private initialized: Promise<void> | undefined;
  private nextId = 1;

  constructor(
    readonly url: string,
    private readonly authHeader: string | undefined,
    private readonly timeoutMs: number,
  ) {}

  private headers(): Record<string, string> {
    const h: Record<string, string> = {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      'mcp-protocol-version': PROTOCOL_VERSION,
    };
    if (this.sessionId) h['mcp-session-id'] = this.sessionId;
    if (this.authHeader) h.authorization = this.authHeader;
    return h;
  }

  private async post(body: unknown, expectResponse: boolean): Promise<JsonRpcResponse | undefined> {
    const res = await fetch(this.url, {
      method: 'POST',
      headers: this.headers(),
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(this.timeoutMs),
      redirect: 'error',
    });
    const sid = res.headers.get('mcp-session-id');
    if (sid) this.sessionId = sid;
    if (res.status === 404 && this.sessionId) {
      // Session expired upstream; force a fresh handshake next time.
      this.sessionId = undefined;
      this.initialized = undefined;
      throw new UpstreamError('upstream session expired');
    }
    if (!expectResponse) {
      await res.body?.cancel();
      if (!res.ok) throw new UpstreamError(`upstream returned HTTP ${res.status}`);
      return undefined;
    }
    if (!res.ok) throw new UpstreamError(`upstream returned HTTP ${res.status}`);
    const type = res.headers.get('content-type') ?? '';
    const requestId = (body as { id?: unknown }).id;
    if (type.includes('text/event-stream')) return readSseResponse(res, requestId);
    try {
      return JSON.parse(await readCapped(res)) as JsonRpcResponse;
    } catch (err) {
      if (err instanceof UpstreamError) throw err;
      throw new UpstreamError('upstream returned invalid JSON');
    }
  }

  private async ensureInitialized(): Promise<void> {
    this.initialized ??= (async () => {
      const init = await this.post(
        {
          jsonrpc: '2.0',
          id: `init-${this.nextId++}`,
          method: 'initialize',
          params: {
            protocolVersion: PROTOCOL_VERSION,
            capabilities: {},
            clientInfo: { name: 'mcp-gateway', version: '1.0.0' },
          },
        },
        true,
      );
      if (!init || init.error) throw new UpstreamError(`initialize failed: ${init?.error?.message ?? 'no response'}`);
      await this.post({ jsonrpc: '2.0', method: 'notifications/initialized' }, false);
    })().catch((err) => {
      this.initialized = undefined;
      throw err;
    });
    return this.initialized;
  }

  async request(method: string, params: unknown, retried = false): Promise<any> {
    await this.ensureInitialized();
    try {
      const res = await this.post({ jsonrpc: '2.0', id: this.nextId++, method, params }, true);
      if (!res) throw new UpstreamError('empty upstream response');
      if (res.error) throw new UpstreamError(res.error.message, res.error);
      return res.result;
    } catch (err) {
      if (!retried && err instanceof UpstreamError && err.message === 'upstream session expired') {
        return this.request(method, params, true);
      }
      throw err;
    }
  }

  async listTools(): Promise<ToolDef[]> {
    const tools: ToolDef[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < 20; page++) {
      const result = await this.request('tools/list', cursor ? { cursor } : {});
      tools.push(...((result?.tools ?? []) as ToolDef[]));
      cursor = result?.nextCursor;
      if (!cursor) break;
    }
    return tools;
  }
}

// A compromised or buggy upstream must not be able to exhaust gateway memory.
export const MAX_UPSTREAM_RESPONSE_CHARS = 8 * 1024 * 1024;

async function readCapped(res: Response): Promise<string> {
  const reader = res.body!.pipeThrough(new TextDecoderStream()).getReader();
  let out = '';
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return out;
      out += value;
      if (out.length > MAX_UPSTREAM_RESPONSE_CHARS) throw new UpstreamError('upstream response too large');
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
}

async function readSseResponse(res: Response, requestId: unknown): Promise<JsonRpcResponse> {
  const reader = res.body!.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = '';
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += value;
      if (buffer.length > MAX_UPSTREAM_RESPONSE_CHARS) throw new UpstreamError('upstream response too large');
      let idx;
      while ((idx = buffer.search(/\r?\n\r?\n/)) >= 0) {
        const raw = buffer.slice(0, idx);
        buffer = buffer.slice(idx).replace(/^\r?\n\r?\n/, '');
        const data = raw
          .split(/\r?\n/)
          .filter((l) => l.startsWith('data:'))
          .map((l) => l.slice(5).trimStart())
          .join('\n');
        if (!data) continue;
        const msg = JSON.parse(data) as JsonRpcResponse;
        if (msg.id === requestId && ('result' in msg || 'error' in msg)) return msg;
      }
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  throw new UpstreamError('upstream stream ended without a response');
}

/** Keeps one client per upstream and persists discovered tool catalogs. */
export class UpstreamRegistry {
  private clients = new Map<string, McpHttpClient>();

  constructor(
    private readonly db: Db,
    private readonly timeoutMs: number,
  ) {}

  async all(): Promise<UpstreamRow[]> {
    const { rows } = await this.db.query<UpstreamRow>(
      'SELECT id, name, url, auth_env, enabled, tools FROM upstreams ORDER BY id',
    );
    return rows;
  }

  async get(id: string): Promise<UpstreamRow | undefined> {
    const { rows } = await this.db.query<UpstreamRow>(
      'SELECT id, name, url, auth_env, enabled, tools FROM upstreams WHERE id = $1',
      [id],
    );
    return rows[0];
  }

  client(up: UpstreamRow): McpHttpClient {
    const authHeader = up.auth_env ? process.env[up.auth_env] : undefined;
    const key = `${up.id}|${up.url}|${authHeader ?? ''}`;
    let c = this.clients.get(key);
    if (!c) {
      for (const k of this.clients.keys()) if (k.startsWith(`${up.id}|`)) this.clients.delete(k);
      c = new McpHttpClient(up.url, authHeader, this.timeoutMs);
      this.clients.set(key, c);
    }
    return c;
  }

  async discover(up: UpstreamRow): Promise<ToolDef[]> {
    try {
      const tools = (await this.client(up).listTools()).filter(
        (t) => typeof t?.name === 'string' && /^[A-Za-z0-9_.-]{1,128}$/.test(t.name) && t.inputSchema,
      );
      await this.db.query(
        'UPDATE upstreams SET tools = $2, last_seen_at = now(), last_error = NULL, updated_at = now() WHERE id = $1',
        [up.id, JSON.stringify(tools)],
      );
      return tools;
    } catch (err) {
      await this.db.query('UPDATE upstreams SET last_error = $2, updated_at = now() WHERE id = $1', [
        up.id,
        (err as Error).message.slice(0, 500),
      ]);
      throw err;
    }
  }

  async discoverAll(): Promise<void> {
    const ups = (await this.all()).filter((u) => u.enabled);
    await Promise.all(
      ups.map((up) => this.discover(up).catch((err) => console.warn(`[upstream] ${up.id} discovery failed: ${err.message}`))),
    );
  }
}
