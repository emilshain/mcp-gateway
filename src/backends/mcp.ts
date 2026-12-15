import {
  authHeader,
  readCapped,
  TOOL_NAME_RE,
  UpstreamError,
  withTimeout,
  type Backend,
  type CallResult,
  type Risk,
  type ToolDef,
  type ToolRow,
  type UpstreamRow,
} from './types.js';

export const PROTOCOL_VERSION = '2025-06-18';

interface JsonRpcResponse {
  jsonrpc: '2.0';
  id?: string | number | null;
  result?: any;
  error?: { code: number; message: string; data?: unknown };
}

/**
 * MCP annotations to risk. Per the spec, destructiveHint defaults to true for a tool that is
 * not read-only, so an unannotated tool is treated as destructive (fail closed).
 */
export function riskFromAnnotations(a: Record<string, unknown> | undefined): Risk {
  if (a?.readOnlyHint === true) return 'read';
  if (a?.destructiveHint === false) return 'write';
  return 'delete';
}

/** Minimal MCP Streamable HTTP client (JSON or SSE responses, session aware). */
export class McpHttpClient {
  private sessionId: string | undefined;
  private initialized: Promise<void> | undefined;
  private nextId = 1;

  constructor(
    readonly url: string,
    private readonly authorization: string | undefined,
    private readonly timeoutMs: number,
  ) {}

  private headers(): Record<string, string> {
    const h: Record<string, string> = {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      'mcp-protocol-version': PROTOCOL_VERSION,
    };
    if (this.sessionId) h['mcp-session-id'] = this.sessionId;
    if (this.authorization) h.authorization = this.authorization;
    return h;
  }

  private async post(body: unknown, expectResponse: boolean, signal?: AbortSignal): Promise<JsonRpcResponse | undefined> {
    const res = await fetch(this.url, {
      method: 'POST',
      headers: this.headers(),
      body: JSON.stringify(body),
      signal: withTimeout(signal, this.timeoutMs),
      redirect: 'error',
    });
    const sid = res.headers.get('mcp-session-id');
    if (sid) this.sessionId = sid;
    if (res.status === 404 && this.sessionId) {
      // The upstream dropped our session; force a fresh handshake.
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
    const requestId = (body as { id?: unknown }).id;
    if ((res.headers.get('content-type') ?? '').includes('text/event-stream')) return readSseResponse(res, requestId);
    try {
      return JSON.parse(await readCapped(res)) as JsonRpcResponse;
    } catch (err) {
      if (err instanceof UpstreamError) throw err;
      throw new UpstreamError('upstream returned invalid JSON');
    }
  }

  private ensureInitialized(signal?: AbortSignal): Promise<void> {
    this.initialized ??= (async () => {
      const init = await this.post(
        {
          jsonrpc: '2.0',
          id: `init-${this.nextId++}`,
          method: 'initialize',
          params: { protocolVersion: PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: 'mcp-gateway', version: '2.0.0' } },
        },
        true,
        signal,
      );
      if (!init || init.error) throw new UpstreamError(`initialize failed: ${init?.error?.message ?? 'no response'}`);
      await this.post({ jsonrpc: '2.0', method: 'notifications/initialized' }, false, signal);
    })().catch((err) => {
      this.initialized = undefined;
      throw err;
    });
    return this.initialized;
  }

  async request(method: string, params: unknown, signal?: AbortSignal, retried = false): Promise<any> {
    await this.ensureInitialized(signal);
    try {
      const res = await this.post({ jsonrpc: '2.0', id: this.nextId++, method, params }, true, signal);
      if (!res) throw new UpstreamError('empty upstream response');
      if (res.error) throw new UpstreamError(res.error.message, res.error);
      return res.result;
    } catch (err) {
      if (!retried && err instanceof UpstreamError && err.message === 'upstream session expired') {
        return this.request(method, params, signal, true);
      }
      throw err;
    }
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
      if (buffer.length > 8 * 1024 * 1024) throw new UpstreamError('upstream response too large');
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

export class McpBackend implements Backend {
  private readonly client: McpHttpClient;

  constructor(up: UpstreamRow, timeoutMs: number) {
    this.client = new McpHttpClient(up.endpoint, authHeader(up), timeoutMs);
  }

  async discover(signal?: AbortSignal): Promise<ToolDef[]> {
    const tools: ToolDef[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < 20; page++) {
      const result = await this.client.request('tools/list', cursor ? { cursor } : {}, signal);
      for (const t of (result?.tools ?? []) as any[]) {
        if (typeof t?.name !== 'string' || !TOOL_NAME_RE.test(t.name) || !t.inputSchema) continue;
        tools.push({
          name: t.name,
          title: t.title,
          description: t.description ?? '',
          inputSchema: t.inputSchema,
          risk: riskFromAnnotations(t.annotations),
          binding: { annotations: t.annotations ?? {}, outputSchema: t.outputSchema },
        });
      }
      cursor = result?.nextCursor;
      if (!cursor) break;
    }
    return tools;
  }

  async call(tool: ToolRow, args: Record<string, unknown>, signal: AbortSignal): Promise<CallResult> {
    return this.client.request('tools/call', { name: tool.name, arguments: args }, signal);
  }
}
