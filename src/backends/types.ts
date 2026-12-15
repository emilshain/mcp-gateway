export type Risk = 'read' | 'write' | 'delete';

export interface ToolDef {
  name: string;
  title?: string;
  description: string;
  inputSchema: Record<string, unknown>;
  risk: Risk;
  /** Backend-specific call details, stored with the tool. */
  binding: Record<string, unknown>;
}

export interface UpstreamRow {
  id: string;
  name: string;
  kind: 'mcp' | 'rest' | 'grpc';
  endpoint: string;
  auth_env: string | null;
  config: Record<string, any>;
  enabled: boolean;
}

export interface ToolRow {
  upstream_id: string;
  name: string;
  title: string | null;
  description: string;
  input_schema: Record<string, unknown>;
  risk: Risk;
  binding: Record<string, any>;
}

/** MCP CallToolResult shape; every backend answers in it. */
export interface CallResult {
  content: { type: 'text'; text: string }[];
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
  [k: string]: unknown;
}

export interface Backend {
  discover(signal?: AbortSignal): Promise<ToolDef[]>;
  call(tool: ToolRow, args: Record<string, unknown>, signal: AbortSignal): Promise<CallResult>;
  close?(): void;
}

export class UpstreamError extends Error {
  constructor(
    message: string,
    readonly rpcError?: { code: number; message: string; data?: unknown },
  ) {
    super(message);
  }
}

// A compromised or buggy upstream must not be able to exhaust gateway memory.
export const MAX_UPSTREAM_RESPONSE_CHARS = 8 * 1024 * 1024;

export async function readCapped(res: Response): Promise<string> {
  if (!res.body) return '';
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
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

export function authHeader(up: UpstreamRow): string | undefined {
  return up.auth_env ? process.env[up.auth_env] : undefined;
}

export function withTimeout(signal: AbortSignal | undefined, ms: number): AbortSignal {
  const t = AbortSignal.timeout(ms);
  return signal ? AbortSignal.any([signal, t]) : t;
}

export const TOOL_NAME_RE = /^[A-Za-z0-9_.-]{1,128}$/;
