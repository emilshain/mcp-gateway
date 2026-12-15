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

const METHODS = ['get', 'post', 'put', 'patch', 'delete'] as const;

export interface RestToolSpec {
  name: string;
  description?: string;
  method: string;
  path: string;
  input_schema?: Record<string, unknown>;
  risk?: Risk;
}

export function riskFromMethod(method: string): Risk {
  const m = method.toUpperCase();
  if (m === 'GET' || m === 'HEAD') return 'read';
  if (m === 'DELETE') return 'delete';
  return 'write';
}

const sanitizeName = (s: string) => s.replace(/[^A-Za-z0-9_.-]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 128);

/** Resolves local "#/..." refs, with a depth limit and cycle guard. */
function deref(node: unknown, doc: any, depth = 0, seen = new Set<string>()): any {
  if (depth > 12 || node === null || typeof node !== 'object') return node;
  if (Array.isArray(node)) return node.map((n) => deref(n, doc, depth + 1, seen));
  const obj = node as Record<string, unknown>;
  if (typeof obj.$ref === 'string') {
    const ref = obj.$ref;
    if (!ref.startsWith('#/') || seen.has(ref)) return {};
    const target = ref
      .slice(2)
      .split('/')
      .reduce<any>((o, k) => o?.[k.replace(/~1/g, '/').replace(/~0/g, '~')], doc);
    return deref(target ?? {}, doc, depth + 1, new Set([...seen, ref]));
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) out[k] = deref(v, doc, depth + 1, seen);
  return out;
}

/** Turns an OpenAPI 3 document into tools: one per operation, path + query params and a JSON body. */
export function toolsFromOpenApi(doc: any): ToolDef[] {
  if (!doc || typeof doc !== 'object' || typeof doc.openapi !== 'string' || !doc.openapi.startsWith('3')) {
    throw new UpstreamError('not an OpenAPI 3 document');
  }
  const tools: ToolDef[] = [];
  for (const [path, rawItem] of Object.entries<any>(doc.paths ?? {})) {
    const item = deref(rawItem, doc);
    for (const method of METHODS) {
      const op = item?.[method];
      if (!op) continue;
      const name = sanitizeName(op.operationId ?? `${method}_${path}`);
      if (!TOOL_NAME_RE.test(name)) continue;
      const properties: Record<string, unknown> = {};
      const required: string[] = [];
      const params: Record<string, 'path' | 'query'> = {};
      for (const p of [...(item.parameters ?? []), ...(op.parameters ?? [])]) {
        if (!p?.name || (p.in !== 'path' && p.in !== 'query')) continue;
        properties[p.name] = { ...(p.schema ?? { type: 'string' }), ...(p.description ? { description: p.description } : {}) };
        params[p.name] = p.in;
        if (p.required || p.in === 'path') required.push(p.name);
      }
      const bodySchema = op.requestBody?.content?.['application/json']?.schema;
      if (bodySchema) {
        properties.body = bodySchema;
        if (op.requestBody.required) required.push('body');
      }
      const risk: Risk = ['read', 'write', 'delete'].includes(op['x-risk']) ? op['x-risk'] : riskFromMethod(method);
      tools.push({
        name,
        title: op.summary,
        description: op.description ?? op.summary ?? `${method.toUpperCase()} ${path}`,
        inputSchema: { type: 'object', properties, required, additionalProperties: false },
        risk,
        binding: { method: method.toUpperCase(), path, params, body: Boolean(bodySchema) },
      });
    }
  }
  return tools;
}

function toolsFromSpecs(specs: RestToolSpec[]): ToolDef[] {
  return specs.map((s) => {
    if (!TOOL_NAME_RE.test(s.name)) throw new UpstreamError(`invalid REST tool name ${s.name}`);
    const params: Record<string, 'path' | 'query'> = {};
    for (const m of s.path.matchAll(/\{([A-Za-z0-9_]+)\}/g)) params[m[1]!] = 'path';
    const schema = s.input_schema ?? {
      type: 'object',
      properties: Object.fromEntries(Object.keys(params).map((k) => [k, { type: 'string' }])),
      required: Object.keys(params),
      additionalProperties: false,
    };
    const props = (schema.properties ?? {}) as Record<string, unknown>;
    for (const k of Object.keys(props)) if (!(k in params) && k !== 'body') params[k] = 'query';
    return {
      name: s.name,
      description: s.description ?? `${s.method.toUpperCase()} ${s.path}`,
      inputSchema: schema,
      risk: s.risk ?? riskFromMethod(s.method),
      binding: { method: s.method.toUpperCase(), path: s.path, params, body: 'body' in props },
    };
  });
}

export class RestBackend implements Backend {
  constructor(
    private readonly up: UpstreamRow,
    private readonly timeoutMs: number,
  ) {}

  private headers(extra: Record<string, string> = {}) {
    const h: Record<string, string> = { accept: 'application/json', ...extra };
    const auth = authHeader(this.up);
    if (auth) h.authorization = auth;
    return h;
  }

  async discover(signal?: AbortSignal): Promise<ToolDef[]> {
    const { openapi, tools } = this.up.config ?? {};
    const out: ToolDef[] = [];
    if (openapi) {
      let doc = openapi;
      if (typeof openapi === 'string') {
        const url = new URL(openapi, this.up.endpoint.endsWith('/') ? this.up.endpoint : `${this.up.endpoint}/`);
        const res = await fetch(url, { headers: this.headers(), signal: withTimeout(signal, this.timeoutMs), redirect: 'error' });
        if (!res.ok) throw new UpstreamError(`OpenAPI document returned HTTP ${res.status}`);
        try {
          doc = JSON.parse(await readCapped(res));
        } catch (err) {
          if (err instanceof UpstreamError) throw err;
          throw new UpstreamError('OpenAPI document is not valid JSON');
        }
      }
      out.push(...toolsFromOpenApi(doc));
    }
    if (Array.isArray(tools)) out.push(...toolsFromSpecs(tools));
    if (!openapi && !Array.isArray(tools)) throw new UpstreamError('REST upstream needs config.openapi or config.tools');
    return out;
  }

  async call(tool: ToolRow, args: Record<string, unknown>, signal: AbortSignal): Promise<CallResult> {
    const b = tool.binding as { method: string; path: string; params: Record<string, 'path' | 'query'>; body: boolean };
    let path = b.path;
    const query = new URLSearchParams();
    for (const [name, where] of Object.entries(b.params ?? {})) {
      const v = args[name];
      if (v === undefined || v === null) continue;
      const s = typeof v === 'object' ? JSON.stringify(v) : String(v);
      if (where === 'path') {
        // Encoding alone leaves "." and ".." intact, which would rewrite the path.
        if (/^\.+$/.test(s)) throw new UpstreamError(`path parameter ${name} may not be "${s}"`);
        path = path.replace(`{${name}}`, encodeURIComponent(s));
      } else {
        query.set(name, s);
      }
    }
    if (/\{[^}]+\}/.test(path)) throw new UpstreamError('missing path parameter');
    const base = this.up.endpoint.replace(/\/$/, '');
    const url = `${base}${path}${query.size ? `?${query}` : ''}`;
    const sendBody = b.body && args.body !== undefined;
    const res = await fetch(url, {
      method: b.method,
      headers: this.headers(sendBody ? { 'content-type': 'application/json' } : {}),
      body: sendBody ? JSON.stringify(args.body) : undefined,
      signal: withTimeout(signal, this.timeoutMs),
      redirect: 'error',
    });
    const text = await readCapped(res);
    let json: unknown;
    try {
      json = text ? JSON.parse(text) : undefined;
    } catch {
      json = undefined;
    }
    const body = text.length > 20_000 ? `${text.slice(0, 20_000)}…` : text;
    return {
      content: [{ type: 'text', text: res.ok ? body || `HTTP ${res.status}` : `HTTP ${res.status}: ${body}` }],
      ...(json && typeof json === 'object' && !Array.isArray(json) ? { structuredContent: json as Record<string, unknown> } : {}),
      ...(res.ok ? {} : { isError: true }),
    };
  }
}
