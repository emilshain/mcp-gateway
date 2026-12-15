import * as grpc from '@grpc/grpc-js';
import protobuf from 'protobufjs';
import { authHeader, TOOL_NAME_RE, UpstreamError, type Backend, type CallResult, type Risk, type ToolDef, type ToolRow, type UpstreamRow } from './types.js';

const SCALARS: Record<string, Record<string, unknown>> = {
  string: { type: 'string' },
  bool: { type: 'boolean' },
  double: { type: 'number' },
  float: { type: 'number' },
  int32: { type: 'integer', minimum: -2147483648, maximum: 2147483647 },
  sint32: { type: 'integer', minimum: -2147483648, maximum: 2147483647 },
  sfixed32: { type: 'integer', minimum: -2147483648, maximum: 2147483647 },
  uint32: { type: 'integer', minimum: 0, maximum: 4294967295 },
  fixed32: { type: 'integer', minimum: 0, maximum: 4294967295 },
  // 64-bit values travel as decimal strings in JSON; small integers are accepted too.
  int64: { anyOf: [{ type: 'integer' }, { type: 'string', pattern: '^-?\\d{1,19}$' }] },
  sint64: { anyOf: [{ type: 'integer' }, { type: 'string', pattern: '^-?\\d{1,19}$' }] },
  sfixed64: { anyOf: [{ type: 'integer' }, { type: 'string', pattern: '^-?\\d{1,19}$' }] },
  uint64: { anyOf: [{ type: 'integer', minimum: 0 }, { type: 'string', pattern: '^\\d{1,20}$' }] },
  fixed64: { anyOf: [{ type: 'integer', minimum: 0 }, { type: 'string', pattern: '^\\d{1,20}$' }] },
  bytes: { type: 'string', contentEncoding: 'base64' },
};

const READ_RE = /^(Get|List|Search|Find|Read|Describe|Lookup|Check|Count|Watch|Fetch)/;
const DELETE_RE = /^(Delete|Remove|Destroy|Purge|Drop|Decommission|Terminate|Revoke|Wipe)/;

export function riskFromRpcName(name: string): Risk {
  if (READ_RE.test(name)) return 'read';
  if (DELETE_RE.test(name)) return 'delete';
  return 'write';
}

function fieldSchema(field: protobuf.Field, depth: number): Record<string, unknown> {
  field.resolve();
  let item: Record<string, unknown>;
  if (SCALARS[field.type]) item = { ...SCALARS[field.type] };
  else if (field.resolvedType instanceof protobuf.Enum) item = { type: 'string', enum: Object.keys(field.resolvedType.values) };
  else if (field.resolvedType instanceof protobuf.Type) item = messageSchema(field.resolvedType, depth + 1);
  else item = {};
  if (field instanceof protobuf.MapField) return { type: 'object', additionalProperties: item };
  if (field.repeated) return { type: 'array', items: item };
  return item;
}

export function messageSchema(type: protobuf.Type, depth = 0): Record<string, unknown> {
  if (depth > 8) return { type: 'object' };
  const properties: Record<string, unknown> = {};
  for (const f of type.fieldsArray) {
    properties[f.name] = { ...fieldSchema(f, depth), ...(f.comment ? { description: f.comment } : {}) };
  }
  return { type: 'object', properties, additionalProperties: false };
}

interface Parsed {
  root: protobuf.Root;
  service: protobuf.Service;
  serviceName: string;
}

export class GrpcBackend implements Backend {
  private parsed: Parsed | undefined;
  private client: grpc.Client | undefined;

  constructor(
    private readonly up: UpstreamRow,
    private readonly timeoutMs: number,
  ) {}

  private parse(): Parsed {
    if (this.parsed) return this.parsed;
    const { proto, service } = this.up.config ?? {};
    if (typeof proto !== 'string' || typeof service !== 'string') {
      throw new UpstreamError('gRPC upstream needs config.proto (proto3 source) and config.service');
    }
    let root: protobuf.Root;
    try {
      root = protobuf.parse(proto.replace(/^\uFEFF/, ''), { keepCase: true }).root;
      root.resolveAll();
    } catch (err) {
      throw new UpstreamError(`proto does not parse: ${(err as Error).message}`);
    }
    const svc = root.lookup(service);
    if (!(svc instanceof protobuf.Service)) throw new UpstreamError(`service ${service} not found in proto`);
    this.parsed = { root, service: svc, serviceName: svc.fullName.replace(/^\./, '') };
    return this.parsed;
  }

  private getClient(): grpc.Client {
    if (!this.client) {
      const creds = this.up.config?.tls ? grpc.credentials.createSsl() : grpc.credentials.createInsecure();
      this.client = new grpc.Client(this.up.endpoint, creds);
    }
    return this.client;
  }

  async discover(): Promise<ToolDef[]> {
    const { service } = this.parse();
    const overrides: Record<string, Risk> = this.up.config?.risk ?? {};
    return service.methodsArray
      .filter((m) => !m.requestStream && !m.responseStream && TOOL_NAME_RE.test(m.name))
      .map((m) => {
        m.resolve();
        return {
          name: m.name,
          description: m.comment ?? `${service.name}.${m.name}`,
          inputSchema: messageSchema(m.resolvedRequestType!),
          risk: ['read', 'write', 'delete'].includes(overrides[m.name] as string) ? overrides[m.name]! : riskFromRpcName(m.name),
          binding: { method: m.name, request: m.requestType, response: m.responseType },
        };
      });
  }

  call(tool: ToolRow, args: Record<string, unknown>, signal: AbortSignal): Promise<CallResult> {
    const { service, serviceName } = this.parse();
    const method = service.methods[String(tool.binding.method)];
    if (!method) return Promise.reject(new UpstreamError(`method ${tool.binding.method} is no longer in the proto`));
    method.resolve();
    const Req = method.resolvedRequestType!;
    const Res = method.resolvedResponseType!;
    // Arguments were already checked against the derived JSON Schema; fromObject handles 64-bit strings.
    const metadata = new grpc.Metadata();
    const auth = authHeader(this.up);
    if (auth) metadata.set('authorization', auth);

    return new Promise((resolve, reject) => {
      const call = this.getClient().makeUnaryRequest(
        `/${serviceName}/${method.name}`,
        (v: Record<string, unknown>) => Buffer.from(Req.encode(Req.fromObject(v)).finish()),
        (buf: Buffer) => Res.toObject(Res.decode(buf), { longs: String, enums: String, bytes: String, defaults: true }),
        args,
        metadata,
        { deadline: Date.now() + this.timeoutMs },
        (e, value) => {
          signal.removeEventListener('abort', onAbort);
          if (e) {
            const code = grpc.status[e.code] ?? String(e.code);
            // Transport failures are errors; application status codes are tool errors the model can read.
            if (e.code === grpc.status.UNAVAILABLE || e.code === grpc.status.CANCELLED || e.code === grpc.status.DEADLINE_EXCEEDED) {
              return reject(new UpstreamError(`gRPC ${code}: ${e.details}`));
            }
            return resolve({ content: [{ type: 'text', text: `gRPC ${code}: ${e.details}` }], isError: true });
          }
          const obj = (value ?? {}) as Record<string, unknown>;
          resolve({ content: [{ type: 'text', text: JSON.stringify(obj) }], structuredContent: obj });
        },
      );
      const onAbort = () => call.cancel();
      if (signal.aborted) call.cancel();
      else signal.addEventListener('abort', onAbort, { once: true });
    });
  }

  close() {
    this.client?.close();
  }
}
