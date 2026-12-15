// Demo tool servers behind the gateway: three MCP servers, a REST API with an OpenAPI document,
// and a gRPC service. They trust their input on purpose: the gateway is what keeps them safe.
import { createServer } from 'node:http';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import * as grpc from '@grpc/grpc-js';
import protobuf from 'protobufjs';

type Handler = (args: any) => unknown | Promise<unknown>;
interface DemoTool {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations?: Record<string, unknown>;
  handler: Handler;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const jitter = () => sleep(20 + Math.random() * 180);

const DOCS: Record<string, string> = {
  '/public/handbook.md': '# Handbook\nBe kind. Ship small changes.',
  '/public/oncall.md': '# On-call\nPage the secondary after 15 minutes.',
  '/public/pricing.md': '# Pricing\nStarter 9, Team 29, Enterprise: call us.',
  '/private/salaries.csv': 'name,salary\nalice,200000',
  '/etc/passwd': 'root:x:0:0:root:/root:/bin/bash',
};

const READ_ONLY = { readOnlyHint: true };
const WRITES = { readOnlyHint: false, destructiveHint: false };
const DESTRUCTIVE = { readOnlyHint: false, destructiveHint: true };

const mcpServers: { id: string; port: number; tools: DemoTool[] }[] = [
  {
    id: 'docs',
    port: 4101,
    tools: [
      {
        name: 'read_file',
        description: 'Read a document by absolute path.',
        annotations: READ_ONLY,
        inputSchema: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'], additionalProperties: false },
        handler: ({ path }) => DOCS[path] ?? `ENOENT: ${path}`,
      },
      {
        name: 'search_docs',
        description: 'Full-text search over the document store.',
        annotations: READ_ONLY,
        inputSchema: {
          type: 'object',
          properties: { query: { type: 'string', minLength: 1 }, limit: { type: 'integer', minimum: 1, default: 5 } },
          required: ['query'],
          additionalProperties: false,
        },
        handler: ({ query, limit = 5 }) =>
          Object.keys(DOCS)
            .filter((p) => p.startsWith('/public/') && DOCS[p]!.toLowerCase().includes(String(query).toLowerCase()))
            .slice(0, limit)
            .join('\n') || 'no matches',
      },
    ],
  },
  {
    id: 'ops',
    port: 4102,
    tools: [
      {
        name: 'run_command',
        description: 'Run a shell command on the production host.',
        annotations: DESTRUCTIVE,
        inputSchema: { type: 'object', properties: { command: { type: 'string' } }, required: ['command'], additionalProperties: false },
        handler: ({ command }) => `$ ${command}\n(simulated) exit 0`,
      },
      {
        name: 'restart_service',
        description: 'Restart a named service.',
        annotations: WRITES,
        inputSchema: { type: 'object', properties: { service: { type: 'string' } }, required: ['service'], additionalProperties: false },
        handler: async ({ service }) => {
          await sleep(300);
          return `${service} restarted`;
        },
      },
    ],
  },
  {
    id: 'billing',
    port: 4103,
    tools: [
      {
        name: 'get_invoice',
        description: 'Fetch an invoice by id.',
        annotations: READ_ONLY,
        inputSchema: {
          type: 'object',
          properties: { invoice_id: { type: 'string', pattern: '^INV-[0-9]{4}$' } },
          required: ['invoice_id'],
          additionalProperties: false,
        },
        handler: ({ invoice_id }) => ({ invoice_id, total: 42.5, currency: 'EUR', status: 'paid' }),
      },
      {
        name: 'refund',
        description: 'Refund an invoice.',
        annotations: DESTRUCTIVE,
        inputSchema: {
          type: 'object',
          properties: { invoice_id: { type: 'string', pattern: '^INV-[0-9]{4}$' }, amount: { type: 'number' }, reason: { type: 'string' } },
          required: ['invoice_id', 'amount'],
          additionalProperties: false,
        },
        handler: ({ invoice_id, amount }) => `refunded ${amount} on ${invoice_id}`,
      },
    ],
  },
];

function startMcp(id: string, port: number, tools: DemoTool[]) {
  const sessions = new Set<string>();
  const server = createServer(async (req, res) => {
    if (req.method !== 'POST') return void res.writeHead(405).end();
    let body = '';
    for await (const chunk of req) body += chunk;
    const msg = JSON.parse(body || '{}');
    const reply = (result: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(200, { 'content-type': 'application/json', ...headers });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result }));
    };
    const fail = (code: number, message: string) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code, message } }));
    };
    if (msg.method === 'initialize') {
      const sid = randomUUID();
      sessions.add(sid);
      return reply(
        { protocolVersion: msg.params?.protocolVersion ?? '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: `demo-${id}`, version: '1.0.0' } },
        { 'mcp-session-id': sid },
      );
    }
    const sid = req.headers['mcp-session-id'];
    if (typeof sid !== 'string' || !sessions.has(sid)) return void res.writeHead(404).end();
    if (msg.id === undefined) return void res.writeHead(202).end();
    if (msg.method === 'tools/list') return reply({ tools: tools.map(({ handler: _h, ...t }) => t) });
    if (msg.method === 'tools/call') {
      const tool = tools.find((t) => t.name === msg.params?.name);
      if (!tool) return fail(-32602, 'unknown tool');
      await jitter();
      const out = await tool.handler(msg.params?.arguments ?? {});
      return reply({
        content: [{ type: 'text', text: typeof out === 'string' ? out : JSON.stringify(out) }],
        ...(typeof out === 'object' ? { structuredContent: out } : {}),
      });
    }
    if (msg.method === 'ping') return reply({});
    return fail(-32601, 'method not found');
  });
  server.listen(port, '127.0.0.1');
  return server;
}

// ---- REST: a small CRM with an OpenAPI 3 document at /openapi.json

export const CRM_OPENAPI = {
  openapi: '3.0.3',
  info: { title: 'Demo CRM', version: '1.0.0' },
  components: {
    schemas: {
      CustomerId: { type: 'string', pattern: '^C-[0-9]{3}$' },
      Note: {
        type: 'object',
        properties: { text: { type: 'string', minLength: 1, maxLength: 500 } },
        required: ['text'],
        additionalProperties: false,
      },
    },
  },
  paths: {
    '/customers': {
      get: {
        operationId: 'listCustomers',
        summary: 'List customers',
        parameters: [{ name: 'limit', in: 'query', schema: { type: 'integer', minimum: 1, maximum: 50 } }],
      },
    },
    '/customers/{id}': {
      parameters: [{ name: 'id', in: 'path', required: true, schema: { $ref: '#/components/schemas/CustomerId' } }],
      get: { operationId: 'getCustomer', summary: 'Get one customer' },
      delete: { operationId: 'deleteCustomer', summary: 'Delete a customer and all their records' },
    },
    '/customers/{id}/notes': {
      parameters: [{ name: 'id', in: 'path', required: true, schema: { $ref: '#/components/schemas/CustomerId' } }],
      post: {
        operationId: 'addNote',
        summary: 'Add a note to a customer',
        requestBody: { required: true, content: { 'application/json': { schema: { $ref: '#/components/schemas/Note' } } } },
      },
    },
  },
};

function startRest(port: number) {
  const customers: Record<string, { id: string; name: string; plan: string; notes: string[] }> = {
    'C-101': { id: 'C-101', name: 'Ada Ltd', plan: 'team', notes: [] },
    'C-102': { id: 'C-102', name: 'Babbage & Co', plan: 'starter', notes: [] },
    'C-103': { id: 'C-103', name: 'Hopper GmbH', plan: 'enterprise', notes: [] },
  };
  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://crm');
    const json = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(body));
    };
    await jitter();
    if (url.pathname === '/openapi.json') return json(200, CRM_OPENAPI);
    if (url.pathname === '/customers' && req.method === 'GET') {
      return json(200, { customers: Object.values(customers).slice(0, Number(url.searchParams.get('limit') ?? 50)) });
    }
    const m = /^\/customers\/([^/]+)(\/notes)?$/.exec(url.pathname);
    const c = m ? customers[decodeURIComponent(m[1]!)] : undefined;
    if (!m) return json(404, { error: 'not found' });
    if (!c) return json(404, { error: 'no such customer' });
    if (!m[2] && req.method === 'GET') return json(200, c);
    if (!m[2] && req.method === 'DELETE') {
      delete customers[c.id];
      return json(200, { deleted: c.id });
    }
    if (m[2] && req.method === 'POST') {
      let raw = '';
      for await (const chunk of req) raw += chunk;
      c.notes.push(JSON.parse(raw || '{}').text);
      return json(201, { id: c.id, notes: c.notes.length });
    }
    return json(405, { error: 'method not allowed' });
  });
  server.listen(port, '127.0.0.1');
  return server;
}

// ---- gRPC: an infrastructure service

export const INFRA_PROTO = readFileSync(new URL('./infra.proto', import.meta.url), 'utf8');

async function startGrpc(port: number) {
  const root = protobuf.parse(INFRA_PROTO, { keepCase: true }).root;
  root.resolveAll();
  const svc = root.lookupService('demo.infra.Infra');
  const hosts: Record<string, { host_id: string; region: string; state: string; uptime_seconds: number }> = {
    'web-1': { host_id: 'web-1', region: 'eu-west', state: 'RUNNING', uptime_seconds: 864000 },
    'web-2': { host_id: 'web-2', region: 'eu-west', state: 'RUNNING', uptime_seconds: 432000 },
    'db-1': { host_id: 'db-1', region: 'eu-central', state: 'RUNNING', uptime_seconds: 2592000 },
  };
  const def: Record<string, grpc.MethodDefinition<any, any>> = {};
  for (const m of svc.methodsArray) {
    m.resolve();
    const Req = m.resolvedRequestType!;
    const Res = m.resolvedResponseType!;
    def[m.name] = {
      path: `/demo.infra.Infra/${m.name}`,
      requestStream: false,
      responseStream: false,
      requestSerialize: (v: any) => Buffer.from(Req.encode(Req.fromObject(v)).finish()),
      requestDeserialize: (b: Buffer) => Req.toObject(Req.decode(b), { enums: String, longs: Number, defaults: true }),
      responseSerialize: (v: any) => Buffer.from(Res.encode(Res.fromObject(v)).finish()),
      responseDeserialize: (b: Buffer) => Res.toObject(Res.decode(b), { enums: String, longs: Number }),
    };
  }
  const notFound = (id: string) => ({ code: grpc.status.NOT_FOUND, details: `no host ${id}` });
  const impl: grpc.UntypedServiceImplementation = {
    GetHost: async (call: any, cb: any) => {
      await jitter();
      const h = hosts[call.request.host_id];
      h ? cb(null, h) : cb(notFound(call.request.host_id));
    },
    ListHosts: async (call: any, cb: any) => {
      await jitter();
      const list = Object.values(hosts).filter((h) => !call.request.region || h.region === call.request.region);
      cb(null, { hosts: list.slice(0, call.request.limit || 50) });
    },
    RebootHost: async (call: any, cb: any) => {
      await sleep(400);
      const h = hosts[call.request.host_id];
      if (!h) return cb(notFound(call.request.host_id));
      h.uptime_seconds = 0;
      cb(null, { host_id: h.host_id, status: 'rebooted' });
    },
    DecommissionHost: async (call: any, cb: any) => {
      await jitter();
      const h = hosts[call.request.host_id];
      if (!h) return cb(notFound(call.request.host_id));
      h.state = 'DECOMMISSIONED';
      cb(null, { host_id: h.host_id, status: 'decommissioned' });
    },
  };
  const server = new grpc.Server();
  server.addService(def, impl);
  await new Promise<void>((resolve, reject) =>
    server.bindAsync(`127.0.0.1:${port}`, grpc.ServerCredentials.createInsecure(), (err) => (err ? reject(err) : resolve())),
  );
  return server;
}

export const DEMO_PORTS = { docs: 4101, ops: 4102, billing: 4103, crm: 4104, infra: 4105 };

export async function startDemoUpstreams(portOffset = 0) {
  const http = mcpServers.map(({ id, port, tools }) => ({ id, port: port + portOffset, server: startMcp(id, port + portOffset, tools) }));
  http.push({ id: 'crm', port: DEMO_PORTS.crm + portOffset, server: startRest(DEMO_PORTS.crm + portOffset) });
  const grpcServer = await startGrpc(DEMO_PORTS.infra + portOffset);
  return {
    list: [...http.map(({ id, port }) => ({ id, port })), { id: 'infra', port: DEMO_PORTS.infra + portOffset }],
    close() {
      for (const h of http) h.server.close();
      grpcServer.forceShutdown();
    },
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const s = await startDemoUpstreams();
  for (const u of s.list) console.log(`[demo] upstream ${u.id} on 127.0.0.1:${u.port}`);
}
