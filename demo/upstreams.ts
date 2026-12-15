// Three small MCP servers (Streamable HTTP, JSON responses) that sit behind the gateway in the demo.
// They intentionally trust their input: the gateway is what keeps them safe.
import { createServer } from 'node:http';
import { randomUUID } from 'node:crypto';
import { pathToFileURL } from 'node:url';

type Handler = (args: any) => unknown | Promise<unknown>;
interface DemoTool {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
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

const servers: { id: string; port: number; tools: DemoTool[] }[] = [
  {
    id: 'docs',
    port: 4101,
    tools: [
      {
        name: 'read_file',
        description: 'Read a document by absolute path.',
        inputSchema: {
          type: 'object',
          properties: { path: { type: 'string', description: 'Absolute path' } },
          required: ['path'],
          additionalProperties: false,
        },
        handler: ({ path }) => DOCS[path] ?? `ENOENT: ${path}`,
      },
      {
        name: 'search_docs',
        description: 'Full-text search over the document store.',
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
        inputSchema: {
          type: 'object',
          properties: { command: { type: 'string' } },
          required: ['command'],
          additionalProperties: false,
        },
        handler: ({ command }) => `$ ${command}\n(simulated) exit 0`,
      },
      {
        name: 'restart_service',
        description: 'Restart a named service.',
        inputSchema: {
          type: 'object',
          properties: { service: { type: 'string' } },
          required: ['service'],
          additionalProperties: false,
        },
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
        inputSchema: {
          type: 'object',
          properties: {
            invoice_id: { type: 'string', pattern: '^INV-[0-9]{4}$' },
            amount: { type: 'number' },
            reason: { type: 'string' },
          },
          required: ['invoice_id', 'amount'],
          additionalProperties: false,
        },
        handler: ({ invoice_id, amount }) => `refunded ${amount} on ${invoice_id}`,
      },
    ],
  },
];

export function startDemoUpstreams(portOffset = 0) {
  return servers.map(({ id, port, tools }) => {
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
          {
            protocolVersion: msg.params?.protocolVersion ?? '2025-06-18',
            capabilities: { tools: {} },
            serverInfo: { name: `demo-${id}`, version: '1.0.0' },
          },
          { 'mcp-session-id': sid },
        );
      }
      const sid = req.headers['mcp-session-id'];
      if (typeof sid !== 'string' || !sessions.has(sid)) return void res.writeHead(404).end();
      if (msg.id === undefined) return void res.writeHead(202).end();
      if (msg.method === 'tools/list') {
        return reply({ tools: tools.map(({ handler: _h, ...t }) => t) });
      }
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
    server.listen(port + portOffset, '127.0.0.1');
    return { id, port: port + portOffset, server };
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  for (const s of startDemoUpstreams()) console.log(`[demo] upstream ${s.id} on http://127.0.0.1:${s.port}/mcp`);
}
