import type { Db } from './db.js';
import { generateSecret, hashSecret } from './secrets.js';

export const DEMO_UPSTREAMS = [
  { id: 'docs', name: 'Docs Store', url: 'http://127.0.0.1:4101/mcp' },
  { id: 'ops', name: 'Ops Runner', url: 'http://127.0.0.1:4102/mcp' },
  { id: 'billing', name: 'Billing API', url: 'http://127.0.0.1:4103/mcp' },
];

export const DEMO_CLIENTS = [
  { id: 'research-agent', name: 'Research Agent', scopes: ['tool:docs/*'], ttl: 60 },
  { id: 'support-bot', name: 'Support Bot', scopes: ['tool:docs/search_docs', 'tool:billing/*'], ttl: 60 },
  { id: 'ops-agent', name: 'Ops Agent', scopes: ['tool:ops/*', 'tool:docs/read_file'], ttl: 45 },
  { id: 'rogue-agent', name: 'Untrusted Plugin', scopes: ['tool:*/*'], ttl: 30 },
];

export const DEMO_POLICIES = [
  {
    name: 'Block shell metacharacters',
    description: 'Deny any command containing chaining, substitution or redirection.',
    client_id: null,
    tool_pattern: 'ops/run_command',
    effect: 'deny',
    priority: 10,
    param_schema: { type: 'object', required: ['command'], properties: { command: { type: 'string', pattern: '[;&|`$<>]' } } },
  },
  {
    name: 'Docs: public paths only',
    description: 'read_file is limited to /public and may not traverse upwards.',
    client_id: null,
    tool_pattern: 'docs/read_file',
    effect: 'allow',
    param_schema: {
      type: 'object',
      required: ['path'],
      properties: { path: { type: 'string', pattern: '^/public/(?!.*\\.\\.)[A-Za-z0-9_./-]+$', maxLength: 200 } },
    },
  },
  {
    name: 'Docs: bounded search',
    description: 'Search with at most 20 results, 60 calls per minute.',
    client_id: null,
    tool_pattern: 'docs/search_docs',
    effect: 'allow',
    rate_limit_per_min: 60,
    param_schema: {
      type: 'object',
      properties: { query: { type: 'string', maxLength: 200 }, limit: { type: 'integer', maximum: 20 } },
    },
  },
  {
    name: 'Ops: allow-listed commands',
    description: 'Only read-only diagnostics may be executed.',
    client_id: 'ops-agent',
    tool_pattern: 'ops/run_command',
    effect: 'allow',
    param_schema: {
      type: 'object',
      properties: { command: { type: 'string', pattern: '^(uptime|df -h|free -m|systemctl status [a-z-]+)$' } },
    },
  },
  {
    name: 'Ops: throttled restarts',
    description: 'Service restarts are limited to 3 per minute.',
    client_id: 'ops-agent',
    tool_pattern: 'ops/restart_service',
    effect: 'allow',
    rate_limit_per_min: 3,
    param_schema: { type: 'object', properties: { service: { enum: ['web', 'worker', 'cache'] } } },
  },
  {
    name: 'Billing: read invoices',
    client_id: 'support-bot',
    tool_pattern: 'billing/get_invoice',
    effect: 'allow',
  },
  {
    name: 'Billing: small refunds',
    description: 'Refunds up to 100.00 with a reason, 5 per minute.',
    client_id: 'support-bot',
    tool_pattern: 'billing/refund',
    effect: 'allow',
    rate_limit_per_min: 5,
    param_schema: {
      type: 'object',
      required: ['reason'],
      properties: { amount: { type: 'number', exclusiveMinimum: 0, maximum: 100 }, reason: { type: 'string', minLength: 5 } },
    },
  },
];

/** Idempotently installs the demo topology and returns fresh client secrets. */
export async function seedDemo(db: Db, upstreamPortOffset = 0): Promise<Record<string, string>> {
  const credentials: Record<string, string> = {};
  for (const u of DEMO_UPSTREAMS) {
    await db.query(
      `INSERT INTO upstreams (id, name, url) VALUES ($1, $2, $3)
       ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, url = EXCLUDED.url`,
      [u.id, u.name, u.url.replace(/:(\d+)\//, (_, p) => `:${Number(p) + upstreamPortOffset}/`)],
    );
  }
  for (const c of DEMO_CLIENTS) {
    const secret = generateSecret();
    credentials[c.id] = secret;
    await db.query(
      `INSERT INTO clients (id, name, secret_hash, allowed_scopes, max_token_ttl) VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, secret_hash = EXCLUDED.secret_hash,
         allowed_scopes = EXCLUDED.allowed_scopes, max_token_ttl = EXCLUDED.max_token_ttl, enabled = true`,
      [c.id, c.name, await hashSecret(secret), c.scopes, c.ttl],
    );
  }
  await db.query(`DELETE FROM policies WHERE name = ANY($1)`, [DEMO_POLICIES.map((p) => p.name)]);
  for (const p of DEMO_POLICIES) {
    await db.query(
      `INSERT INTO policies (name, description, client_id, tool_pattern, effect, param_schema, rate_limit_per_min, priority)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        p.name,
        p.description ?? '',
        p.client_id,
        p.tool_pattern,
        p.effect,
        p.param_schema ? JSON.stringify(p.param_schema) : null,
        p.rate_limit_per_min ?? null,
        p.priority ?? 100,
      ],
    );
  }
  return credentials;
}

