import { readFileSync } from 'node:fs';
import path from 'node:path';
import type { Db } from './db.js';
import { projectRoot } from './paths.js';
import { generateSecret, hashSecret } from './secrets.js';

const port = (p: number, offset: number) => p + offset;

export function demoUpstreams(offset = 0) {
  return [
    { id: 'docs', name: 'Docs Store', kind: 'mcp', endpoint: `http://127.0.0.1:${port(4101, offset)}/mcp`, config: {} },
    { id: 'ops', name: 'Ops Runner', kind: 'mcp', endpoint: `http://127.0.0.1:${port(4102, offset)}/mcp`, config: {} },
    { id: 'billing', name: 'Billing', kind: 'mcp', endpoint: `http://127.0.0.1:${port(4103, offset)}/mcp`, config: {} },
    { id: 'crm', name: 'CRM API', kind: 'rest', endpoint: `http://127.0.0.1:${port(4104, offset)}`, config: { openapi: '/openapi.json' } },
    {
      id: 'infra',
      name: 'Infra Control',
      kind: 'grpc',
      endpoint: `127.0.0.1:${port(4105, offset)}`,
      config: {
        proto: readFileSync(path.join(projectRoot, 'demo', 'infra.proto'), 'utf8').replace(/^\uFEFF/, ''),
        service: 'demo.infra.Infra',
      },
    },
  ];
}

export const DEMO_AGENTS = [
  { id: 'research-agent', name: 'Research Agent', capabilities: ['tool:docs/*'], ttl: 60, spendCap: 20_000 },
  { id: 'support-bot', name: 'Support Bot', capabilities: ['tool:docs/search_docs', 'tool:billing/*', 'tool:crm/*'], ttl: 60, spendCap: 30_000 },
  { id: 'ops-agent', name: 'Ops Agent', capabilities: ['tool:ops/*', 'tool:infra/*', 'tool:docs/read_file'], ttl: 45, spendCap: null },
  // A third-party plugin someone granted everything to. Policies, not its ceiling, keep it small.
  { id: 'rogue-agent', name: 'Untrusted Plugin', capabilities: ['tool:*/*'], ttl: 30, spendCap: 1_500 },
];

export const DEMO_POLICIES = [
  {
    name: 'Block shell metacharacters',
    description: 'Deny any command containing chaining, substitution or redirection.',
    agent_id: null,
    tool_pattern: 'ops/run_command',
    effect: 'deny',
    priority: 10,
    param_schema: { type: 'object', required: ['command'], properties: { command: { type: 'string', pattern: '[;&|`$<>]' } } },
  },
  {
    name: 'CRM: bots never delete customers',
    description: 'Customer deletion is a human job.',
    agent_id: null,
    tool_pattern: 'crm/deleteCustomer',
    effect: 'deny',
    priority: 10,
  },
  {
    name: 'Docs: public paths only',
    description: 'read_file is limited to /public and may not traverse upwards.',
    agent_id: null,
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
    agent_id: null,
    tool_pattern: 'docs/search_docs',
    effect: 'allow',
    rate_limit_per_min: 60,
    param_schema: { type: 'object', properties: { query: { type: 'string', maxLength: 200 }, limit: { type: 'integer', maximum: 20 } } },
  },
  {
    name: 'Ops: allow-listed diagnostics',
    description: 'Read-only diagnostic commands run without approval.',
    agent_id: 'ops-agent',
    tool_pattern: 'ops/run_command',
    effect: 'allow',
    approval: 'never',
    param_schema: { type: 'object', properties: { command: { type: 'string', pattern: '^(uptime|df -h|free -m|systemctl status [a-z-]+)$' } } },
  },
  {
    name: 'Ops: restarts with approval',
    description: 'Service restarts wait for a human, 3 per minute at most.',
    agent_id: 'ops-agent',
    tool_pattern: 'ops/restart_service',
    effect: 'allow',
    rate_limit_per_min: 3,
    param_schema: { type: 'object', properties: { service: { enum: ['web', 'worker', 'cache'] } } },
  },
  {
    name: 'Infra: ops agent, writes need approval',
    description: 'Reads run freely; reboots and decommissions wait for a human.',
    agent_id: 'ops-agent',
    tool_pattern: 'infra/*',
    effect: 'allow',
  },
  {
    name: 'Billing: read invoices',
    agent_id: 'support-bot',
    tool_pattern: 'billing/get_invoice',
    effect: 'allow',
  },
  {
    name: 'Billing: small refunds with approval',
    description: 'Refunds up to 100.00 with a reason, 5 per minute, each approved by a human.',
    agent_id: 'support-bot',
    tool_pattern: 'billing/refund',
    effect: 'allow',
    rate_limit_per_min: 5,
    param_schema: {
      type: 'object',
      required: ['reason'],
      properties: { amount: { type: 'number', exclusiveMinimum: 0, maximum: 100 }, reason: { type: 'string', minLength: 5 } },
    },
  },
  {
    name: 'CRM: notes without approval',
    description: 'Adding a note is low risk; it skips the approval queue.',
    agent_id: 'support-bot',
    tool_pattern: 'crm/addNote',
    effect: 'allow',
    approval: 'never',
    priority: 50,
  },
  {
    name: 'CRM: support access',
    agent_id: 'support-bot',
    tool_pattern: 'crm/*',
    effect: 'allow',
  },
];

/** Idempotently installs the demo topology and returns fresh agent secrets. */
export async function seedDemo(db: Db, upstreamPortOffset = 0): Promise<Record<string, string>> {
  const credentials: Record<string, string> = {};
  for (const u of demoUpstreams(upstreamPortOffset)) {
    await db.query(
      `INSERT INTO upstreams (id, name, kind, endpoint, config) VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, kind = EXCLUDED.kind, endpoint = EXCLUDED.endpoint, config = EXCLUDED.config`,
      [u.id, u.name, u.kind, u.endpoint, JSON.stringify(u.config)],
    );
  }
  for (const a of DEMO_AGENTS) {
    const secret = generateSecret();
    credentials[a.id] = secret;
    await db.query(
      `INSERT INTO agents (id, name, secret_hash, max_token_ttl, spend_cap_per_hour) VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, secret_hash = EXCLUDED.secret_hash,
         max_token_ttl = EXCLUDED.max_token_ttl, spend_cap_per_hour = EXCLUDED.spend_cap_per_hour, enabled = true`,
      [a.id, a.name, await hashSecret(secret), a.ttl, a.spendCap],
    );
    await db.query('DELETE FROM scoped_capabilities WHERE agent_id = $1', [a.id]);
    await db.query('INSERT INTO scoped_capabilities (agent_id, capability) SELECT $1, unnest($2::text[])', [a.id, a.capabilities]);
  }
  await db.query(`DELETE FROM policy_rules WHERE name = ANY($1)`, [DEMO_POLICIES.map((p) => p.name)]);
  for (const p of DEMO_POLICIES as any[]) {
    await db.query(
      `INSERT INTO policy_rules (name, description, agent_id, tool_pattern, effect, param_schema, rate_limit_per_min, approval, priority)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [p.name, p.description ?? '', p.agent_id, p.tool_pattern, p.effect, p.param_schema ? JSON.stringify(p.param_schema) : null, p.rate_limit_per_min ?? null, p.approval ?? 'risk', p.priority ?? 100],
    );
  }
  return credentials;
}
