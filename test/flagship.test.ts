import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { startHarness, text, type Harness } from './harness.js';

let h: Harness;

before(async () => {
  h = await startHarness({ portOffset: 2900 });
});

after(() => h?.stop());

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe('REST federation (OpenAPI)', () => {
  test('imports one tool per operation, with risk from the HTTP method', async () => {
    const { rows } = await h.db.query(`SELECT name, risk FROM upstream_tools WHERE upstream_id = 'crm' ORDER BY name`);
    assert.deepEqual(rows, [
      { name: 'addNote', risk: 'write' },
      { name: 'deleteCustomer', risk: 'delete' },
      { name: 'getCustomer', risk: 'read' },
      { name: 'listCustomers', risk: 'read' },
    ]);
  });

  test('calls the REST endpoint with path, query and body bindings', async () => {
    const { body } = await h.token('support-bot', 'tool:crm/*');
    const one = await h.call(body.access_token, 'crm__getCustomer', { id: 'C-101' });
    assert.equal(one.body.result.structuredContent.name, 'Ada Ltd');
    const list = await h.call(body.access_token, 'crm__listCustomers', { limit: 2 });
    assert.equal(list.body.result.structuredContent.customers.length, 2);
    const note = await h.call(body.access_token, 'crm__addNote', { id: 'C-102', body: { text: 'Asked about the team plan' } });
    assert.equal(note.body.result.structuredContent.notes, 1);
  });

  test('the $ref-resolved OpenAPI schema is enforced', async () => {
    const { body } = await h.token('support-bot', 'tool:crm/*');
    assert.match(text(await h.call(body.access_token, 'crm__getCustomer', { id: '../admin' })), /inputSchema/);
    assert.match(text(await h.call(body.access_token, 'crm__addNote', { id: 'C-101', body: { text: '' } })), /inputSchema/);
  });

  test('deny rules stop destructive REST operations', async () => {
    const { body } = await h.token('support-bot', 'tool:crm/*');
    assert.match(text(await h.call(body.access_token, 'crm__deleteCustomer', { id: 'C-103' })), /bots never delete customers/);
  });
});

describe('gRPC federation', () => {
  test('derives tools and JSON Schemas from the proto', async () => {
    const { rows } = await h.db.query(`SELECT name, risk, input_schema FROM upstream_tools WHERE upstream_id = 'infra' ORDER BY name`);
    assert.deepEqual(rows.map((r) => [r.name, r.risk]), [
      ['DecommissionHost', 'delete'],
      ['GetHost', 'read'],
      ['ListHosts', 'read'],
      ['RebootHost', 'write'],
    ]);
    const list = rows.find((r) => r.name === 'ListHosts')!.input_schema;
    assert.equal(list.properties.limit.type, 'integer');
    assert.equal(list.additionalProperties, false);
  });

  test('read calls go straight through; enums and 64-bit ints come back as strings', async () => {
    const { body } = await h.token('ops-agent', 'tool:infra/*');
    const r = await h.call(body.access_token, 'infra__ListHosts', { region: 'eu-west' });
    const hosts = r.body.result.structuredContent.hosts;
    assert.equal(hosts.length, 2);
    assert.equal(hosts[0].state, 'RUNNING');
    assert.equal(typeof hosts[0].uptime_seconds, 'string');
  });

  test('application errors become tool errors; unknown fields are refused before the wire', async () => {
    const { body } = await h.token('ops-agent', 'tool:infra/*');
    assert.match(text(await h.call(body.access_token, 'infra__GetHost', { host_id: 'nope' })), /gRPC NOT_FOUND/);
    assert.match(text(await h.call(body.access_token, 'infra__GetHost', { host_id: 'web-1', sudo: true })), /inputSchema/);
  });
});

describe('human-in-the-loop gate', () => {
  test('a write call waits, then runs once a human approves', async () => {
    const { body } = await h.token('ops-agent', 'tool:infra/*');
    const pending = h.call(body.access_token, 'infra__RebootHost', { host_id: 'web-2' });
    const approval = await h.pendingApproval('RebootHost');
    assert.equal(approval.risk, 'write');
    assert.equal(approval.arguments.host_id, 'web-2');
    assert.equal((await h.admin(`/approvals/${approval.id}`, 'POST', { decision: 'approve' })).status, 200);
    const r = await pending;
    assert.equal(r.body.result.structuredContent.status, 'rebooted');
    const { rows } = await h.db.query(
      `SELECT event_type, decision FROM tool_audit_log WHERE approval_id = $1 ORDER BY id`,
      [approval.id],
    );
    assert.deepEqual(rows.map((x) => `${x.event_type}:${x.decision}`), [
      'approval.requested:pending',
      'approval.approved:allow',
      'tool.call:allow',
      'tool.result:allow',
    ]);
  });

  test('a rejected call never reaches the upstream', async () => {
    const { body } = await h.token('ops-agent', 'tool:infra/*');
    const pending = h.call(body.access_token, 'infra__DecommissionHost', { host_id: 'db-1', reason: 'cost' });
    const approval = await h.pendingApproval('DecommissionHost');
    await h.admin(`/approvals/${approval.id}`, 'POST', { decision: 'reject', note: 'db-1 is the primary' });
    assert.match(text(await pending), /approval rejected .*db-1 is the primary/);
    const host = await h.call((await h.token('ops-agent', 'tool:infra/*')).body.access_token, 'infra__GetHost', { host_id: 'db-1' });
    assert.equal(host.body.result.structuredContent.state, 'RUNNING');
  });

  test('a second decision on the same request is refused', async () => {
    const { body } = await h.token('ops-agent', 'tool:infra/*');
    const pending = h.call(body.access_token, 'infra__RebootHost', { host_id: 'web-1' });
    const approval = await h.pendingApproval('RebootHost');
    await h.admin(`/approvals/${approval.id}`, 'POST', { decision: 'reject' });
    assert.equal((await h.admin(`/approvals/${approval.id}`, 'POST', { decision: 'approve' })).status, 409);
    await pending;
  });

  test('an undecided call expires and is refused', async () => {
    const { body } = await h.token('support-bot', 'tool:billing/*');
    const started = Date.now();
    const r = await h.call(body.access_token, 'billing__refund', { invoice_id: 'INV-1042', amount: 20, reason: 'late delivery' });
    assert.match(text(r), /approval expired/);
    assert.ok(Date.now() - started >= 3500);
  });

  test('the kill switch cancels every paused call', async () => {
    const { body } = await h.token('ops-agent', 'tool:infra/*');
    const pending = h.call(body.access_token, 'infra__RebootHost', { host_id: 'web-1' });
    await h.pendingApproval('RebootHost');
    const k = await h.admin('/kill-switch', 'POST', { engaged: true });
    assert.equal(k.body.cancelled, 1);
    assert.match(text(await pending), /approval cancelled by kill switch/);
    await h.admin('/kill-switch', 'POST', { engaged: false });
  });

  test('a revoked token is re-checked after approval', async () => {
    const { body } = await h.token('ops-agent', 'tool:infra/*');
    const pending = h.call(body.access_token, 'infra__RebootHost', { host_id: 'web-1' });
    const approval = await h.pendingApproval('RebootHost');
    await h.admin('/agents/ops-agent/revoke-tokens', 'POST');
    await h.admin(`/approvals/${approval.id}`, 'POST', { decision: 'approve' });
    assert.match(text(await pending), /approved, but token revoked while waiting/);
  });

  test('a token that expires naturally during the wait does not void the approval', async () => {
    const { body } = await h.token('ops-agent', 'tool:infra/*');
    const pending = h.call(body.access_token, 'infra__RebootHost', { host_id: 'web-2' });
    const approval = await h.pendingApproval('RebootHost');
    // The ops agent's tokens live 45 s, far less than a human may take to decide.
    await h.db.query(`UPDATE access_tokens SET expires_at = now() - interval '1 second' WHERE agent_id = 'ops-agent'`);
    await h.admin(`/approvals/${approval.id}`, 'POST', { decision: 'approve' });
    assert.equal((await pending).body.result.structuredContent.status, 'rebooted');
  });

  test('a disabled agent is re-checked after approval', async () => {
    const { body } = await h.token('ops-agent', 'tool:infra/*');
    const pending = h.call(body.access_token, 'infra__RebootHost', { host_id: 'web-1' });
    const approval = await h.pendingApproval('RebootHost');
    await h.db.query(`UPDATE agents SET enabled = false WHERE id = 'ops-agent'`);
    await h.admin(`/approvals/${approval.id}`, 'POST', { decision: 'approve' });
    assert.match(text(await pending), /approved, but agent is disabled while waiting/);
    await h.db.query(`UPDATE agents SET enabled = true WHERE id = 'ops-agent'`);
  });

  test('SDK clients see progress notifications while the call waits', async () => {
    const { body } = await h.token('ops-agent', 'tool:infra/*');
    const transport = new StreamableHTTPClientTransport(new URL(`${h.base}/mcp`), {
      requestInit: { headers: { authorization: `Bearer ${body.access_token}` } },
    });
    const client = new Client({ name: 'sdk-hitl', version: '1.0.0' });
    await client.connect(transport);
    const progress: string[] = [];
    const call = client.callTool({ name: 'infra__RebootHost', arguments: { host_id: 'web-2' } }, undefined, {
      onprogress: (p) => progress.push(String(p.message)),
      timeout: 10_000,
    });
    const approval = await h.pendingApproval('RebootHost');
    await sleep(100);
    await h.admin(`/approvals/${approval.id}`, 'POST', { decision: 'approve' });
    const r = await call;
    assert.equal((r.structuredContent as any).status, 'rebooted');
    assert.match(progress[0] ?? '', /Waiting for a human to approve this write call/);
    await client.close();
  });
});

describe('Redis limits', () => {
  test('the loop guard stops an agent repeating the identical call', async () => {
    const { body } = await h.token('research-agent', 'tool:docs/*');
    const results = [];
    for (let i = 0; i < 6; i++) results.push(text(await h.call(body.access_token, 'docs__search_docs', { query: 'on-call' })));
    assert.equal(results.slice(0, 5).every((t) => !/denied/.test(t)), true);
    assert.match(results[5]!, /loop detected/);
    // Different arguments are a different call.
    assert.doesNotMatch(text(await h.call(body.access_token, 'docs__search_docs', { query: 'pricing' })), /denied/);
  });

  test('the spend cap stops an agent once its hourly token budget is used', async () => {
    await h.admin('/agents/rogue-agent', 'PATCH', { spend_cap_per_hour: 5 });
    const { body } = await h.token('rogue-agent', 'tool:docs/*');
    assert.doesNotMatch(text(await h.call(body.access_token, 'docs__read_file', { path: '/public/handbook.md' })), /denied/);
    assert.match(text(await h.call(body.access_token, 'docs__read_file', { path: '/public/oncall.md' })), /spend cap reached/);
    const state = await h.admin('/state');
    assert.ok(state.body.agents.find((a: any) => a.id === 'rogue-agent').spend_last_hour > 5);
  });

  test('limits live in Redis, shared by every instance', async () => {
    const keys = await h.gateway.redis.eval(`return redis.call('KEYS', ARGV[1] .. ':*')`, { keys: [], arguments: [h.config.redisPrefix] });
    const list = keys as string[];
    assert.ok(list.some((k) => k.includes(':loop:')));
    assert.ok(list.some((k) => k.includes(':spend:')));
  });
});
