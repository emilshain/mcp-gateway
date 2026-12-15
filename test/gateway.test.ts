import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { ADMIN, startHarness, text, type Harness } from './harness.js';

let h: Harness;
let base: string;
let gateway: Harness['gateway'];
let token: Harness['token'];
let rpc: Harness['rpc'];
let call: Harness['call'];
let admin: Harness['admin'];

before(async () => {
  h = await startHarness({ portOffset: 900 });
  ({ base, gateway, token, rpc, call, admin } = h);
});

after(() => h?.stop());

describe('token service', () => {
  test('rejects bad secrets and unknown clients', async () => {
    assert.equal((await token('research-agent', 'tool:docs/*', 'wrong')).status, 401);
    assert.equal((await token('nobody', 'tool:docs/*', 'x')).status, 401);
  });

  test('refuses scopes above the client ceiling', async () => {
    const r = await token('research-agent', 'tool:ops/run_command');
    assert.equal(r.status, 400);
    assert.equal(r.body.error, 'invalid_scope');
  });

  test('issues short-lived tokens clamped to the client max TTL', async () => {
    const r = await token('ops-agent', 'tool:ops/*');
    assert.equal(r.status, 200);
    assert.equal(r.body.expires_in, 45);
    assert.equal(r.body.token_type, 'Bearer');
  });
});

describe('MCP proxy', () => {
  test('requires a bearer token and rejects tampered ones', async () => {
    const res = await fetch(`${base}/mcp`, { method: 'POST', body: '{}' });
    assert.equal(res.status, 401);
    const { body } = await token('research-agent', 'tool:docs/*');
    assert.equal((await rpc(`${body.access_token.slice(0, -3)}abc`, 'tools/list')).status, 401);
  });

  test('initialize and tools/list only expose permitted tools', async () => {
    const { body } = await token('research-agent', 'tool:docs/*');
    const init = await rpc(body.access_token, 'initialize', { protocolVersion: '2025-06-18', capabilities: {} });
    assert.equal(init.body.result.protocolVersion, '2025-06-18');
    const list = await rpc(body.access_token, 'tools/list');
    const names = list.body.result.tools.map((t: any) => t.name).sort();
    assert.deepEqual(names, ['docs__read_file', 'docs__search_docs']);
  });

  test('allowed call is proxied to the upstream', async () => {
    const { body } = await token('research-agent', 'tool:docs/*');
    const r = await call(body.access_token, 'docs__read_file', { path: '/public/handbook.md' });
    assert.match(text(r), /Handbook/);
  });

  test('policy param schema blocks path traversal', async () => {
    const { body } = await token('research-agent', 'tool:docs/*');
    const r = await call(body.access_token, 'docs__read_file', { path: '/public/../private/salaries.csv' });
    assert.equal(r.body.result.isError, true);
    assert.match(text(r), /Gateway denied/);
  });

  test('upstream inputSchema is enforced (no extra properties)', async () => {
    const { body } = await token('research-agent', 'tool:docs/*');
    const r = await call(body.access_token, 'docs__read_file', { path: '/public/handbook.md', exfil: 1 });
    assert.match(text(r), /inputSchema/);
  });

  test('token scope narrower than the ceiling is honoured', async () => {
    const { body } = await token('research-agent', 'tool:docs/search_docs');
    const r = await call(body.access_token, 'docs__read_file', { path: '/public/handbook.md' });
    assert.match(text(r), /lacks scope/);
  });

  test('deny policies override allows', async () => {
    const { body } = await token('ops-agent', 'tool:ops/*');
    assert.match(text(await call(body.access_token, 'ops__run_command', { command: 'uptime' })), /exit 0/);
    const bad = await call(body.access_token, 'ops__run_command', { command: 'uptime; rm -rf /' });
    assert.match(text(bad), /Block shell metacharacters/);
    const notListed = await call(body.access_token, 'ops__run_command', { command: 'rm -rf /' });
    assert.equal(notListed.body.result.isError, true);
  });

  test('default deny when no allow policy matches', async () => {
    const { body } = await token('rogue-agent', 'tool:*/*');
    const r = await call(body.access_token, 'billing__refund', { invoice_id: 'INV-0001', amount: 1, reason: 'please' });
    assert.match(text(r), /default deny/);
  });

  test('rate limits are enforced from the audit log', async () => {
    const { body } = await token('ops-agent', 'tool:ops/*');
    const results = [];
    for (let i = 0; i < 4; i++) results.push(await call(body.access_token, 'ops__restart_service', { service: 'web' }));
    assert.equal(results.slice(0, 3).every((r) => !r.body.result.isError), true);
    assert.match(text(results[3]!), /rate limit/);
  });
});

describe('control plane', () => {
  test('admin API requires the admin token', async () => {
    const res = await fetch(`${base}/api/admin/state`);
    assert.equal(res.status, 401);
  });

  test('revoking a token takes effect immediately', async () => {
    const { body } = await token('support-bot', 'tool:billing/*');
    const ok = await call(body.access_token, 'billing__get_invoice', { invoice_id: 'INV-1042' });
    assert.match(text(ok), /paid/);
    const state = await admin('/state');
    const jti = state.body.tokens.find((t: any) => t.client_id === 'support-bot').jti;
    assert.equal((await admin(`/tokens/${jti}/revoke`, 'POST')).status, 200);
    const again = await call(body.access_token, 'billing__get_invoice', { invoice_id: 'INV-1042' });
    assert.equal(again.status, 401);
  });

  test('disabling a client kills its tokens and blocks new ones', async () => {
    const { body } = await token('support-bot', 'tool:billing/*');
    await admin('/clients/support-bot', 'PATCH', { enabled: false });
    assert.equal((await rpc(body.access_token, 'tools/list')).status, 401);
    assert.equal((await token('support-bot', 'tool:billing/*')).status, 401);
    await admin('/clients/support-bot', 'PATCH', { enabled: true });
    assert.equal((await token('support-bot', 'tool:billing/*')).status, 200);
  });

  test('policies can be toggled live', async () => {
    const state = await admin('/state');
    const p = state.body.policies.find((x: any) => x.name === 'Billing: read invoices');
    const { body } = await token('support-bot', 'tool:billing/*');
    await admin(`/policies/${p.id}`, 'PATCH', { enabled: false });
    assert.match(text(await call(body.access_token, 'billing__get_invoice', { invoice_id: 'INV-1042' })), /default deny/);
    await admin(`/policies/${p.id}`, 'PATCH', { enabled: true });
    assert.match(text(await call(body.access_token, 'billing__get_invoice', { invoice_id: 'INV-1042' })), /paid/);
  });

  test('rejects policies whose param schema does not compile', async () => {
    const r = await admin('/policies', 'POST', {
      name: 'broken',
      tool_pattern: 'docs/*',
      effect: 'allow',
      param_schema: { type: 'object', properties: { a: { type: 'banana' } } },
    });
    assert.equal(r.status, 400);
  });

  test('lockdown refuses everything and revokes tokens', async () => {
    const { body } = await token('research-agent', 'tool:docs/*');
    await admin('/lockdown', 'POST', { enabled: true });
    assert.equal((await rpc(body.access_token, 'tools/list')).status, 401);
    assert.equal((await token('research-agent', 'tool:docs/*')).status, 503);
    await admin('/lockdown', 'POST', { enabled: false });
    assert.equal((await token('research-agent', 'tool:docs/*')).status, 200);
  });

  test('event stream delivers audit events', async () => {
    const ac = new AbortController();
    const res = await fetch(`${base}/api/admin/events`, { headers: { authorization: `Bearer ${ADMIN}` }, signal: ac.signal });
    const reader = res.body!.pipeThrough(new TextDecoderStream()).getReader();
    await token('research-agent', 'tool:docs/*');
    let buf = '';
    const deadline = Date.now() + 5000;
    while (!buf.includes('token.issued') && Date.now() < deadline) buf += (await reader.read()).value ?? '';
    ac.abort();
    assert.match(buf, /event: audit/);
    assert.match(buf, /token\.issued/);
  });
});

describe('audit log', () => {
  test('records params with secrets redacted', async () => {
    const { body } = await token('research-agent', 'tool:docs/*');
    await call(body.access_token, 'docs__search_docs', { query: 'x', password: 'hunter2' });
    const { rows } = await gateway.db.query(
      `SELECT params FROM audit_log WHERE tool = 'search_docs' AND params ? 'password' ORDER BY id DESC LIMIT 1`,
    );
    assert.equal(rows[0].params.password, '[redacted]');
  });

  test('is append-only', async () => {
    await assert.rejects(gateway.db.query(`UPDATE audit_log SET reason = 'x'`), /append-only/);
    await assert.rejects(gateway.db.query(`DELETE FROM audit_log`), /append-only/);
    await assert.rejects(gateway.db.query(`TRUNCATE audit_log`), /append-only/);
  });

  test('hash chain verifies, and detects tampering', async () => {
    const ok = await admin('/audit/verify');
    assert.equal(ok.body.ok, true);
    assert.ok(ok.body.checked > 20);

    // Simulate a privileged attacker who bypasses the immutability trigger.
    await gateway.db.query('ALTER TABLE audit_log DISABLE TRIGGER audit_immutable');
    const { rows } = await gateway.db.query(`SELECT id FROM audit_log WHERE decision = 'deny' ORDER BY id LIMIT 1`);
    await gateway.db.query(`UPDATE audit_log SET decision = 'allow' WHERE id = $1`, [rows[0].id]);
    await gateway.db.query('ALTER TABLE audit_log ENABLE TRIGGER audit_immutable');

    const bad = await admin('/audit/verify');
    assert.equal(bad.body.ok, false);
    assert.equal(bad.body.firstBadId, Number(rows[0].id));
  });
});
