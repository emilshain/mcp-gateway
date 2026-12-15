import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import EmbeddedPostgres from 'embedded-postgres';
import { startGateway } from '../src/app.js';
import type { Config } from '../src/config.js';
import { seedDemo } from '../src/seed.js';
import { startDemoUpstreams } from '../demo/upstreams.js';

const PORT_OFFSET = 900;
const ADMIN = 'test-admin-token-0123456789abcdef';

let pg: EmbeddedPostgres;
let dataDir: string;
let gateway: Awaited<ReturnType<typeof startGateway>>;
let upstreams: ReturnType<typeof startDemoUpstreams>;
let creds: Record<string, string>;
let base: string;

before(async () => {
  dataDir = await mkdtemp(path.join(os.tmpdir(), 'mcpgw-test-'));
  const pgPort = 55000 + Math.floor(Math.random() * 1000);
  pg = new EmbeddedPostgres({
    databaseDir: dataDir,
    user: 'test',
    password: 'test',
    port: pgPort,
    persistent: true,
    onLog: () => {},
    onError: () => {},
  });
  await pg.initialise();
  await pg.start();
  await pg.createDatabase('gw');
  const databaseUrl = `postgres://test:test@127.0.0.1:${pgPort}/gw`;

  upstreams = startDemoUpstreams(PORT_OFFSET);
  const config: Config = {
    port: 0,
    host: '127.0.0.1',
    publicUrl: 'http://localhost',
    allowedOrigins: [],
    databaseUrl,
    signingKey: new TextEncoder().encode('test-signing-key-test-signing-key-0000'),
    adminToken: ADMIN,
    issuer: 'mcp-gateway',
    audience: 'mcp-gateway',
    defaultTokenTtl: 60,
    maxBodyBytes: 64 * 1024,
    upstreamTimeoutMs: 5000,
    discoveryIntervalMs: 3600_000,
  };
  // First start runs migrations; seed, then rediscover tools.
  gateway = await startGateway(config);
  creds = await seedDemo(gateway.db, PORT_OFFSET);
  await gateway.upstreams.discoverAll();
  base = `http://127.0.0.1:${gateway.port}`;
});

after(async () => {
  await gateway?.stop();
  for (const u of upstreams ?? []) u.server.close();
  await pg?.stop();
  // Windows may still hold file handles briefly after shutdown.
  await rm(dataDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }).catch(() => {});
});

async function token(clientId: string, scope: string, secret = creds[clientId]) {
  const res = await fetch(`${base}/oauth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'client_credentials', client_id: clientId, client_secret: secret ?? '', scope }),
  });
  return { status: res.status, body: (await res.json()) as any };
}

async function rpc(bearer: string, method: string, params: unknown = {}) {
  const res = await fetch(`${base}/mcp`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${bearer}` },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  return { status: res.status, body: (await res.json()) as any };
}

const call = (bearer: string, name: string, args: unknown) => rpc(bearer, 'tools/call', { name, arguments: args });
const text = (r: { body: any }) => r.body.result?.content?.[0]?.text as string;

async function admin(p: string, method = 'GET', body?: unknown) {
  const res = await fetch(`${base}/api/admin${p}`, {
    method,
    headers: { authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, body: (await res.json()) as any };
}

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
