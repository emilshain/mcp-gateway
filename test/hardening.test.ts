import assert from 'node:assert/strict';
import { createServer, request, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, test } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';
import { ADMIN, startHarness, text, type Harness } from './harness.js';

let h: Harness;
let sdkUpstream: Server;

before(async () => {
  h = await startHarness({ portOffset: 1900 });
});

after(async () => {
  sdkUpstream?.close();
  await h?.stop();
});

/** Raw request so we can set Host/Origin headers that fetch() refuses to forge. */
function raw(path: string, method: string, headers: Record<string, string>, body = ''): Promise<{ status: number; body: string }> {
  const url = new URL(h.base);
  return new Promise((resolve, reject) => {
    const req = request({ host: url.hostname, port: url.port, path, method, headers }, (res) => {
      let data = '';
      res.on('data', (c) => (data += c));
      res.on('end', () => resolve({ status: res.statusCode!, body: data }));
    });
    req.on('error', reject);
    req.end(body);
  });
}

describe('input robustness', () => {
  test('malformed Basic credentials are a 401, not a crash', async () => {
    const bad = Buffer.from('research-agent:%E0%A4%A').toString('base64');
    const r = await raw('/oauth/token', 'POST', { authorization: `Basic ${bad}`, 'content-type': 'application/x-www-form-urlencoded' }, 'grant_type=client_credentials&scope=tool:docs/*');
    assert.equal(r.status, 401);
  });

  test('a non-numeric ttl falls back to the default', async () => {
    const r = await h.token('research-agent', 'tool:docs/*', undefined, { ttl: 'abc' });
    assert.equal(r.status, 200);
    assert.equal(r.body.expires_in, 60);
  });

  test('admin endpoints reject bad input with 4xx', async () => {
    assert.equal((await h.admin('/policies', 'POST', undefined, 'null')).status, 400);
    assert.equal((await h.admin('/policies', 'POST', { name: 'x', tool_pattern: 'docs/*', effect: 'allow', agent_id: 'ghost' })).status, 400);
    assert.equal((await h.admin('/policies/abc', 'PATCH', { enabled: true })).status, 400);
    assert.equal((await h.admin('/audit?limit=abc&before=xyz')).status, 400);
    assert.equal((await h.admin('/agents/%E0%A4%A', 'PATCH', { enabled: true })).status, 400);
  });

  test('oversized MCP bodies are rejected', async () => {
    const { body } = await h.token('research-agent', 'tool:docs/*');
    const big = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'docs__search_docs', arguments: { query: 'x'.repeat(70_000) } } });
    const r = await raw('/mcp', 'POST', { authorization: `Bearer ${body.access_token}`, 'content-type': 'application/json' }, big);
    assert.equal(r.status, 413);
  });
});

describe('MCP transport compliance', () => {
  test('JSON-RPC responses from the client are accepted with 202', async () => {
    const { body } = await h.token('research-agent', 'tool:docs/*');
    const res = await fetch(`${h.base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${body.access_token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 'srv-1', result: {} }),
    });
    assert.equal(res.status, 202);
  });

  test('unsupported MCP-Protocol-Version header is a 400', async () => {
    const { body } = await h.token('research-agent', 'tool:docs/*');
    const r = await h.rpc(body.access_token, 'tools/list', {}, { 'mcp-protocol-version': '1999-01-01' });
    assert.equal(r.status, 400);
  });

  test('works with the official MCP SDK client', async () => {
    const { body } = await h.token('research-agent', 'tool:docs/*');
    const transport = new StreamableHTTPClientTransport(new URL(`${h.base}/mcp`), {
      requestInit: { headers: { authorization: `Bearer ${body.access_token}` } },
    });
    const client = new Client({ name: 'sdk-test', version: '1.0.0' });
    await client.connect(transport);
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map((t) => t.name).sort(), ['docs__read_file', 'docs__search_docs']);
    const ok = await client.callTool({ name: 'docs__read_file', arguments: { path: '/public/oncall.md' } });
    assert.match((ok.content as any)[0].text, /On-call/);
    const denied = await client.callTool({ name: 'docs__read_file', arguments: { path: '/etc/passwd' } });
    assert.equal(denied.isError, true);
    await client.close();
  });

  test('proxies to an official SDK server that answers over SSE', async () => {
    sdkUpstream = createServer(async (req, res) => {
      const server = new McpServer({ name: 'sdk-upstream', version: '1.0.0' });
      server.registerTool(
        'echo',
        { description: 'Echo text back', inputSchema: { text: z.string().max(20) } },
        async ({ text }) => ({ content: [{ type: 'text', text: `echo: ${text}` }] }),
      );
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
      res.on('close', () => void transport.close());
      await server.connect(transport);
      let raw = '';
      for await (const c of req) raw += c;
      await transport.handleRequest(req, res, raw ? JSON.parse(raw) : undefined);
    });
    await new Promise<void>((r) => sdkUpstream.listen(0, '127.0.0.1', r));
    const port = (sdkUpstream.address() as AddressInfo).port;

    const reg = await h.admin('/upstreams', 'POST', { id: 'sdk', name: 'SDK Upstream', kind: 'mcp', endpoint: `http://127.0.0.1:${port}/mcp` });
    assert.equal(reg.status, 201, JSON.stringify(reg.body));
    assert.equal(reg.body.tools, 1);

    const client = await h.admin('/agents', 'POST', { id: 'sdk-agent', capabilities: ['tool:sdk/*'] });
    await h.admin('/policies', 'POST', { name: 'sdk echo', agent_id: 'sdk-agent', tool_pattern: 'sdk/echo', effect: 'allow', approval: 'never' });
    const { body } = await h.token('sdk-agent', 'tool:sdk/*', client.body.client_secret);
    assert.equal(text(await h.call(body.access_token, 'sdk__echo', { text: 'hello' })), 'echo: hello');
    // The upstream's zod-derived schema (maxLength 20) is enforced by the gateway.
    assert.match(text(await h.call(body.access_token, 'sdk__echo', { text: 'x'.repeat(30) })), /inputSchema/);
  });

  test('an unreachable upstream produces a JSON-RPC error and an audit entry', async () => {
    await h.admin('/upstreams', 'POST', { id: 'dead', name: 'Dead', kind: 'mcp', endpoint: 'http://127.0.0.1:1/mcp' });
    // Pretend discovery once succeeded so the call passes policy.
    await h.db.query(`INSERT INTO upstream_tools (upstream_id, name, input_schema, risk) VALUES ('dead', 'ping', '{"type":"object"}', 'read')`);
    const c = await h.admin('/agents', 'POST', { id: 'dead-agent', capabilities: ['tool:dead/*'] });
    await h.admin('/policies', 'POST', { name: 'dead ping', agent_id: 'dead-agent', tool_pattern: 'dead/ping', effect: 'allow' });
    const { body } = await h.token('dead-agent', 'tool:dead/*', c.body.client_secret);
    const r = await h.call(body.access_token, 'dead__ping', {});
    assert.equal(r.body.error.code, -32603);
    const { rows } = await h.db.query(`SELECT decision FROM tool_audit_log WHERE event_type = 'tool.result' AND upstream_id = 'dead'`);
    assert.equal(rows[0].decision, 'error');
  });
});

describe('security', () => {
  test('DNS-rebinding style Host/Origin pairs are refused', async () => {
    const port = new URL(h.base).port;
    const evil = await raw('/api/admin/state', 'GET', { host: `evil.example:${port}`, origin: `http://evil.example:${port}`, authorization: `Bearer ${ADMIN}` });
    assert.equal(evil.status, 403);
    const loopback = await raw('/api/admin/state', 'GET', { host: `127.0.0.1:${port}`, origin: `http://127.0.0.1:${port}`, authorization: `Bearer ${ADMIN}` });
    assert.equal(loopback.status, 200);
  });

  test('repeated bad secrets are throttled', async () => {
    const statuses = [];
    for (let i = 0; i < 12; i++) statuses.push((await h.token('ops-agent', 'tool:ops/*', 'wrong')).status);
    assert.equal(statuses[0], 401);
    assert.equal(statuses.at(-1), 429);
  });

  test('rate limits hold under concurrency', async () => {
    const c = await h.admin('/agents', 'POST', { id: 'burst-agent', capabilities: ['tool:ops/run_command'] });
    await h.admin('/policies', 'POST', { name: 'burst', agent_id: 'burst-agent', tool_pattern: 'ops/run_command', effect: 'allow', rate_limit_per_min: 4, approval: 'never' });
    const { body } = await h.token('burst-agent', 'tool:ops/run_command', c.body.client_secret);
    const results = await Promise.all(Array.from({ length: 16 }, () => h.call(body.access_token, 'ops__run_command', { command: 'uptime' })));
    assert.equal(results.filter((r) => !r.body.result?.isError).length, 4);
  });

  test('the audit chain stays linear under concurrent writers', async () => {
    const { body } = await h.token('research-agent', 'tool:docs/*');
    await Promise.all(
      Array.from({ length: 40 }, (_, i) =>
        h.call(body.access_token, 'docs__read_file', { path: i % 2 ? '/public/handbook.md' : '/etc/passwd' }),
      ),
    );
    const v = await h.admin('/audit/verify');
    assert.equal(v.body.ok, true, JSON.stringify(v.body));
  });
});
