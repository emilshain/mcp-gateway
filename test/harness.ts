import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import EmbeddedPostgres from 'embedded-postgres';
import { startGateway } from '../src/app.js';
import type { Config } from '../src/config.js';
import { seedDemo } from '../src/seed.js';
import { startDemoUpstreams } from '../demo/upstreams.js';

export const ADMIN = 'test-admin-token-0123456789abcdef';
// A real Redis (or Redis-compatible server) is required: CI runs a container, locally set REDIS_URL.
export const REDIS_URL = process.env.REDIS_URL ?? 'redis://127.0.0.1:6379';

export async function startHarness(opts: { portOffset: number; config?: Partial<Config> }) {
  const dataDir = await mkdtemp(path.join(os.tmpdir(), 'mcpgw-test-'));
  const pgPort = 55000 + Math.floor(Math.random() * 1000);
  const pg = new EmbeddedPostgres({
    databaseDir: dataDir,
    user: 'test',
    password: 'test',
    port: pgPort,
    persistent: true,
    // Windows initdb otherwise picks the OS code page (WIN1252), which cannot store all of Unicode.
    initdbFlags: ['--encoding=UTF8', '--locale=C'],
    onLog: () => {},
    onError: () => {},
  });
  let upstreams: Awaited<ReturnType<typeof startDemoUpstreams>> | undefined;
  let gateway: Awaited<ReturnType<typeof startGateway>> | undefined;

  async function stop() {
    await gateway?.stop().catch(() => {});
    upstreams?.close();
    await pg.stop().catch(() => {});
    // Windows may still hold file handles briefly after shutdown.
    await rm(dataDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }).catch(() => {});
  }

  try {
    await pg.initialise();
    await pg.start();
    await pg.createDatabase('gw');
    upstreams = await startDemoUpstreams(opts.portOffset);
    const config: Config = {
      port: 0,
      host: '127.0.0.1',
      publicUrl: 'http://localhost',
      allowedOrigins: [],
      databaseUrl: `postgres://test:test@127.0.0.1:${pgPort}/gw`,
      redisUrl: REDIS_URL,
      // A fresh key space per run, so limiter state never leaks between runs.
      redisPrefix: `mcpgw-test-${randomUUID().slice(0, 8)}`,
      approvalTimeoutMs: 4000,
      loopLimit: 5,
      loopWindowMs: 60_000,
      signingKey: new TextEncoder().encode('test-signing-key-test-signing-key-0000'),
      adminToken: ADMIN,
      issuer: 'mcp-gateway',
      audience: 'mcp-gateway',
      defaultTokenTtl: 60,
      maxBodyBytes: 64 * 1024,
      upstreamTimeoutMs: 5000,
      discoveryIntervalMs: 3600_000,
      ...opts.config,
    };
    gateway = await startGateway(config);
    const creds = await seedDemo(gateway.db, opts.portOffset);
    await gateway.upstreams.discoverAll();
    return makeClient(config, gateway, creds, stop);
  } catch (err) {
    // Stop whatever started, so a broken setup fails fast instead of hanging the run.
    await stop();
    throw err;
  }
}

function makeClient(
  config: Config,
  gateway: Awaited<ReturnType<typeof startGateway>>,
  creds: Record<string, string>,
  stop: () => Promise<void>,
) {
  const base = `http://127.0.0.1:${gateway.port}`;

  async function token(agentId: string, scope: string, secret = creds[agentId], extra: Record<string, string> = {}) {
    const res = await fetch(`${base}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'client_credentials', client_id: agentId, client_secret: secret ?? '', scope, ...extra }),
    });
    return { status: res.status, body: (await res.json()) as any };
  }

  async function rpc(bearer: string, method: string, params: unknown = {}, headers: Record<string, string> = {}) {
    const res = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${bearer}`, ...headers },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    });
    return { status: res.status, body: (await res.json().catch(() => null)) as any };
  }

  const call = (bearer: string, name: string, args: unknown) => rpc(bearer, 'tools/call', { name, arguments: args });

  async function admin(p: string, method = 'GET', body?: unknown, rawBody?: string) {
    const res = await fetch(`${base}/api/admin${p}`, {
      method,
      headers: { authorization: `Bearer ${ADMIN}`, 'content-type': 'application/json' },
      body: rawBody ?? (body ? JSON.stringify(body) : undefined),
    });
    return { status: res.status, body: (await res.json().catch(() => null)) as any };
  }

  /** Waits until a pending approval for the tool appears, then returns it. */
  async function pendingApproval(tool: string, timeoutMs = 3000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const { body } = await admin('/approvals');
      const hit = body.approvals.find((a: any) => a.tool === tool);
      if (hit) return hit;
      await new Promise((r) => setTimeout(r, 50));
    }
    throw new Error(`no pending approval for ${tool}`);
  }

  return { base, config, gateway, db: gateway.db, creds, token, rpc, call, admin, pendingApproval, stop };
}

export type Harness = Awaited<ReturnType<typeof startHarness>>;
export const text = (r: { body: any }) => r.body?.result?.content?.[0]?.text as string;
