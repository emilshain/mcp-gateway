// One-command local demo: embedded PostgreSQL + demo tool servers (MCP, REST, gRPC) + gateway + simulated agents.
// Needs a Redis-compatible server at REDIS_URL (default redis://127.0.0.1:6379). Uses DATABASE_URL instead of
// the embedded PostgreSQL when it is set.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const stateDir = path.join(root, '.demo');
await mkdir(stateDir, { recursive: true });

const redisUrl = process.env.REDIS_URL ?? 'redis://127.0.0.1:6379';
{
  const u = new URL(redisUrl);
  const reachable = await new Promise<boolean>((resolve) => {
    const s = net.connect(Number(u.port || 6379), u.hostname, () => (s.end(), resolve(true)));
    s.on('error', () => resolve(false));
  });
  if (!reachable) {
    console.error(`[demo] no Redis at ${redisUrl}. Start one (docker run -p 6379:6379 redis:7, or Memurai on Windows) or set REDIS_URL.`);
    process.exit(1);
  }
}

const keysFile = path.join(stateDir, 'keys.json');
const keys = existsSync(keysFile)
  ? JSON.parse(await readFile(keysFile, 'utf8'))
  : { signing: randomBytes(32).toString('base64url'), admin: randomBytes(24).toString('base64url') };
await writeFile(keysFile, JSON.stringify(keys, null, 2));

let stopPg: (() => Promise<void>) | undefined;
let databaseUrl = process.env.DATABASE_URL;
if (!databaseUrl) {
  const { default: EmbeddedPostgres } = await import('embedded-postgres');
  const dataDir = path.join(stateDir, 'pg');
  const pg = new EmbeddedPostgres({
    databaseDir: dataDir,
    user: 'gateway',
    password: 'gateway',
    port: 54329,
    persistent: true,
    initdbFlags: ['--encoding=UTF8', '--locale=C'],
    onLog: () => {},
  });
  if (!existsSync(path.join(dataDir, 'PG_VERSION'))) await pg.initialise();
  await pg.start();
  await pg.createDatabase('mcp_gateway').catch(() => {});
  databaseUrl = 'postgres://gateway:gateway@127.0.0.1:54329/mcp_gateway';
  stopPg = () => pg.stop();
  console.log('[demo] embedded PostgreSQL on :54329');
}

const env = {
  ...process.env,
  DATABASE_URL: databaseUrl,
  REDIS_URL: redisUrl,
  TOKEN_SIGNING_KEY: keys.signing,
  ADMIN_TOKEN: keys.admin,
  DISCOVERY_INTERVAL_MS: '30000',
};
const tsx = path.join(root, 'node_modules', 'tsx', 'dist', 'cli.mjs');
const run = (script: string, args: string[] = [], quiet = false) =>
  spawn(process.execPath, [tsx, path.join(root, script), ...args], { cwd: root, env, stdio: quiet ? 'ignore' : 'inherit' });
const done = (p: ReturnType<typeof run>) =>
  new Promise<void>((res, rej) => p.on('exit', (c) => (c === 0 ? res() : rej(new Error(`${p.spawnargs.join(' ')} exited ${c}`)))));

await done(run('src/cli.ts', ['seed']));
const children = [run('demo/upstreams.ts')];
await new Promise((r) => setTimeout(r, 1200));
children.push(run('src/index.ts'));
await new Promise((r) => setTimeout(r, 2500));
if (!process.argv.includes('--no-agents')) children.push(run('demo/agents.ts', [], !process.argv.includes('--verbose')));

console.log(`\n  Console:     http://localhost:8080/dashboard/`);
console.log(`  Admin token: ${keys.admin}\n`);

const shutdown = async () => {
  for (const c of children) c.kill();
  await stopPg?.();
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
