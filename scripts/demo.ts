// One-command local demo: embedded PostgreSQL + demo upstreams + gateway + simulated agents.
// Uses DATABASE_URL instead of the embedded server when it is set.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const stateDir = path.join(root, '.demo');
await mkdir(stateDir, { recursive: true });

const keysFile = path.join(stateDir, 'keys.json');
const keys = existsSync(keysFile)
  ? JSON.parse(await readFile(keysFile, 'utf8'))
  : { signing: randomBytes(32).toString('base64url'), admin: randomBytes(24).toString('base64url') };
await writeFile(keysFile, JSON.stringify(keys, null, 2));

let stopPg: (() => Promise<void>) | undefined;
let databaseUrl = process.env.DATABASE_URL;
if (!databaseUrl) {
  const { default: EmbeddedPostgres } = await import('embedded-postgres');
  const dataDir = path.join(stateDir, 'pgdata');
  const pg = new EmbeddedPostgres({ databaseDir: dataDir, user: 'gateway', password: 'gateway', port: 54329, persistent: true, onLog: () => {} });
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
  TOKEN_SIGNING_KEY: keys.signing,
  ADMIN_TOKEN: keys.admin,
  DISCOVERY_INTERVAL_MS: '15000',
};
const tsx = path.join(root, 'node_modules', 'tsx', 'dist', 'cli.mjs');
const run = (script: string, args: string[] = [], quiet = false) =>
  spawn(process.execPath, [tsx, path.join(root, script), ...args], { cwd: root, env, stdio: quiet ? 'ignore' : 'inherit' });
const done = (p: ReturnType<typeof run>) =>
  new Promise<void>((res, rej) => p.on('exit', (c) => (c === 0 ? res() : rej(new Error(`${p.spawnargs.join(' ')} exited ${c}`)))));

await done(run('src/cli.ts', ['seed']));
const children = [run('demo/upstreams.ts')];
await new Promise((r) => setTimeout(r, 800));
children.push(run('src/index.ts'));
await new Promise((r) => setTimeout(r, 2000));
if (!process.argv.includes('--no-agents')) children.push(run('demo/agents.ts', [], !process.argv.includes('--verbose')));

console.log(`\n  Dashboard:   http://localhost:8080/dashboard/`);
console.log(`  Admin token: ${keys.admin}\n`);

const shutdown = async () => {
  for (const c of children) c.kill();
  await stopPg?.();
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
