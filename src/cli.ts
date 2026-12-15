import { writeFile } from 'node:fs/promises';
import { createPool, migrate, type Db } from './db.js';
import { generateSecret, hashSecret } from './secrets.js';
import { seedDemo } from './seed.js';

async function createClient(db: Db, id: string, scopes: string[]) {
  const secret = generateSecret();
  await db.query('INSERT INTO clients (id, name, secret_hash, allowed_scopes) VALUES ($1, $1, $2, $3)', [
    id,
    await hashSecret(secret),
    scopes,
  ]);
  console.log(JSON.stringify({ client_id: id, client_secret: secret, allowed_scopes: scopes }, null, 2));
}

const [command, ...args] = process.argv.slice(2);
const url = process.env.DATABASE_URL;
if (!url) {
  console.error('DATABASE_URL is required');
  process.exit(1);
}
const db = createPool(url);
try {
  const applied = await migrate(db);
  if (applied.length) console.log(`Applied migrations: ${applied.join(', ')}`);
  switch (command) {
    case 'migrate':
      break;
    case 'seed': {
      const credentials = await seedDemo(db);
      await writeFile('.demo-credentials.json', JSON.stringify(credentials, null, 2));
      console.log('Seeded demo upstreams, clients and policies.');
      console.log('Client secrets written to .demo-credentials.json (git-ignored).');
      break;
    }
    case 'create-client':
      if (!args[0]) throw new Error('usage: create-client <id> [scope ...]');
      await createClient(db, args[0], args.slice(1));
      break;
    case 'verify-audit': {
      const { rows } = await db.query('SELECT * FROM audit_verify_chain()');
      console.log(rows[0]);
      if (!rows[0].ok) process.exitCode = 2;
      break;
    }
    default:
      console.log('commands: migrate | seed | create-client <id> [scope ...] | verify-audit');
  }
} finally {
  await db.end();
}
