import { writeFile } from 'node:fs/promises';
import { createPool, migrate, type Db } from './db.js';
import { generateSecret, hashSecret } from './secrets.js';
import { seedDemo } from './seed.js';

async function createAgent(db: Db, id: string, capabilities: string[]) {
  const secret = generateSecret();
  await db.query('INSERT INTO agents (id, name, secret_hash) VALUES ($1, $1, $2)', [id, await hashSecret(secret)]);
  if (capabilities.length) {
    await db.query('INSERT INTO scoped_capabilities (agent_id, capability) SELECT $1, unnest($2::text[])', [id, capabilities]);
  }
  console.log(JSON.stringify({ client_id: id, client_secret: secret, capabilities }, null, 2));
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
      console.log('Seeded demo upstreams, agents and policy rules.');
      console.log('Agent secrets written to .demo-credentials.json (git-ignored).');
      break;
    }
    case 'create-agent':
      if (!args[0]) throw new Error('usage: create-agent <id> [capability ...]');
      await createAgent(db, args[0], args.slice(1));
      break;
    case 'verify-audit': {
      const { rows } = await db.query('SELECT * FROM tool_audit_verify()');
      console.log(rows[0]);
      if (!rows[0].ok) process.exitCode = 2;
      break;
    }
    default:
      console.log('commands: migrate | seed | create-agent <id> [capability ...] | verify-audit');
  }
} finally {
  await db.end();
}
