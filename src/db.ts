import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import pg from 'pg';
import { migrationsDir } from './paths.js';

export type Db = pg.Pool;
/** Anything that can run a query: the pool or a checked-out client inside a transaction. */
export type Queryable = pg.Pool | pg.PoolClient;

/** Maps Postgres constraint/type errors caused by bad input to HTTP-friendly statuses. */
export function pgErrorStatus(err: unknown): { status: number; message: string } | undefined {
  const code = (err as { code?: string })?.code;
  switch (code) {
    case '23503':
      return { status: 400, message: 'referenced record does not exist' };
    case '23505':
      return { status: 409, message: 'record already exists' };
    case '23514':
    case '22P02':
    case '22003':
    case '22007':
      return { status: 400, message: 'invalid value' };
    default:
      return undefined;
  }
}

export function createPool(databaseUrl: string): Db {
  const pool = new pg.Pool({ connectionString: databaseUrl, max: 10 });
  pool.on('error', (err) => console.error('[db] idle client error', err.message));
  return pool;
}

export async function migrate(db: Db): Promise<string[]> {
  const client = await db.connect();
  try {
    await client.query('SELECT pg_advisory_lock(7262010)');
    await client.query(`CREATE TABLE IF NOT EXISTS schema_migrations (
      name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`);
    const done = new Set(
      (await client.query<{ name: string }>('SELECT name FROM schema_migrations')).rows.map((r) => r.name),
    );
    if (done.has('001_init.sql')) {
      throw new Error(
        'This database was created by a pre-release schema (001_init.sql) that has been replaced. ' +
          'Create a fresh database for this version; there is no in-place upgrade.',
      );
    }
    const files = (await readdir(migrationsDir)).filter((f) => f.endsWith('.sql')).sort();
    const applied: string[] = [];
    for (const file of files) {
      if (done.has(file)) continue;
      const sql = await readFile(path.join(migrationsDir, file), 'utf8');
      await client.query('BEGIN');
      try {
        await client.query(sql);
        await client.query('INSERT INTO schema_migrations (name) VALUES ($1)', [file]);
        await client.query('COMMIT');
        applied.push(file);
      } catch (err) {
        await client.query('ROLLBACK');
        throw err;
      }
    }
    return applied;
  } finally {
    await client.query('SELECT pg_advisory_unlock(7262010)').catch(() => {});
    client.release();
  }
}
