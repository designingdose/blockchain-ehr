import fs from 'fs';
import path from 'path';
import { pool } from '../config/database';

// Arbitrary constant: serialises concurrent migrators (e.g. several replicas starting together).
const MIGRATION_LOCK_ID = 727274;

function resolveMigrationsDir(): string {
  const candidates = [
    path.join(__dirname, 'migrations'), // compiled: dist/database/migrations (copied at build time)
    path.resolve(__dirname, '../../src/database/migrations') // ts-node / source checkout
  ];
  const found = candidates.find((dir) => fs.existsSync(dir));
  if (!found) {
    throw new Error(`Migrations directory not found. Looked in: ${candidates.join(', ')}`);
  }
  return found;
}

/**
 * Applies every `*.sql` file in the migrations directory exactly once, in filename order,
 * each inside its own transaction, and records it in `schema_migrations`.
 * Returns the names of the migrations applied by this call.
 */
export async function runMigrations(dir: string = resolveMigrationsDir()): Promise<string[]> {
  const files = fs.readdirSync(dir).filter((f) => f.endsWith('.sql')).sort();
  const applied: string[] = [];

  const client = await pool.connect();
  try {
    await client.query('SELECT pg_advisory_lock($1)', [MIGRATION_LOCK_ID]);
    await client.query(
      `CREATE TABLE IF NOT EXISTS schema_migrations (
         name TEXT PRIMARY KEY,
         applied_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
       )`
    );

    const done = new Set<string>(
      (await client.query('SELECT name FROM schema_migrations')).rows.map((r: { name: string }) => r.name)
    );

    for (const file of files) {
      if (done.has(file)) continue;
      const sql = fs.readFileSync(path.join(dir, file), 'utf8');
      try {
        await client.query('BEGIN');
        await client.query(sql);
        await client.query('INSERT INTO schema_migrations (name) VALUES ($1)', [file]);
        await client.query('COMMIT');
        applied.push(file);
      } catch (err) {
        await client.query('ROLLBACK');
        throw new Error(`Migration ${file} failed: ${(err as Error).message}`);
      }
    }
  } finally {
    try {
      await client.query('SELECT pg_advisory_unlock($1)', [MIGRATION_LOCK_ID]);
    } finally {
      client.release();
    }
  }
  return applied;
}
