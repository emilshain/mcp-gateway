import type { Db } from './db.js';
import { GrpcBackend } from './backends/grpc.js';
import { McpBackend } from './backends/mcp.js';
import { RestBackend } from './backends/rest.js';
import type { Backend, CallResult, ToolDef, ToolRow, UpstreamRow } from './backends/types.js';

export type { ToolRow, UpstreamRow } from './backends/types.js';
export { UpstreamError } from './backends/types.js';

const UPSTREAM_COLS = 'id, name, kind, endpoint, auth_env, config, enabled';
const TOOL_COLS = 'upstream_id, name, title, description, input_schema, risk, binding';

export function createBackend(up: UpstreamRow, timeoutMs: number): Backend {
  switch (up.kind) {
    case 'mcp':
      return new McpBackend(up, timeoutMs);
    case 'rest':
      return new RestBackend(up, timeoutMs);
    case 'grpc':
      return new GrpcBackend(up, timeoutMs);
  }
}

/** Keeps one backend per upstream, persists tool catalogs, and can abort every in-flight call. */
export class UpstreamRegistry {
  private backends = new Map<string, { sig: string; backend: Backend }>();
  private inflight = new Set<AbortController>();

  constructor(
    private readonly db: Db,
    private readonly timeoutMs: number,
  ) {}

  async all(): Promise<UpstreamRow[]> {
    return (await this.db.query<UpstreamRow>(`SELECT ${UPSTREAM_COLS} FROM upstreams ORDER BY id`)).rows;
  }

  async get(id: string): Promise<UpstreamRow | undefined> {
    return (await this.db.query<UpstreamRow>(`SELECT ${UPSTREAM_COLS} FROM upstreams WHERE id = $1`, [id])).rows[0];
  }

  async tool(upstreamId: string, name: string): Promise<ToolRow | undefined> {
    return (await this.db.query<ToolRow>(`SELECT ${TOOL_COLS} FROM upstream_tools WHERE upstream_id = $1 AND name = $2`, [upstreamId, name])).rows[0];
  }

  /** Tools of enabled upstreams, for tools/list. */
  async enabledTools(): Promise<(ToolRow & { upstream_name: string })[]> {
    const { rows } = await this.db.query<ToolRow & { upstream_name: string }>(
      `SELECT t.upstream_id, t.name, t.title, t.description, t.input_schema, t.risk, t.binding, u.name AS upstream_name
         FROM upstream_tools t JOIN upstreams u ON u.id = t.upstream_id
        WHERE u.enabled ORDER BY t.upstream_id, t.name`,
    );
    return rows;
  }

  backend(up: UpstreamRow): Backend {
    const sig = JSON.stringify([up.kind, up.endpoint, up.config, up.auth_env, up.auth_env ? process.env[up.auth_env] : '']);
    const cached = this.backends.get(up.id);
    if (cached?.sig === sig) return cached.backend;
    cached?.backend.close?.();
    const backend = createBackend(up, this.timeoutMs);
    this.backends.set(up.id, { sig, backend });
    return backend;
  }

  async discover(up: UpstreamRow): Promise<ToolDef[]> {
    try {
      const tools = await this.backend(up).discover(AbortSignal.timeout(this.timeoutMs));
      const client = await this.db.connect();
      try {
        await client.query('BEGIN');
        await client.query('DELETE FROM upstream_tools WHERE upstream_id = $1 AND NOT (name = ANY($2))', [up.id, tools.map((t) => t.name)]);
        for (const t of tools) {
          await client.query(
            `INSERT INTO upstream_tools (upstream_id, name, title, description, input_schema, risk, binding)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (upstream_id, name) DO UPDATE SET title = EXCLUDED.title, description = EXCLUDED.description,
               input_schema = EXCLUDED.input_schema, risk = EXCLUDED.risk, binding = EXCLUDED.binding, updated_at = now()
             WHERE (upstream_tools.title, upstream_tools.description, upstream_tools.input_schema, upstream_tools.risk, upstream_tools.binding)
                   IS DISTINCT FROM (EXCLUDED.title, EXCLUDED.description, EXCLUDED.input_schema, EXCLUDED.risk, EXCLUDED.binding)`,
            [up.id, t.name, t.title ?? null, t.description, JSON.stringify(t.inputSchema), t.risk, JSON.stringify(t.binding)],
          );
        }
        await client.query('UPDATE upstreams SET last_seen_at = now(), last_error = NULL WHERE id = $1', [up.id]);
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        throw err;
      } finally {
        client.release();
      }
      return tools;
    } catch (err) {
      await this.db.query('UPDATE upstreams SET last_error = $2 WHERE id = $1', [up.id, (err as Error).message.slice(0, 500)]);
      throw err;
    }
  }

  async discoverAll(): Promise<void> {
    const ups = (await this.all()).filter((u) => u.enabled);
    await Promise.all(ups.map((up) => this.discover(up).catch((err) => console.warn(`[upstream] ${up.id} discovery failed: ${err.message}`))));
  }

  async call(up: UpstreamRow, tool: ToolRow, args: Record<string, unknown>): Promise<CallResult> {
    const ctrl = new AbortController();
    this.inflight.add(ctrl);
    try {
      return await this.backend(up).call(tool, args, ctrl.signal);
    } finally {
      this.inflight.delete(ctrl);
    }
  }

  /** Kill switch: cut every upstream call this instance has open. */
  abortAll(reason: string): number {
    const n = this.inflight.size;
    for (const c of this.inflight) c.abort(new Error(reason));
    this.inflight.clear();
    return n;
  }

  close() {
    for (const { backend } of this.backends.values()) backend.close?.();
    this.backends.clear();
  }
}
