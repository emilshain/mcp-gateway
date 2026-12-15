import type { Db, Queryable } from './db.js';

export type Decision = 'allow' | 'deny' | 'error' | 'pending' | 'info';
export type Stage = 'token' | 'scope' | 'schema' | 'policy' | 'limits' | 'approval' | 'upstream';

export interface AuditEntry {
  requestId: string;
  eventType: string;
  decision: Decision;
  reason?: string;
  agentId?: string | null;
  tokenJti?: string | null;
  upstreamId?: string | null;
  tool?: string | null;
  risk?: string | null;
  stage?: Stage | null;
  params?: unknown;
  latencyMs?: number | null;
  tokensIn?: number | null;
  tokensOut?: number | null;
  approvalId?: string | null;
  sourceIp?: string | null;
}

const SENSITIVE_KEY = /pass(word)?|secret|token|api[-_]?key|authorization|cookie|credential|private[-_]?key/i;
const MAX_STRING = 512;

/** Strips likely secrets and truncates large values before they are persisted. */
export function redact(value: unknown, depth = 0): unknown {
  if (depth > 6) return '[depth]';
  if (typeof value === 'string') return value.length > MAX_STRING ? `${value.slice(0, MAX_STRING)}…[${value.length}]` : value;
  if (Array.isArray(value)) return value.slice(0, 50).map((v) => redact(v, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>).slice(0, 100)) {
      out[k] = SENSITIVE_KEY.test(k) ? '[redacted]' : redact(v, depth + 1);
    }
    return out;
  }
  return value;
}

export async function audit(db: Queryable, e: AuditEntry): Promise<void> {
  await db.query(
    `INSERT INTO tool_audit_log
       (request_id, event_type, decision, reason, agent_id, token_jti, upstream_id, tool, risk, stage, params,
        latency_ms, tokens_in, tokens_out, approval_id, source_ip, id, prev_hash, hash)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, 0, '', '')`,
    [
      e.requestId,
      e.eventType,
      e.decision,
      e.reason ?? '',
      e.agentId ?? null,
      e.tokenJti ?? null,
      e.upstreamId ?? null,
      e.tool ?? null,
      e.risk ?? null,
      e.stage ?? null,
      e.params === undefined ? null : JSON.stringify(redact(e.params)),
      e.latencyMs ?? null,
      e.tokensIn ?? null,
      e.tokensOut ?? null,
      e.approvalId ?? null,
      e.sourceIp ?? null,
    ],
  );
}

export async function verifyChain(db: Db) {
  const { rows } = await db.query<{ checked: string; first_bad_id: string | null; ok: boolean }>('SELECT * FROM tool_audit_verify()');
  const r = rows[0]!;
  return { checked: Number(r.checked), firstBadId: r.first_bad_id ? Number(r.first_bad_id) : null, ok: r.ok };
}
