import { randomUUID } from 'node:crypto';
import { redact } from './audit.js';
import type { Db } from './db.js';
import type { EventBus } from './events.js';

export type ApprovalOutcome = 'approved' | 'rejected' | 'expired' | 'cancelled';

export interface ApprovalDecision {
  id: string;
  outcome: ApprovalOutcome;
  decidedBy: string | null;
  note: string | null;
}

export interface ApprovalRequest {
  requestId: string;
  agentId: string;
  upstreamId: string;
  tool: string;
  risk: string;
  args: unknown;
  reason: string;
}

/**
 * Parks a high-risk call until a human approves or rejects it. Any gateway instance can record the
 * decision; the waiting instance hears it through Postgres NOTIFY, with a slow poll as a backstop.
 */
export class ApprovalGate {
  constructor(
    private readonly db: Db,
    private readonly events: EventBus,
    readonly timeoutMs: number,
    private readonly pollMs = 3000,
  ) {}

  async open(req: ApprovalRequest): Promise<string> {
    const id = randomUUID();
    await this.db.query(
      `INSERT INTO approval_requests (id, request_id, agent_id, upstream_id, tool, risk, arguments, reason, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() + $9::interval)`,
      [id, req.requestId, req.agentId, req.upstreamId, req.tool, req.risk, JSON.stringify(redact(req.args)), req.reason, `${this.timeoutMs} milliseconds`],
    );
    return id;
  }

  /** Resolves when the request leaves "pending". `abort` cancels it (for example, the client hung up). */
  wait(id: string, abort?: AbortSignal): Promise<ApprovalDecision> {
    return new Promise((resolve) => {
      let done = false;
      const finish = (d: ApprovalDecision) => {
        if (done) return;
        done = true;
        clearTimeout(expiry);
        clearInterval(poll);
        this.events.off('approval', onEvent);
        abort?.removeEventListener('abort', onAbort);
        resolve(d);
      };
      const settle = async () => {
        const { rows } = await this.db.query<{ status: string; decided_by: string | null; decision_note: string | null }>(
          'SELECT status, decided_by, decision_note FROM approval_requests WHERE id = $1',
          [id],
        );
        const r = rows[0];
        if (r && r.status !== 'pending') finish({ id, outcome: r.status as ApprovalOutcome, decidedBy: r.decided_by, note: r.decision_note });
      };
      const close = async (status: 'expired' | 'cancelled', note: string) => {
        // Only a still-pending request can expire or be cancelled; a decision that just landed wins.
        await this.db
          .query(
            `UPDATE approval_requests SET status = $2, decided_at = now(), decision_note = $3, decided_by = 'gateway'
              WHERE id = $1 AND status = 'pending'`,
            [id, status, note],
          )
          .catch(() => {});
        await settle().catch(() => finish({ id, outcome: status, decidedBy: 'gateway', note }));
      };
      const onEvent = (e: { id: string; status: string }) => {
        if (e.id === id && e.status !== 'pending') void settle().catch(() => {});
      };
      const onAbort = () => void close('cancelled', 'the client disconnected');

      this.events.on('approval', onEvent);
      abort?.addEventListener('abort', onAbort, { once: true });
      const expiry = setTimeout(() => void close('expired', 'no decision before the approval window closed'), this.timeoutMs);
      const poll = setInterval(() => void settle().catch(() => {}), this.pollMs);
      void settle().catch(() => {});
    });
  }

  /** Records a human decision. Returns false when the request is no longer pending. */
  async decide(id: string, decision: 'approved' | 'rejected', by: string, note?: string): Promise<boolean> {
    const r = await this.db.query(
      `UPDATE approval_requests SET status = $2, decided_by = $3, decision_note = $4, decided_at = now()
        WHERE id = $1 AND status = 'pending' AND expires_at > now()`,
      [id, decision, by, note ?? null],
    );
    return (r.rowCount ?? 0) > 0;
  }

  /** Kill switch: every pending call is refused. */
  async cancelAll(note: string): Promise<number> {
    const r = await this.db.query(
      `UPDATE approval_requests SET status = 'cancelled', decided_by = 'kill switch', decision_note = $1, decided_at = now()
        WHERE status = 'pending'`,
      [note],
    );
    return r.rowCount ?? 0;
  }
}
