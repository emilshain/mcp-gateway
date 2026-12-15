import type { Queryable } from './db.js';
import { globMatch, hasToolScope, toolRef } from './scopes.js';
import type { Principal } from './tokens.js';
import { isLockdown } from './tokens.js';
import type { ToolDef, UpstreamRow } from './upstream.js';
import { validateArguments } from './validation.js';

export interface PolicyRow {
  id: string;
  name: string;
  client_id: string | null;
  tool_pattern: string;
  effect: 'allow' | 'deny';
  param_schema: Record<string, unknown> | null;
  rate_limit_per_min: number | null;
  priority: number;
}

export type PolicyDecision =
  | { allow: true; reason: string; policyId: string; tool: ToolDef }
  | { allow: false; reason: string; policyId?: string };

export async function loadPolicies(db: Queryable, clientId: string): Promise<PolicyRow[]> {
  const { rows } = await db.query<PolicyRow>(
    `SELECT id, name, client_id, tool_pattern, effect, param_schema, rate_limit_per_min, priority
       FROM policies
      WHERE enabled AND (client_id IS NULL OR client_id = $1)
      ORDER BY priority, id`,
    [clientId],
  );
  return rows;
}

/** True when some allow policy could permit this tool for the client (ignoring arguments). */
export function toolVisible(policies: PolicyRow[], principal: Principal, upstreamId: string, tool: string): boolean {
  if (!hasToolScope(principal.scopes, upstreamId, tool)) return false;
  const ref = toolRef(upstreamId, tool);
  const matching = policies.filter((p) => globMatch(p.tool_pattern, ref));
  if (matching.some((p) => p.effect === 'deny' && !p.param_schema)) return false;
  return matching.some((p) => p.effect === 'allow');
}

/**
 * Default-deny evaluation for a single tools/call. Every check runs on every request;
 * nothing is cached between calls.
 */
export async function evaluateCall(
  db: Queryable,
  principal: Principal,
  upstream: UpstreamRow | undefined,
  toolName: string,
  args: unknown,
): Promise<PolicyDecision> {
  if (await isLockdown(db)) return { allow: false, reason: 'gateway is in lockdown' };
  if (!upstream) return { allow: false, reason: 'unknown upstream' };
  if (!upstream.enabled) return { allow: false, reason: `upstream ${upstream.id} is disabled` };

  const tool = upstream.tools.find((t) => t.name === toolName);
  if (!tool) return { allow: false, reason: `tool ${toolName} is not in the ${upstream.id} catalog` };

  if (!hasToolScope(principal.scopes, upstream.id, toolName)) {
    return { allow: false, reason: `token lacks scope tool:${toolRef(upstream.id, toolName)}` };
  }

  if (args === null || typeof args !== 'object' || Array.isArray(args)) {
    return { allow: false, reason: 'arguments must be a JSON object' };
  }

  const schemaCheck = validateArguments(tool.inputSchema, args, 'inputSchema');
  if (!schemaCheck.ok) return { allow: false, reason: schemaCheck.reason };

  const ref = toolRef(upstream.id, toolName);
  const matching = (await loadPolicies(db, principal.clientId)).filter((p) => globMatch(p.tool_pattern, ref));

  for (const p of matching) {
    if (p.effect !== 'deny') continue;
    // A deny policy with a param_schema fires only when the arguments match that schema.
    const fires = !p.param_schema || validateArguments(p.param_schema, args, p.name).ok;
    if (fires) return { allow: false, reason: `denied by policy "${p.name}"`, policyId: p.id };
  }

  const allows = matching.filter((p) => p.effect === 'allow');
  if (allows.length === 0) return { allow: false, reason: 'no allow policy matches (default deny)' };

  const failures: string[] = [];
  for (const p of allows) {
    if (p.param_schema) {
      const r = validateArguments(p.param_schema, args, `policy "${p.name}"`);
      if (!r.ok) {
        failures.push(r.reason);
        continue;
      }
    }
    if (p.rate_limit_per_min) {
      const { rows } = await db.query<{ n: string }>(
        `SELECT count(*) AS n FROM audit_log
          WHERE event_type = 'tool.call' AND decision = 'allow'
            AND client_id = $1 AND upstream_id = $2 AND tool = $3
            AND ts > now() - interval '1 minute'`,
        [principal.clientId, upstream.id, toolName],
      );
      if (Number(rows[0]!.n) >= p.rate_limit_per_min) {
        failures.push(`rate limit of ${p.rate_limit_per_min}/min reached (policy "${p.name}")`);
        continue;
      }
    }
    return { allow: true, reason: `allowed by policy "${p.name}"`, policyId: p.id, tool };
  }
  return { allow: false, reason: failures.join('; ') };
}
