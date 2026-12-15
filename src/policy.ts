import type { Stage } from './audit.js';
import type { Risk, ToolRow, UpstreamRow } from './backends/types.js';
import type { Queryable } from './db.js';
import type { Limits } from './limits.js';
import { globMatch, hasToolScope, toolRef } from './scopes.js';
import { killSwitchEngaged, type Principal } from './tokens.js';
import { validateArguments } from './validation.js';

export type ApprovalMode = 'risk' | 'always' | 'never';

export interface PolicyRow {
  id: string;
  name: string;
  agent_id: string | null;
  tool_pattern: string;
  effect: 'allow' | 'deny';
  param_schema: Record<string, unknown> | null;
  rate_limit_per_min: number | null;
  approval: ApprovalMode;
  priority: number;
}

export type CallDecision =
  | { allow: true; reason: string; policyId: string; needsApproval: boolean }
  | { allow: false; reason: string; stage: Stage; policyId?: string };

export async function loadPolicies(db: Queryable, agentId: string): Promise<PolicyRow[]> {
  const { rows } = await db.query<PolicyRow>(
    `SELECT id, name, agent_id, tool_pattern, effect, param_schema, rate_limit_per_min, approval, priority
       FROM policy_rules
      WHERE enabled AND (agent_id IS NULL OR agent_id = $1)
      ORDER BY priority, id`,
    [agentId],
  );
  return rows;
}

export const approvalRequired = (mode: ApprovalMode, risk: Risk) => mode === 'always' || (mode === 'risk' && risk !== 'read');

export interface Reach {
  reachable: boolean;
  /** required: every permitting rule waits for a human; none: no rule does; some: depends on the arguments. */
  approval: 'required' | 'none' | 'some';
  conditional: boolean;
}

/**
 * Whether a set of scopes (a token's, or an agent's whole ceiling) can reach a tool at all,
 * ignoring arguments, limits and the kill switch. Drives tools/list and the blast-radius view.
 */
export function reachability(policies: PolicyRow[], scopes: readonly string[], upstreamId: string, tool: { name: string; risk: Risk }): Reach {
  const none: Reach = { reachable: false, approval: 'none', conditional: false };
  if (!hasToolScope(scopes, upstreamId, tool.name)) return none;
  const ref = toolRef(upstreamId, tool.name);
  const matching = policies.filter((p) => globMatch(p.tool_pattern, ref));
  if (matching.some((p) => p.effect === 'deny' && !p.param_schema)) return none;
  const allows = matching.filter((p) => p.effect === 'allow');
  if (allows.length === 0) return none;
  const needs = allows.map((p) => approvalRequired(p.approval, tool.risk));
  return {
    reachable: true,
    approval: needs.every(Boolean) ? 'required' : needs.some(Boolean) ? 'some' : 'none',
    conditional: allows.every((p) => p.param_schema) || matching.some((p) => p.effect === 'deny'),
  };
}

export interface PolicyDeps {
  db: Queryable;
  limits: Limits;
}

/**
 * Default-deny evaluation of one tools/call. Every check runs on every request:
 * kill switch, catalog, scope, input schema, deny rules, allow rules (parameter schema and
 * Redis rate limit), loop guard, spend cap, then whether a human must approve.
 */
export async function evaluateCall(
  deps: PolicyDeps,
  principal: Principal,
  upstream: UpstreamRow | undefined,
  tool: ToolRow | undefined,
  toolName: string,
  args: unknown,
): Promise<CallDecision> {
  if (await killSwitchEngaged(deps.db)) return { allow: false, reason: 'the kill switch is engaged', stage: 'token' };
  if (!upstream) return { allow: false, reason: 'unknown upstream', stage: 'schema' };
  if (!upstream.enabled) return { allow: false, reason: `upstream ${upstream.id} is disabled`, stage: 'schema' };
  if (!tool) return { allow: false, reason: `tool ${toolName} is not in the ${upstream.id} catalog`, stage: 'schema' };

  if (!hasToolScope(principal.scopes, upstream.id, toolName)) {
    return { allow: false, reason: `token lacks scope tool:${toolRef(upstream.id, toolName)}`, stage: 'scope' };
  }
  if (args === null || typeof args !== 'object' || Array.isArray(args)) {
    return { allow: false, reason: 'arguments must be a JSON object', stage: 'schema' };
  }
  const schemaCheck = validateArguments(tool.input_schema, args, 'inputSchema');
  if (!schemaCheck.ok) return { allow: false, reason: schemaCheck.reason, stage: 'schema' };

  const ref = toolRef(upstream.id, toolName);
  const matching = (await loadPolicies(deps.db, principal.agentId)).filter((p) => globMatch(p.tool_pattern, ref));

  for (const p of matching) {
    if (p.effect !== 'deny') continue;
    // A deny rule with a param_schema fires only when the arguments match that schema.
    const fires = !p.param_schema || validateArguments(p.param_schema, args, p.name).ok;
    if (fires) return { allow: false, reason: `denied by policy "${p.name}"`, stage: 'policy', policyId: p.id };
  }

  const allows = matching.filter((p) => p.effect === 'allow');
  if (allows.length === 0) return { allow: false, reason: 'no allow policy matches (default deny)', stage: 'policy' };

  let chosen: PolicyRow | undefined;
  const failures: string[] = [];
  let limitHit = false;
  for (const p of allows) {
    if (p.param_schema) {
      const r = validateArguments(p.param_schema, args, `policy "${p.name}"`);
      if (!r.ok) {
        failures.push(r.reason);
        continue;
      }
    }
    if (p.rate_limit_per_min) {
      const rl = await deps.limits.rateLimit(p.id, principal.agentId, ref, p.rate_limit_per_min);
      if (!rl.allowed) {
        limitHit = true;
        failures.push(`rate limit of ${p.rate_limit_per_min}/min reached (policy "${p.name}"), retry in ${Math.ceil(rl.retryAfterMs / 1000)} s`);
        continue;
      }
    }
    chosen = p;
    break;
  }
  if (!chosen) return { allow: false, reason: failures.join('; '), stage: limitHit ? 'limits' : 'policy' };

  const loop = await deps.limits.loopGuard(principal.agentId, ref, args);
  if (!loop.allowed) {
    return {
      allow: false,
      reason: `loop detected: the same call was made ${deps.limits.config.loopLimit} times in ${deps.limits.config.loopWindowMs / 1000} s`,
      stage: 'limits',
    };
  }

  if (principal.spendCapPerHour) {
    const spent = await deps.limits.spendLastHour(principal.agentId);
    if (spent >= principal.spendCapPerHour) {
      return { allow: false, reason: `spend cap reached: ${spent} of ${principal.spendCapPerHour} tokens in the last hour`, stage: 'limits' };
    }
  }

  return {
    allow: true,
    reason: `allowed by policy "${chosen.name}"`,
    policyId: chosen.id,
    needsApproval: approvalRequired(chosen.approval, tool.risk),
  };
}
