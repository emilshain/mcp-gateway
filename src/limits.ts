import { createHash, randomUUID } from 'node:crypto';
import { createClient } from 'redis';

/** The slice of a Redis client the gateway uses. */
export interface Redis {
  eval(script: string, options: { keys: string[]; arguments: string[] }): Promise<unknown>;
  quit(): Promise<unknown>;
}

export async function connectRedis(url: string): Promise<Redis> {
  const client = createClient({
    url,
    socket: { reconnectStrategy: (retries: number) => Math.min(retries * 200, 2000) },
  });
  client.on('error', (err: Error) => console.warn('[redis]', err.message));
  await client.connect();
  return {
    eval: (script, options) => client.eval(script, options) as Promise<unknown>,
    quit: () => client.quit(),
  };
}

// Sliding-window log: drop entries older than the window, then admit if under the limit.
// Runs atomically in Redis with Redis's own clock, so every gateway instance shares one count.
const HIT = `
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local window = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - window)
local n = redis.call('ZCARD', KEYS[1])
if n >= limit then
  local oldest = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')
  local retry = window
  if oldest[2] then retry = tonumber(oldest[2]) + window - now end
  return {0, n, retry}
end
redis.call('ZADD', KEYS[1], now, ARGV[3])
redis.call('PEXPIRE', KEYS[1], window)
return {1, n + 1, 0}
`;

// Count without adding (used to check the failed-login window before verifying a secret).
const PEEK = `
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - tonumber(ARGV[1]))
return redis.call('ZCARD', KEYS[1])
`;

// Spend: one counter per minute, summed over the last 60 minutes (a 1-minute-granularity sliding hour).
const SPEND_ADD = `
local t = redis.call('TIME')
local minute = math.floor(tonumber(t[1]) / 60)
local key = KEYS[1] .. ':' .. minute
redis.call('INCRBY', key, ARGV[1])
redis.call('EXPIRE', key, 3720)
return minute
`;
const SPEND_SUM = `
local t = redis.call('TIME')
local minute = math.floor(tonumber(t[1]) / 60)
local keys = {}
for i = 0, 59 do keys[#keys + 1] = KEYS[1] .. ':' .. (minute - i) end
local total = 0
for _, v in ipairs(redis.call('MGET', unpack(keys))) do
  if v then total = total + tonumber(v) end
end
return total
`;

export interface WindowResult {
  allowed: boolean;
  count: number;
  retryAfterMs: number;
}

export interface LimitsConfig {
  prefix: string;
  loopLimit: number;
  loopWindowMs: number;
  failedLoginLimitPerAgentIp: number;
  failedLoginLimitPerIp: number;
  failedLoginWindowMs: number;
}

export const DEFAULT_LIMITS: LimitsConfig = {
  prefix: 'mcpgw',
  loopLimit: 5,
  loopWindowMs: 60_000,
  failedLoginLimitPerAgentIp: 10,
  failedLoginLimitPerIp: 30,
  failedLoginWindowMs: 5 * 60_000,
};

/** Canonical JSON (sorted keys) so the same arguments always hash the same. */
function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object') {
    return `{${Object.keys(v as object)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`)
      .join(',')}}`;
  }
  return JSON.stringify(v) ?? 'null';
}

export class Limits {
  constructor(
    private readonly redis: Redis,
    readonly config: LimitsConfig = DEFAULT_LIMITS,
  ) {}

  private key(...parts: string[]) {
    return [this.config.prefix, ...parts].join(':');
  }

  private async hit(key: string, windowMs: number, limit: number): Promise<WindowResult> {
    const [ok, count, retry] = (await this.redis.eval(HIT, {
      keys: [key],
      arguments: [String(windowMs), String(limit), randomUUID()],
    })) as number[];
    return { allowed: ok === 1, count: count!, retryAfterMs: retry! };
  }

  /** Per-policy sliding-window rate limit for one agent and tool. */
  rateLimit(policyId: string, agentId: string, toolRef: string, perMinute: number) {
    return this.hit(this.key('rl', policyId, agentId, toolRef), 60_000, perMinute);
  }

  /** Blocks an agent repeating the identical call (same tool, same arguments) in a tight loop. */
  loopGuard(agentId: string, toolRef: string, args: unknown) {
    const fp = createHash('sha256').update(`${toolRef}\n${canonical(args)}`).digest('hex').slice(0, 32);
    return this.hit(this.key('loop', agentId, fp), this.config.loopWindowMs, this.config.loopLimit);
  }

  async spendLastHour(agentId: string): Promise<number> {
    return Number(await this.redis.eval(SPEND_SUM, { keys: [this.key('spend', agentId)], arguments: [] }));
  }

  async recordSpend(agentId: string, tokens: number): Promise<void> {
    if (tokens > 0) await this.redis.eval(SPEND_ADD, { keys: [this.key('spend', agentId)], arguments: [String(Math.round(tokens))] });
  }

  async loginBlocked(agentId: string, ip: string): Promise<boolean> {
    const w = String(this.config.failedLoginWindowMs);
    const [byAgent, byIp] = await Promise.all([
      this.redis.eval(PEEK, { keys: [this.key('authfail', agentId, ip)], arguments: [w] }),
      this.redis.eval(PEEK, { keys: [this.key('authfail-ip', ip)], arguments: [w] }),
    ]);
    return Number(byAgent) >= this.config.failedLoginLimitPerAgentIp || Number(byIp) >= this.config.failedLoginLimitPerIp;
  }

  async recordLoginFailure(agentId: string, ip: string): Promise<void> {
    const w = this.config.failedLoginWindowMs;
    // The limit here is a hard ceiling on stored entries, not the throttle threshold.
    await Promise.all([this.hit(this.key('authfail', agentId, ip), w, 10_000), this.hit(this.key('authfail-ip', ip), w, 10_000)]);
  }
}

/** Rough LLM-token estimate for data crossing the gateway (about 4 characters per token). */
export function estimateTokens(value: unknown): number {
  if (value === undefined || value === null) return 0;
  const s = typeof value === 'string' ? value : JSON.stringify(value);
  return Math.ceil(s.length / 4);
}
