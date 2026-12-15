function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`Missing required environment variable ${name}`);
  return value;
}

function int(name: string, fallback: number): number {
  const raw = process.env[name];
  if (!raw) return fallback;
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n)) throw new Error(`${name} must be an integer`);
  return n;
}

export interface Config {
  port: number;
  host: string;
  databaseUrl: string;
  signingKey: Uint8Array;
  adminToken: string;
  issuer: string;
  audience: string;
  defaultTokenTtl: number;
  maxBodyBytes: number;
  upstreamTimeoutMs: number;
  discoveryIntervalMs: number;
  allowedOrigins: string[];
  publicUrl: string;
  redisUrl: string;
  redisPrefix: string;
  approvalTimeoutMs: number;
  loopLimit: number;
  loopWindowMs: number;
}

export function loadConfig(): Config {
  const signingKey = required('TOKEN_SIGNING_KEY');
  if (signingKey.length < 32) throw new Error('TOKEN_SIGNING_KEY must be at least 32 characters');
  const adminToken = required('ADMIN_TOKEN');
  if (adminToken.length < 24) throw new Error('ADMIN_TOKEN must be at least 24 characters');
  const port = int('PORT', 8080);
  const host = process.env.HOST ?? '127.0.0.1';
  return {
    port,
    host,
    publicUrl: (process.env.PUBLIC_URL ?? `http://localhost:${port}`).replace(/\/$/, ''),
    allowedOrigins: (process.env.ALLOWED_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean),
    databaseUrl: required('DATABASE_URL'),
    redisUrl: required('REDIS_URL'),
    redisPrefix: process.env.REDIS_PREFIX ?? 'mcpgw',
    approvalTimeoutMs: int('APPROVAL_TIMEOUT_MS', 120_000),
    loopLimit: int('LOOP_LIMIT', 5),
    loopWindowMs: int('LOOP_WINDOW_MS', 60_000),
    signingKey: new TextEncoder().encode(signingKey),
    adminToken,
    issuer: process.env.TOKEN_ISSUER ?? 'mcp-gateway',
    audience: process.env.TOKEN_AUDIENCE ?? 'mcp-gateway',
    defaultTokenTtl: int('DEFAULT_TOKEN_TTL', 120),
    maxBodyBytes: int('MAX_BODY_BYTES', 256 * 1024),
    upstreamTimeoutMs: int('UPSTREAM_TIMEOUT_MS', 15000),
    discoveryIntervalMs: int('DISCOVERY_INTERVAL_MS', 60000),
  };
}
