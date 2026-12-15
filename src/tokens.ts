import { randomUUID } from 'node:crypto';
import { SignJWT, jwtVerify, errors as joseErrors } from 'jose';
import type { Config } from './config.js';
import type { Db, Queryable } from './db.js';
import { DUMMY_HASH, verifySecret } from './secrets.js';
import { narrowScopes } from './scopes.js';

export interface TokenRequest {
  agentId: string;
  secret: string;
  scopes: string[];
  ttl?: number;
  sourceIp?: string;
}

export interface IssuedToken {
  accessToken: string;
  jti: string;
  scopes: string[];
  expiresIn: number;
}

export interface Principal {
  agentId: string;
  jti: string;
  scopes: string[];
  expiresAt: Date;
  spendCapPerHour: number | null;
}

export const BAD_CREDENTIALS = 'unknown agent or bad secret';

export class AuthError extends Error {
  constructor(
    message: string,
    readonly code: 'invalid_client' | 'invalid_scope' | 'invalid_request' | 'invalid_token' | 'kill_switch',
    readonly agentId?: string,
    readonly jti?: string,
  ) {
    super(message);
  }
}

export async function capabilitiesOf(db: Queryable, agentId: string): Promise<string[]> {
  const { rows } = await db.query<{ capability: string }>(
    'SELECT capability FROM scoped_capabilities WHERE agent_id = $1 ORDER BY capability',
    [agentId],
  );
  return rows.map((r) => r.capability);
}

export async function killSwitchEngaged(db: Queryable): Promise<boolean> {
  const { rows } = await db.query<{ value: unknown }>("SELECT value FROM gateway_settings WHERE key = 'kill_switch'");
  return rows[0]?.value === true;
}

export class TokenService {
  constructor(
    private readonly db: Db,
    private readonly config: Config,
  ) {}

  async issue(req: TokenRequest): Promise<IssuedToken> {
    const { rows } = await this.db.query<{ secret_hash: string; max_token_ttl: number; enabled: boolean }>(
      'SELECT secret_hash, max_token_ttl, enabled FROM agents WHERE id = $1',
      [req.agentId],
    );
    const agent = rows[0];
    const secretOk = await verifySecret(req.secret, agent?.secret_hash ?? DUMMY_HASH);
    if (!agent || !secretOk) throw new AuthError(BAD_CREDENTIALS, 'invalid_client', req.agentId);
    if (!agent.enabled) throw new AuthError('agent is disabled', 'invalid_client', req.agentId);
    if (await killSwitchEngaged(this.db)) throw new AuthError('the kill switch is engaged', 'kill_switch', req.agentId);

    if (req.scopes.length === 0) throw new AuthError('at least one scope must be requested', 'invalid_scope', req.agentId);
    const { granted, rejected } = narrowScopes(req.scopes, await capabilitiesOf(this.db, req.agentId));
    if (rejected.length > 0) {
      throw new AuthError(`scopes not permitted for agent: ${rejected.join(' ')}`, 'invalid_scope', req.agentId);
    }

    const ttl = Math.max(10, Math.min(req.ttl ?? this.config.defaultTokenTtl, agent.max_token_ttl));
    const jti = randomUUID();
    const now = Math.floor(Date.now() / 1000);
    const accessToken = await new SignJWT({ scope: granted.join(' ') })
      .setProtectedHeader({ alg: 'HS256', typ: 'at+jwt' })
      .setIssuer(this.config.issuer)
      .setAudience(this.config.audience)
      .setSubject(req.agentId)
      .setJti(jti)
      .setIssuedAt(now)
      .setNotBefore(now)
      .setExpirationTime(now + ttl)
      .sign(this.config.signingKey);

    await this.db.query(
      `INSERT INTO access_tokens (jti, agent_id, scopes, issued_at, expires_at, source_ip)
       VALUES ($1, $2, $3, to_timestamp($4), to_timestamp($5), $6)`,
      [jti, req.agentId, granted, now, now + ttl, req.sourceIp ?? null],
    );
    return { accessToken, jti, scopes: granted, expiresIn: ttl };
  }

  /**
   * Verifies signature and claims, then re-checks the database on every call: the token must exist,
   * be unrevoked and unexpired, and its agent must be enabled.
   */
  async verify(bearer: string): Promise<Principal> {
    let payload;
    try {
      ({ payload } = await jwtVerify(bearer, this.config.signingKey, {
        issuer: this.config.issuer,
        audience: this.config.audience,
        algorithms: ['HS256'],
        typ: 'at+jwt',
        requiredClaims: ['jti', 'sub', 'exp', 'scope'],
      }));
    } catch (err) {
      const msg = err instanceof joseErrors.JWTExpired ? 'token expired' : 'token signature or claims invalid';
      throw new AuthError(msg, 'invalid_token');
    }
    const jti = payload.jti!;
    const agentId = payload.sub!;
    const { rows } = await this.db.query<{
      scopes: string[];
      expires_at: Date;
      revoked_at: Date | null;
      enabled: boolean;
      spend_cap_per_hour: number | null;
    }>(
      `SELECT t.scopes, t.expires_at, t.revoked_at, a.enabled, a.spend_cap_per_hour
         FROM access_tokens t JOIN agents a ON a.id = t.agent_id
        WHERE t.jti = $1 AND t.agent_id = $2`,
      [jti, agentId],
    );
    const row = rows[0];
    if (!row) throw new AuthError('token not recognised', 'invalid_token', agentId, jti);
    if (row.revoked_at) throw new AuthError('token revoked', 'invalid_token', agentId, jti);
    if (row.expires_at.getTime() <= Date.now()) throw new AuthError('token expired', 'invalid_token', agentId, jti);
    if (!row.enabled) throw new AuthError('agent is disabled', 'invalid_token', agentId, jti);
    // The database row is authoritative for scopes; the JWT claim is informational.
    return { agentId, jti, scopes: row.scopes, expiresAt: row.expires_at, spendCapPerHour: row.spend_cap_per_hour };
  }

  /**
   * Re-check after a human approved a held call. Revocation and a disabled agent still void the
   * call; natural expiry does not, because the token was valid when the call arrived and a human
   * has since approved that exact call.
   */
  async recheckAfterApproval(principal: Principal): Promise<void> {
    const { rows } = await this.db.query<{ revoked_at: Date | null; enabled: boolean }>(
      `SELECT t.revoked_at, a.enabled FROM access_tokens t JOIN agents a ON a.id = t.agent_id
        WHERE t.jti = $1 AND t.agent_id = $2`,
      [principal.jti, principal.agentId],
    );
    const row = rows[0];
    if (!row) throw new AuthError('token not recognised', 'invalid_token', principal.agentId, principal.jti);
    if (row.revoked_at) throw new AuthError('token revoked', 'invalid_token', principal.agentId, principal.jti);
    if (!row.enabled) throw new AuthError('agent is disabled', 'invalid_token', principal.agentId, principal.jti);
  }

  async revoke(jti: string): Promise<boolean> {
    const r = await this.db.query('UPDATE access_tokens SET revoked_at = now() WHERE jti = $1 AND revoked_at IS NULL', [jti]);
    return (r.rowCount ?? 0) > 0;
  }

  async revokeForAgent(agentId: string): Promise<number> {
    const r = await this.db.query(
      'UPDATE access_tokens SET revoked_at = now() WHERE agent_id = $1 AND revoked_at IS NULL AND expires_at > now()',
      [agentId],
    );
    return r.rowCount ?? 0;
  }

  async revokeAll(): Promise<number> {
    const r = await this.db.query('UPDATE access_tokens SET revoked_at = now() WHERE revoked_at IS NULL AND expires_at > now()');
    return r.rowCount ?? 0;
  }
}
