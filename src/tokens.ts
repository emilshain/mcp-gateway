import { randomUUID } from 'node:crypto';
import { SignJWT, jwtVerify, errors as joseErrors } from 'jose';
import type { Config } from './config.js';
import type { Db, Queryable } from './db.js';
import { DUMMY_HASH, verifySecret } from './secrets.js';
import { narrowScopes } from './scopes.js';

export interface TokenRequest {
  clientId: string;
  clientSecret: string;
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
  clientId: string;
  jti: string;
  scopes: string[];
  expiresAt: Date;
}

export const BAD_CREDENTIALS = 'unknown client or bad secret';

export class AuthError extends Error {
  constructor(
    message: string,
    readonly code: 'invalid_client' | 'invalid_scope' | 'invalid_request' | 'invalid_token' | 'lockdown',
    readonly clientId?: string,
    readonly jti?: string,
  ) {
    super(message);
  }
}

export class TokenService {
  constructor(
    private readonly db: Db,
    private readonly config: Config,
  ) {}

  async issue(req: TokenRequest): Promise<IssuedToken> {
    const { rows } = await this.db.query<{
      secret_hash: string;
      allowed_scopes: string[];
      max_token_ttl: number;
      enabled: boolean;
    }>('SELECT secret_hash, allowed_scopes, max_token_ttl, enabled FROM clients WHERE id = $1', [req.clientId]);
    const client = rows[0];
    const secretOk = await verifySecret(req.clientSecret, client?.secret_hash ?? DUMMY_HASH);
    if (!client || !secretOk) throw new AuthError(BAD_CREDENTIALS, 'invalid_client', req.clientId);
    if (!client.enabled) throw new AuthError('client is disabled', 'invalid_client', req.clientId);
    if (await isLockdown(this.db)) throw new AuthError('gateway is in lockdown', 'lockdown', req.clientId);

    if (req.scopes.length === 0) throw new AuthError('at least one scope must be requested', 'invalid_scope', req.clientId);
    const { granted, rejected } = narrowScopes(req.scopes, client.allowed_scopes);
    if (rejected.length > 0) {
      throw new AuthError(`scopes not permitted for client: ${rejected.join(' ')}`, 'invalid_scope', req.clientId);
    }

    const ttl = Math.max(10, Math.min(req.ttl ?? this.config.defaultTokenTtl, client.max_token_ttl));
    const jti = randomUUID();
    const now = Math.floor(Date.now() / 1000);
    const accessToken = await new SignJWT({ scope: granted.join(' ') })
      .setProtectedHeader({ alg: 'HS256', typ: 'at+jwt' })
      .setIssuer(this.config.issuer)
      .setAudience(this.config.audience)
      .setSubject(req.clientId)
      .setJti(jti)
      .setIssuedAt(now)
      .setNotBefore(now)
      .setExpirationTime(now + ttl)
      .sign(this.config.signingKey);

    await this.db.query(
      `INSERT INTO tokens (jti, client_id, scopes, issued_at, expires_at, source_ip)
       VALUES ($1, $2, $3, to_timestamp($4), to_timestamp($5), $6)`,
      [jti, req.clientId, granted, now, now + ttl, req.sourceIp ?? null],
    );
    return { accessToken, jti, scopes: granted, expiresIn: ttl };
  }

  /**
   * Verifies signature and claims, then re-checks the database on every call:
   * the token must exist, be unrevoked and unexpired, and its client must be enabled.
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
    const clientId = payload.sub!;
    const { rows } = await this.db.query<{
      scopes: string[];
      expires_at: Date;
      revoked_at: Date | null;
      enabled: boolean;
    }>(
      `SELECT t.scopes, t.expires_at, t.revoked_at, c.enabled
         FROM tokens t JOIN clients c ON c.id = t.client_id
        WHERE t.jti = $1 AND t.client_id = $2`,
      [jti, clientId],
    );
    const row = rows[0];
    if (!row) throw new AuthError('token not recognised', 'invalid_token', clientId, jti);
    if (row.revoked_at) throw new AuthError('token revoked', 'invalid_token', clientId, jti);
    if (row.expires_at.getTime() <= Date.now()) throw new AuthError('token expired', 'invalid_token', clientId, jti);
    if (!row.enabled) throw new AuthError('client is disabled', 'invalid_token', clientId, jti);
    // The database row is authoritative for scopes; the JWT claim is informational.
    return { clientId, jti, scopes: row.scopes, expiresAt: row.expires_at };
  }

  async revoke(jti: string): Promise<boolean> {
    const r = await this.db.query('UPDATE tokens SET revoked_at = now() WHERE jti = $1 AND revoked_at IS NULL', [jti]);
    return (r.rowCount ?? 0) > 0;
  }

  async revokeForClient(clientId: string): Promise<number> {
    const r = await this.db.query(
      'UPDATE tokens SET revoked_at = now() WHERE client_id = $1 AND revoked_at IS NULL AND expires_at > now()',
      [clientId],
    );
    return r.rowCount ?? 0;
  }
}

export async function isLockdown(db: Queryable): Promise<boolean> {
  const { rows } = await db.query<{ value: unknown }>("SELECT value FROM gateway_settings WHERE key = 'lockdown'");
  return rows[0]?.value === true;
}
