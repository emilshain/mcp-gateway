import { createServer, type Server } from 'node:http';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { handleAdmin, type AdminDeps } from './admin.js';
import { pgErrorStatus } from './db.js';
import { HttpError, SECURITY_HEADERS, send } from './http.js';
import { handleMcp, handleToken } from './mcp.js';
import { dashboardDir } from './paths.js';
const STATIC_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
};
const DASHBOARD_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

export function createGatewayServer(deps: AdminDeps): Server {
  return createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://gateway.local');
    try {
      const origin = req.headers.origin;
      if (origin && !originAllowed(origin, deps, req.socket.localPort)) throw new HttpError(403, 'origin not allowed');

      if (url.pathname === '/healthz') return send(res, 200, { ok: true });
      if (url.pathname === '/mcp') return await handleMcp(deps, req, res);
      if (url.pathname === '/oauth/token' && req.method === 'POST') return await handleToken(deps, req, res);
      if (url.pathname === '/.well-known/oauth-protected-resource') {
        return send(res, 200, {
          resource: `${deps.config.publicUrl}/mcp`,
          authorization_servers: [deps.config.publicUrl],
          bearer_methods_supported: ['header'],
        });
      }
      if (url.pathname === '/.well-known/oauth-authorization-server') {
        return send(res, 200, {
          issuer: deps.config.publicUrl,
          token_endpoint: `${deps.config.publicUrl}/oauth/token`,
          grant_types_supported: ['client_credentials'],
          token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
        });
      }
      if (url.pathname.startsWith('/api/admin/')) return await handleAdmin(deps, req, res, url);
      if (url.pathname === '/' || url.pathname === '/dashboard') {
        res.writeHead(302, { location: '/dashboard/' }).end();
        return;
      }
      if (url.pathname.startsWith('/dashboard/') && req.method === 'GET') return await serveStatic(url.pathname, res);
      throw new HttpError(404, 'not found');
    } catch (err) {
      if (res.headersSent) return void res.end();
      if (err instanceof HttpError) return send(res, err.status, { error: err.message }, err.headers);
      const mapped = pgErrorStatus(err);
      if (mapped) return send(res, mapped.status, { error: mapped.message });
      console.error('[gateway] unhandled error', err);
      send(res, 500, { error: 'internal error' });
    }
  });
}

/**
 * Never derive the allowed origin from the Host header: after DNS rebinding the attacker
 * controls both. Only the configured public URL, explicit allow-list entries and loopback
 * literals on the port we're listening on are accepted.
 */
function originAllowed(origin: string, deps: AdminDeps, localPort: number | undefined): boolean {
  if (origin === deps.config.publicUrl || deps.config.allowedOrigins.includes(origin)) return true;
  if (!localPort) return false;
  return [`http://localhost:${localPort}`, `http://127.0.0.1:${localPort}`, `http://[::1]:${localPort}`].includes(origin);
}

async function serveStatic(pathname: string, res: import('node:http').ServerResponse) {
  const rel = pathname.slice('/dashboard/'.length) || 'index.html';
  const file = path.resolve(dashboardDir, rel);
  if (!file.startsWith(dashboardDir + path.sep)) throw new HttpError(404, 'not found');
  const type = STATIC_TYPES[path.extname(file)];
  if (!type) throw new HttpError(404, 'not found');
  let body: Buffer;
  try {
    body = await readFile(file);
  } catch {
    throw new HttpError(404, 'not found');
  }
  res.writeHead(200, {
    ...SECURITY_HEADERS,
    'content-type': type,
    'content-security-policy': DASHBOARD_CSP,
    'x-frame-options': 'DENY',
  });
  res.end(body);
}
