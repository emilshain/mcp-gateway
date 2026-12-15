import type { AddressInfo } from 'node:net';
import { ApprovalGate } from './approvals.js';
import type { Config } from './config.js';
import { createPool, migrate } from './db.js';
import { EventBus } from './events.js';
import { connectRedis, DEFAULT_LIMITS, Limits } from './limits.js';
import { createGatewayServer } from './server.js';
import { killSwitchEngaged, TokenService } from './tokens.js';
import { UpstreamRegistry } from './upstream.js';

export async function startGateway(config: Config) {
  const db = createPool(config.databaseUrl);
  await migrate(db);
  const redis = await connectRedis(config.redisUrl);
  const limits = new Limits(redis, {
    ...DEFAULT_LIMITS,
    prefix: config.redisPrefix,
    loopLimit: config.loopLimit,
    loopWindowMs: config.loopWindowMs,
  });
  const events = new EventBus(config.databaseUrl);
  await events.start();
  const upstreams = new UpstreamRegistry(db, config.upstreamTimeoutMs);
  const tokens = new TokenService(db, config);
  const approvals = new ApprovalGate(db, events, config.approvalTimeoutMs);
  const deps = { db, config, tokens, upstreams, limits, approvals, events };
  const server = createGatewayServer(deps);

  // The kill switch may be thrown on another instance: abort this instance's in-flight calls too.
  events.on('config', (table: string) => {
    if (table !== 'gateway_settings') return;
    void killSwitchEngaged(db).then((on) => on && upstreams.abortAll('kill switch engaged'));
  });

  await upstreams.discoverAll();
  const discovery = setInterval(() => {
    void upstreams.discoverAll();
    // Expired token rows are only needed briefly; the audit log keeps the history.
    void db.query(`DELETE FROM access_tokens WHERE expires_at < now() - interval '1 day'`).catch(() => {});
    // Requests whose waiting gateway died never get a decision; close them out.
    void db
      .query(`UPDATE approval_requests SET status = 'expired', decided_by = 'gateway', decided_at = now()
               WHERE status = 'pending' AND expires_at < now() - interval '1 minute'`)
      .catch(() => {});
  }, config.discoveryIntervalMs);
  discovery.unref();

  await new Promise<void>((resolve) => server.listen(config.port, config.host, resolve));
  const { port } = server.address() as AddressInfo;

  return {
    port,
    db,
    redis,
    upstreams,
    limits,
    approvals,
    async stop() {
      clearInterval(discovery);
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      upstreams.close();
      await events.stop();
      await redis.quit().catch(() => {});
      await db.end();
    },
  };
}
