import type { AddressInfo } from 'node:net';
import type { Config } from './config.js';
import { createPool, migrate } from './db.js';
import { EventBus } from './events.js';
import { createGatewayServer } from './server.js';
import { TokenService } from './tokens.js';
import { UpstreamRegistry } from './upstream.js';

export async function startGateway(config: Config) {
  const db = createPool(config.databaseUrl);
  await migrate(db);
  const events = new EventBus(config.databaseUrl);
  await events.start();
  const upstreams = new UpstreamRegistry(db, config.upstreamTimeoutMs);
  const tokens = new TokenService(db, config);
  const server = createGatewayServer({ db, config, tokens, upstreams, events });

  await upstreams.discoverAll();
  const discovery = setInterval(() => void upstreams.discoverAll(), config.discoveryIntervalMs);
  discovery.unref();

  await new Promise<void>((resolve) => server.listen(config.port, config.host, resolve));
  const { port } = server.address() as AddressInfo;

  return {
    port,
    db,
    upstreams,
    async stop() {
      clearInterval(discovery);
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await events.stop();
      await db.end();
    },
  };
}
