import { startGateway } from './app.js';
import { loadConfig } from './config.js';

const config = loadConfig();
const gateway = await startGateway(config);
console.log(`[gateway] listening on http://${config.host}:${gateway.port}`);
console.log(`[gateway] MCP endpoint  ${config.publicUrl}/mcp`);
console.log(`[gateway] dashboard     ${config.publicUrl}/dashboard/`);

let stopping = false;
for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, async () => {
    if (stopping) return;
    stopping = true;
    console.log(`[gateway] ${signal} received, shutting down`);
    await gateway.stop();
    process.exit(0);
  });
}
