import { EventEmitter } from 'node:events';
import pg from 'pg';

export interface GatewayEvent {
  channel: 'audit' | 'config';
  data: unknown;
}

/**
 * Fans out Postgres NOTIFY messages (emitted by audit/config triggers) to local
 * subscribers, so every gateway instance's dashboard sees traffic from all instances.
 */
export class EventBus extends EventEmitter {
  private client: pg.Client | undefined;
  private stopped = false;
  private retryTimer: NodeJS.Timeout | undefined;

  constructor(private readonly databaseUrl: string) {
    super();
    this.setMaxListeners(1000);
  }

  async start(): Promise<void> {
    this.stopped = false;
    const client = new pg.Client({ connectionString: this.databaseUrl });
    client.on('notification', (msg) => {
      if (msg.channel === 'gateway_events') {
        try {
          this.emit('event', { channel: 'audit', data: JSON.parse(msg.payload ?? 'null') } satisfies GatewayEvent);
        } catch {
          /* ignore malformed payloads */
        }
      } else if (msg.channel === 'gateway_config') {
        this.emit('event', { channel: 'config', data: { table: msg.payload } } satisfies GatewayEvent);
      }
    });
    client.on('error', (err) => {
      console.warn('[events] listener error:', err.message);
      this.scheduleReconnect();
    });
    client.on('end', () => this.scheduleReconnect());
    await client.connect();
    await client.query('LISTEN gateway_events');
    await client.query('LISTEN gateway_config');
    this.client = client;
  }

  private scheduleReconnect() {
    if (this.stopped || this.retryTimer) return;
    this.client = undefined;
    this.retryTimer = setTimeout(() => {
      this.retryTimer = undefined;
      this.start().catch((err) => {
        console.warn('[events] reconnect failed:', err.message);
        this.scheduleReconnect();
      });
    }, 2000);
  }

  async stop(): Promise<void> {
    this.stopped = true;
    clearTimeout(this.retryTimer);
    await this.client?.end().catch(() => {});
  }
}
