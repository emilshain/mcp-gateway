# MCP Gateway (zero-trust)

A gateway that sits between AI agents and their [Model Context Protocol](https://modelcontextprotocol.io) servers. No agent can talk to an MCP server directly. Every tool call has to present a short-lived, scoped token, and it is checked against its scopes, the tool's own input schema and the PostgreSQL policies. Each call is written to a tamper-evident audit log before it is forwarded. A live node-and-wire dashboard shows all of this as it happens, and you can change policies, tokens and clients from it while traffic is flowing.

```
 agents ──Bearer JWT──▶ ┌────────── gateway ──────────┐ ──▶ upstream MCP servers
                        │ token → scope → schema →    │
                        │ policy → write-ahead audit  │
                        └──────────────┬──────────────┘
                                       ▼
                         PostgreSQL: clients · tokens · policies
                                     upstreams · audit_log (hash-chained)
                                       │ LISTEN/NOTIFY
                                       ▼
                               live control dashboard
```

## Zero-trust properties

| Principle | How it is enforced |
|---|---|
| **Never trust, always verify** | Every request re-checks the token's signature, expiry and revocation, whether its client is enabled, and whether lockdown is on, all in PostgreSQL. Policies are read fresh for each call. Nothing is cached between calls. |
| **Short-lived credentials** | OAuth 2.0 `client_credentials` gives out HS256 JWTs (`typ: at+jwt`). The default lifetime is 120 s, and each client has its own maximum (10–3600 s). Each token's `jti` is stored, so it can be revoked right away. |
| **Least privilege** | Each client has a scope ceiling, for example `tool:docs/*`. A token request can only ask for a subset of that ceiling. The database row decides which scopes a token has, not the JWT claim. |
| **Default deny** | A call is refused unless an enabled `allow` policy matches it. A matching `deny` policy always wins. |
| **Parameter validation** | Arguments are checked against the upstream tool's `inputSchema` (JSON Schema 2020-12, via Ajv). Policies can add their own `param_schema`, for example "paths must start with `/public/` and contain no `..`". If a schema won't compile, the call is denied. |
| **Rate limits** | Each policy can set a limit per minute. Calls are counted from the audit log, so the limit holds across all gateway instances. |
| **Tamper-evident audit** | `audit_log` can only be appended to. Triggers block `UPDATE`, `DELETE` and `TRUNCATE`. Each row stores a SHA-256 hash that chains it to the row before. `audit_verify_chain()` finds the first row that was changed. Secrets in the logged arguments are redacted. |
| **Write-ahead audit** | An allowed call is recorded before it is forwarded to the upstream. If that write fails, the call doesn't happen. |
| **Kill switches** | You can disable a client or an upstream, revoke one token or all of a client's tokens, rotate a client secret, or turn on lockdown, which revokes every token and refuses all traffic. |
| **Transport hygiene** | Request bodies have a size limit. `Origin` headers are checked against an allow-list (DNS-rebinding protection), and the dashboard sends a strict CSP. The admin token is compared in constant time. Client secrets are stored as scrypt hashes. Upstream credentials stay in environment variables and are never stored in the database. |

## Quick start (no Docker needed)

```bash
npm install
npm run demo
```

This command starts an embedded PostgreSQL, three demo MCP servers (`docs`, `ops`, `billing`), the gateway, and four simulated agents. One of them is a hostile plugin that tries path traversal, shell injection, forged tokens and scope escalation. Open the dashboard URL it prints (`http://localhost:8080/dashboard/`) and paste in the admin token.

With Docker instead:

```bash
export TOKEN_SIGNING_KEY=$(openssl rand -base64 32) ADMIN_TOKEN=$(openssl rand -base64 24)
docker compose up --build
DATABASE_URL=postgres://gateway:gateway@localhost:5432/mcp_gateway npm run db:seed   # optional demo data
```

## The dashboard

- **Nodes:** clients on the left, the gateway and its decision pipeline (Token → Scope → Schema → Policy → Audit) in the middle, and upstream servers with one port per tool on the right.
- **Wires:** each audit event sends a pulse along a wire. Cyan means a request is on its way, green means a result came back, amber means an upstream error, gold means a token was issued and red means a denial. A denial lights up the pipeline stage that rejected it. Wires get brighter with traffic. They turn dashed when a client has no live tokens, and red when a client or upstream is disabled or lockdown is on.
- **Inspector:** click any node to see and control it.
  - Client: live tokens with countdowns, revoke, rotate secret, enable/disable.
  - Tool: the input schema being enforced, matching policies, and recent calls.
  - Gateway: toggle, create and delete policies, and register clients and upstreams.
- **Live audit log:** shows the last few hundred events and can be filtered. **Verify audit chain** rechecks the whole hash chain on the server.

The dashboard gets events through PostgreSQL `LISTEN/NOTIFY`, which the audit and config triggers emit. That means one dashboard shows traffic from every gateway instance.

## Connecting an agent

```bash
# 1. Get a token (client_secret_basic or client_secret_post)
curl -s -u research-agent:$SECRET localhost:8080/oauth/token \
  -d grant_type=client_credentials -d 'scope=tool:docs/*'

# 2. Use it as a normal Streamable HTTP MCP server
curl -s localhost:8080/mcp -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"docs__read_file","arguments":{"path":"/public/handbook.md"}}}'
```

Tools show up as `<upstream>__<tool>`, and `tools/list` only returns the tools the token could actually call. When a call is denied, the agent gets an `isError` tool result that gives the reason, so the model can adjust instead of retrying blindly.

## Data model

See [`db/migrations/001_init.sql`](db/migrations/001_init.sql).

- `clients`: identities, scrypt secret hashes, scope ceilings and maximum token TTLs.
- `tokens`: one row per issued token (`jti`), with its scopes, expiry and revocation time.
- `policies`: `allow`/`deny` rules over `upstream/tool` globs. Each can target one client or all of them, and can add a `param_schema`, `rate_limit_per_min` and `priority`.
- `upstreams`: MCP server URLs, an optional `auth_env` that names an environment variable holding the upstream's `Authorization` header, and the cached tool catalog.
- `audit_log`: the append-only, hash-chained event log. Event types are `token.issued`, `token.denied`, `auth.denied`, `tool.call`, `tool.denied`, `tool.result` and `admin.*`.
- `gateway_settings`: holds the `lockdown` flag.

**Production hardening:** run the gateway as a database role that has only `INSERT`/`SELECT` on `audit_log`. Then only someone who controls the schema could bypass the triggers, and even then the hash chain shows the change. Periodically copy the latest `hash` to somewhere outside the database to anchor the chain.

## Admin API

All routes need `Authorization: Bearer $ADMIN_TOKEN`.

| Method | Path | |
|---|---|---|
| GET | `/api/admin/state` | Clients, upstreams, policies, live tokens, settings and 15-minute stats |
| GET | `/api/admin/events` | Server-sent events stream (`audit`, `config`) |
| GET | `/api/admin/audit?limit=&before=` | Pages through the audit log |
| GET | `/api/admin/audit/verify` | Verifies the hash chain |
| POST | `/api/admin/clients` | Registers a client and returns its secret once |
| PATCH | `/api/admin/clients/:id` | `enabled`, `allowed_scopes` (a change revokes live tokens) |
| POST | `/api/admin/clients/:id/rotate-secret` · `/revoke-tokens` | |
| POST | `/api/admin/tokens/:jti/revoke` | |
| POST / PATCH / DELETE | `/api/admin/policies[/:id]` | |
| POST / PATCH | `/api/admin/upstreams[/:id]` · POST `/:id/refresh` | |
| POST | `/api/admin/lockdown` | `{ "enabled": true }` |

## Development

```bash
npm run typecheck
npm test          # unit tests + end-to-end suite against a real embedded PostgreSQL
npm run dev       # gateway with reload (needs DATABASE_URL, TOKEN_SIGNING_KEY, ADMIN_TOKEN)
```

Configuration options are listed in [`.env.example`](.env.example).

## License

MIT
