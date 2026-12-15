-- Zero-trust MCP gateway: identities, policy, tokens and tamper-evident audit.

CREATE TABLE IF NOT EXISTS clients (
  id              text PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
  name            text NOT NULL,
  secret_hash     text NOT NULL,
  -- Upper bound on what any token for this client may ever carry.
  allowed_scopes  text[] NOT NULL DEFAULT '{}',
  max_token_ttl   integer NOT NULL DEFAULT 300 CHECK (max_token_ttl BETWEEN 10 AND 3600),
  enabled         boolean NOT NULL DEFAULT true,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS upstreams (
  id           text PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
  name         text NOT NULL,
  url          text NOT NULL,
  -- Name of an environment variable holding the upstream's Authorization header.
  -- Secrets never live in the database.
  auth_env     text,
  enabled      boolean NOT NULL DEFAULT true,
  -- Last discovered tools/list result; input schemas are enforced from here.
  tools        jsonb NOT NULL DEFAULT '[]',
  last_seen_at timestamptz,
  last_error   text,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS policies (
  id                 bigserial PRIMARY KEY,
  name               text NOT NULL,
  description        text NOT NULL DEFAULT '',
  -- NULL client_id means the policy applies to every client.
  client_id          text REFERENCES clients(id) ON DELETE CASCADE,
  -- Glob over "<upstream>/<tool>", e.g. "demo/*" or "*/read_*".
  tool_pattern       text NOT NULL,
  effect             text NOT NULL CHECK (effect IN ('allow', 'deny')),
  -- Extra JSON Schema the call arguments must satisfy (in addition to the tool's own inputSchema).
  param_schema       jsonb,
  rate_limit_per_min integer CHECK (rate_limit_per_min IS NULL OR rate_limit_per_min > 0),
  priority           integer NOT NULL DEFAULT 100,
  enabled            boolean NOT NULL DEFAULT true,
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS policies_client_idx ON policies (client_id) WHERE enabled;

CREATE TABLE IF NOT EXISTS tokens (
  jti         uuid PRIMARY KEY,
  client_id   text NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  scopes      text[] NOT NULL,
  issued_at   timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  revoked_at  timestamptz,
  source_ip   text
);
CREATE INDEX IF NOT EXISTS tokens_active_idx ON tokens (client_id, expires_at) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS gateway_settings (
  key        text PRIMARY KEY,
  value      jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO gateway_settings (key, value) VALUES ('lockdown', 'false') ON CONFLICT DO NOTHING;

-- Append-only, hash-chained audit log.
-- ids are assigned inside the chain lock so id order always equals chain order.
CREATE SEQUENCE IF NOT EXISTS audit_log_id_seq;
CREATE TABLE IF NOT EXISTS audit_log (
  id          bigint PRIMARY KEY,
  ts          timestamptz NOT NULL DEFAULT clock_timestamp(),
  request_id  uuid NOT NULL,
  event_type  text NOT NULL,
  client_id   text,
  token_jti   uuid,
  upstream_id text,
  tool        text,
  decision    text NOT NULL CHECK (decision IN ('allow', 'deny', 'error', 'info')),
  reason      text NOT NULL DEFAULT '',
  params      jsonb,
  latency_ms  integer,
  source_ip   text,
  prev_hash   text NOT NULL,
  hash        text NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_rate_idx ON audit_log (client_id, upstream_id, tool, ts) WHERE decision = 'allow' AND event_type = 'tool.call';
CREATE INDEX IF NOT EXISTS audit_ts_idx ON audit_log (ts DESC);

CREATE OR REPLACE FUNCTION audit_row_digest(r audit_log, prev text) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
  SELECT encode(sha256(convert_to(concat_ws('|',
    prev,
    r.id::text,
    to_char(r.ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'),
    r.request_id::text,
    r.event_type,
    coalesce(r.client_id, ''),
    coalesce(r.token_jti::text, ''),
    coalesce(r.upstream_id, ''),
    coalesce(r.tool, ''),
    r.decision,
    r.reason,
    coalesce(r.params::text, ''),
    coalesce(r.latency_ms::text, ''),
    coalesce(r.source_ip, '')
  ), 'UTF8')), 'hex')
$$;

CREATE OR REPLACE FUNCTION audit_chain_before_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  last_hash text;
BEGIN
  -- Serialise writers so the chain is strictly linear.
  PERFORM pg_advisory_xact_lock(7262011);
  SELECT hash INTO last_hash FROM audit_log ORDER BY id DESC LIMIT 1;
  NEW.id := nextval('audit_log_id_seq');
  NEW.ts := clock_timestamp();
  NEW.prev_hash := coalesce(last_hash, repeat('0', 64));
  NEW.hash := audit_row_digest(NEW, NEW.prev_hash);
  RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION audit_after_insert_notify() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('gateway_events', json_build_object(
    'id', NEW.id, 'ts', NEW.ts, 'request_id', NEW.request_id, 'event_type', NEW.event_type,
    'client_id', NEW.client_id, 'upstream_id', NEW.upstream_id, 'tool', NEW.tool,
    'decision', NEW.decision, 'reason', left(NEW.reason, 300), 'latency_ms', NEW.latency_ms,
    'hash', NEW.hash
  )::text);
  RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION audit_forbid_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only';
END $$;

DROP TRIGGER IF EXISTS audit_chain ON audit_log;
CREATE TRIGGER audit_chain BEFORE INSERT ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_chain_before_insert();

DROP TRIGGER IF EXISTS audit_notify ON audit_log;
CREATE TRIGGER audit_notify AFTER INSERT ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_after_insert_notify();

DROP TRIGGER IF EXISTS audit_immutable ON audit_log;
CREATE TRIGGER audit_immutable BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_forbid_mutation();

DROP TRIGGER IF EXISTS audit_no_truncate ON audit_log;
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_forbid_mutation();

-- Walks the chain and returns the first broken link (if any).
CREATE OR REPLACE FUNCTION audit_verify_chain()
RETURNS TABLE (checked bigint, first_bad_id bigint, ok boolean)
LANGUAGE plpgsql STABLE AS $$
DECLARE
  r audit_log;
  expected_prev text := repeat('0', 64);
  n bigint := 0;
BEGIN
  FOR r IN SELECT * FROM audit_log ORDER BY id LOOP
    n := n + 1;
    IF r.prev_hash <> expected_prev OR r.hash <> audit_row_digest(r, r.prev_hash) THEN
      checked := n; first_bad_id := r.id; ok := false;
      RETURN NEXT; RETURN;
    END IF;
    expected_prev := r.hash;
  END LOOP;
  checked := n; first_bad_id := NULL; ok := true;
  RETURN NEXT;
END $$;

-- Generic "something changed" signal for policy/config tables so dashboards and
-- other gateway instances can refresh.
CREATE OR REPLACE FUNCTION config_changed_notify() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('gateway_config', TG_TABLE_NAME);
  RETURN NULL;
END $$;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['clients', 'upstreams', 'policies', 'tokens', 'gateway_settings'] LOOP
    EXECUTE format('DROP TRIGGER IF EXISTS %I_changed ON %I', t, t);
    EXECUTE format('CREATE TRIGGER %I_changed AFTER INSERT OR UPDATE OR DELETE ON %I
                    FOR EACH STATEMENT EXECUTE FUNCTION config_changed_notify()', t, t);
  END LOOP;
END $$;
