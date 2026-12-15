-- Zero-Trust MCP & Tool Gateway: identities, capabilities, policy, approvals and a tamper-evident audit log.

-- Agents are the only principals that can call tools.
CREATE TABLE agents (
  id                  text PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
  name                text NOT NULL,
  secret_hash         text NOT NULL,
  max_token_ttl       integer NOT NULL DEFAULT 300 CHECK (max_token_ttl BETWEEN 10 AND 3600),
  -- Estimated LLM tokens (tool arguments + results) the agent may move per rolling hour.
  spend_cap_per_hour  integer CHECK (spend_cap_per_hour IS NULL OR spend_cap_per_hour > 0),
  enabled             boolean NOT NULL DEFAULT true,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now()
);

-- The ceiling of what any token for an agent may carry, one row per capability glob.
CREATE TABLE scoped_capabilities (
  id          bigserial PRIMARY KEY,
  agent_id    text NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  capability  text NOT NULL CHECK (capability ~ '^tool:[a-z0-9*][a-z0-9*-]*/[A-Za-z0-9_.*-]+$'),
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (agent_id, capability)
);

-- Federated tool servers: MCP over Streamable HTTP, REST (OpenAPI or explicit routes) and gRPC.
CREATE TABLE upstreams (
  id            text PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
  name          text NOT NULL,
  kind          text NOT NULL CHECK (kind IN ('mcp', 'rest', 'grpc')),
  -- URL for mcp/rest, host:port for grpc.
  endpoint      text NOT NULL,
  -- Name of an environment variable holding the upstream's credential. Secrets never live here.
  auth_env      text,
  -- rest: { openapi: url | document, tools: [...] }; grpc: { proto, service, tls, risk: { Method: risk } }.
  config        jsonb NOT NULL DEFAULT '{}',
  enabled       boolean NOT NULL DEFAULT true,
  last_seen_at  timestamptz,
  last_error    text,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now()
);

-- The tool catalog each upstream exposes. Input schemas here are enforced on every call.
CREATE TABLE upstream_tools (
  upstream_id   text NOT NULL REFERENCES upstreams(id) ON DELETE CASCADE,
  name          text NOT NULL CHECK (name ~ '^[A-Za-z0-9_.-]{1,128}$'),
  title         text,
  description   text NOT NULL DEFAULT '',
  input_schema  jsonb NOT NULL,
  risk          text NOT NULL CHECK (risk IN ('read', 'write', 'delete')),
  -- How the call is made: rest { method, path, params, body }, grpc { method }, mcp { annotations }.
  binding       jsonb NOT NULL DEFAULT '{}',
  updated_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (upstream_id, name)
);

CREATE TABLE policy_rules (
  id                  bigserial PRIMARY KEY,
  name                text NOT NULL,
  description         text NOT NULL DEFAULT '',
  -- NULL agent_id applies the rule to every agent.
  agent_id            text REFERENCES agents(id) ON DELETE CASCADE,
  -- Glob over "<upstream>/<tool>", e.g. "crm/*" or "*/delete_*".
  tool_pattern        text NOT NULL CHECK (tool_pattern ~ '^[a-z0-9*][a-z0-9*-]*/[A-Za-z0-9_.*-]+$'),
  effect              text NOT NULL CHECK (effect IN ('allow', 'deny')),
  -- Extra JSON Schema the arguments must satisfy (allow) or that triggers the rule (deny).
  param_schema        jsonb,
  -- Redis sliding window, per agent and tool.
  rate_limit_per_min  integer CHECK (rate_limit_per_min IS NULL OR rate_limit_per_min > 0),
  -- risk: write/delete tools wait for a human; always: every call waits; never: no approval.
  approval            text NOT NULL DEFAULT 'risk' CHECK (approval IN ('risk', 'always', 'never')),
  priority            integer NOT NULL DEFAULT 100,
  enabled             boolean NOT NULL DEFAULT true,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX policy_rules_agent_idx ON policy_rules (agent_id) WHERE enabled;

CREATE TABLE access_tokens (
  jti         uuid PRIMARY KEY,
  agent_id    text NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  scopes      text[] NOT NULL,
  issued_at   timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  revoked_at  timestamptz,
  source_ip   text
);
CREATE INDEX access_tokens_live_idx ON access_tokens (agent_id, expires_at) WHERE revoked_at IS NULL;

-- High-risk calls parked for a human decision.
CREATE TABLE approval_requests (
  id             uuid PRIMARY KEY,
  request_id     uuid NOT NULL,
  agent_id       text NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  upstream_id    text NOT NULL,
  tool           text NOT NULL,
  risk           text NOT NULL,
  -- Redacted copy for the approver; the original stays in the waiting gateway's memory.
  arguments      jsonb NOT NULL,
  reason         text NOT NULL DEFAULT '',
  status         text NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'cancelled')),
  decided_by     text,
  decision_note  text,
  created_at     timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  decided_at     timestamptz
);
CREATE INDEX approval_requests_pending_idx ON approval_requests (created_at) WHERE status = 'pending';

CREATE TABLE gateway_settings (
  key         text PRIMARY KEY,
  value       jsonb NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now()
);
INSERT INTO gateway_settings (key, value) VALUES ('kill_switch', 'false');

-- Append-only, hash-chained audit log. Ids are assigned inside the chain lock so id order is chain order.
CREATE SEQUENCE tool_audit_log_id_seq;
CREATE TABLE tool_audit_log (
  id           bigint PRIMARY KEY,
  ts           timestamptz NOT NULL DEFAULT clock_timestamp(),
  request_id   uuid NOT NULL,
  event_type   text NOT NULL,
  agent_id     text,
  token_jti    uuid,
  upstream_id  text,
  tool         text,
  risk         text,
  -- The check that decided: token, scope, schema, policy, limits, approval, upstream.
  stage        text,
  decision     text NOT NULL CHECK (decision IN ('allow', 'deny', 'error', 'pending', 'info')),
  reason       text NOT NULL DEFAULT '',
  params       jsonb,
  latency_ms   integer,
  tokens_in    integer,
  tokens_out   integer,
  approval_id  uuid,
  source_ip    text,
  prev_hash    text NOT NULL,
  hash         text NOT NULL
);
CREATE INDEX tool_audit_log_ts_idx ON tool_audit_log (ts DESC);
CREATE INDEX tool_audit_log_agent_idx ON tool_audit_log (agent_id, ts DESC);

CREATE FUNCTION tool_audit_digest(r tool_audit_log, prev text) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
  SELECT encode(sha256(convert_to(concat_ws('|',
    prev,
    r.id::text,
    to_char(r.ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'),
    r.request_id::text,
    r.event_type,
    coalesce(r.agent_id, ''),
    coalesce(r.token_jti::text, ''),
    coalesce(r.upstream_id, ''),
    coalesce(r.tool, ''),
    coalesce(r.risk, ''),
    coalesce(r.stage, ''),
    r.decision,
    r.reason,
    coalesce(r.params::text, ''),
    coalesce(r.latency_ms::text, ''),
    coalesce(r.tokens_in::text, ''),
    coalesce(r.tokens_out::text, ''),
    coalesce(r.approval_id::text, ''),
    coalesce(r.source_ip, '')
  ), 'UTF8')), 'hex')
$$;

CREATE FUNCTION tool_audit_chain() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  last_hash text;
BEGIN
  -- Serialise writers so the chain is strictly linear.
  PERFORM pg_advisory_xact_lock(7262011);
  SELECT hash INTO last_hash FROM tool_audit_log ORDER BY id DESC LIMIT 1;
  NEW.id := nextval('tool_audit_log_id_seq');
  NEW.ts := clock_timestamp();
  NEW.prev_hash := coalesce(last_hash, repeat('0', 64));
  NEW.hash := tool_audit_digest(NEW, NEW.prev_hash);
  RETURN NEW;
END $$;

CREATE FUNCTION tool_audit_notify() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('gateway_events', json_build_object(
    'id', NEW.id, 'ts', NEW.ts, 'request_id', NEW.request_id, 'event_type', NEW.event_type,
    'agent_id', NEW.agent_id, 'upstream_id', NEW.upstream_id, 'tool', NEW.tool, 'risk', NEW.risk, 'stage', NEW.stage,
    'decision', NEW.decision, 'reason', left(NEW.reason, 300), 'latency_ms', NEW.latency_ms,
    'tokens_in', NEW.tokens_in, 'tokens_out', NEW.tokens_out, 'approval_id', NEW.approval_id,
    'hash', NEW.hash
  )::text);
  RETURN NULL;
END $$;

CREATE FUNCTION tool_audit_forbid_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'tool_audit_log is append-only';
END $$;

CREATE TRIGGER tool_audit_chain BEFORE INSERT ON tool_audit_log
  FOR EACH ROW EXECUTE FUNCTION tool_audit_chain();
CREATE TRIGGER tool_audit_notify AFTER INSERT ON tool_audit_log
  FOR EACH ROW EXECUTE FUNCTION tool_audit_notify();
CREATE TRIGGER tool_audit_immutable BEFORE UPDATE OR DELETE ON tool_audit_log
  FOR EACH ROW EXECUTE FUNCTION tool_audit_forbid_mutation();
CREATE TRIGGER tool_audit_no_truncate BEFORE TRUNCATE ON tool_audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION tool_audit_forbid_mutation();

-- Walks the chain and returns the first broken link, if any.
CREATE FUNCTION tool_audit_verify()
RETURNS TABLE (checked bigint, first_bad_id bigint, ok boolean)
LANGUAGE plpgsql STABLE AS $$
DECLARE
  r tool_audit_log;
  expected_prev text := repeat('0', 64);
  n bigint := 0;
BEGIN
  FOR r IN SELECT * FROM tool_audit_log ORDER BY id LOOP
    n := n + 1;
    IF r.prev_hash <> expected_prev OR r.hash <> tool_audit_digest(r, r.prev_hash) THEN
      checked := n; first_bad_id := r.id; ok := false;
      RETURN NEXT; RETURN;
    END IF;
    expected_prev := r.hash;
  END LOOP;
  checked := n; first_bad_id := NULL; ok := true;
  RETURN NEXT;
END $$;

-- Approval state changes wake the gateway instance holding the paused call, wherever it runs.
CREATE FUNCTION approval_notify() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('gateway_approvals', json_build_object(
    'id', NEW.id, 'status', NEW.status, 'decided_by', NEW.decided_by, 'decision_note', NEW.decision_note
  )::text);
  RETURN NULL;
END $$;
CREATE TRIGGER approval_requests_notify AFTER INSERT OR UPDATE OF status ON approval_requests
  FOR EACH ROW EXECUTE FUNCTION approval_notify();

-- "Something changed" for config tables, so consoles and other instances refresh.
CREATE FUNCTION config_changed_notify() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('gateway_config', TG_TABLE_NAME);
  RETURN NULL;
END $$;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['agents', 'scoped_capabilities', 'upstreams', 'upstream_tools', 'policy_rules',
                           'access_tokens', 'approval_requests', 'gateway_settings'] LOOP
    EXECUTE format('CREATE TRIGGER %I_changed AFTER INSERT OR UPDATE OR DELETE ON %I
                    FOR EACH STATEMENT EXECUTE FUNCTION config_changed_notify()', t, t);
  END LOOP;
END $$;
