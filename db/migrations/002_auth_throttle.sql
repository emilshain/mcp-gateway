-- Supports the failed-login throttle on /oauth/token.
CREATE INDEX IF NOT EXISTS audit_token_denied_idx ON audit_log (source_ip, ts) WHERE event_type = 'token.denied';
