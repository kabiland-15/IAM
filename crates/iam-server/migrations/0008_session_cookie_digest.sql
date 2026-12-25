-- Rust edition: the browser's SSO cookie is a 256-bit random value whose SHA-256 is kept here, so a session survives a restart and
-- works behind several IAM instances with no Redis. (The Java edition kept the cookie value in Redis.) `sid` stays the separate,
-- public identifier that appears in tokens; the cookie value is never the sid.
ALTER TABLE iam_sessions
  ADD COLUMN token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_general_ci NULL AFTER sid,
  ADD UNIQUE KEY uk_sessions_token (token_hash);
