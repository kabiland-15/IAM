-- =====================================================================================================
-- V6: audit (append-only, partitioned), signing-key metadata, transactional outbox, cluster locks
-- =====================================================================================================

-- ---- audit ---------------------------------------------------------------------------------------------
-- High-volume, append-only, retention-managed. MySQL cannot combine partitioning with foreign keys, so these
-- two tables carry NO foreign keys (identifiers are copied: subject, client_id). The application database
-- account should hold INSERT/SELECT only on them (no UPDATE/DELETE) - see docs/SECURITY-CONFIGURATION.md.
-- Retention = DROP PARTITION (instant, no row-by-row delete). A scheduled job adds next month's partition
-- by REORGANIZE PARTITION p_max (the Rust service does this every day: see jobs::partitions); p_max is the safety net so inserts never fail.
CREATE TABLE iam_authentication_events (
  id                    BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  occurred_at           DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  event_type            VARCHAR(40)  NOT NULL,   -- LOGIN, MFA_CHALLENGE, LOGOUT, PASSWORD_RESET_REQUEST, TOKEN_ISSUED, REFRESH_REUSE_DETECTED, ...
  outcome               VARCHAR(16)  NOT NULL,   -- SUCCESS | FAILURE | CHALLENGE | BLOCKED
  user_id               BIGINT UNSIGNED NULL,
  subject               CHAR(36) CHARACTER SET ascii COLLATE ascii_general_ci NULL,
  -- keyed HMAC of the identifier that was TYPED (never the raw address): lets us correlate password-spraying
  -- against unknown accounts without storing attacker-supplied PII
  login_identifier_hmac CHAR(64) CHARACTER SET ascii COLLATE ascii_general_ci NULL,
  auth_method           VARCHAR(32)  NULL,
  failure_reason        VARCHAR(64)  NULL,
  client_id             VARCHAR(100) NULL,
  session_sid           CHAR(36) CHARACTER SET ascii COLLATE ascii_general_ci NULL,
  ip_address            VARCHAR(45)  NULL,
  user_agent            VARCHAR(512) NULL,
  request_id            VARCHAR(64)  NULL,
  details               JSON         NULL,
  PRIMARY KEY (id, occurred_at),
  KEY idx_authn_events_user (user_id, occurred_at),
  KEY idx_authn_events_ip (ip_address, occurred_at),
  KEY idx_authn_events_identifier (login_identifier_hmac, occurred_at),
  KEY idx_authn_events_type (event_type, outcome, occurred_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
PARTITION BY RANGE COLUMNS (occurred_at) (
  PARTITION p202612 VALUES LESS THAN ('2027-01-01 00:00:00'),
  PARTITION p202701 VALUES LESS THAN ('2027-02-01 00:00:00'),
  PARTITION p202702 VALUES LESS THAN ('2027-03-01 00:00:00'),
  PARTITION p202703 VALUES LESS THAN ('2027-04-01 00:00:00'),
  PARTITION p_max   VALUES LESS THAN (MAXVALUE)
);

-- administrative / security-relevant changes: who did what to which object
CREATE TABLE iam_audit_logs (
  id             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  occurred_at    DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  actor_type     VARCHAR(16)  NOT NULL,           -- USER | CLIENT | SYSTEM
  actor_subject  CHAR(36) CHARACTER SET ascii COLLATE ascii_general_ci NULL,
  actor_client_id VARCHAR(100) NULL,
  action         VARCHAR(80)  NOT NULL,           -- user.role.assign, client.redirect_uri.add, key.rotate, ...
  target_type    VARCHAR(40)  NULL,
  target_id      VARCHAR(100) NULL,
  tenant_id      BIGINT UNSIGNED NULL,
  outcome        VARCHAR(16)  NOT NULL,           -- SUCCESS | DENIED | FAILURE
  details        JSON         NULL,               -- before/after of non-secret fields. NEVER credentials or tokens.
  ip_address     VARCHAR(45)  NULL,
  request_id     VARCHAR(64)  NULL,
  session_sid    CHAR(36) CHARACTER SET ascii COLLATE ascii_general_ci NULL,
  PRIMARY KEY (id, occurred_at),
  KEY idx_audit_actor (actor_subject, occurred_at),
  KEY idx_audit_target (target_type, target_id, occurred_at),
  KEY idx_audit_action (action, occurred_at),
  CONSTRAINT ck_audit_actor_type CHECK (actor_type IN ('USER','CLIENT','SYSTEM'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci
PARTITION BY RANGE COLUMNS (occurred_at) (
  PARTITION p202612 VALUES LESS THAN ('2027-01-01 00:00:00'),
  PARTITION p202701 VALUES LESS THAN ('2027-02-01 00:00:00'),
  PARTITION p202702 VALUES LESS THAN ('2027-03-01 00:00:00'),
  PARTITION p202703 VALUES LESS THAN ('2027-04-01 00:00:00'),
  PARTITION p_max   VALUES LESS THAN (MAXVALUE)
);

-- ---- signing key METADATA ------------------------------------------------------------------------------
-- The private key is stored ONLY as AEAD ciphertext (envelope encryption). The key-encryption key is held by
-- the KMS / Vault / HSM referenced by kek_id and never touches this database. Public JWK is not secret.
--   PENDING   published in JWKS, not yet signing   (lets consumers' JWKS caches learn it BEFORE first use)
--   ACTIVE    signs new tokens                      (exactly one per algorithm - enforced below)
--   RETIRED   no longer signs, still in JWKS        (until every token it signed has expired + clock skew)
--   REVOKED   compromised: removed from JWKS immediately
--   DESTROYED ciphertext wiped, metadata kept for forensics
CREATE TABLE iam_signing_keys (
  id                     BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  kid                    VARCHAR(64) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
  algorithm              VARCHAR(8)  NOT NULL,
  status                 VARCHAR(12) NOT NULL,
  public_jwk             JSON        NOT NULL,
  private_key_ciphertext VARBINARY(8192) NULL,
  kek_id                 VARCHAR(128) NOT NULL,
  created_at             DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  publish_at             DATETIME(6) NULL,
  activate_at            DATETIME(6) NULL,
  retire_at              DATETIME(6) NULL,
  remove_from_jwks_at    DATETIME(6) NULL,
  revoked_at             DATETIME(6) NULL,
  revoke_reason          VARCHAR(255) NULL,
  created_by             VARCHAR(64) NULL,
  -- generated: equals the algorithm only while ACTIVE, NULL otherwise. UNIQUE ignores NULLs, so the database
  -- itself guarantees "at most one ACTIVE signing key per algorithm", even with concurrent rotators.
  active_slot            VARCHAR(8) GENERATED ALWAYS AS (CASE WHEN status = 'ACTIVE' THEN algorithm ELSE NULL END) STORED,
  PRIMARY KEY (id),
  UNIQUE KEY uk_signing_keys_kid (kid),
  UNIQUE KEY uk_signing_keys_active (active_slot),
  KEY idx_signing_keys_status (status),
  CONSTRAINT ck_signing_keys_alg    CHECK (algorithm IN ('RS256','PS256','ES256')),
  CONSTRAINT ck_signing_keys_status CHECK (status IN ('PENDING','ACTIVE','RETIRED','REVOKED','DESTROYED'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ---- transactional outbox ---------------------------------------------------------------------------------
-- E-mails (they carry the raw verification / reset token) and logout notifications are written in the same
-- transaction as the state change and delivered asynchronously with retry. The payload is encrypted at rest
-- and wiped once delivered, so a raw one-time token never rests in the database in the clear.
CREATE TABLE iam_outbox_messages (
  id                 BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  message_type       VARCHAR(24)  NOT NULL,
  destination        VARCHAR(2048) NOT NULL,     -- e-mail address or URL
  payload_ciphertext VARBINARY(16384) NULL,
  kek_id             VARCHAR(128) NULL,
  status             VARCHAR(16)  NOT NULL DEFAULT 'PENDING',
  attempts           INT UNSIGNED NOT NULL DEFAULT 0,
  next_attempt_at    DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  locked_until       DATETIME(6)  NULL,
  locked_by          VARCHAR(64)  NULL,
  last_error         VARCHAR(500) NULL,
  created_at         DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  sent_at            DATETIME(6)  NULL,
  PRIMARY KEY (id),
  KEY idx_outbox_due (status, next_attempt_at),
  KEY idx_outbox_sent (sent_at),
  CONSTRAINT ck_outbox_type   CHECK (message_type IN ('EMAIL','BACKCHANNEL_LOGOUT','WEBHOOK')),
  CONSTRAINT ck_outbox_status CHECK (status IN ('PENDING','PROCESSING','SENT','FAILED','DEAD'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ShedLock-compatible: exactly-one-instance execution of scheduled jobs (key rotation, partition maintenance, purge)
CREATE TABLE iam_shedlock (
  name        VARCHAR(64)  NOT NULL,
  lock_until  TIMESTAMP(3) NOT NULL,
  locked_at   TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  locked_by   VARCHAR(255) NOT NULL,
  PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
