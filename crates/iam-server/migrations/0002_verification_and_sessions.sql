-- =====================================================================================================
-- V2: e-mail verification, password reset, SSO sessions, token revocation list
-- Tokens that are mailed to users (verification, reset, link confirmation) are 256-bit random values;
-- only their SHA-256 is stored (high-entropy input => an unsalted fast hash is appropriate).
-- =====================================================================================================

CREATE TABLE iam_email_verifications (
  id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id       BIGINT UNSIGNED NOT NULL,
  email         VARCHAR(320) NOT NULL,                 -- the address being proven (differs from the current one on EMAIL_CHANGE)
  purpose       VARCHAR(24)  NOT NULL,
  token_hash    CHAR(64) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
  expires_at    DATETIME(6)  NOT NULL,
  consumed_at   DATETIME(6)  NULL,
  created_at    DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  requested_ip  VARCHAR(45)  NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_email_verification_token (token_hash),
  KEY idx_email_verification_user (user_id, purpose, consumed_at),
  KEY idx_email_verification_expiry (expires_at),
  CONSTRAINT fk_email_verification_user FOREIGN KEY (user_id) REFERENCES iam_users (id) ON DELETE CASCADE,
  CONSTRAINT ck_email_verification_purpose CHECK (purpose IN ('REGISTRATION','EMAIL_CHANGE'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE iam_password_resets (
  id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id       BIGINT UNSIGNED NOT NULL,
  token_hash    CHAR(64) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
  expires_at    DATETIME(6)  NOT NULL,
  consumed_at   DATETIME(6)  NULL,
  created_at    DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  requested_ip  VARCHAR(45)  NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_password_reset_token (token_hash),
  KEY idx_password_reset_user (user_id, created_at),
  KEY idx_password_reset_expiry (expires_at),
  CONSTRAINT fk_password_reset_user FOREIGN KEY (user_id) REFERENCES iam_users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ---- SSO sessions -------------------------------------------------------------------------------------
-- System of record for every central (SSO) session: listing, revocation, "sid" claim, logout fan-out.
-- The browser cookie value is NOT stored here and is NOT the sid; the cookie references Redis session state.
-- `sid` is a separate random public identifier that appears in ID tokens / logout tokens.
CREATE TABLE iam_sessions (
  id                    BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  sid                   CHAR(36) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
  user_id               BIGINT UNSIGNED NOT NULL,
  tenant_id             BIGINT UNSIGNED NOT NULL DEFAULT 1,
  login_method          VARCHAR(32)  NOT NULL,                   -- PASSWORD | GOOGLE | ...
  amr                   VARCHAR(64)  NOT NULL,                   -- RFC 8176 values, space separated: pwd otp mfa fed
  auth_time             DATETIME(6)  NOT NULL,
  ip_address            VARCHAR(45)  NULL,
  user_agent            VARCHAR(512) NULL,
  device_label          VARCHAR(200) NULL,
  created_at            DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  last_seen_at          DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),   -- written at most every N seconds
  idle_timeout_seconds  INT UNSIGNED NOT NULL,
  absolute_expires_at   DATETIME(6)  NOT NULL,
  status                VARCHAR(16)  NOT NULL DEFAULT 'ACTIVE',
  ended_at              DATETIME(6)  NULL,
  ended_reason          VARCHAR(64)  NULL,       -- USER_LOGOUT, ADMIN_REVOKED, IDLE_TIMEOUT, ABSOLUTE_TIMEOUT, PASSWORD_CHANGED, SUSPENDED, CONCURRENCY_LIMIT, REFRESH_REUSE
  ended_by              VARCHAR(64)  NULL,       -- subject of the actor, or 'system'
  PRIMARY KEY (id),
  UNIQUE KEY uk_sessions_sid (sid),
  KEY idx_sessions_user_status (user_id, status),
  KEY idx_sessions_status_expiry (status, absolute_expires_at),
  KEY idx_sessions_last_seen (last_seen_at),
  CONSTRAINT fk_sessions_user   FOREIGN KEY (user_id)   REFERENCES iam_users (id) ON DELETE CASCADE,
  CONSTRAINT fk_sessions_tenant FOREIGN KEY (tenant_id) REFERENCES iam_tenants (id),
  CONSTRAINT ck_sessions_status CHECK (status IN ('ACTIVE','LOGGED_OUT','EXPIRED','REVOKED'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- durable denylist for individually revoked access tokens (Redis is the hot cache in front of it).
-- Rows only need to live until the token would have expired anyway.
CREATE TABLE iam_revoked_tokens (
  jti         VARCHAR(64) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
  expires_at  DATETIME(6) NOT NULL,
  revoked_at  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  reason      VARCHAR(64) NULL,
  PRIMARY KEY (jti),
  KEY idx_revoked_tokens_expiry (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
