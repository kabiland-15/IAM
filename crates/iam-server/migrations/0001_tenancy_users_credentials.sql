-- =====================================================================================================
-- V1: tenancy, users, credentials, MFA, profiles, external identities
--
-- Conventions (all migrations)
--   * MySQL 8.0.16+ (CHECK constraints are enforced from 8.0.16), InnoDB, utf8mb4.
--   * Timestamps are DATETIME(6) in UTC (no TIMESTAMP: no 2038 limit, no session time-zone conversion).
--   * Surrogate keys are BIGINT UNSIGNED AUTO_INCREMENT and are INTERNAL. The only identifier that leaves
--     IAM is iam_users.subject (OIDC "sub"). Application keys (app_key, client_id, role_key ...) are
--     case-sensitive (utf8mb4_0900_as_cs).
--   * Secrets are never stored in clear: password / recovery-code / token material is stored as a one-way
--     hash; reversible secrets (TOTP seeds, signing keys, IdP client secrets) are AEAD ciphertext
--     (*_ciphertext + kek_id). The key-encryption key lives OUTSIDE the database.
--   * Optimistic locking column `version` on mutable aggregates.
-- =====================================================================================================

-- ---- tenants ----------------------------------------------------------------------------------------
-- Single-tenant deployments simply use the seeded 'default' tenant (id = 1); nothing else has to be done.
CREATE TABLE iam_tenants (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  tenant_key  VARCHAR(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL,
  name        VARCHAR(200) NOT NULL,
  status      VARCHAR(16)  NOT NULL DEFAULT 'ACTIVE',
  created_at  DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  updated_at  DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id),
  UNIQUE KEY uk_tenants_key (tenant_key),
  CONSTRAINT ck_tenants_status CHECK (status IN ('ACTIVE','SUSPENDED','DELETED')),
  CONSTRAINT ck_tenants_key CHECK (REGEXP_LIKE(tenant_key, '^[a-z0-9][a-z0-9_-]{0,98}$'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

INSERT INTO iam_tenants (id, tenant_key, name) VALUES (1, 'default', 'Default tenant');

-- ---- users (identity) -------------------------------------------------------------------------------
-- ONE row per human, globally. `subject` is the stable, immutable, never-reused public identifier
-- (random UUIDv4, never derived from e-mail or the surrogate id). It is what appears as "sub" in tokens.
CREATE TABLE iam_users (
  id                 BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  subject            CHAR(36) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
  email              VARCHAR(320) NOT NULL,
  -- application-normalised (trim, lower-case, IDN->punycode); a case- and accent-sensitive collation => exact match.
  -- (Not a _bin collation: sqlx would read those columns as VARBINARY. The collation is the same one the chess database uses.)
  email_normalized   VARCHAR(320) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL,
  email_verified     BOOLEAN NOT NULL DEFAULT 0,
  email_verified_at  DATETIME(6)  NULL,
  phone_number       VARCHAR(32)  NULL,
  phone_verified     BOOLEAN NOT NULL DEFAULT 0,
  status             VARCHAR(24)  NOT NULL,
  status_reason      VARCHAR(255) NULL,
  status_changed_at  DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  primary_tenant_id  BIGINT UNSIGNED NOT NULL DEFAULT 1,
  mfa_required       BOOLEAN NOT NULL DEFAULT 0,
  -- bumped on ANY change that alters what this user may do (roles, groups, app access, status).
  -- Returned by the decision API so consumers can detect stale cached authorization data cheaply.
  authz_version      BIGINT UNSIGNED NOT NULL DEFAULT 0,
  -- global revocation watermark: access tokens / sessions issued before this instant are invalid
  tokens_valid_after DATETIME(6)  NULL,
  last_login_at      DATETIME(6)  NULL,
  created_at         DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  updated_at         DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  deleted_at         DATETIME(6)  NULL,
  version            BIGINT       NOT NULL DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uk_users_subject (subject),
  UNIQUE KEY uk_users_email (email_normalized),
  KEY idx_users_status_created (status, created_at),
  KEY idx_users_tenant (primary_tenant_id),
  CONSTRAINT fk_users_tenant FOREIGN KEY (primary_tenant_id) REFERENCES iam_tenants (id),
  CONSTRAINT ck_users_status CHECK (status IN ('PENDING_VERIFICATION','ACTIVE','SUSPENDED','DEACTIVATED','DELETED'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
-- Deletion = tombstone: status DELETED, email replaced by 'deleted+<subject>@deleted.invalid', profile /
-- credentials / external identities / MFA removed. The row and `subject` are retained so that a subject is
-- never reused and audit records stay attributable.

-- ---- password credential (1:1, absent for social-only accounts) --------------------------------------
CREATE TABLE iam_user_credentials (
  user_id              BIGINT UNSIGNED NOT NULL,
  -- self-describing encoded hash, e.g. $argon2id$v=19$m=65536,t=3,p=1$<salt>$<hash>
  password_hash        VARCHAR(255) NOT NULL,
  hash_algorithm       VARCHAR(32)  NOT NULL DEFAULT 'argon2id',
  hash_policy_version  SMALLINT UNSIGNED NOT NULL DEFAULT 1,   -- lets us find rows needing a re-hash
  password_changed_at  DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  password_expires_at  DATETIME(6)  NULL,
  must_change_password BOOLEAN NOT NULL DEFAULT 0,
  -- durable account-level brute-force protection (the hot path counter lives in Redis)
  failed_attempts      INT UNSIGNED NOT NULL DEFAULT 0,
  last_failed_at       DATETIME(6)  NULL,
  locked_until         DATETIME(6)  NULL,
  lockout_count        INT UNSIGNED NOT NULL DEFAULT 0,        -- drives progressive lock durations
  created_at           DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  updated_at           DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  version              BIGINT       NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id),
  KEY idx_credentials_locked (locked_until),
  KEY idx_credentials_hash_policy (hash_policy_version),
  CONSTRAINT fk_credentials_user FOREIGN KEY (user_id) REFERENCES iam_users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- last N hashes, for the "no re-use of the last N passwords" policy (N is configuration, rows are pruned)
CREATE TABLE iam_password_history (
  id             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id        BIGINT UNSIGNED NOT NULL,
  password_hash  VARCHAR(255) NOT NULL,
  created_at     DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id),
  KEY idx_pwhistory_user (user_id, created_at),
  CONSTRAINT fk_pwhistory_user FOREIGN KEY (user_id) REFERENCES iam_users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ---- MFA ----------------------------------------------------------------------------------------------
CREATE TABLE iam_mfa_factors (
  id                BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id           BIGINT UNSIGNED NOT NULL,
  factor_type       VARCHAR(16)  NOT NULL,
  label             VARCHAR(100) NULL,
  -- TOTP seed, AES-GCM/AEAD ciphertext; AAD = user subject + factor id. Never plaintext.
  secret_ciphertext VARBINARY(1024) NOT NULL,
  kek_id            VARCHAR(128) NOT NULL,
  status            VARCHAR(16)  NOT NULL DEFAULT 'PENDING',
  last_used_step    BIGINT UNSIGNED NULL,       -- last accepted TOTP time-step: a code can be used once (replay)
  failed_attempts   INT UNSIGNED NOT NULL DEFAULT 0,
  created_at        DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  confirmed_at      DATETIME(6)  NULL,
  last_used_at      DATETIME(6)  NULL,
  PRIMARY KEY (id),
  KEY idx_mfa_user_status (user_id, status),
  CONSTRAINT fk_mfa_user FOREIGN KEY (user_id) REFERENCES iam_users (id) ON DELETE CASCADE,
  CONSTRAINT ck_mfa_type   CHECK (factor_type IN ('TOTP')),
  CONSTRAINT ck_mfa_status CHECK (status IN ('PENDING','ACTIVE','DISABLED'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE iam_mfa_recovery_codes (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id     BIGINT UNSIGNED NOT NULL,
  -- keyed HMAC-SHA-256 (key from the KMS), hex. Codes are short, so an unkeyed hash would be brute-forceable.
  code_hmac   CHAR(64) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
  created_at  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  used_at     DATETIME(6) NULL,
  PRIMARY KEY (id),
  KEY idx_recovery_user (user_id, code_hmac),
  CONSTRAINT fk_recovery_user FOREIGN KEY (user_id) REFERENCES iam_users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ---- profile -------------------------------------------------------------------------------------------
CREATE TABLE iam_user_profiles (
  user_id           BIGINT UNSIGNED NOT NULL,
  given_name        VARCHAR(100) NULL,
  family_name       VARCHAR(100) NULL,
  display_name      VARCHAR(200) NULL,
  locale            VARCHAR(35)  NULL,
  zoneinfo          VARCHAR(64)  NULL,
  picture_url       VARCHAR(1024) NULL,
  custom_attributes JSON         NULL,     -- validated against iam_profile_attribute_definitions
  created_at        DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  updated_at        DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  version           BIGINT       NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id),
  KEY idx_profiles_name (family_name, given_name),
  CONSTRAINT fk_profiles_user FOREIGN KEY (user_id) REFERENCES iam_users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- "other configurable profile attributes": definitions are data, values live in custom_attributes.
CREATE TABLE iam_profile_attribute_definitions (
  id               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  tenant_id        BIGINT UNSIGNED NOT NULL DEFAULT 1,
  attribute_key    VARCHAR(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL,
  label            VARCHAR(200) NOT NULL,
  data_type        VARCHAR(16)  NOT NULL,
  required         BOOLEAN NOT NULL DEFAULT 0,
  user_editable    BOOLEAN NOT NULL DEFAULT 1,
  pii              BOOLEAN NOT NULL DEFAULT 1,
  include_in_userinfo BOOLEAN NOT NULL DEFAULT 0,
  -- evaluated with a linear-time regex engine only (RE2) - never java.util.regex on admin-supplied patterns
  validation_regex VARCHAR(512) NULL,
  enum_values      JSON         NULL,
  status           VARCHAR(16)  NOT NULL DEFAULT 'ACTIVE',
  created_at       DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  updated_at       DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id),
  UNIQUE KEY uk_profile_attr (tenant_id, attribute_key),
  CONSTRAINT fk_profile_attr_tenant FOREIGN KEY (tenant_id) REFERENCES iam_tenants (id),
  CONSTRAINT ck_profile_attr_type   CHECK (data_type IN ('STRING','NUMBER','BOOLEAN','DATE','ENUM')),
  CONSTRAINT ck_profile_attr_status CHECK (status IN ('ACTIVE','DISABLED'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- ---- external identity providers (configuration) and linked identities --------------------------------
CREATE TABLE iam_identity_providers (
  id                       BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  provider_key             VARCHAR(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL,   -- 'google', 'microsoft', ...
  provider_type            VARCHAR(16)  NOT NULL DEFAULT 'OIDC',
  display_name             VARCHAR(100) NOT NULL,
  enabled                  BOOLEAN NOT NULL DEFAULT 0,
  issuer_uri               VARCHAR(512) NOT NULL,
  client_id                VARCHAR(255) NOT NULL,
  client_secret_ciphertext VARBINARY(2048) NULL,
  kek_id                   VARCHAR(128) NULL,
  scopes                   VARCHAR(512) NOT NULL DEFAULT 'openid email profile',
  allow_registration       BOOLEAN NOT NULL DEFAULT 1,    -- may a brand-new IAM account be created through this IdP?
  -- how an IdP login that matches an existing local account by e-mail is handled. Silent merge is not an option.
  --   NEVER            : never link; refuse
  --   CONFIRM_BY_EMAIL : link only after the owner confirms via a link mailed to the LOCAL (verified) address
  --   REQUIRE_LOGIN    : link only after the user authenticates to the existing account (password + MFA)
  link_policy              VARCHAR(24)  NOT NULL DEFAULT 'CONFIRM_BY_EMAIL',
  allowed_hosted_domains   JSON         NULL,                  -- e.g. Google "hd" restriction
  created_at               DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  updated_at               DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  version                  BIGINT       NOT NULL DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uk_idp_key (provider_key),
  CONSTRAINT ck_idp_type   CHECK (provider_type IN ('OIDC','OAUTH2')),
  CONSTRAINT ck_idp_policy CHECK (link_policy IN ('NEVER','CONFIRM_BY_EMAIL','REQUIRE_LOGIN'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- The provider's own identifier (Google "sub") is the key - NEVER the e-mail address.
CREATE TABLE iam_external_identities (
  id                      BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id                 BIGINT UNSIGNED NOT NULL,
  identity_provider_id    BIGINT UNSIGNED NOT NULL,
  provider_subject        VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL,
  provider_email          VARCHAR(320) NULL,
  provider_email_verified BOOLEAN NOT NULL DEFAULT 0,
  provider_claims         JSON         NULL,    -- non-sensitive snapshot (name, picture, hd). Never provider tokens.
  linked_at               DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  last_login_at           DATETIME(6)  NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_external_identity (identity_provider_id, provider_subject),
  UNIQUE KEY uk_external_user_provider (user_id, identity_provider_id),
  CONSTRAINT fk_external_user FOREIGN KEY (user_id) REFERENCES iam_users (id) ON DELETE CASCADE,
  CONSTRAINT fk_external_idp  FOREIGN KEY (identity_provider_id) REFERENCES iam_identity_providers (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- A pending, not-yet-authorised link between an IdP identity and an EXISTING local account.
CREATE TABLE iam_account_link_requests (
  id                      BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id                 BIGINT UNSIGNED NOT NULL,
  identity_provider_id    BIGINT UNSIGNED NOT NULL,
  provider_subject        VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL,
  provider_email          VARCHAR(320) NULL,
  provider_email_verified BOOLEAN NOT NULL DEFAULT 0,
  token_hash              CHAR(64) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,    -- SHA-256 of the mailed token
  status                  VARCHAR(16)  NOT NULL DEFAULT 'PENDING',
  expires_at              DATETIME(6)  NOT NULL,
  created_at              DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  confirmed_at            DATETIME(6)  NULL,
  requested_ip            VARCHAR(45)  NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_link_request_token (token_hash),
  KEY idx_link_request_user (user_id, status),
  KEY idx_link_request_expiry (expires_at),
  CONSTRAINT fk_link_request_user FOREIGN KEY (user_id) REFERENCES iam_users (id) ON DELETE CASCADE,
  CONSTRAINT fk_link_request_idp  FOREIGN KEY (identity_provider_id) REFERENCES iam_identity_providers (id),
  CONSTRAINT ck_link_request_status CHECK (status IN ('PENDING','CONFIRMED','EXPIRED','CANCELLED'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
