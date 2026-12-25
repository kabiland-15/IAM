-- =====================================================================================================
-- V5: OAuth2 authorization state, refresh-token families, consent
--
-- Spring Authorization Server's stock JDBC schema stores access / refresh / authorization-code VALUES in
-- clear text. This platform replaces it with a custom OAuth2AuthorizationService over these tables:
-- only SHA-256 digests of token values are persisted (the values are 256-bit random / signed JWTs, so an
-- unsalted digest is sufficient for lookup and cannot be reversed). Claims metadata is kept so token
-- introspection works without the token itself.
-- =====================================================================================================

CREATE TABLE iam_oauth_authorizations (
  id                          VARCHAR(100) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,   -- Spring "authorization id" = token family id
  client_pk                   BIGINT UNSIGNED NOT NULL,
  user_id                     BIGINT UNSIGNED NULL,           -- NULL for client_credentials
  session_id                  BIGINT UNSIGNED NULL,           -- the SSO session this grant hangs off (logout / revocation link)
  principal_name              VARCHAR(255) NOT NULL,          -- subject, or client_id for client_credentials
  grant_type                  VARCHAR(32)  NOT NULL,
  authorized_scopes           VARCHAR(1000) NULL,
  attributes                  MEDIUMTEXT   NULL,              -- serialised request attributes (PKCE challenge, redirect_uri, nonce...) - NO token values
  state_hash                  CHAR(64) CHARACTER SET ascii COLLATE ascii_general_ci NULL,
  -- authorization code (single use, ~60 s)
  code_hash                   CHAR(64) CHARACTER SET ascii COLLATE ascii_general_ci NULL,
  code_issued_at              DATETIME(6) NULL,
  code_expires_at             DATETIME(6) NULL,
  code_invalidated            BOOLEAN NOT NULL DEFAULT 0,
  -- access token (JWT => digest of the compact serialisation + its jti)
  access_token_hash           CHAR(64) CHARACTER SET ascii COLLATE ascii_general_ci NULL,
  access_token_jti            VARCHAR(64) CHARACTER SET ascii COLLATE ascii_general_ci NULL,
  access_token_issued_at      DATETIME(6) NULL,
  access_token_expires_at     DATETIME(6) NULL,
  access_token_scopes         VARCHAR(1000) NULL,
  access_token_claims         JSON        NULL,               -- sub, aud, scope, client_id, tenant_id, ... (no secrets)
  access_token_invalidated    BOOLEAN NOT NULL DEFAULT 0,
  id_token_claims             JSON        NULL,
  created_at                  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  updated_at                  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id),
  UNIQUE KEY uk_oauth_auth_state (state_hash),
  UNIQUE KEY uk_oauth_auth_code (code_hash),
  UNIQUE KEY uk_oauth_auth_access (access_token_hash),
  KEY idx_oauth_auth_user (user_id),
  KEY idx_oauth_auth_session (session_id),
  KEY idx_oauth_auth_client (client_pk),
  KEY idx_oauth_auth_jti (access_token_jti),
  KEY idx_oauth_auth_access_expiry (access_token_expires_at),
  CONSTRAINT fk_oauth_auth_client  FOREIGN KEY (client_pk)  REFERENCES iam_oauth_clients (id),
  CONSTRAINT fk_oauth_auth_user    FOREIGN KEY (user_id)    REFERENCES iam_users (id) ON DELETE CASCADE,
  CONSTRAINT fk_oauth_auth_session FOREIGN KEY (session_id) REFERENCES iam_sessions (id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- One row per refresh token ever issued in a family. Rotation: the presented token flips ACTIVE -> ROTATED
-- with a conditional UPDATE (affected rows = 1 decides the race), and a child token is inserted.
-- Presenting a ROTATED / REVOKED token = reuse => the whole family (authorization) is revoked.
CREATE TABLE iam_refresh_tokens (
  id               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  token_hash       CHAR(64) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
  authorization_id VARCHAR(100) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,     -- = family id
  client_pk        BIGINT UNSIGNED NOT NULL,
  user_id          BIGINT UNSIGNED NULL,
  session_id       BIGINT UNSIGNED NULL,
  generation       INT UNSIGNED NOT NULL DEFAULT 1,
  parent_token_id  BIGINT UNSIGNED NULL,
  replaced_by_id   BIGINT UNSIGNED NULL,
  status           VARCHAR(16)  NOT NULL DEFAULT 'ACTIVE',
  issued_at        DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  expires_at       DATETIME(6)  NOT NULL,
  rotated_at       DATETIME(6)  NULL,
  revoked_at       DATETIME(6)  NULL,
  revoke_reason    VARCHAR(64)  NULL,         -- ROTATED_REUSE_DETECTED, LOGOUT, ADMIN, APP_ACCESS_REVOKED, USER_SUSPENDED, ...
  PRIMARY KEY (id),
  UNIQUE KEY uk_refresh_token_hash (token_hash),
  KEY idx_refresh_family (authorization_id, status),
  KEY idx_refresh_user (user_id, status),
  KEY idx_refresh_session (session_id),
  KEY idx_refresh_expiry (expires_at),
  CONSTRAINT fk_refresh_authorization FOREIGN KEY (authorization_id) REFERENCES iam_oauth_authorizations (id) ON DELETE CASCADE,
  CONSTRAINT fk_refresh_client  FOREIGN KEY (client_pk)  REFERENCES iam_oauth_clients (id),
  CONSTRAINT fk_refresh_user    FOREIGN KEY (user_id)    REFERENCES iam_users (id) ON DELETE CASCADE,
  CONSTRAINT fk_refresh_session FOREIGN KEY (session_id) REFERENCES iam_sessions (id) ON DELETE SET NULL,
  CONSTRAINT ck_refresh_status CHECK (status IN ('ACTIVE','ROTATED','REVOKED','EXPIRED'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- which clients took part in an SSO session: drives back-/front-channel logout fan-out
CREATE TABLE iam_session_clients (
  session_id          BIGINT UNSIGNED NOT NULL,
  client_pk           BIGINT UNSIGNED NOT NULL,
  first_authorized_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  last_token_at       DATETIME(6) NULL,
  PRIMARY KEY (session_id, client_pk),
  KEY idx_session_clients_client (client_pk),
  CONSTRAINT fk_session_clients_session FOREIGN KEY (session_id) REFERENCES iam_sessions (id) ON DELETE CASCADE,
  CONSTRAINT fk_session_clients_client  FOREIGN KEY (client_pk)  REFERENCES iam_oauth_clients (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE iam_oauth_consents (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id     BIGINT UNSIGNED NOT NULL,
  client_pk   BIGINT UNSIGNED NOT NULL,
  scopes      VARCHAR(1000) NOT NULL,
  granted_at  DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  expires_at  DATETIME(6)  NULL,
  revoked_at  DATETIME(6)  NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_oauth_consent (user_id, client_pk),
  KEY idx_oauth_consent_client (client_pk),
  CONSTRAINT fk_oauth_consent_user   FOREIGN KEY (user_id)   REFERENCES iam_users (id) ON DELETE CASCADE,
  CONSTRAINT fk_oauth_consent_client FOREIGN KEY (client_pk) REFERENCES iam_oauth_clients (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
