-- =====================================================================================================
-- V3: application registry, OAuth clients, scopes
--
-- application  = a business system as IAM sees it (Manufacturing). It is the AUDIENCE of tokens and the
--                NAMESPACE of roles / permissions / scopes. IAM knows nothing else about it.
-- oauth client = one registration used to obtain tokens for users (web UI, mobile app, back-end service).
--                An application may have several clients.
-- =====================================================================================================

CREATE TABLE iam_applications (
  id                      BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  app_key                 VARCHAR(64)  CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL,     -- 'manufacturing'
  name                    VARCHAR(200) NOT NULL,
  description             VARCHAR(1000) NULL,
  audience                VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL,     -- resource identifier = "aud" of its tokens
  status                  VARCHAR(16)  NOT NULL DEFAULT 'ACTIVE',
  is_system               BOOLEAN NOT NULL DEFAULT 0,        -- IAM's own admin / decision APIs. Never editable through the public API.
  home_url                VARCHAR(1024) NULL,
  branding                JSON         NULL,                      -- logo, colours for the login page
  -- application-specific authentication policy
  require_user_assignment BOOLEAN NOT NULL DEFAULT 1,        -- 1: user must have ACTIVE iam_user_app_access to use it
  mfa_required            BOOLEAN NOT NULL DEFAULT 0,
  max_auth_age_seconds    INT UNSIGNED NULL,                      -- force re-authentication when auth_time is older
  -- bumped whenever role / permission DEFINITIONS of this application change (decision-API cache validator)
  policy_epoch            BIGINT UNSIGNED NOT NULL DEFAULT 0,
  created_at              DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  updated_at              DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  version                 BIGINT       NOT NULL DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uk_applications_key (app_key),
  UNIQUE KEY uk_applications_audience (audience),
  CONSTRAINT ck_applications_key    CHECK (REGEXP_LIKE(app_key, '^[a-z][a-z0-9-]{1,62}$')),
  CONSTRAINT ck_applications_status CHECK (status IN ('ACTIVE','DISABLED'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE iam_oauth_clients (
  id                                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  application_id                      BIGINT UNSIGNED NOT NULL,
  client_id                           VARCHAR(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL,
  client_name                         VARCHAR(200) NOT NULL,
  client_type                         VARCHAR(16)  NOT NULL,
  -- client_secret_post is deliberately NOT allowed; private_key_jwt is the recommended method.
  token_endpoint_auth_method          VARCHAR(24)  NOT NULL,
  jwks                                JSON         NULL,                -- client public keys (private_key_jwt)
  jwks_uri                            VARCHAR(1024) NULL,               -- fetched with SSRF protection, https only
  first_party                         BOOLEAN NOT NULL DEFAULT 1,
  require_pkce                        BOOLEAN NOT NULL DEFAULT 1,
  require_consent                     BOOLEAN NOT NULL DEFAULT 0,
  access_token_format                 VARCHAR(8)   NOT NULL DEFAULT 'JWT',
  access_token_ttl_seconds            INT UNSIGNED NOT NULL DEFAULT 300,
  id_token_ttl_seconds                INT UNSIGNED NOT NULL DEFAULT 300,
  refresh_token_ttl_seconds           INT UNSIGNED NOT NULL DEFAULT 1209600,   -- absolute lifetime of a token family (14 d)
  refresh_token_idle_ttl_seconds      INT UNSIGNED NULL,                       -- sliding idle limit
  refresh_rotation_grace_seconds      INT UNSIGNED NOT NULL DEFAULT 0,         -- tolerated parallel-refresh window (0 = strict)
  id_token_signing_alg                VARCHAR(8)   NOT NULL DEFAULT 'RS256',
  -- one audience per token by default: scopes of two applications in one request are rejected
  single_audience                     BOOLEAN NOT NULL DEFAULT 1,
  backchannel_logout_uri              VARCHAR(1024) NULL,
  backchannel_logout_session_required BOOLEAN NOT NULL DEFAULT 1,
  frontchannel_logout_uri             VARCHAR(1024) NULL,
  frontchannel_logout_session_required BOOLEAN NOT NULL DEFAULT 1,
  status                              VARCHAR(16)  NOT NULL DEFAULT 'ACTIVE',
  created_at                          DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  updated_at                          DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  version                             BIGINT       NOT NULL DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uk_oauth_clients_client_id (client_id),
  KEY idx_oauth_clients_application (application_id),
  CONSTRAINT fk_oauth_clients_application FOREIGN KEY (application_id) REFERENCES iam_applications (id),
  CONSTRAINT ck_oauth_clients_type   CHECK (client_type IN ('CONFIDENTIAL','PUBLIC')),
  CONSTRAINT ck_oauth_clients_auth   CHECK (token_endpoint_auth_method IN ('none','client_secret_basic','private_key_jwt')),
  -- a public client has no secret and MUST use PKCE; a confidential client MUST authenticate
  CONSTRAINT ck_oauth_clients_public CHECK (
       (client_type = 'PUBLIC'       AND token_endpoint_auth_method = 'none' AND require_pkce = 1)
    OR (client_type = 'CONFIDENTIAL' AND token_endpoint_auth_method <> 'none')),
  CONSTRAINT ck_oauth_clients_format CHECK (access_token_format IN ('JWT','OPAQUE')),
  CONSTRAINT ck_oauth_clients_status CHECK (status IN ('ACTIVE','DISABLED')),
  CONSTRAINT ck_oauth_clients_ttl    CHECK (access_token_ttl_seconds BETWEEN 30 AND 3600
                                        AND id_token_ttl_seconds BETWEEN 30 AND 3600
                                        AND refresh_rotation_grace_seconds <= 60)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Client secrets are hashed (Argon2id). Several rows may be valid at once => zero-downtime rotation.
CREATE TABLE iam_oauth_client_secrets (
  id           BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  client_pk    BIGINT UNSIGNED NOT NULL,
  secret_hash  VARCHAR(255) NOT NULL,
  description  VARCHAR(200) NULL,
  created_at   DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  expires_at   DATETIME(6)  NULL,
  revoked_at   DATETIME(6)  NULL,
  last_used_at DATETIME(6)  NULL,
  PRIMARY KEY (id),
  KEY idx_client_secrets_client (client_pk, revoked_at),
  CONSTRAINT fk_client_secrets_client FOREIGN KEY (client_pk) REFERENCES iam_oauth_clients (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Exact-match allow-lists. uri_sha256 is a generated column so the (client, uri) pair can be unique even
-- though a 2 KB URI cannot be indexed directly.
CREATE TABLE iam_oauth_client_redirect_uris (
  id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  client_pk     BIGINT UNSIGNED NOT NULL,
  redirect_uri  VARCHAR(2048) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL,
  uri_sha256    CHAR(64) CHARACTER SET ascii COLLATE ascii_general_ci GENERATED ALWAYS AS (SHA2(redirect_uri, 256)) STORED,
  PRIMARY KEY (id),
  UNIQUE KEY uk_redirect_uri (client_pk, uri_sha256),
  CONSTRAINT fk_redirect_uri_client FOREIGN KEY (client_pk) REFERENCES iam_oauth_clients (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE iam_oauth_client_post_logout_uris (
  id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  client_pk     BIGINT UNSIGNED NOT NULL,
  redirect_uri  VARCHAR(2048) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL,
  uri_sha256    CHAR(64) CHARACTER SET ascii COLLATE ascii_general_ci GENERATED ALWAYS AS (SHA2(redirect_uri, 256)) STORED,
  PRIMARY KEY (id),
  UNIQUE KEY uk_post_logout_uri (client_pk, uri_sha256),
  CONSTRAINT fk_post_logout_uri_client FOREIGN KEY (client_pk) REFERENCES iam_oauth_clients (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Resource Owner Password Credentials and implicit are intentionally not in the allowed set.
CREATE TABLE iam_oauth_client_grant_types (
  client_pk   BIGINT UNSIGNED NOT NULL,
  grant_type  VARCHAR(32) NOT NULL,
  PRIMARY KEY (client_pk, grant_type),
  CONSTRAINT fk_grant_types_client FOREIGN KEY (client_pk) REFERENCES iam_oauth_clients (id) ON DELETE CASCADE,
  CONSTRAINT ck_grant_types CHECK (grant_type IN ('authorization_code','refresh_token','client_credentials'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Scopes: application_id NULL => standard OIDC scope (openid, profile, email, ...);
-- otherwise the scope belongs to exactly one application and implies that application's audience.
CREATE TABLE iam_scopes (
  id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  name            VARCHAR(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL,
  application_id  BIGINT UNSIGNED NULL,
  display_name    VARCHAR(200) NULL,
  description     VARCHAR(500) NULL,
  created_at      DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id),
  UNIQUE KEY uk_scopes_name (name),
  KEY idx_scopes_application (application_id),
  CONSTRAINT fk_scopes_application FOREIGN KEY (application_id) REFERENCES iam_applications (id),
  CONSTRAINT ck_scopes_name CHECK (REGEXP_LIKE(name, '^[a-z][a-z0-9_.:-]{0,98}$'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE iam_oauth_client_scopes (
  client_pk  BIGINT UNSIGNED NOT NULL,
  scope_id   BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (client_pk, scope_id),
  KEY idx_client_scopes_scope (scope_id),
  CONSTRAINT fk_client_scopes_client FOREIGN KEY (client_pk) REFERENCES iam_oauth_clients (id) ON DELETE CASCADE,
  CONSTRAINT fk_client_scopes_scope  FOREIGN KEY (scope_id)  REFERENCES iam_scopes (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
