-- =====================================================================================================
-- V4: authorization model (RBAC + groups + app access + resource grants)
--
-- Roles and permissions belong to exactly ONE application. A role can never carry a permission of another
-- application, and role inheritance never crosses applications - both are enforced by COMPOSITE foreign
-- keys (application_id, id), i.e. by the database, not only by service code.
-- Assignments carry a tenant_id (default tenant = 1) so multi-tenancy needs no schema change later.
-- =====================================================================================================

CREATE TABLE iam_roles (
  id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  application_id  BIGINT UNSIGNED NOT NULL,
  role_key        VARCHAR(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL,     -- MANUFACTURING_ADMIN
  name            VARCHAR(200) NOT NULL,
  description     VARCHAR(500) NULL,
  is_system       BOOLEAN NOT NULL DEFAULT 0,
  created_at      DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  updated_at      DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id),
  UNIQUE KEY uk_roles_app_key (application_id, role_key),
  UNIQUE KEY uk_roles_app_id (application_id, id),            -- target of composite FKs
  CONSTRAINT fk_roles_application FOREIGN KEY (application_id) REFERENCES iam_applications (id),
  CONSTRAINT ck_roles_key CHECK (REGEXP_LIKE(role_key, '^[A-Z][A-Z0-9_]{1,98}$'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE iam_permissions (
  id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  application_id  BIGINT UNSIGNED NOT NULL,
  permission_key  VARCHAR(190) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL,     -- manufacturing.workcenter.create
  resource_type   VARCHAR(64)  NULL,
  action          VARCHAR(64)  NULL,
  description     VARCHAR(500) NULL,
  created_at      DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id),
  UNIQUE KEY uk_permissions_app_key (application_id, permission_key),
  UNIQUE KEY uk_permissions_app_id (application_id, id),
  CONSTRAINT fk_permissions_application FOREIGN KEY (application_id) REFERENCES iam_applications (id),
  CONSTRAINT ck_permissions_key CHECK (REGEXP_LIKE(permission_key, '^[a-z][a-z0-9_.:-]{2,189}$'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE iam_role_permissions (
  application_id  BIGINT UNSIGNED NOT NULL,
  role_id         BIGINT UNSIGNED NOT NULL,
  permission_id   BIGINT UNSIGNED NOT NULL,
  created_at      DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (role_id, permission_id),
  KEY idx_role_permissions_permission (permission_id),
  CONSTRAINT fk_role_permissions_role FOREIGN KEY (application_id, role_id)       REFERENCES iam_roles (application_id, id)       ON DELETE CASCADE,
  CONSTRAINT fk_role_permissions_perm FOREIGN KEY (application_id, permission_id) REFERENCES iam_permissions (application_id, id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Explicit, same-application role inheritance: role_id INHERITS the permissions of inherited_role_id.
-- Cycles are rejected by the service (and tested); depth is capped when resolving.
CREATE TABLE iam_role_inheritance (
  application_id     BIGINT UNSIGNED NOT NULL,
  role_id            BIGINT UNSIGNED NOT NULL,
  inherited_role_id  BIGINT UNSIGNED NOT NULL,
  created_at         DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (role_id, inherited_role_id),
  KEY idx_role_inheritance_inherited (inherited_role_id),
  CONSTRAINT fk_role_inh_role      FOREIGN KEY (application_id, role_id)           REFERENCES iam_roles (application_id, id) ON DELETE CASCADE,
  CONSTRAINT fk_role_inh_inherited FOREIGN KEY (application_id, inherited_role_id) REFERENCES iam_roles (application_id, id) ON DELETE CASCADE,
  CONSTRAINT ck_role_inh_self CHECK (role_id <> inherited_role_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE iam_groups (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  tenant_id   BIGINT UNSIGNED NOT NULL DEFAULT 1,
  group_key   VARCHAR(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL,
  name        VARCHAR(200) NOT NULL,
  description VARCHAR(500) NULL,
  created_at  DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  updated_at  DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id),
  UNIQUE KEY uk_groups_tenant_key (tenant_id, group_key),
  CONSTRAINT fk_groups_tenant FOREIGN KEY (tenant_id) REFERENCES iam_tenants (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE iam_group_members (
  group_id           BIGINT UNSIGNED NOT NULL,
  user_id            BIGINT UNSIGNED NOT NULL,
  added_at           DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  added_by_user_id   BIGINT UNSIGNED NULL,
  PRIMARY KEY (group_id, user_id),
  KEY idx_group_members_user (user_id),
  CONSTRAINT fk_group_members_group FOREIGN KEY (group_id) REFERENCES iam_groups (id) ON DELETE CASCADE,
  CONSTRAINT fk_group_members_user  FOREIGN KEY (user_id)  REFERENCES iam_users (id)  ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- a group's roles apply inside the group's own tenant
CREATE TABLE iam_group_roles (
  group_id    BIGINT UNSIGNED NOT NULL,
  role_id     BIGINT UNSIGNED NOT NULL,
  granted_at  DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (group_id, role_id),
  KEY idx_group_roles_role (role_id),
  CONSTRAINT fk_group_roles_group FOREIGN KEY (group_id) REFERENCES iam_groups (id) ON DELETE CASCADE,
  CONSTRAINT fk_group_roles_role  FOREIGN KEY (role_id)  REFERENCES iam_roles (id)  ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE iam_user_roles (
  id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id             BIGINT UNSIGNED NOT NULL,
  role_id             BIGINT UNSIGNED NOT NULL,
  tenant_id           BIGINT UNSIGNED NOT NULL DEFAULT 1,
  granted_at          DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  granted_by_user_id  BIGINT UNSIGNED NULL,
  expires_at          DATETIME(6) NULL,                       -- time-boxed grants
  PRIMARY KEY (id),
  UNIQUE KEY uk_user_roles (user_id, role_id, tenant_id),
  KEY idx_user_roles_role (role_id),
  KEY idx_user_roles_expiry (expires_at),
  CONSTRAINT fk_user_roles_user   FOREIGN KEY (user_id)   REFERENCES iam_users (id)   ON DELETE CASCADE,
  CONSTRAINT fk_user_roles_role   FOREIGN KEY (role_id)   REFERENCES iam_roles (id)   ON DELETE CASCADE,
  CONSTRAINT fk_user_roles_tenant FOREIGN KEY (tenant_id) REFERENCES iam_tenants (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- WHO MAY USE WHICH APPLICATION. Independent of roles: having a role without access to the application does
-- not grant access, and revoking access cuts the user off without touching role assignments.
CREATE TABLE iam_user_app_access (
  id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id             BIGINT UNSIGNED NOT NULL,
  application_id      BIGINT UNSIGNED NOT NULL,
  tenant_id           BIGINT UNSIGNED NOT NULL DEFAULT 1,
  status              VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
  granted_at          DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  granted_by_user_id  BIGINT UNSIGNED NULL,
  expires_at          DATETIME(6) NULL,
  revoked_at          DATETIME(6) NULL,
  revoke_reason       VARCHAR(255) NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_user_app_access (user_id, application_id, tenant_id),
  KEY idx_user_app_access_app (application_id, status),
  CONSTRAINT fk_user_app_access_user   FOREIGN KEY (user_id)        REFERENCES iam_users (id) ON DELETE CASCADE,
  CONSTRAINT fk_user_app_access_app    FOREIGN KEY (application_id) REFERENCES iam_applications (id),
  CONSTRAINT fk_user_app_access_tenant FOREIGN KEY (tenant_id)      REFERENCES iam_tenants (id),
  CONSTRAINT ck_user_app_access_status CHECK (status IN ('ACTIVE','REVOKED'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- Object-level grants ("may update work-centre 55"). ALLOW only: no explicit deny, which keeps the decision
-- procedure monotonic and auditable. Resolved by POST /api/iam/v1/authorization/check.
CREATE TABLE iam_resource_permissions (
  id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id             BIGINT UNSIGNED NOT NULL,
  application_id      BIGINT UNSIGNED NOT NULL,
  permission_id       BIGINT UNSIGNED NOT NULL,
  tenant_id           BIGINT UNSIGNED NOT NULL DEFAULT 1,
  resource_type       VARCHAR(64)  NOT NULL,
  resource_id         VARCHAR(128) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_cs NOT NULL,
  granted_at          DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  granted_by_user_id  BIGINT UNSIGNED NULL,
  expires_at          DATETIME(6)  NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_resource_permissions (user_id, permission_id, tenant_id, resource_type, resource_id),
  KEY idx_resource_permissions_lookup (user_id, application_id, tenant_id),
  CONSTRAINT fk_resource_permissions_user   FOREIGN KEY (user_id) REFERENCES iam_users (id) ON DELETE CASCADE,
  CONSTRAINT fk_resource_permissions_perm   FOREIGN KEY (application_id, permission_id) REFERENCES iam_permissions (application_id, id) ON DELETE CASCADE,
  CONSTRAINT fk_resource_permissions_tenant FOREIGN KEY (tenant_id) REFERENCES iam_tenants (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
