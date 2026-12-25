-- =====================================================================================================
-- V7: reference data required by every deployment.
--   * standard OIDC scopes
--   * the SYSTEM application 'iam' (IAM's own admin API and resource-server API), its scopes, roles and
--     permissions - IAM administration is modelled with the same RBAC it provides to everyone else.
-- NOT seeded: any administrator account, any password, any client secret, any business application.
-- The first administrator is created by an explicit one-time bootstrap (see docs/DEPLOYMENT.md).
-- Business applications (Manufacturing, Inventory, Finance) are registered through the admin API; the
-- development profile loads them from db/dev-seed, which is never on the production classpath.
-- =====================================================================================================

INSERT INTO iam_scopes (name, application_id, display_name, description) VALUES
  ('openid',         NULL, 'Sign in',            'Verify your identity'),
  ('profile',        NULL, 'Basic profile',      'Your name and picture'),
  ('email',          NULL, 'E-mail address',     'Your e-mail address and whether it is verified'),
  ('phone',          NULL, 'Phone number',       'Your phone number'),
  ('offline_access', NULL, 'Stay signed in',     'Obtain refresh tokens');

INSERT INTO iam_applications (app_key, name, description, audience, is_system, require_user_assignment, mfa_required)
VALUES ('iam', 'IAM', 'IAM administration and resource-server APIs', 'iam', 1, 0, 1);

SET @iam_app = (SELECT id FROM iam_applications WHERE app_key = 'iam');

INSERT INTO iam_scopes (name, application_id, display_name, description) VALUES
  ('iam.admin',           @iam_app, 'IAM administration',  'Call the IAM administration API (still subject to admin roles)'),
  ('iam.token.introspect', @iam_app, 'Token validation',    'Resource servers: validate access tokens issued for the caller''s own application'),
  ('iam.authz.read',      @iam_app, 'Authorization data',  'Resource servers: read user authorization context for the caller''s own application');

INSERT INTO iam_roles (application_id, role_key, name, description, is_system) VALUES
  (@iam_app, 'IAM_SUPER_ADMIN',         'Super administrator',      'All IAM permissions. Break-glass; require MFA. Hold sparingly.', 1),
  (@iam_app, 'IAM_USER_ADMIN',          'User administrator',       'Manage users, suspend / reactivate, reset passwords', 1),
  (@iam_app, 'IAM_APPLICATION_ADMIN',   'Application administrator','Register applications, OAuth clients, redirect URIs, scopes', 1),
  (@iam_app, 'IAM_AUTHORIZATION_ADMIN', 'Authorization administrator','Manage roles, permissions, groups, assignments, application access', 1),
  (@iam_app, 'IAM_SESSION_ADMIN',       'Session administrator',    'View and revoke sessions', 1),
  (@iam_app, 'IAM_AUDITOR',             'Auditor',                  'Read-only: users, sessions, audit and authentication events', 1);

INSERT INTO iam_permissions (application_id, permission_key, resource_type, action, description) VALUES
  (@iam_app, 'iam.user.read',            'user',        'read',   'View users and profiles'),
  (@iam_app, 'iam.user.create',          'user',        'create', 'Create users'),
  (@iam_app, 'iam.user.update',          'user',        'update', 'Update users and profiles'),
  (@iam_app, 'iam.user.suspend',         'user',        'suspend','Suspend / reactivate / deactivate users'),
  (@iam_app, 'iam.user.delete',          'user',        'delete', 'Delete users'),
  (@iam_app, 'iam.user.reset-password',  'user',        'reset',  'Force a password reset'),
  (@iam_app, 'iam.session.read',         'session',     'read',   'View sessions and login history'),
  (@iam_app, 'iam.session.revoke',       'session',     'revoke', 'Revoke sessions'),
  (@iam_app, 'iam.application.read',     'application', 'read',   'View applications'),
  (@iam_app, 'iam.application.manage',   'application', 'manage', 'Create / update / disable applications and scopes'),
  (@iam_app, 'iam.client.read',          'client',      'read',   'View OAuth clients'),
  (@iam_app, 'iam.client.manage',        'client',      'manage', 'Create / update OAuth clients, redirect URIs, secrets'),
  (@iam_app, 'iam.role.read',            'role',        'read',   'View roles and permissions'),
  (@iam_app, 'iam.role.manage',          'role',        'manage', 'Create roles and permissions, map permissions to roles'),
  (@iam_app, 'iam.group.manage',         'group',       'manage', 'Manage groups and membership'),
  (@iam_app, 'iam.assignment.manage',    'assignment',  'manage', 'Assign / remove roles for users'),
  (@iam_app, 'iam.access.manage',        'access',      'manage', 'Grant / revoke user access to applications'),
  (@iam_app, 'iam.audit.read',           'audit',       'read',   'Read audit and authentication events'),
  (@iam_app, 'iam.idp.manage',           'idp',         'manage', 'Manage external identity providers'),
  (@iam_app, 'iam.mfa.manage',           'mfa',         'manage', 'Configure MFA requirements, reset a user''s MFA'),
  (@iam_app, 'iam.key.manage',           'key',         'manage', 'Rotate / revoke signing keys');

-- IAM_SUPER_ADMIN: everything
INSERT INTO iam_role_permissions (application_id, role_id, permission_id)
SELECT @iam_app, r.id, p.id FROM iam_roles r JOIN iam_permissions p ON p.application_id = r.application_id
WHERE r.application_id = @iam_app AND r.role_key = 'IAM_SUPER_ADMIN';

-- least-privilege admin roles
INSERT INTO iam_role_permissions (application_id, role_id, permission_id)
SELECT @iam_app, r.id, p.id
FROM (
  SELECT 'IAM_USER_ADMIN' rk, 'iam.user.read' pk UNION ALL SELECT 'IAM_USER_ADMIN','iam.user.create'
  UNION ALL SELECT 'IAM_USER_ADMIN','iam.user.update'        UNION ALL SELECT 'IAM_USER_ADMIN','iam.user.suspend'
  UNION ALL SELECT 'IAM_USER_ADMIN','iam.user.reset-password' UNION ALL SELECT 'IAM_USER_ADMIN','iam.session.read'
  UNION ALL SELECT 'IAM_APPLICATION_ADMIN','iam.application.read' UNION ALL SELECT 'IAM_APPLICATION_ADMIN','iam.application.manage'
  UNION ALL SELECT 'IAM_APPLICATION_ADMIN','iam.client.read'      UNION ALL SELECT 'IAM_APPLICATION_ADMIN','iam.client.manage'
  UNION ALL SELECT 'IAM_AUTHORIZATION_ADMIN','iam.user.read'      UNION ALL SELECT 'IAM_AUTHORIZATION_ADMIN','iam.role.read'
  UNION ALL SELECT 'IAM_AUTHORIZATION_ADMIN','iam.role.manage'    UNION ALL SELECT 'IAM_AUTHORIZATION_ADMIN','iam.group.manage'
  UNION ALL SELECT 'IAM_AUTHORIZATION_ADMIN','iam.assignment.manage' UNION ALL SELECT 'IAM_AUTHORIZATION_ADMIN','iam.access.manage'
  UNION ALL SELECT 'IAM_SESSION_ADMIN','iam.user.read'            UNION ALL SELECT 'IAM_SESSION_ADMIN','iam.session.read'
  UNION ALL SELECT 'IAM_SESSION_ADMIN','iam.session.revoke'
  UNION ALL SELECT 'IAM_AUDITOR','iam.user.read'                  UNION ALL SELECT 'IAM_AUDITOR','iam.session.read'
  UNION ALL SELECT 'IAM_AUDITOR','iam.application.read'           UNION ALL SELECT 'IAM_AUDITOR','iam.client.read'
  UNION ALL SELECT 'IAM_AUDITOR','iam.role.read'                  UNION ALL SELECT 'IAM_AUDITOR','iam.audit.read'
) m
JOIN iam_roles r       ON r.application_id = @iam_app AND r.role_key = m.rk
JOIN iam_permissions p ON p.application_id = @iam_app AND p.permission_key = m.pk;

-- Google is pre-declared but DISABLED and without credentials; an administrator supplies client id / secret.
INSERT INTO iam_identity_providers (provider_key, provider_type, display_name, enabled, issuer_uri, client_id, scopes, link_policy)
VALUES ('google', 'OIDC', 'Google', 0, 'https://accounts.google.com', 'CONFIGURE_ME', 'openid email profile', 'CONFIRM_BY_EMAIL');
