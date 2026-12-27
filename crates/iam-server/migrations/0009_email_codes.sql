-- Six-digit e-mail codes replace the confirmation link. token_hash now holds the SHA-256 of the "challenge" kept by the browser
-- that asked; code_hash is a keyed hash of challenge + code (six digits under a plain hash could be guessed from a database copy).
ALTER TABLE iam_email_verifications
  ADD COLUMN code_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_general_ci NULL,
  ADD COLUMN attempts  INT UNSIGNED NOT NULL DEFAULT 0;

-- The same for linking an external sign-in (Google, ...) to an account that already exists.
ALTER TABLE iam_account_link_requests
  ADD COLUMN code_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_general_ci NULL,
  ADD COLUMN attempts  INT UNSIGNED NOT NULL DEFAULT 0;

-- Single sign-on: one sign-in opens every application. Applications registered before this needed an access grant per person; they
-- are opened once, here. An administrator can restrict one again with `iam-server app access --app K --restricted`.
UPDATE iam_applications SET require_user_assignment = 0, policy_epoch = policy_epoch + 1 WHERE is_system = 0;
