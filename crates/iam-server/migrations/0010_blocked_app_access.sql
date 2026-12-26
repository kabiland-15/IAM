-- A person can now be shut out of one application even when that application is open to everybody.
--   ACTIVE  = granted (matters for restricted applications)
--   REVOKED = the grant was taken back (an open application still lets them in)
--   BLOCKED = never, open or restricted, until granted or reset
ALTER TABLE iam_user_app_access
  DROP CHECK ck_user_app_access_status,
  ADD CONSTRAINT ck_user_app_access_status CHECK (status IN ('ACTIVE','REVOKED','BLOCKED'));
