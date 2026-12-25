-- Run once, as a MySQL administrator, on the machine that hosts the central MySQL server:
--     mysql -u root -p < deploy/mysql-setup.sql
-- Change both passwords first. Nothing here touches any other database on the server (chess has its own, and so does every
-- application that comes later: they never use this one).
--
-- THE IAM'S DATABASE HOLDS THE PEOPLE: accounts, passwords (Argon2id hashes), sessions, signing keys (encrypted), who may use which
-- application and with which roles, and the security audit trail. It holds NOTHING of any application's own data.
--
-- Two accounts, so the running service cannot change the schema:
--   iam_migrate  owns the tables. Used by `iam-server migrate` (install and every upgrade) and `iam-server partitions` (a timer).
--   iam_app      what the service runs as. It gets NO rights here. Run deploy/grant-app-user.sh AFTER `iam-server migrate`: it grants
--                table by table, so the audit trail is append-only (INSERT and SELECT, never UPDATE or DELETE).

CREATE DATABASE IF NOT EXISTS iam
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_0900_ai_ci;

CREATE USER IF NOT EXISTS 'iam_migrate'@'127.0.0.1' IDENTIFIED BY 'CHANGE-ME-migrate';
GRANT ALL PRIVILEGES ON iam.* TO 'iam_migrate'@'127.0.0.1';

CREATE USER IF NOT EXISTS 'iam_app'@'127.0.0.1' IDENTIFIED BY 'CHANGE-ME-app';

-- If the IAM will later run on another machine, create the same two users for that machine's address ('iam_app'@'10.0.0.5', say) and
-- turn on TLS for the connection (?ssl-mode=required on the URL). The chess server's account has no right on this database at all.
