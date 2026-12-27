# One machine: the IAM, chess and MySQL

All three on one app server, each its own process, nginx in front. **Each application has its own database; the IAM's holds only the
people.** A later application gets its own database, its own account, and is registered with the IAM; it never uses the IAM's.

| Process | Listens | Database | Account |
|---|---|---|---|
| IAM | 127.0.0.1:9000 (nginx: `login.example.com`) | `iam` | `iam_app` (data-only), `iam_migrate` (owner) |
| chess | 127.0.0.1:8080 (nginx: `chess.example.com`) | `chess` | `chess_app`, `chess_migrate` |
| MySQL | 127.0.0.1:3306 | both, no rights across | |

**Two names, not one.** The IAM's session cookie is host-only on `login.example.com`, so chess (and any later application) can never receive it.

## Steps, in order

1. **Databases and accounts.** `mysql -u root -p < deploy/mysql-setup.sql` (change the passwords first) here, and chess's own `deploy/mysql-setup.sql`.
2. **Build** `cargo build --release -p iam-server`; copy `target/release/iam-server` to `/opt/iam/`.
3. **Secrets.** `openssl rand -base64 32` twice: `IAM_KEK` and `IAM_HMAC_KEY`. Store copies **off the machine** (without the KEK the stored signing keys cannot be opened).
4. **Settings.** `/etc/iam/iam.env` from `deploy/iam.env.example` (`chmod 640`, owner `root:iam`). Create the log folder: `install -d -m 750 -o iam -g iam /var/log/iam` (the service and the partition job both write there).
5. **Tables.** With the owner URL: `IAM_DATABASE_URL=mysql://iam_migrate:...@127.0.0.1:3306/iam /opt/iam/iam-server migrate`.
6. **Rights for the service account** (after every migrate): `DB=iam ./deploy/grant-app-user.sh`. The audit tables become append-only for the service.
7. **Start.** `systemctl enable --now iam`; `curl localhost:9000/health` shows `UP`. Install `iam-partitions.service/.timer` (owner env file) for the audit partitions.
8. **Register chess.** `IAM_...env /opt/iam/iam-server setup-chess --chess-origin https://chess.example.com`. It prints the `CHESS_*` settings and the back-end secret **once**.
9. **Chess.** Put those settings in `/etc/chess/chess.env` (`CHESS_AUTH=iam`, `CHESS_PUBLIC_FACING=true`, `CHESS_IAM_ISSUER=https://login.example.com`, ...), `chess-server migrate`, start it.
10. **nginx.** `deploy/nginx.conf` for the IAM plus chess's own; `nginx -t`. The `/api/iam/` path is allowed from this machine only.
11. **People.** `iam-server user create ...` / registration pages (a six-digit code by mail). Everyone who signs in may use every application, unless you restrict one (`iam-server app access --app K --restricted`, then `access grant`). Anyone can register.
    For **Continue with Google** set `IAM_GOOGLE_CLIENT_ID` / `IAM_GOOGLE_CLIENT_SECRET` (redirect URI `https://login.example.com/login/google/callback`).
    **Administrators.** Put your own address in `/etc/iam/admin-users.json` (from `deploy/admin-users.example.json`, `chmod 640`, owner `root:iam`), register that address like anyone else, then open `https://login.example.com/admin`.
12. **Backups.** `deploy/backup.sh` for `iam`, chess's for `chess`. Back up the IAM database **and** keep `IAM_KEK` somewhere else.

## Adding the next application

Give it its own database and account. Then on the IAM, either use **Add an application** on `/admin`, or: `app register --key inventory --name Inventory`, `app scope`, `client register` (a public
browser client with its exact redirect URIs, and a confidential back-end client with `--scope iam.token.introspect --scope iam.authz.read` if it wants the
live calls). In the application: depend on `iam-client` (or implement [docs/CONTRACT.md](CONTRACT.md)), set the issuer and audience.

## Scaling later

* **More people:** a bigger machine; `IAM_DB_MAX_CONNECTIONS`; Argon2 is the CPU/memory hog (`IAM_ARGON2_MAX_CONCURRENT` x 64 MiB).
* **MySQL on its own machine:** change the host in each URL, create the same accounts for the new address, enable TLS (`?ssl-mode=required`).
* **More than one IAM instance:** nothing else to add: sessions, codes, refresh tokens, keys and the outbox are in MySQL, every job is safe to run twice,
  and signing keys are read from the database by every instance. **One thing must change first:** sign-in throttling is in memory per process: put it in Redis (the `Throttle` in `oauth/login.rs`).
* **Several chess instances:** see chess's README ("Scaling"); the IAM needs no change.

## Not verified

`nginx.conf`, the systemd units, `grant-app-user.sh` / `mysql-setup.sql` (the least-privilege scheme) and SMTP were written but not run on the machine this was built on.
Check the account scheme on a scratch database before relying on it (see TESTING.md, "Not tested here").
