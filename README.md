# IAM service (Rust)

One account, one sign-in, many applications. The IAM service holds **the people** (accounts, passwords, sessions, who may use which
application and with which roles). Every application, chess first, keeps **its own database** and only asks the IAM "whose token is
this?". The IAM never sees an application's data, and an application never touches the IAM's database.

This is the Rust conversion of the Java project in `../IAM` (kept as the reference), extended with the sign-in and token parts the Java
project had only designed. It uses the `logbook` logging framework (`../logbook`) like chess does.

```
browser ──► nginx :443 ──► login.example.com ─► IAM  127.0.0.1:9000 ─► MySQL database "iam"      (the people)
                      └──► chess.example.com ─► chess 127.0.0.1:8080 ─► MySQL database "chess"    (chess's games)
                                                  │
                                                  └─ checks tokens with the IAM (public keys, and optionally a live check)
```

Read [docs/CONTRACT.md](docs/CONTRACT.md) first: it is the whole interface an application needs (token format, keys, the browser sign-in,
the two back-end calls). **[docs/TESTING.md](docs/TESTING.md)** has the steps to test the whole configuration,
**[docs/DEPLOY.md](docs/DEPLOY.md)** the one-machine deployment.

## What is built, and tested

| | |
|---|---|
| Accounts | registration (enumeration-safe), e-mail verification (needs the registration password: blocks pre-registration takeover), password reset / invitation, change with history, profile + configurable attributes, suspend / deactivate / delete (tombstone), mail outbox (encrypted, retried) |
| Sign-in | Argon2id (bounded concurrency), generic failures with equal work, per-address and per-identifier throttling, 5-failure account lock-out that grows, CSRF on every form, host-only `HttpOnly` / `Secure` / `SameSite` cookie, server-side sessions with idle, absolute and concurrency limits, "sign out everywhere" |
| OAuth 2.0 / OIDC | Authorization Code + **PKCE (S256 only)**, exact redirect-URI match (never redirects to an unregistered one), one-time codes with replay detection, **refresh rotation with reuse detection**, `client_credentials` for back ends, revocation, introspection, UserInfo, RP-initiated logout, discovery, JWKS, CORS for registered origins |
| Tokens | ES256 JWT (`at+jwt`), one audience per application, **no roles / e-mail in the token**; signing keys encrypted at rest (AES-256-GCM, key outside the database), published before they sign, rotated and retired by a job |
| Authorization | roles and permissions **per application** (the database refuses cross-application mixing), groups, explicit role inheritance, time-boxed grants, tenants, object-level grants, application-access gate, `authz_version` / `policy_epoch` for cache validation |
| API for adapters | `POST /api/iam/v1/token/introspect` (validity + identity + permissions in one call), `/authorization/context`, `/authorization/check` (bulk). The IAM derives the application from the caller: asking about another application is a 403 |
| Operations | `iam-server` CLI (apps, clients, users, roles, access, keys, partitions, `setup-chess`), background jobs (key rotation, sweeps, partitions), four log files through `logbook`, health endpoint |
| Client library | [`iam-client`](crates/iam-client): what an application uses to verify tokens (JWKS cache, pinned algorithm, stale-if-error, circuit breaker, fail closed). Chess's adapter is built on it |

~330 automated tests in this repository (iam-client 87, iam-core 23, iam-server 40 unit + 98 accounts + 71 protocol / HTTP / sign-in /
keys / authorization / CLI / schema), plus [`scripts/e2e-local.sh`](scripts/e2e-local.sh): 58 checks against the real programs.
Chess's own suite (318 tests) passes with the adapter.

## What is NOT built (be aware before exposing it)

* **No multi-factor sign-in** and **no Google / social login** (designed in the Java docs, not written). An application that requires MFA is refused.
* **No admin REST API and no admin UI.** Administration is the CLI, on the IAM machine. Third-party applications (consent screen) are not supported: only first-party clients can be registered.
* **No back-channel / front-channel logout fan-out.** Sign-out ends the IAM session and refresh tokens at once, other applications' access tokens stop at their next live check or within their 5-minute life.
* **The OAuth endpoints are written here**, on vetted crates (`ring`, `jsonwebtoken`, `argon2`, `aes-gcm`, `sha2`), because Rust has no equivalent of Spring Authorization Server. They are tested against replay, rotation races, PKCE, redirect and audience attacks, but **have had no independent security review and no conformance suite**. Get one before putting it on the internet.
* Throttling is **in memory** (right for one process). With several IAM instances put it in Redis; sessions, tokens and keys are already shared through MySQL.
* The changes feed (`/api/iam/v1/changes`), e-mail change, breach-corpus password check, DPoP are not built. ES256 only (the Java design said RS256 by default).
* Not verified: `deploy/` (nginx, systemd, the least-privilege MySQL grants) was **written but not run**; SMTP delivery was never tried against a real server; no load test; no real browser session (the sign-in pages are exercised over HTTP with a cookie-keeping test client, and the chess board's JavaScript was run only against a scripted fake browser).

## Layout

```
crates/iam-core      e-mail normalisation, tokens, password policy, envelope encryption, clock          (no HTTP, no database)
crates/iam-client    token verification for applications                                                  (no IAM internals)
crates/iam-server    the service
   src/accounts      registration, verification, reset, profile, lifecycle, outbox, mail
   src/oauth         keys, sessions, sign-in, registry, authorization, the protocol
   src/http          router, pages, OAuth endpoints, adapter API
   src/cli.rs jobs.rs logging.rs config.rs
   migrations/       the schema (the Java project's, plus one change for the cookie digest)
docs/CONTRACT.md     the interface for applications      docs/TESTING.md   how to test it     docs/DEPLOY.md   one machine
deploy/  scripts/
```
Build needs `iam-rs/`, `logbook/` and (to run chess against it) `chess-platform-rs/` **side by side** in one folder.

## Run it (development)

```bash
set -a; source .env.local; set +a            # IAM_DATABASE_URL for the iam_dev database (created on this machine already)
cargo run -p iam-server -- migrate           # tables
cargo run -p iam-server -- setup-chess       # registers chess, prints the settings chess needs (secret shown once)
printf 'a long passphrase here\n' | cargo run -p iam-server -- user create --email you@example.com --name "You Name" --password-stdin
cargo run -p iam-server -- access grant --user you@example.com --app chess
cargo run -p iam-server                      # http://localhost:9000  (mail links go to logs/iam-mail-dev.log)
```
Development keys are created in `.iam-dev-keys` (mode 0600) the first time. A service on a public address refuses to start without
`IAM_KEK` / `IAM_HMAC_KEY` and https and real SMTP. Every setting is explained in [deploy/iam.env.example](deploy/iam.env.example).

## Settings (`IAM_*`)

`IAM_DATABASE_URL` (required), `IAM_ISSUER`, `IAM_BIND_ADDRESS`, `IAM_PORT`, `IAM_PUBLIC_FACING`, `IAM_KEK`, `IAM_KEK_ID`, `IAM_HMAC_KEY`,
`IAM_MAIL` (`log`/`smtp`/`off`), `IAM_SMTP_URL`, `IAM_MAIL_FROM`, `IAM_SESSION_IDLE_SECONDS`, `IAM_SESSION_ABSOLUTE_SECONDS`,
`IAM_MAX_SESSIONS_PER_USER`, `IAM_KEY_ROTATION_DAYS`, `IAM_ARGON2_*`, `IAM_PARTITION_JOB`, `IAM_RETENTION_*_MONTHS`, `IAM_LOG_DIR`,
`IAM_LOG_CONSOLE`, `IAM_DB_MIGRATE`, `IAM_DB_MAX_CONNECTIONS`. `iam-server help` lists the commands.

## Differences from the Java project (on purpose)

* ES256 signing keys (smaller, faster) instead of RS256; OAuth written here instead of Spring Authorization Server (see above).
* Sessions live in MySQL (cookie stored as a SHA-256 digest), not Redis: a restart keeps them and several instances share them with nothing else to run.
* Case-sensitive text columns use `utf8mb4_0900_as_cs`, not `_bin` (sqlx reads `_bin` columns as binary).
* Client secrets are keyed HMAC-SHA-256 (they are 256 random bits; an Argon2 call per API request would be a DoS lever).
* Partition maintenance is a separate command run with the owner account, so the service's account never needs `ALTER`.
* A sqlx rule worth knowing: **end a transaction explicitly before an early `return`** (`tx.rollback().await?`), or the pooled connection keeps its locks.
