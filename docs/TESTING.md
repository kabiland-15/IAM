# How to test the whole configuration

Three levels, from quick to real. All commands are run from `iam-rs/` unless said otherwise. The two projects and `logbook` must sit
side by side (`~/Desktop/Projects/iam-rs`, `chess-platform-rs`, `logbook`).

## 1. The automated tests (about 2 minutes)

```bash
set -a; source .env.local; set +a          # gives the tests a MySQL (IAM_TEST_DATABASE_URL); without it they SKIP, loudly
cargo test --workspace                      # ~330 tests: iam-core, iam-client, iam-server (accounts, OAuth flow, HTTP, sign-in, keys, authz, CLI, schema)
cd ../chess-platform-rs && set -a && source .env.local && set +a && cargo test --workspace     # chess incl. the adapter (318 tests)
```
Each database test makes its own throw-away schema `iam_test_<random>` and drops it. The `iam_app` account can touch only `iam_dev` and
`iam_test_*`: it cannot see any other database on this MySQL server.

## 2. The real programs, automatically (about 1 minute)

```bash
./scripts/e2e-local.sh                      # KEEP_WORK=1 keeps the logs
```
Starts the real IAM and the real chess server, registers chess, creates two people, signs one in through the real pages with `curl`
(authorize, sign-in page, code, token), calls chess, and checks 58 things, among them: chess accepts the token and shows the name, a
tampered token is refused, a code works once, an old refresh token revokes the family, withdrawing access stops a token **at once**
(live check), sign-out ends the token, the chess account cannot read the IAM database and the other way round, chess stores only the
IAM's id (no e-mail), and no token, code, password or secret is in any log. It prints `ALL CHECKS PASSED` and exits 0, or the number of failures.

## Two test people, quickest way

Set `TEST_USERS=true` and start the zip bundle (see the chess repository, `docs/INSTALL.md`), or by hand:

```bash
cargo run -p iam-server -- migrate
cargo run -p iam-server -- dev-users          # alice@example.test and bob@example.test may play chess
```

Passwords are written to `.iam-dev/test-users.txt` and chess's settings to `.iam-dev/chess-iam.env` (load them into the
chess server's environment). Use a private window for the second person: tabs of one window share the sign-in.
`dev-users` refuses to run on a public service.

## 3. By hand, in a browser (the part no script covers)

```bash
# terminal 1: the IAM
set -a; source .env.local; set +a
cargo run -p iam-server -- migrate
cargo run -p iam-server -- setup-chess --chess-origin http://localhost:8080      # prints CHESS_* settings. Copy them.
printf 'a long passphrase here\n' | cargo run -p iam-server -- user create --email you@example.com --name "Your Name" --password-stdin
cargo run -p iam-server -- access grant --user you@example.com --app chess
cargo run -p iam-server                                                              # http://localhost:9000

# terminal 2: chess, with the settings from setup-chess (CHESS_AUTH=iam, CHESS_IAM_ISSUER=http://localhost:9000, ...)
cd ../chess-platform-rs && set -a && source .env.local && set +a
export CHESS_AUTH=iam CHESS_IAM_ISSUER=http://localhost:9000 CHESS_IAM_AUDIENCE=chess CHESS_IAM_CLIENT_ID=chess-web
./run.sh                                                                             # http://localhost:8080
```
Then, in a browser:

1. Open http://localhost:8080. The board shows **Sign in**. Click it: you land on the IAM's page (`localhost:9000/login`), not a chess page.
2. Sign in as `you@example.com`. You come back to the board, signed in, with your name. Start a game.
3. **Single sign-on:** open http://localhost:9000/account in the same browser: you are already signed in, and it lists this session.
4. **Access:** register a second person and do NOT grant access: sign in as them from the board: the IAM sends the board back with
   `error=access_denied`. Grant (`access grant`), try again: it works. `access revoke` and reload: they are signed out of chess within seconds
   if chess runs with `CHESS_IAM_INTROSPECT=always` (and within 5 minutes otherwise).
5. **Sign out** on the board: you are sent to the IAM and back; http://localhost:9000/account now asks you to sign in again.
6. **Registration by mail:** open http://localhost:9000/register, register, then read the confirmation link from `logs/iam-mail-dev.log`
   (development mail goes to that file). The page asks for the password you chose, then you can sign in.
7. **Wrong passwords:** five wrong passwords lock the account for a minute; the page never says whether the address exists.

## 4. Check that the data really is separate

```bash
# as the chess account: the IAM database is off limits;  as the IAM account: the chess database is
set -a; source ../chess-platform-rs/.env.local; set +a
python3 - <<'PY'
import os, urllib.parse as u
x = u.urlparse(os.environ["CHESS_DATABASE_URL"]); print(x.username, x.password, x.path[1:])
PY
# then: MYSQL_PWD=<that password> mysql -h127.0.0.1 -u<that user> -e "SELECT COUNT(*) FROM iam_dev.iam_users"     -> ERROR 1142 denied
```
`e2e-local.sh` section 6 does exactly this for both accounts and also checks that no `iam_*` table exists in chess's database, that no
chess table exists in the IAM's, and that chess's `games.owner` holds only the IAM's id of the person.

## 5. Logs

`logs/iam-access.log`, `iam-app.log`, `iam-jobs.log` (and chess's own `chess-*.log`), one shape: `ISO-time LEVEL CATEGORY rid=.. component - message`.
`grep rid=<id> logs/*.log` follows one request. Secrets in URLs (`code`, `token`, `state`, `nonce`, ...) are written as `***`.

## Not tested here (do before going public)

nginx and systemd files; the least-privilege MySQL account (check with `deploy/grant-app-user.sh` on a scratch database: the app account must be able to
INSERT and SELECT but not UPDATE / DELETE the audit tables, and not DROP or ALTER anything); real SMTP delivery; a real browser on https;
load; an independent security review of the OAuth endpoints.
