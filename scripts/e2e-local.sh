#!/bin/bash
# End-to-end check of the REAL programs on this machine: the IAM service, the chess server, and MySQL with two separate databases.
#
#   ./scripts/e2e-local.sh
#
# It starts both servers, registers chess with the IAM, signs a person in through the real sign-in pages (curl plays the browser),
# calls chess with the token, tries to break the rules, and finally proves that the two databases cannot read each other.
# It prints PASS / FAIL for each check and exits with the number of failures. Nothing is left running.
#
# Needs: the two projects side by side with logbook (see the README), `cargo`, `curl`, `python3`, `mysql`, a local MySQL with the
# development databases and users from each project's .env.local (created already by the setup in this repository's README).
set -uo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
CHESS_DIR="${CHESS_DIR:-$HERE/../ChessPlatform}"
IAM_URL="http://localhost:${IAM_PORT:-9000}"
CHESS_URL="http://localhost:${CHESS_PORT:-8080}"
WORK="$(mktemp -d)"
FAILS=0
IAM_PID=""
CHESS_PID=""

pass() { echo "  PASS  $1"; }
fail() { echo "  FAIL  $1"; FAILS=$((FAILS + 1)); }
check() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (wanted '$3', got '$2')"; fi; }
contains() { if printf '%s' "$2" | grep -q -- "$3"; then pass "$1"; else fail "$1 (no '$3' in: $(printf '%s' "$2" | head -c 200))"; fi; }
absent() { if printf '%s' "$2" | grep -q -- "$3"; then fail "$1 (found '$3')"; else pass "$1"; fi; }
section() { echo; echo "== $1"; }

cleanup() {
  [ -n "$CHESS_PID" ] && kill "$CHESS_PID" 2>/dev/null
  [ -n "$IAM_PID" ] && kill "$IAM_PID" 2>/dev/null
  sleep 1
  [ -n "${KEEP_WORK:-}" ] || rm -rf "$WORK"
}
trap cleanup EXIT

# --- settings from each project's own .env.local. They are read into this script only and never printed.
set -a
# shellcheck disable=SC1090
source "$HERE/.env.local"
IAM_DATABASE_URL_DEV="$IAM_DATABASE_URL"
# shellcheck disable=SC1090
source "$CHESS_DIR/.env.local"
CHESS_DATABASE_URL_DEV="$CHESS_DATABASE_URL"
set +a
unset IAM_DATABASE_URL CHESS_DATABASE_URL

urlpart() { python3 - "$1" "$2" <<'EOF'
import sys, urllib.parse
u = urllib.parse.urlparse(sys.argv[1])
print({"user": u.username, "password": u.password, "db": u.path.lstrip("/"), "host": u.hostname, "port": u.port}[sys.argv[2]])
EOF
}
urlenc() { python3 -c "import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=''))" "$1"; }
location() { grep -i '^location:' "$1" | tr -d '\r' | head -1 | cut -d' ' -f2-; }
qparam() { python3 - "$1" "$2" <<'EOF'
import sys, urllib.parse
q = urllib.parse.urlparse(sys.argv[1]).query
print(urllib.parse.parse_qs(q).get(sys.argv[2], [""])[0])
EOF
}
jget() { python3 -c "import sys,json;d=json.load(sys.stdin);print(d$1)" 2>/dev/null; }
wait_ok() { for _ in $(seq 1 120); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$1")" = "200" ] && return 0; sleep 0.5; done; return 1; }
wait_http() { for _ in $(seq 1 60); do curl -s -o /dev/null "$1" && return 0; sleep 0.5; done; return 1; }

IAM_BIN="$HERE/target/debug/iam-server"
CHESS_BIN="$CHESS_DIR/target/debug/chess-server"
section "0. Build"
( cd "$HERE" && cargo build -q -p iam-server ) || { echo "iam-server did not build"; exit 1; }
( cd "$CHESS_DIR" && cargo build -q -p server ) || { echo "chess-server did not build"; exit 1; }
pass "both programs built"

# --- the IAM
export IAM_DATABASE_URL="$IAM_DATABASE_URL_DEV"
export IAM_LOG_DIR="$WORK/iam-logs" IAM_MAIL=log IAM_MAIL_LOG_FILE="$WORK/iam-mail.log" IAM_DEV_KEYS_FILE="$HERE/.iam-dev-keys"
export IAM_PORT="${IAM_PORT:-9000}"
cd "$HERE"
section "1. The IAM: tables, then the chess application"
"$IAM_BIN" migrate >/dev/null 2>&1 && pass "iam-server migrate" || fail "iam-server migrate"
SETUP="$("$IAM_BIN" setup-chess --chess-origin "$CHESS_URL" 2>&1)"
contains "setup-chess prints the chess settings" "$SETUP" "CHESS_IAM_ISSUER=$IAM_URL"
CLIENT_SECRET="$(printf '%s\n' "$SETUP" | sed -n 's/^ *CHESS_IAM_API_CLIENT_SECRET=//p' | grep -v '^<' | head -1)"
if [ -z "$CLIENT_SECRET" ]; then
  # already registered by an earlier run: make a fresh secret (the old one keeps working until revoked)
  CLIENT_SECRET="$("$IAM_BIN" setup-chess --rotate-secret 2>&1 | sed -n 's/^ *CHESS_IAM_API_CLIENT_SECRET=//p' | head -1)"
fi
[ -n "$CLIENT_SECRET" ] && pass "the back-end client secret is available" || fail "no back-end client secret"

SUFFIX="$(python3 -c 'import secrets;print(secrets.token_hex(4))')"
ALICE="alice-$SUFFIX@example.test"; BOB="bob-$SUFFIX@example.test"; PASSWORD="correct horse battery staple"
printf '%s\n' "$PASSWORD" | "$IAM_BIN" user create --email "$ALICE" --name "Alice Anders" --password-stdin >/dev/null 2>&1 && pass "alice created" || fail "alice created"
printf '%s\n' "$PASSWORD" | "$IAM_BIN" user create --email "$BOB" --name "Bob Brown" --password-stdin >/dev/null 2>&1 && pass "bob created" || fail "bob created"
"$IAM_BIN" app access --app chess --restricted >/dev/null 2>&1 && pass "chess is restricted for this run" || fail "restrict chess"
"$IAM_BIN" access grant --user "$ALICE" --app chess >/dev/null 2>&1 && pass "alice may use chess (bob may not)" || fail "grant alice"

"$IAM_BIN" > "$WORK/iam.out" 2>&1 &
IAM_PID=$!
wait_http "$IAM_URL/health" && pass "the IAM is up on $IAM_URL" || { fail "the IAM did not start"; cat "$WORK/iam.out"; exit 1; }
DISCO="$(curl -s "$IAM_URL/.well-known/openid-configuration")"
check "discovery names the issuer" "$(printf '%s' "$DISCO" | jget "['issuer']")" "$IAM_URL"
JWKS="$(curl -s "$IAM_URL/oauth2/jwks")"
check "one signing key is published (ES256)" "$(printf '%s' "$JWKS" | jget "['keys'][0]['alg']")" "ES256"
absent "the private part of the key is never published" "$JWKS" '"d"'

# --- chess, with its OWN database, asking the IAM who people are
section "2. The chess server, with its own database"
export CHESS_DATABASE_URL="$CHESS_DATABASE_URL_DEV" CHESS_AUTH=iam CHESS_IAM_ISSUER="$IAM_URL" CHESS_IAM_AUDIENCE=chess
export CHESS_IAM_CLIENT_ID=chess-web CHESS_IAM_INTROSPECT=always CHESS_IAM_API_CLIENT_ID=chess-api CHESS_IAM_API_CLIENT_SECRET="$CLIENT_SECRET"
export CHESS_PORT="${CHESS_PORT:-8080}" CHESS_LOG_DIR="$WORK/chess-logs" CHESS_INSTANCE_ID=e2e
"$CHESS_BIN" migrate >/dev/null 2>&1 && pass "chess-server migrate (database chess)" || fail "chess-server migrate"
[ -x "$(command -v stockfish)" ] && export STOCKFISH_PATH="$(command -v stockfish)"
( cd "$CHESS_DIR" && "$CHESS_BIN" > "$WORK/chess.out" 2>&1 ) &
CHESS_PID=$!
wait_ok "$CHESS_URL/api/v1/me" && pass "chess is up on $CHESS_URL" || { fail "chess did not start"; cat "$WORK/chess.out"; exit 1; }
ME="$(curl -s "$CHESS_URL/api/v1/me")"
check "chess says people sign in with the IAM" "$(printf '%s' "$ME" | jget "['authentication']")" "IAM"
check "chess hands the board the IAM's address" "$(printf '%s' "$ME" | jget "['iam']['authorizeUrl']")" "$IAM_URL/oauth2/authorize"
absent "chess never shows its client secret" "$ME" "$CLIENT_SECRET"
check "no token: chess refuses a game" "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$CHESS_URL/api/v1/games" -H 'Content-Type: application/json' -d '{"mode":"SANDBOX"}')" "401"

# --- sign in the way the browser does: authorize -> sign-in page -> code -> token
section "3. Signing in (Authorization Code + PKCE), as the chess board does it"
signin() { # $1 = email  ->  sets ACCESS, REFRESH, IDTOKEN, LASTLOC
  local email="$1" jar="$WORK/jar-$RANDOM"
  local verifier challenge auth loc page csrf ret
  verifier="$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')"
  challenge="$(python3 -c "import hashlib,base64,sys;print(base64.urlsafe_b64encode(hashlib.sha256(sys.argv[1].encode()).digest()).rstrip(b'=').decode())" "$verifier")"
  auth="$IAM_URL/oauth2/authorize?response_type=code&client_id=chess-web&redirect_uri=$(urlenc "$CHESS_URL/")&scope=openid%20profile%20chess&state=e2e-state&nonce=e2e-nonce&code_challenge=$challenge&code_challenge_method=S256"
  curl -s -o /dev/null -D "$WORK/h1" -c "$jar" -b "$jar" "$auth"
  loc="$(location "$WORK/h1")"
  case "$loc" in /login*) ;; *) LASTLOC="$loc"; return 1 ;; esac
  page="$(curl -s -c "$jar" -b "$jar" "$IAM_URL$loc")"
  csrf="$(printf '%s' "$page" | grep -o 'name="csrf" value="[^"]*"' | sed 's/.*value="//;s/"//')"
  ret="$(printf '%s' "$page" | grep -o 'name="return" value="[^"]*"' | sed 's/.*value="//;s/"//;s/&amp;/\&/g')"
  curl -s -o /dev/null -D "$WORK/h2" -c "$jar" -b "$jar" --data-urlencode "email=$email" --data-urlencode "password=$PASSWORD" --data-urlencode "csrf=$csrf" --data-urlencode "return=$ret" "$IAM_URL/login"
  loc="$(location "$WORK/h2")"
  curl -s -o /dev/null -D "$WORK/h3" -c "$jar" -b "$jar" "$IAM_URL$loc"
  LASTLOC="$(location "$WORK/h3")"
  CODE="$(qparam "$LASTLOC" code)"
  [ -n "$CODE" ] || return 1
  local tokens
  tokens="$(curl -s -H "Origin: $CHESS_URL" --data-urlencode grant_type=authorization_code --data-urlencode "code=$CODE" --data-urlencode "redirect_uri=$CHESS_URL/" --data-urlencode client_id=chess-web --data-urlencode "code_verifier=$verifier" "$IAM_URL/oauth2/token")"
  ACCESS="$(printf '%s' "$tokens" | jget "['access_token']")"; REFRESH="$(printf '%s' "$tokens" | jget "['refresh_token']")"; IDTOKEN="$(printf '%s' "$tokens" | jget "['id_token']")"
  JAR="$jar"; VERIFIER="$verifier"; STATE_BACK="$(qparam "$LASTLOC" state)"
  [ -n "$ACCESS" ]
}
signin "$ALICE" && pass "alice signed in and got tokens" || fail "alice sign-in ($LASTLOC)"
check "the browser is sent back to the board with its state" "$STATE_BACK" "e2e-state"
HDR="$(python3 -c "import sys,base64,json;t=sys.argv[1].split('.');p=t[0]+'='*(-len(t[0])%4);print(json.loads(base64.urlsafe_b64decode(p))['typ'])" "$ACCESS")"
check "the access token is an at+jwt" "$HDR" "at+jwt"
CLAIMS="$(python3 -c "import sys,base64,json;t=sys.argv[1].split('.');p=t[1]+'='*(-len(t[1])%4);print(json.dumps(json.loads(base64.urlsafe_b64decode(p))))" "$ACCESS")"
check "the audience is chess" "$(printf '%s' "$CLAIMS" | jget "['aud']")" "chess"
absent "no e-mail address in the access token" "$CLAIMS" "$ALICE"
SUBJECT="$(printf '%s' "$CLAIMS" | jget "['sub']")"

section "4. Chess accepts the token, and only chess's data is in chess's database"
ME="$(curl -s "$CHESS_URL/api/v1/me" -H "Authorization: Bearer $ACCESS")"
check "chess knows who alice is" "$(printf '%s' "$ME" | jget "['signedIn']")" "True"
check "chess shows her name from the token" "$(printf '%s' "$ME" | jget "['name']")" "Alice Anders"
GAME="$(curl -s -X POST "$CHESS_URL/api/v1/games" -H "Authorization: Bearer $ACCESS" -H 'Content-Type: application/json' -d '{"mode":"SANDBOX"}')"
GAME_ID="$(printf '%s' "$GAME" | jget "['id']")"
[ -n "$GAME_ID" ] && pass "alice created a game ($GAME_ID)" || fail "create game: $GAME"
check "alice can read her game" "$(curl -s -o /dev/null -w '%{http_code}' "$CHESS_URL/api/v1/games/$GAME_ID" -H "Authorization: Bearer $ACCESS")" "200"
check "a tampered token is refused" "$(curl -s -o /dev/null -w '%{http_code}' "$CHESS_URL/api/v1/games/$GAME_ID" -H "Authorization: Bearer ${ACCESS}x")" "401"
check "a token for nothing is refused" "$(curl -s -o /dev/null -w '%{http_code}' "$CHESS_URL/api/v1/games/$GAME_ID" -H 'Authorization: Bearer not.a.token')" "401"

section "5. Rules that must hold"
BOB_LOC=""
signin "$BOB" >/dev/null 2>&1; BOB_LOC="$LASTLOC"
check "bob has no access to chess: the IAM gives him no code" "$(qparam "$BOB_LOC" error)" "access_denied"
HTTP="$(curl -s -o /dev/null -w '%{http_code}' "$IAM_URL/oauth2/authorize?response_type=code&client_id=chess-web&redirect_uri=$(urlenc 'https://evil.example/')&scope=openid&state=s&code_challenge=$(printf 'x%.0s' $(seq 1 43))&code_challenge_method=S256")"
check "an unregistered redirect address is an error page, never a redirect" "$HTTP" "400"
CODE_AGAIN="$(curl -s --data-urlencode grant_type=authorization_code --data-urlencode "code=$CODE" --data-urlencode "redirect_uri=$CHESS_URL/" --data-urlencode client_id=chess-web --data-urlencode "code_verifier=$VERIFIER" "$IAM_URL/oauth2/token" | jget "['error']")"
check "a one-time code cannot be used twice" "$CODE_AGAIN" "invalid_grant"
NEW="$(curl -s --data-urlencode grant_type=refresh_token --data-urlencode "refresh_token=$REFRESH" --data-urlencode client_id=chess-web "$IAM_URL/oauth2/token")"
NEW_REFRESH="$(printf '%s' "$NEW" | jget "['refresh_token']")"
[ -n "$NEW_REFRESH" ] && [ "$NEW_REFRESH" != "$REFRESH" ] && pass "a refresh gives a NEW refresh token" || fail "refresh rotation: $NEW"
REUSE="$(curl -s --data-urlencode grant_type=refresh_token --data-urlencode "refresh_token=$REFRESH" --data-urlencode client_id=chess-web "$IAM_URL/oauth2/token" | jget "['error']")"
check "the OLD refresh token is refused" "$REUSE" "invalid_grant"
AFTER="$(curl -s --data-urlencode grant_type=refresh_token --data-urlencode "refresh_token=$NEW_REFRESH" --data-urlencode client_id=chess-web "$IAM_URL/oauth2/token" | jget "['error']")"
check "...and reusing it revoked the whole family (theft response)" "$AFTER" "invalid_grant"

# a token chess has not seen yet, then the person's access is withdrawn: the live check refuses it at once
signin "$ALICE" || fail "second alice sign-in"
FRESH="$ACCESS"; FRESH_JAR="$JAR"
check "the fresh token works" "$(curl -s -o /dev/null -w '%{http_code}' "$CHESS_URL/api/v1/games/$GAME_ID" -H "Authorization: Bearer $FRESH")" "200"
signin "$ALICE" || fail "third alice sign-in"
UNSEEN="$ACCESS"
"$IAM_BIN" access revoke --user "$ALICE" --app chess --reason "e2e test" >/dev/null 2>&1 && pass "alice's access to chess is withdrawn" || fail "revoke access"
check "chess refuses a token the moment access is withdrawn (live check)" "$(curl -s -o /dev/null -w '%{http_code}' "$CHESS_URL/api/v1/games/$GAME_ID" -H "Authorization: Bearer $UNSEEN")" "401"
"$IAM_BIN" access grant --user "$ALICE" --app chess >/dev/null 2>&1

signin "$ALICE" || fail "alice signs in again"
LOGOUT_TOKEN="$ACCESS"
LOC="$(curl -s -o /dev/null -D "$WORK/h5" -b "$JAR" -c "$JAR" "$IAM_URL/connect/logout?client_id=chess-web&id_token_hint=$(urlenc "$IDTOKEN")&post_logout_redirect_uri=$(urlenc "$CHESS_URL/")&state=bye"; location "$WORK/h5")"
check "sign-out sends the browser back to the board" "$LOC" "$CHESS_URL/?state=bye"
sleep 0.3
INTRO_BODY="{\"token\":\"$LOGOUT_TOKEN\",\"expected_audience\":\"chess\"}"
INTRO="$(curl -s -u "chess-api:$CLIENT_SECRET" -H 'Content-Type: application/json' -d "$INTRO_BODY" "$IAM_URL/api/iam/v1/token/introspect")"
check "after sign-out the IAM says the token is no longer good" "$INTRO" '{"active":false}'

# --- the databases
section "6. Separate databases: the people in one, chess's data in the other"
CHESS_DB="$(urlpart "$CHESS_DATABASE_URL_DEV" db)"; IAM_DB="$(urlpart "$IAM_DATABASE_URL_DEV" db)"
CHESS_U="$(urlpart "$CHESS_DATABASE_URL_DEV" user)"; IAM_U="$(urlpart "$IAM_DATABASE_URL_DEV" user)"
sqlas() { MYSQL_PWD="$(urlpart "$2" password)" mysql -h127.0.0.1 -u"$(urlpart "$2" user)" -N -e "$1" 2>&1; }
check "alice's id is in the IAM database" "$(sqlas "SELECT COUNT(*) FROM $IAM_DB.iam_users WHERE subject='$SUBJECT'" "$IAM_DATABASE_URL_DEV")" "1"
CHESS_OWNER_COLS="$(sqlas "SELECT COUNT(*) FROM $CHESS_DB.games" "$CHESS_DATABASE_URL_DEV")"
[ "$CHESS_OWNER_COLS" -ge 1 ] 2>/dev/null && pass "chess's games are in the chess database" || fail "chess games table: $CHESS_OWNER_COLS"
IAM_TABLES_IN_CHESS="$(sqlas "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='$CHESS_DB' AND table_name LIKE 'iam\\_%'" "$CHESS_DATABASE_URL_DEV")"
check "no IAM table exists in the chess database" "$IAM_TABLES_IN_CHESS" "0"
CHESS_TABLES_IN_IAM="$(sqlas "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='$IAM_DB' AND table_name IN ('games','matches','puzzles')" "$IAM_DATABASE_URL_DEV")"
check "no chess table exists in the IAM database" "$CHESS_TABLES_IN_IAM" "0"
contains "the chess account CANNOT read the IAM database" "$(sqlas "SELECT COUNT(*) FROM $IAM_DB.iam_users" "$CHESS_DATABASE_URL_DEV")" "denied"
contains "the IAM account CANNOT read the chess database" "$(sqlas "SELECT COUNT(*) FROM $CHESS_DB.games" "$IAM_DATABASE_URL_DEV")" "denied"
STORED="$(sqlas "SELECT COUNT(*) FROM $CHESS_DB.games WHERE CAST(owner AS CHAR) = '$SUBJECT'" "$CHESS_DATABASE_URL_DEV")"
check "chess stores only the IAM's id of the person as the owner" "$STORED" "1"
absent "chess never stored the person's e-mail" "$(sqlas "SELECT CAST(owner AS CHAR) FROM $CHESS_DB.games" "$CHESS_DATABASE_URL_DEV")" "@"

section "7. Logs: written, shaped the same, and free of secrets"
ALL_IAM_LOGS="$(cat "$WORK"/iam-logs/*.log 2>/dev/null)"
contains "the IAM wrote its access log" "$ALL_IAM_LOGS" " ACCESS "
contains "the IAM wrote its app log" "$ALL_IAM_LOGS" " APP "
absent "no access token appears in the IAM logs" "$ALL_IAM_LOGS" "$ACCESS"
absent "no one-time code appears in the IAM logs" "$ALL_IAM_LOGS" "$CODE"
absent "no password appears in the IAM logs" "$ALL_IAM_LOGS" "correct horse"
ALL_CHESS_LOGS="$(cat "$WORK"/chess-logs/*.log 2>/dev/null)"
absent "no token and no client secret appear in the chess logs" "$ALL_CHESS_LOGS" "$CLIENT_SECRET"
absent "the access token is not in the chess logs either" "$ALL_CHESS_LOGS" "$FRESH"
contains "chess logs name the IAM issuer it trusts" "$ALL_CHESS_LOGS" "$IAM_URL"

echo
if [ "$FAILS" -eq 0 ]; then echo "ALL CHECKS PASSED"; else echo "$FAILS CHECK(S) FAILED  (logs: re-run with KEEP_WORK=1 to keep $WORK)"; fi
exit "$FAILS"
