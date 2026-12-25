#!/bin/bash
# Checks the least-privilege database scheme of deploy/ on a SCRATCH database, then removes everything it made.
#
#   MYSQL="mysql -uroot" ./scripts/check-grants.sh        # add -p if your administrator account has a password
#
# It creates ONE database (iam_grantcheck) and TWO accounts (iamchk_migrate, iamchk_app) with random passwords, runs the real
# deploy/mysql-setup.sql and deploy/grant-app-user.sh against them (names substituted), and checks that:
#   - the service account can read and write the people's tables and INSERT/SELECT the audit tables,
#   - it can NOT update or delete the audit trail, drop, alter or create anything,
#   - the real iam-server runs as that account (health, create a user, sign in) and `partitions` is refused for it but works for the owner.
# Nothing else on the MySQL server is touched. The cleanup runs even if a check fails.
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
MYSQL="${MYSQL:-mysql -uroot}"
DB=iam_grantcheck; MU=iamchk_migrate; AU=iamchk_app
PM="Mig$(openssl rand -hex 8)"; PA="App$(openssl rand -hex 8)"
PORT=9199; WORK="$(mktemp -d)"; FAILS=0; PID=""
pass() { echo "  PASS  $1"; }
fail() { echo "  FAIL  $1"; FAILS=$((FAILS + 1)); }
cleanup() {
  [ -n "$PID" ] && kill "$PID" 2>/dev/null
  $MYSQL -e "DROP DATABASE IF EXISTS $DB; DROP USER IF EXISTS '$MU'@'127.0.0.1'; DROP USER IF EXISTS '$AU'@'127.0.0.1';" 2>/dev/null
  rm -rf "$WORK"
  echo; echo "Removed the scratch database and accounts."
}
trap cleanup EXIT

[ -x "$HERE/target/debug/iam-server" ] || ( cd "$HERE" && cargo build -q -p iam-server ) || { echo "build failed"; exit 1; }
BIN="$HERE/target/debug/iam-server"

sed -e "s/iam_migrate/$MU/g; s/iam_app/$AU/g; s/CHANGE-ME-migrate/$PM/; s/CHANGE-ME-app/$PA/; s/\biam\b/$DB/g" "$HERE/deploy/mysql-setup.sql" | $MYSQL \
  && pass "mysql-setup.sql ran" || { fail "mysql-setup.sql"; exit 1; }
export IAM_ISSUER="http://localhost:$PORT" IAM_PORT="$PORT" IAM_MAIL=log IAM_MAIL_LOG_FILE="$WORK/mail.log" IAM_LOG_DIR="$WORK/logs" IAM_DEV_KEYS_FILE="$WORK/keys" IAM_PARTITION_JOB=false
OWNER="mysql://$MU:$PM@127.0.0.1:3306/$DB"; APP="mysql://$AU:$PA@127.0.0.1:3306/$DB"
IAM_DATABASE_URL="$OWNER" "$BIN" migrate >/dev/null 2>&1 && pass "iam-server migrate as the owner" || { fail "migrate"; exit 1; }
DB=$DB APP_USER=$AU MYSQL="$MYSQL" "$HERE/deploy/grant-app-user.sh" >/dev/null && pass "grant-app-user.sh ran" || fail "grant-app-user.sh"

q() { MYSQL_PWD="$PA" mysql -h127.0.0.1 -u"$AU" "$DB" -N -e "$1" 2>&1; }
ok()     { out="$(q "$2")"; if printf '%s' "$out" | grep -qi "denied\|error"; then fail "$1 should WORK: $out"; else pass "$1 works"; fi; }
denied() { out="$(q "$2")"; if printf '%s' "$out" | grep -qi "denied"; then pass "$1 is refused"; else fail "$1 should be REFUSED (got: $out)"; fi; }
ok     "service account INSERT into the audit log"      "INSERT INTO iam_audit_logs (actor_type, action, outcome) VALUES ('SYSTEM','grant.check','SUCCESS')"
ok     "service account SELECT from the audit log"      "SELECT COUNT(*) FROM iam_audit_logs"
denied "UPDATE of the audit log"                         "UPDATE iam_audit_logs SET action = 'x'"
denied "DELETE from the audit log"                       "DELETE FROM iam_audit_logs"
denied "UPDATE of the authentication events"            "UPDATE iam_authentication_events SET outcome = 'x'"
denied "DELETE from the authentication events"          "DELETE FROM iam_authentication_events"
ok     "service account UPDATE on the people's tables"  "UPDATE iam_users SET status = status"
denied "DROP TABLE"                                      "DROP TABLE iam_users"
denied "ALTER TABLE (partition changes)"                 "ALTER TABLE iam_audit_logs DROP PARTITION p202612"
denied "CREATE TABLE"                                    "CREATE TABLE scratch_t (a INT)"
denied "writing the migration bookkeeping table"        "DELETE FROM _sqlx_migrations"

IAM_DATABASE_URL="$APP" "$BIN" > "$WORK/out.txt" 2>&1 &
PID=$!
for _ in $(seq 1 60); do curl -s -o /dev/null "localhost:$PORT/health" && break; sleep 0.5; done
[ "$(curl -s "localhost:$PORT/health" | grep -c UP)" -ge 1 ] && pass "the service runs as the data-only account (health UP)" || { fail "service did not start"; cat "$WORK/out.txt"; }
printf 'correct horse battery staple\n' | IAM_DATABASE_URL="$APP" "$BIN" user create --email check@example.test --name "Grace Check" --password-stdin >/dev/null 2>&1 \
  && pass "a user can be created as the data-only account" || fail "user create as the data-only account"
J="$WORK/jar"; curl -s -c "$J" -b "$J" -o "$WORK/p.html" "localhost:$PORT/login"
CSRF="$(grep -o 'name="csrf" value="[^"]*"' "$WORK/p.html" | sed 's/.*value="//;s/"//')"
CODE="$(curl -s -c "$J" -b "$J" -o /dev/null -w '%{http_code}' --data-urlencode email=check@example.test --data-urlencode 'password=correct horse battery staple' --data-urlencode "csrf=$CSRF" "localhost:$PORT/login")"
[ "$CODE" = "303" ] && pass "sign-in works as the data-only account" || fail "sign-in returned $CODE"
[ "$(curl -s -b "$J" -o /dev/null -w '%{http_code}' "localhost:$PORT/account")" = "200" ] && pass "the session works" || fail "session"
IAM_DATABASE_URL="$APP" "$BIN" partitions >/dev/null 2>&1 && fail "partitions should be REFUSED for the data-only account" || pass "partition maintenance is refused for the data-only account"
IAM_DATABASE_URL="$OWNER" "$BIN" partitions >/dev/null 2>&1 && pass "partition maintenance works for the owner account" || fail "partitions as the owner"
grep -qi "denied" "$WORK"/logs/iam-app.log 2>/dev/null && fail "the service logged permission errors (see $WORK/logs; re-run with the cleanup disabled to read them)" || pass "the service logged no permission errors"

echo; [ "$FAILS" -eq 0 ] && echo "ALL CHECKS PASSED" || echo "$FAILS CHECK(S) FAILED"
exit "$FAILS"
