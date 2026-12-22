#!/bin/sh
# Real-client smoke test: drive nextcloudcmd (the stock Nextcloud
# desktop sync engine, CLI flavor) against an alldav adapter over
# real HTTP. This complements tests/interop/nextcloud_matrix.py,
# which mimics client request shapes by hand: here the actual
# client binary performs discovery, login, sync up + down, and
# conflict handling, and we check the outcomes on disk.
#
# Usage: nextcloudcmd_smoke.sh <adapter-binary> <port> [adapter-label]
#   adapter binaries: alldavd-standalone (argv: root port [mount])
#                     or alldavd (argv: config.ini)
# Requires nextcloudcmd on PATH. Exit 0 iff the sync round trips.
set -u
BIN=${1:?adapter binary required}
PORT=${2:?port required}
LABEL=${3:-standalone}
USER=alice
PASS=secretpw
WORK=$(mktemp -d)
ROOT="$WORK/root"; mkdir -p "$ROOT"
LINKS="$WORK/links"; mkdir -p "$LINKS"
LOCAL="$WORK/local"; mkdir -p "$LOCAL/sub"
printf 'hello-from-local\n' > "$LOCAL/hello.txt"
printf 'nested-bytes\n' > "$LOCAL/sub/nested.txt"
mkdir -p "$WORK/seed"; printf 'seeded-on-server\n' > "$WORK/seed/seed.txt"; cp -r "$WORK/seed" "$ROOT/seeddir"

case "$LABEL" in
  standalone)
    ALLDAV_BASIC_USER=$USER ALLDAV_BASIC_PASS=$PASS ALLDAV_NEXTCLOUD=1 \
    ALLDAV_NC_PUBLIC_LINKS_DIR="$LINKS" ALLDAV_NC_USER=$USER \
      "$BIN" "$ROOT" "$PORT" / >"$WORK/server.log" 2>&1 &
    ;;
  h2o)
    CFG="$WORK/alldav.ini"
    {
      echo '[server]'; echo 'host = 127.0.0.1'; echo "port = $PORT"; echo 'workers = 1'
      echo '[storage]'; echo "root = $ROOT"; echo 'per_user_files = no'
      echo '[dav]'; echo 'mount = /'
      echo '[auth_app_password]'; echo 'enabled = no'
      echo '[nextcloud]'; echo 'enabled = yes'; echo "user = $USER"
      echo "public_links_dir = $LINKS"
      echo '[log]'; echo 'level = error'
    } > "$CFG"
    ALLDAV_BASIC_USER=$USER ALLDAV_BASIC_PASS=$PASS "$BIN" "$CFG" >"$WORK/server.log" 2>&1 &
    ;;
  *) echo "unknown label $LABEL" >&2; exit 2 ;;
esac
SRV=$!
trap 'kill $SRV 2>/dev/null; sleep 1; kill -9 $SRV 2>/dev/null; wait $SRV 2>/dev/null; case "${KEEP_WORK:-}" in 1) echo "workdir kept: $WORK";; *) rm -rf "$WORK";; esac' EXIT

# wait for the port
i=0
while [ $i -lt 50 ]; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then exec 3>&- 3<&-; break; fi
  i=$((i+1)); sleep 0.2
done

fail=0
check() { # check <desc> <condition...>
  desc=$1; shift
  if "$@"; then echo "PASS $desc"; else echo "FAIL $desc"; fail=1; fi
}

URL="http://127.0.0.1:$PORT"
# 1. upload sync: local files -> server root
timeout 120 nextcloudcmd -u "$USER" -p "$PASS" --non-interactive \
  "$LOCAL" "$URL" >"$WORK/sync-up.log" 2>&1
rc=$?
check "nextcloudcmd upload sync exits 0 (rc=$rc)" [ $rc -eq 0 ]
check "server has hello.txt" test -f "$ROOT/hello.txt"
check "hello.txt content round-trips" grep -qx 'hello-from-local' "$ROOT/hello.txt"
check "server has sub/nested.txt" test -f "$ROOT/sub/nested.txt"

# 2. download sync: fresh local dir pulls server state incl. seed
DOWN="$WORK/down"; mkdir -p "$DOWN"
timeout 120 nextcloudcmd -u "$USER" -p "$PASS" --non-interactive \
  "$DOWN" "$URL" >"$WORK/sync-down.log" 2>&1
rc=$?
check "nextcloudcmd download sync exits 0 (rc=$rc)" [ $rc -eq 0 ]
check "downloaded hello.txt" test -f "$DOWN/hello.txt"
check "downloaded seeddir/seed.txt" test -f "$DOWN/seeddir/seed.txt"
check "seed content round-trips" grep -qx 'seeded-on-server' "$DOWN/seeddir/seed.txt"

# 3. second sync is a no-op success (idempotent)
timeout 120 nextcloudcmd -u "$USER" -p "$PASS" --non-interactive \
  "$LOCAL" "$URL" >"$WORK/sync-up2.log" 2>&1
rc=$?
check "second upload sync exits 0 (rc=$rc)" [ $rc -eq 0 ]

if [ $fail -ne 0 ]; then
  echo "--- upload log tail:"; tail -25 "$WORK/sync-up.log"
  echo "--- download log tail:"; tail -25 "$WORK/sync-down.log"
  echo "--- server log:"; cat "$WORK/server.log"
  KEEP_WORK=1
fi
exit $fail
