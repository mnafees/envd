#!/bin/sh
# End-to-end M0 check against a real daemon. Run as root: ./tests/smoke.sh build/envd
set -eu
dir=$(mktemp -d)
cp "$1" "$dir/envd"   # somewhere another uid can execute it
envd="$dir/envd"
export ENVD_SOCKET="$dir/control.sock"
pid=
fail() { echo "FAIL: $1"; exit 1; }   # "! cmd" does not trip set -e, so say it out loud
trap 'kill $pid 2>/dev/null; rm -rf "$dir"' EXIT

# The daemon prints one line to stderr once it is listening; wait for that, not for
# the socket file, which exists before it is chowned and may be left from a prior run.
start() {
  rm -f "$dir/log" "$ENVD_SOCKET"
  "$envd" serve "$@" 2>"$dir/log" & pid=$!
  while [ ! -s "$dir/log" ]; do sleep 0.05; done
}

start
printf 'sk-real-key\n' | "$envd" add openai
printf 'short-lived' | "$envd" add tmp --ttl 1
"$envd" ls | grep -q '^openai	11	never$'
"$envd" ls | grep -q '^tmp	11	20'
"$envd" ls | grep -q sk-real-key && fail "ls leaked secret bytes"
[ "$(stat -c %a "$ENVD_SOCKET")" = 600 ]
sleep 2.5
"$envd" ls | grep -q '^tmp' && fail "tmp did not expire"
"$envd" rm openai
"$envd" rm openai 2>/dev/null && fail "second rm should be not_found"
[ -z "$("$envd" ls)" ]
kill $pid; wait $pid 2>/dev/null || true

# A different UID is refused. Root gets past the 0600 file mode, so this
# exercises the SO_PEERCRED check itself: the operator is 12345, the peer is 0.
[ "$(id -u)" = 0 ] || { echo "ok (skipped uid check: not root)"; exit 0; }
start --operator-uid 12345
[ "$(stat -c %u "$ENVD_SOCKET")" = 12345 ]
printf 'x' | "$envd" add nope 2>"$dir/err" && fail "wrong uid was served"
grep -q 'no reply' "$dir/err"
# And uid 12345 itself is let in (needs to traverse the temp dir).
chmod 755 "$dir"
out=$(setpriv --reuid 12345 --regid 12345 --clear-groups "$envd" ls) || fail "operator uid was refused"
[ -z "$out" ]
echo ok
