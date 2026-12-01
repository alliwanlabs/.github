#!/usr/bin/env bash
# Proves spark/test-runner-probe.sh stops the test runners only after PROBE_FAILS failed probes, never stops a runner
# that is running a job, counts a stalled transfer as a failure, starts only the units it stopped, and leaves a unit
# an operator stopped alone. A stub stands for systemctl; a file URL stands for
# a reachable GitHub and a closed local port for an unreachable one. Exit 0 when every case behaved, 1 otherwise.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
probe="$here/../../spark/test-runner-probe.sh"
work="$(mktemp -d)"

# The stub keeps each unit's state as a file: present means active. It logs every start and stop.
cat > "$work/systemctl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  is-active) [ -e "$STUB_UNITS/$3" ] ;;
  start) touch "$STUB_UNITS/$2"; echo "start $2" >> "$STUB_LOG" ;;
  stop) rm -f "$STUB_UNITS/$2"; echo "stop $2" >> "$STUB_LOG" ;;
  *) exit 2 ;;
esac
EOF
chmod +x "$work/systemctl"
# Busy stub: a runner is running a job while a file with its name is in $STUB_BUSY.
cat > "$work/busy" <<'EOF'
#!/usr/bin/env bash
[ -e "$STUB_BUSY/$1" ]
EOF
chmod +x "$work/busy"
echo ok > "$work/ok.txt"

# A server that accepts the connection and then sends nothing: a stalled transfer.
python3 -c '
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 0)); s.listen(8)
print(s.getsockname()[1], flush=True)
conns = []
while True:
    c, _ = s.accept(); conns.append(c)
' > "$work/stall-port" &
stall_pid=$!
trap 'kill "$stall_pid" 2>/dev/null; rm -rf "$work"' EXIT
until [ -s "$work/stall-port" ]; do sleep 0.1; done
stalled="http://127.0.0.1:$(cat "$work/stall-port")/"

export STUB_UNITS="$work/units" STUB_LOG="$work/log" SYSTEMCTL="$work/systemctl" PROBE_STATE="$work/state"
export STUB_BUSY="$work/busy-units" PROBE_BUSY="$work/busy"
export PROBE_UNITS="r1 r2 r3" PROBE_STALL=2 PROBE_MAX=10
up="file://$work/ok.txt"
down="http://127.0.0.1:9/"
mkdir -p "$STUB_UNITS" "$STUB_BUSY"
touch "$STUB_UNITS/r1" "$STUB_UNITS/r2"   # r3 was stopped by an operator
: > "$STUB_LOG"

failures=()
expect() {  # expect <case> <want log> <want active units>
  local log active
  log="$(tr '\n' ' ' < "$STUB_LOG" | sed 's/ $//')"
  active="$(find "$STUB_UNITS" -type f -exec basename {} \; | sort | tr '\n' ' ' | sed 's/ $//')"
  if [ "$log" = "$2" ] && [ "$active" = "$3" ]; then
    echo "ok   $1"
  else
    echo "FAIL $1: log '$log' (want '$2'), active '$active' (want '$3')"
    failures+=("$1")
  fi
}

PROBE_URLS="$up $down" "$probe" > /dev/null
expect "one failed probe stops nothing" "" "r1 r2"
PROBE_URLS="$down" "$probe" > /dev/null
expect "the second failed probe stops the running units" "stop r1 stop r2" ""
PROBE_URLS="$up" "$probe" > /dev/null
expect "one good probe starts nothing" "stop r1 stop r2" ""
PROBE_URLS="$up" "$probe" > /dev/null
expect "the second good probe starts what the probe stopped, not r3" "stop r1 stop r2 start r1 start r2" "r1 r2"
PROBE_URLS="$down" "$probe" > /dev/null
PROBE_URLS="$up" "$probe" > /dev/null
PROBE_URLS="$down" "$probe" > /dev/null
expect "failures that are not consecutive stop nothing" "stop r1 stop r2 start r1 start r2" "r1 r2"
: > "$STUB_LOG"
PROBE_URLS="$up" "$probe" > /dev/null
PROBE_URLS="$up" "$probe" > /dev/null
touch "$STUB_BUSY/r1"
PROBE_URLS="$stalled" "$probe" > /dev/null
PROBE_URLS="$stalled" "$probe" > /dev/null
expect "two stalled probes stop the idle runner and leave the busy one" "stop r2" "r1"
rm "$STUB_BUSY/r1"
PROBE_URLS="$down" "$probe" > /dev/null
expect "the runner that finished its job is stopped at the next failed probe" "stop r2 stop r1" ""
PROBE_URLS="$up" "$probe" > /dev/null
PROBE_URLS="$up" "$probe" > /dev/null
expect "both come back after two good probes" "stop r2 stop r1 start r1 start r2" "r1 r2"

if [ "${#failures[@]}" -gt 0 ]; then
  echo "${#failures[@]} case(s) failed: ${failures[*]}"
  exit 1
fi
echo "all probe cases passed"
