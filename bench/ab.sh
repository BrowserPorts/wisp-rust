#!/bin/zsh
# Runs one wisp-loadgen scenario against a wispd binary and prints the result
# with the server's CPU time. Interleave runs of two binaries (or set AB_RUNS=5)
# to compare them and report median / IQR.
#
# Build wispd WebSocket-only: the default build links msquic as a dylib that
# a binary run straight from target/ cannot find.
#
#   cargo build --release -p wisp-loadgen
#   cargo build --release -p wispd --no-default-features --features ws
#   cp target/release/wispd /tmp/wispd-before    # build the other side too
#   bench/ab.sh /tmp/wispd-before before bulk 2 10 512 5
#   bench/ab.sh target/release/wispd after bulk 2 10 512 5
#
# usage: ab.sh <wispd-binary> <label> <bulk|rr|churn|churn-client-close> <conns> <streams> <payload> <secs> [runs]
set -eu
if (( $# < 7 || $# > 8 )); then
  print -u2 "usage: ab.sh <wispd-binary> <label> <bulk|rr|churn|churn-client-close> <conns> <streams> <payload> <secs> [runs]"
  exit 2
fi
root="${0:A:h:h}"
bin="$1"; label="$2"; shift 2
mode="$1"; conns="$2"; streams="$3"; payload="$4"; secs="$5"
runs="${6:-${AB_RUNS:-1}}"
loadgen="$root/target/release/wisp-loadgen"
log="${TMPDIR:-/tmp}/wispd-ab-$label.log"

parse_cputime() {
  awk -F: '
    NF == 2 { printf "%.2f\n", $1 * 60 + $2; next }
    NF == 3 {
      n = split($1, d, "-")
      hours = (n == 2) ? d[1] * 24 + d[2] : d[1]
      printf "%.2f\n", hours * 3600 + $2 * 60 + $3
    }
  '
}

AB_PID=""
trap 'if [[ -n "$AB_PID" ]]; then kill -TERM "$AB_PID" 2>/dev/null || true; wait "$AB_PID" 2>/dev/null || true; fi' EXIT INT TERM

run_once() {
  "$bin" --config "$root/configs/wispd.test.toml" --log-level error > "$log" 2>&1 &
  AB_PID=$!
  until nc -z 127.0.0.1 6001 2>/dev/null; do
    kill -0 "$AB_PID" 2>/dev/null || { print -u2 "wispd exited; see $log"; exit 1; }
    sleep 0.1
  done
  local out cpu
  out=$("$loadgen" "$mode" 6001 6002 "$conns" "$streams" "$payload" "$secs" 2>&1 | tail -1)
  cpu=$(ps -o cputime= -p "$AB_PID" | tr -d ' ' | parse_cputime)
  print "$label | $out | server_cpu=${cpu}s"
  kill -TERM "$AB_PID" 2>/dev/null || true
  wait "$AB_PID" 2>/dev/null || true
  AB_PID=""
}

if (( runs <= 1 )); then
  run_once
  exit 0
fi

local_mibs=()
for (( i = 1; i <= runs; i++ )); do
  line=$(run_once)
  print "$line"
  mib=$(print -r -- "$line" | awk '{ for (j=1; j<=NF; j++) if ($j == "MiB/s") print $(j-1) }')
  local_mibs+=("$mib")
done

print -l "${local_mibs[@]}" | sort -n | awk -v label="$label" '
  { a[NR] = $1 }
  END {
    q1 = a[int((NR + 1) * 0.25) < 1 ? 1 : int((NR + 1) * 0.25)]
    med = (NR % 2 == 1) ? a[(NR + 1) / 2] : (a[NR / 2] + a[NR / 2 + 1]) / 2
    q3 = a[int((NR + 1) * 0.75) < 1 ? 1 : int((NR + 1) * 0.75)]
    printf "%s summary (n=%d): median=%.1f MiB/s iqr=%.1f MiB/s\n", label, NR, med, q3 - q1
  }
'
