#!/usr/bin/env bash
# Load test: 300 keep-alive connections (a venue's phones) against lugh, with a backend that
# answers instantly, so what's measured is lugh. Needs vegeta (https://github.com/tsenart/vegeta).
#
#   loadtest/run.sh [rate] [waf: true|false] [duration]     e.g. loadtest/run.sh 1000 true 20s
#
# The traffic is the bingo phone page's: three GETs of /me to each POST of a dab.
set -euo pipefail
cd "$(dirname "$0")"
rate=${1:-1000} waf=${2:-true} duration=${3:-20s}
work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT

go build -o "$work/lugh" ..
go build -o "$work/backend" ./backend
cat > "$work/lugh.yaml" <<YAML
server:
  listen: "127.0.0.1:18080"
  admin_listen: "127.0.0.1:16060"
locations:
  - path: /
    proxy_pass: "http://127.0.0.1:18081"
waf:
  enabled: $waf
YAML

"$work/backend" &
"$work/lugh" -config "$work/lugh.yaml" 2>"$work/lugh.log" &
lugh=$!
for _ in $(seq 50); do curl -sf -o /dev/null http://127.0.0.1:16060/healthz && break; sleep 0.2; done

(while kill -0 $lugh 2>/dev/null; do ps -o %cpu=,rss= -p $lugh || true; sleep 1; done) > "$work/usage" &

vegeta attack -targets targets.txt -rate "$rate" -duration "$duration" \
  -connections 300 -max-connections 300 -workers 300 -max-workers 300 > "$work/results.bin"

echo "rate=$rate waf=$waf duration=$duration connections=300"
vegeta report -type=text "$work/results.bin"
awk '{c+=$1; n++; if ($2>m) m=$2} END {printf "lugh: CPU %.0f%% of one core on average, peak RSS %.0f MB\n", c/n, m/1024}' "$work/usage"
