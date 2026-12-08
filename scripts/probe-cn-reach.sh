#!/usr/bin/env bash
# Is an IP reachable from mainland China? TCP connect to :443 from Globalping probes on
# China Unicom (AS4837) and China Telecom (AS4134). 100% loss on both = the IP is blocked,
# so no DNS trick on that IP can help; pick another IP of the same CDN or use a mirror/proxy.
# Usage: scripts/probe-cn-reach.sh 57.144.26.1 [more IPs...]   (anonymous limit: 250 probes/hour)
set -euo pipefail
for ip in "$@"; do
  if ! resp=$(curl -sS --connect-timeout 10 --max-time 30 -X POST https://api.globalping.io/v1/measurements -H 'content-type: application/json' \
    -d "{\"type\":\"ping\",\"target\":\"$ip\",\"locations\":[{\"magic\":\"CN+AS4837\"},{\"magic\":\"CN+AS4134\"}],\"measurementOptions\":{\"protocol\":\"TCP\",\"port\":443,\"packets\":3}}"); then
    echo "$ip  submit failed (network error or timeout)"; continue
  fi
  id=$(jq -r '.id // empty' <<<"$resp" 2>/dev/null || true)
  [[ -n "$id" ]] || { echo "$ip  submit failed (rate limit?)"; continue; }
  r=""
  for _ in $(seq 1 10); do
    r=$(curl -sS --connect-timeout 10 --max-time 20 "https://api.globalping.io/v1/measurements/$id") || { r=""; sleep 3; continue; }
    [[ "$(jq -r .status <<<"$r" 2>/dev/null)" == finished ]] && break
    sleep 3
  done
  [[ -n "$r" ]] || { echo "$ip  poll failed (network error or timeout)"; continue; }
  st=$(jq -r '.status // empty' <<<"$r" 2>/dev/null || true)
  [[ "$st" == finished ]] || { echo "$ip  measurement not finished (status: ${st:-unknown}), result unknown"; continue; }
  echo "$ip  $(jq -r '[.results[] | "\(.probe.network[0:14]): loss \(.result.stats.loss // "?")%"] | join("; ")' <<<"$r")"
done
