#!/usr/bin/env bash
# Is an IP reachable from mainland China? TCP connect to :443 from Globalping probes on
# China Unicom (AS4837) and China Telecom (AS4134). 100% loss on both = the IP is blocked,
# so no DNS trick on that IP can help; pick another IP of the same CDN or use a mirror/proxy.
# Usage: scripts/probe-cn-reach.sh 57.144.26.1 [more IPs...]   (anonymous limit: 250 probes/hour)
set -euo pipefail
for ip in "$@"; do
  id=$(curl -s -X POST https://api.globalping.io/v1/measurements -H 'content-type: application/json' \
    -d "{\"type\":\"ping\",\"target\":\"$ip\",\"locations\":[{\"magic\":\"CN+AS4837\"},{\"magic\":\"CN+AS4134\"}],\"measurementOptions\":{\"protocol\":\"TCP\",\"port\":443,\"packets\":3}}" | jq -r '.id // empty')
  [ -n "$id" ] || { echo "$ip  submit failed (rate limit?)"; continue; }
  for _ in $(seq 1 10); do
    r=$(curl -s "https://api.globalping.io/v1/measurements/$id")
    [ "$(jq -r .status <<<"$r")" = finished ] && break
    sleep 3
  done
  echo "$ip  $(jq -r '[.results[] | "\(.probe.network[0:14]): loss \(.result.stats.loss // "?")%"] | join("; ")' <<<"$r")"
done
