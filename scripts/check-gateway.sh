#!/usr/bin/env bash
# Self-check for a Cloudflare Zero Trust Gateway DoH set up for "ECH / h3 direct" overrides.
# Config comes from env (no personal domain in the repo):
#   GW_DOH       required, e.g. https://<id>.cloudflare-gateway.com/dns-query
#   MIRROR_URLS  optional, space-separated URLs that must return 200 (reverse-proxy mirrors)
#   DOH_ECH_URL  optional (keep it a secret), the doh-server ECH endpoint https://<host>/<ECH_PATH>;
#                when set, ECH domains are checked through doh-server (Gateway as its upstream)
#   DOH_ECH_QS   optional query string for DOH_ECH_URL, default "isp=cu&no6=1"
#   DOH_ECH_EXCLUDE  names excluded from doh-server ECH synthesis (Worker ECH_EXCLUDE, e.g. a site
#                that answers 1034 to preferred-pool IPs); checked in passthrough form instead
#   ECH_DOMAINS / H3_DOMAINS / CN_DOMAINS  optional overrides of the default lists
set -uo pipefail
: "${GW_DOH:?GW_DOH is required}"
ECH_DOMAINS=${ECH_DOMAINS:-"x.com t.co grok.com discord.com pixiv.net nodeseek.com chatgpt.com openrouter.ai vimeo.com substack.com"}
H3_DOMAINS=${H3_DOMAINS:-"www.youtube.com www.google.com www.reddit.com www.bbc.com mastodon.social www.twitch.tv huggingface.co search.brave.com www.theguardian.com www.dw.com www.tumblr.com www.dropbox.com"}
CN_DOMAINS=${CN_DOMAINS:-"www.baidu.com www.zhihu.com www.bilibili.com"}
MIRROR_URLS=${MIRROR_URLS:-""}
DOH_ECH_URL=${DOH_ECH_URL:-""}
DOH_ECH_QS=${DOH_ECH_QS:-"isp=cu&no6=1"}
DOH_ECH_EXCLUDE=${DOH_ECH_EXCLUDE:-"nodeseek.com"}
UA='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131 Safari/537.36'
fail=0; out=()
q() { curl -s -m 10 -H 'accept: application/dns-json' "$GW_DOH?name=$1&type=$2"; }
first_a() { q "$1" A | jq -r '[.Answer[]?|select(.type==1).data][0] // ""'; }
has_alpn() { # $1 = HTTPS record data, $2 = protocol id; match only inside the alpn= list
  local a; a=$(grep -oE '(^| )alpn="?[^" ]+' <<<"$1" | head -1 | sed -E 's/^ ?alpn="?//')
  [[ ",$a," == *",$2,"* ]]
}
rec() { out+=("| $1 | $2 | $3 |"); [ "$2" = ok ] || fail=1; }

# ECH via doh-server: same-name HTTPS record with ech=, A = preferred IP, no 1034 on that IP.
# Excluded names (DOH_ECH_EXCLUDE) pass through unsynthesized: ech may sit on the CNAME target's
# HTTPS record, and A is whatever the upstream returns; still require ech + a non-1034 connect.
r() { curl -s -m 10 "$DOH_ECH_URL/resolve?name=$1&type=$2&$DOH_ECH_QS"; }
if [ -n "$DOH_ECH_URL" ]; then
  for d in $ECH_DOMAINS; do
    j=$(r "$d" HTTPS)
    n=$(tr 'A-Z' 'a-z' <<<"${d%.}")
    case " $DOH_ECH_EXCLUDE " in *" $d "*) excl=1 ;; *) excl=0 ;; esac
    if [ "$excl" = 1 ]; then
      ech=$(jq -r '[.answers[]?|select(.type=="HTTPS").data.ech // empty][0] // ""' <<<"$j")
    else
      ech=$(jq -r --arg d "$n" '[.answers[]?|select(.type=="HTTPS" and ((.name|ascii_downcase|rtrimstr("."))==$d)).data.ech // empty][0] // ""' <<<"$j")
    fi
    ip=$(r "$d" A | jq -r '[.answers[]?|select(.type=="A").data][0] // ""')
    if [ -z "$ech" ]; then
      if [ "$excl" = 1 ]; then rec "doh $d" FAIL "no ech in passthrough answer"; else rec "doh $d" FAIL "no same-name ech"; fi
      continue
    fi
    [ -z "$ip" ] && { rec "doh $d" FAIL "no A record"; continue; }
    code=$(curl -s -m 15 -A "$UA" -o /tmp/body -w '%{http_code}' --resolve "$d:443:$ip" "https://$d/")
    if [[ "$code" == 000 || "$code" == 52? ]] || grep -qiE 'error code: 1034|Error 1034|Edge IP Restricted' /tmp/body; then
      rec "doh $d" FAIL "via $ip -> $code / 1034"
    elif [ "$excl" = 1 ]; then rec "doh $d" ok "ech-passthrough, $ip -> $code"
    else rec "doh $d" ok "ech, $ip -> $code"; fi
  done
fi
for d in $ECH_DOMAINS; do
  https=$(q "$d" HTTPS | jq -r '[.Answer[]?|select(.type==65).data]|join(" ")')
  ip=$(first_a "$d")
  if [[ "$https" != *"ech="* ]]; then rec "$d" FAIL "no ech in HTTPS record"; continue; fi
  [ -z "$ip" ] && { rec "$d" FAIL "no A record"; continue; }
  code=$(curl -s -m 15 -A "$UA" -o /tmp/body -w '%{http_code}' --resolve "$d:443:$ip" "https://$d/")
  if [[ "$code" == 000 || "$code" == 52? ]] || grep -qiE 'error code: 1034|Error 1034|Edge IP Restricted' /tmp/body; then
    rec "$d" FAIL "via $ip -> $code / 1034"; else rec "$d" ok "ech, $ip -> $code"; fi
done
for d in $H3_DOMAINS; do
  https=$(q "$d" HTTPS | jq -r '[.Answer[]?|select(.type==65).data]|join(" ")')
  ip=$(first_a "$d")
  has_alpn "$https" h3 || { rec "$d" FAIL "no alpn h3"; continue; }
  code=$(curl -s -m 15 -A "$UA" -o /dev/null -w '%{http_code} %{ssl_verify_result}' --resolve "$d:443:$ip" "https://$d/")
  if [[ "$code" == 000* || "$code" != *" 0" ]]; then rec "$d" FAIL "via $ip -> $code"; else rec "$d" ok "h3, $ip -> ${code% *}"; fi
done
for d in $CN_DOMAINS; do
  ip=$(first_a "$d")
  if [[ -z "$ip" || "$ip" == 0.0.0.0 ]]; then rec "$d" FAIL "blocked or empty ($ip)"; else rec "$d" ok "$ip"; fi
done
for u in $MIRROR_URLS; do
  code=$(curl -s -m 20 -A "$UA" -o /dev/null -w '%{http_code}' "$u")
  host=${u#https://}; host=${host%%/*}
  if [ "$code" = 200 ]; then rec "mirror ${host%%.*}" ok 200; else rec "mirror ${host%%.*}" FAIL "$code"; fi
done

{ echo "| check | result | detail |"; echo "|---|---|---|"; printf '%s\n' "${out[@]}"; } | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
exit $fail
