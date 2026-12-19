#!/usr/bin/env bash
# Self-check for a Cloudflare Zero Trust Gateway DoH set up for "ECH / h3 direct" overrides.
# Config comes from env (no personal domain in the repo):
#   GW_DOH       required, e.g. https://<id>.cloudflare-gateway.com/dns-query
#   MIRROR_URLS  optional, space-separated URLs that must return 200 (reverse-proxy mirrors)
#   DOH_ECH_URL  optional (keep it a secret), the doh-server ECH endpoint https://<host>/<ECH_PATH>;
#                when set, ECH domains are checked through doh-server (Gateway as its upstream)
#   DOH_ECH_QS   optional query string for DOH_ECH_URL, default "isp=cu&no6=1"
#   DOH_1034_WARN  names known to answer 1034 to preferred-pool IPs from the runner while working
#                from real clients; a 1034 for these is recorded as warn, not FAIL
#   ALLOW_DOMAINS  names the Gateway content categories tend to mis-block (VPN/proxy, IP tools);
#                a sentinel subset of the Allow rule, each must return a real A, not 0.0.0.0
#   V6_DOMAINS   names whose AAAA the Gateway overrides answer empty (CNAME to an A-only host,
#                override IPs) but which have a real AAAA; checked through doh-server with
#                ?v6=1 (pure-IPv6 tunnel mode), each must return a real AAAA via the fallback
#   ECH_DOMAINS / H3_DOMAINS / CN_DOMAINS / ALLOW_DOMAINS / V6_DOMAINS  optional overrides
set -uo pipefail
: "${GW_DOH:?GW_DOH is required}"
ECH_DOMAINS=${ECH_DOMAINS:-"x.com t.co grok.com discord.com pixiv.net nodeseek.com chatgpt.com openrouter.ai vimeo.com substack.com"}
H3_DOMAINS=${H3_DOMAINS:-"www.youtube.com www.google.com www.reddit.com www.bbc.com mastodon.social www.twitch.tv huggingface.co search.brave.com www.theguardian.com www.dw.com www.tumblr.com www.dropbox.com"}
CN_DOMAINS=${CN_DOMAINS:-"www.baidu.com www.zhihu.com www.bilibili.com"}
ALLOW_DOMAINS=${ALLOW_DOMAINS:-"wireguard.com openvpn.net torproject.org ifconfig.me ip.sb ping.pe salesforce.com cdn.bootcdn.net"}
V6_DOMAINS=${V6_DOMAINS:-"www.google.com www.facebook.com"}
MIRROR_URLS=${MIRROR_URLS:-""}
DOH_ECH_URL=${DOH_ECH_URL:-""}
DOH_ECH_QS=${DOH_ECH_QS:-"isp=cu&no6=1"}
DOH_1034_WARN=${DOH_1034_WARN:-"nodeseek.com"}
UA='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131 Safari/537.36'
fail=0; out=()
q() { curl -s -m 10 -H 'accept: application/dns-json' "$GW_DOH?name=$1&type=$2"; }
first_a() { q "$1" A | jq -r '[.Answer[]?|select(.type==1).data][0] // ""'; }
has_alpn() { # $1 = HTTPS record data, $2 = protocol id; match only inside the alpn= list
  local a; a=$(grep -oE '(^| )alpn="?[^" ]+' <<<"$1" | head -1 | sed -E 's/^ ?alpn="?//')
  [[ ",$a," == *",$2,"* ]]
}
rec() { out+=("| $1 | $2 | $3 |"); [ "$2" = ok ] || [ "$2" = warn ] || fail=1; }

# ECH via doh-server: same-name HTTPS record with ech=, A = preferred IP, no 1034 on that IP.
# DOH_1034_WARN names still must synthesize same-name ech; only the 1034 connect is downgraded.
r() { curl -s -m 10 "$DOH_ECH_URL/resolve?name=$1&type=$2&$DOH_ECH_QS"; }
if [ -n "$DOH_ECH_URL" ]; then
  for d in $ECH_DOMAINS; do
    j=$(r "$d" HTTPS)
    n=$(tr 'A-Z' 'a-z' <<<"${d%.}")
    ech=$(jq -r --arg d "$n" '[.answers[]?|select(.type=="HTTPS" and ((.name|ascii_downcase|rtrimstr("."))==$d)).data.ech // empty][0] // ""' <<<"$j")
    ip=$(r "$d" A | jq -r '[.answers[]?|select(.type=="A").data][0] // ""')
    [ -z "$ech" ] && { rec "doh $d" FAIL "no same-name ech"; continue; }
    [ -z "$ip" ] && { rec "doh $d" FAIL "no A record"; continue; }
    # Truncate first: on connect failure curl leaves the previous body in place,
    # and a stale 1034 page must not leak into this domain's verdict. A real 1034
    # comes back with 403, so judging 000/52x before grepping is safe.
    : > /tmp/body
    code=$(curl -s -m 15 -A "$UA" -o /tmp/body -w '%{http_code}' --resolve "$d:443:$ip" "https://$d/")
    if [[ "$code" == 000 || "$code" == 52? ]]; then
      rec "doh $d" FAIL "via $ip -> $code"
    elif grep -qiE 'error code: 1034|Error 1034|Edge IP Restricted' /tmp/body; then
      case " $DOH_1034_WARN " in
        *" $n "*) rec "doh $d" warn "via $ip -> $code / 1034 (known runner-only)" ;;
        *) rec "doh $d" FAIL "via $ip -> $code / 1034" ;;
      esac
    else rec "doh $d" ok "ech, $ip -> $code"; fi
  done
  # ?v6=1 (pure-IPv6 tunnel mode): AAAA must come back real via the fallback resolver,
  # not the empty answer the Gateway overrides produce. Deliberately not $DOH_ECH_QS:
  # that carries no6=1, and no6 wins over v6.
  for d in $V6_DOMAINS; do
    j=$(curl -s -m 10 "$DOH_ECH_URL/resolve?name=$d&type=AAAA&v6=1")
    aaaa=$(jq -r '[.answers[]?|select(.type=="AAAA").data][0] // ""' <<<"$j")
    via=$(jq -r '.info.v6 // false' <<<"$j")
    if [[ -n "$aaaa" && "$via" == true ]]; then rec "v6 $d" ok "$aaaa"
    else rec "v6 $d" FAIL "no real AAAA via v6 fallback (aaaa=$aaaa info.v6=$via)"; fi
  done
fi
for d in $ECH_DOMAINS; do
  https=$(q "$d" HTTPS | jq -r '[.Answer[]?|select(.type==65).data]|join(" ")')
  ip=$(first_a "$d")
  if [[ "$https" != *"ech="* ]]; then rec "$d" FAIL "no ech in HTTPS record"; continue; fi
  [ -z "$ip" ] && { rec "$d" FAIL "no A record"; continue; }
  : > /tmp/body
  code=$(curl -s -m 15 -A "$UA" -o /tmp/body -w '%{http_code}' --resolve "$d:443:$ip" "https://$d/")
  if [[ "$code" == 000 || "$code" == 52? ]]; then
    rec "$d" FAIL "via $ip -> $code"
  elif grep -qiE 'error code: 1034|Error 1034|Edge IP Restricted' /tmp/body; then
    rec "$d" FAIL "via $ip -> $code / 1034"
  else rec "$d" ok "ech, $ip -> $code"; fi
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
for d in $ALLOW_DOMAINS; do
  ip=$(first_a "$d")
  if [[ -z "$ip" || "$ip" == 0.0.0.0 ]]; then rec "allow $d" FAIL "mis-blocked or empty ($ip)"; else rec "allow $d" ok "$ip"; fi
done
for u in $MIRROR_URLS; do
  code=$(curl -s -m 20 -A "$UA" -o /dev/null -w '%{http_code}' "$u")
  host=${u#https://}; host=${host%%/*}
  if [ "$code" = 200 ]; then rec "mirror ${host%%.*}" ok 200; else rec "mirror ${host%%.*}" FAIL "$code"; fi
done

{ echo "| check | result | detail |"; echo "|---|---|---|"; printf '%s\n' "${out[@]}"; } | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
exit $fail
