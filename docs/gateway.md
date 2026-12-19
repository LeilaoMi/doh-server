# 联合 Zero Trust Gateway 使用（推荐架构）

doh-server 单独使用时就能做 CF 站点的 ECH 改写。默认上游 cloudflare-dns.com 不支持 ECS，国内站不会分流回国内节点；换成支持 ECS 的上游（如 README 里 `DOH_UPSTREAM=dns.google` 加 `ECS=on`）可以解决这一点。非 CF 站点的 h3 提示由 doh-server 自己合成（`H3_ALL`），但它没法改 IP：默认 IP 在国内被封的站点（Google、Meta）需要换到能连上的节点，这一步，以及按域名指定解析器（国内分流），需要 Gateway。
Cloudflare Zero Trust 免费版的 Gateway DNS 正好补上这两块。两者串起来用：

```
浏览器 ──DoH──> doh-server (<host>/<ECH_PATH>?isp=..&no6=1)
                  │  CF 站点：同名 HTTPS 记录 + 实时 ECHConfig + 优选 IP（自动，不用列清单）
                  └─上游──> Gateway DoH (<id>.cloudflare-gateway.com/dns-query)
                              │  默认 IP 被封的站点：Override 规则 → 能连上的 IP
                              │  国内域名：Resolver 规则 → DNSPod 119.29.29.29（带 ECS）
                              └─ 其他：Cloudflare 递归
```

为什么不只用 Gateway：Gateway 的 Override 只能把名字 CNAME 到另一个主机名，或者直接给 IP；它不能合成 HTTPS 记录。HTTPS 记录和 A 记录分别 CNAME 到不同子域时，名字对不上，Chromium 不会启用 ECH，明文 SNI 会被重置。所以 ECH 和 h3 提示交给 doh-server，Gateway 只管换 IP 和分流。

## 先判断站点属于哪一类

| 类别 | 判断方法 | 处理 |
|---|---|---|
| 在 CF 上 | A 落在 CF 网段 | doh-server 自动 ECH，不用规则 |
| 不在 CF、支持 h3、默认 IP 国内可达 | `scripts/probe-h3.py` 能拿到状态码，`scripts/probe-cn-reach.sh` 丢包率不是 100% | doh-server 自动 h3，不用规则 |
| 支持 h3，但默认 IP 国内被封 | probe-cn-reach 显示 100% 丢包，同一 CDN 的其他 IP 可达 | Gateway Override 换 IP（本文「一」） |
| 不支持 h3，且 SNI 被封 | probe-h3 报 ConnectionError 或超时只算「待确认」：网络抖动、runner 出口的 UDP 受限也会这样。要先确认站点确实不支持 h3（多跑几次、或看上游 HTTPS 记录/响应头 `alt-svc`），再从国内确认 TCP 上 SNI 被阻断（海外 runner 测不出这一点），两者都成立才归到这一类 | DNS 解决不了：用镜像（`mirror/`）或者走代理 |
| IP 本身被封，且没有别的节点 | 同一 AS 的所有 IP 都 100% 丢包 | 只能走代理 |

2026-12 的实测（国内联通、电信探针 + runner 上的 h3）：

- 自动 h3 就够：Fastly 上的 BBC、CNN、Guardian、Twitch、Reddit、Mastodon、Mozilla、PyPI、Spotify、Twitter 视频；CloudFront 上的 Amazon、IMDb、Figma、TradingView、LINE、Dailymotion、Brave Search；Akamai 上的 Bing、DW、Pinterest、eBay；以及 Tumblr、Dropbox、Slack、Kaggle、pkg.go.dev。
- 需要换 IP：Google（默认 IP 全部被封）、Meta（157.240.x 被封，57.144.26.x 可达）。
- 不支持 h3：Wikipedia、NYT、Bloomberg、WSJ、Reuters、VOA、RFA、RFI、Washington Post、Steam、TikTok、SoundCloud、Flickr、DeviantArt、imgur、Proton、Archive、Yahoo、Netflix、Notion。
- IP 被封：Telegram、Pornhub。

以上只说明 TCP 可达、h3 可用；墙对 QUIC 也有按 SNI 的封锁名单（比 TCP 的短），最终以国内浏览器实测为准。

### 2026-12-11 历史快照：当日 runner 标记 H3-OK 的 128 站

> 以下为 2026-12-11 的历史归档快照：128 站名单仅作存档参考，不是当前可用清单，也不是运行时 allowlist；站点 h3 支持与国内可达性会变，引用前请重新实测（该快照为 GitHub runner 出口实测，国内 QUIC SNI 封锁可能与 runner 结果不同）。该验证器把「握手成功但未收到响应头」也记为 H3-OK，因此 128 是当日 runner 标记数，不是逐站确证拿到 HTTP 响应。

Tranco 前 1000 位扫网筛出 481 个候选（默认 IP 国内联通/电信探针可达），在 GitHub runner 上用 aioquic 逐站做 QUIC 握手 + GET /（同 `scripts/probe-h3.py` 方法）：当日 runner 共标记 128 站为 H3-OK（验证器把握手成功但未收到响应头的情况也记为 H3-OK；实际收到响应头的站数无逐项产物、未验证，不得写成 128 站均拿到 HTTP 响应，也不得以 403/429 倒推服务端支持 h3）。其余 353 站当日未列入 H3-OK（不统称为 QUIC 无响应；超时、连接错误或握手后无响应头等情况混在其中），按上表「待确认」处理，不算自动 h3 就够：浏览器会回退 TCP，明文 SNI 可能被重置。对照组：上游 HTTPS 记录已广告 h3 的 45 个站在当日标记中全部列入 H3-OK（同样只是当日 runner 标记结果）。

当日快照中上游已有 h3（45 个，不用规则，doh-server 透传）：allaboutcookies.org、anthropic.com、apnews.com、atlassian.com、brave.com、centinel-analytica.com、chaturbate.com、chess.com、claude.ai、cloudflare-dns.com、cloudflare.com、cnet.com、cookiedatabase.org、curseforge.com、deepl.com、doi.org、example.com、expireddomains.com、flightradar24.com、hcaptcha.com、hostgator.com、ietf.org、indeed.com、kick.com、mediafire.com、meta.com、name.com、people.com、pexels.com、pixabay.com、plesk.com、poki.com、publicnode.com、readthedocs.io、rfc-editor.org、sagepub.com、shop.app、smilewanted.com、tandfonline.com、techcrunch.com、tinyurl.com、unpkg.com、w3.org、wiley.com、xhamster.com。

当日快照中上游无 HTTPS 记录、当日列入 H3-OK 靠 `H3_ALL` 合成 h3 提示（83 个，不用规则）：a-mo.net、airbnb.com、amzn.to、ancestry.com、arxiv.org、auth0.com、auvik.com、bandcamp.com、behance.net、berkeley.edu、bit.ly、box.com、classlink.com、costco.com、disneyplus.com、ea.com、fda.gov、firefox-portal-detection.com、firefox.com、forms.gle、googleblog.com、googledomains.com、gravatar.com、huffpost.com、iso.org、issuu.com、jetbrains.com、jotform.com、kleinanzeigen.de、linkedin.com、linode.com、live-video.net、merriam-webster.com、mozilla.com、myshopify.com、myspace.com、nature.com、oecd.org、onet.pl、openstreetmap.org、ozon.ru、paypal.com、pinimg.com、pki.goog、prodregistryv2.org、python.org、researchgate.net、run.app、scribd.com、service.gov.uk、sharepoint.com、shopee.co.id、shopee.com.br、shopify.com、slideshare.net、snapchat.com、sofascore.com、sophos.com、sourceforge.net、springer.com、stripchat.com、supercell.com、surveymonkey.com、target.com、temu.com、themoviedb.org、thenai.org、theverge.com、tiktokv.com、time.com、uber.com、ui.com、usatoday.com、who.int、wordpress.com、wordpress.org、wp.com、www.gov.uk、ya.ru、yandex.com、yandex.ru、yelp.com、zillow.com。

runner 是美国出口，当日标记只反映 runner 出口的结果，不证明国内可达；国内 QUIC SNI 封锁仍可能挡，最终以国内浏览器实测为准。

## 一、Gateway 侧

1. Zero Trust 控制台 → Gateway → DNS locations，新建一个 location，记下 DoH 地址 `https://<id>.cloudflare-gateway.com/dns-query`。
   - 打开 EDNS Client Subnet。
   - 不要绑定源 IP 限制 DoH（doh-server 从 Workers 出口访问，源 IP 不固定）。
   - 当前线上 location 名为 `doh`，已开 ECS 并绑定了一个源网络；据核查该绑定影响的是明文 IPv4 DNS 的识别，而不是 DoH/DoT 端点本身，不要据此认为 DoH 端点需要固定出口 IP。
2. 换 IP 有两种写法，任选一种：
   - **直接给 IP**（简单）：Override 规则填 IP 列表。Gateway 对这类规则的 HTTPS 查询只回 `ipv4hint`、不带 alpn，doh-server 会补上 `alpn=h3,h2`。前提是该运营商的 alpn 含 h3：默认 `ECH_ALPN_BY_ISP` 给 `cm` 只配 `h2`，所以 `?isp=cm` 时不补，记录原样透传；移动用户要 h3 的话，设 `ECH_ALPN_BY_ISP=off`，或把 `cm` 改为 `cm:h3,h2`。不经 doh-server、直接用 Gateway 的设备会失去 h3。
   - **CNAME 到自有子域**：在自己的 zone 里建 **DNS-only（灰云）** 子域，写 A 记录和一条手写的 HTTPS 记录 `1 . alpn="h3"`，Override 规则填这个子域。直接用 Gateway 的设备也能拿到 h3。Fastly 的 IP 按客户区分，每个 Fastly 站点要单独建子域。
3. Gateway → Firewall policies → DNS，按站点建 Override 规则（选择器 Domain，动作 Override）。当前在用的规则：

   | 子域 | 站点（Domain 列表） | CDN |
   |---|---|---|
   | g1 | google.com google.com.hk youtube.com youtu.be ytimg.com ggpht.com googleapis.com googleusercontent.com gstatic.com gmail.com blogger.com blogspot.com … | Google GFE |
   | f1 | reddit.com redd.it redditmedia.com redditstatic.com | Fastly |
   | f5 | bbc.com bbc.co.uk | Fastly |
   | f6 | mastodon.social | Fastly |
   | f2 | twitch.tv | Fastly |
   | f7 | theguardian.com guim.co.uk | Fastly |
   | k1 | pinterest.com | — |
   | c1 | huggingface.co | — |
   | s1 | spotify.com | — |
   | b1 | search.brave.com cdn.search.brave.com imgs.search.brave.com | CloudFront |
   | a1 | dw.com | Akamai |
   | t2 / t1 | media.tumblr.com / tumblr.com（t1 排除 media.tumblr.com，优先级在 t2 之后） | Automattic |
   | d1 | dropbox.com | Dropbox |
   | 直接给 IP：共 10 个，57.144.26.1、57.144.26.34 为已记录例子，其余以控制台为准 | facebook.com fb.com fbcdn.net facebook.net fbsbx.com messenger.com instagram.com cdninstagram.com threads.net threads.com whatsapp.com whatsapp.net wa.me | Meta |

   按「默认 IP 在国内被封」这个标准必须保留的只有 g1（Google，优先级 10010）和 Meta（10070）两条；NodeLoc（10071）与 CF ECH 两条（9990/10000）不按此标准自动归入可删的遗留规则，删之前先确认其用途。其余各条写于 `H3_ALL` 之前，作用是给 h3 提示和选更近的节点；现在默认 IP 国内可达，h3 也由 doh-server 自动补，但只在上游没有 HTTPS 记录、或只回仅含 `ipv4hint`（不带 alpn）的记录时才补；其他 HTTPS 记录都原样透传，包括带 alpn 的（比如只有 `alpn=h2`）和不带任何参数的裸 `1 .` 记录。所以删某条规则之前，先查这个站点上游的 HTTPS 记录：只要有记录、却不符合上面的补 h3 条件、也没有给出 h3（带 alpn 但不含 h3，或裸 `1 .`），就保留对应 Override。对直接用 Gateway 的设备，这些规则仍然有用。
   Meta 的 57.144.26.x 节点对 scontent-<PoP>.xx.fbcdn.net 这类按机房命名的域名同样能握手，所以一条规则就能覆盖整个 CDN。

   不要放进 Google 组的：go.dev、kaggle.com、firebaseapp.com、web.app（在 GFE IP 上证书校验失败）。
   不要给不支持 h3 的站点加规则，加了没有用（清单见上文「先判断站点属于哪一类」）。

   当前线上规则快照（共 24 条，2026-12-20 基线核查；截至快照时间 24 条均已启用；域名/IP 清单以控制台为准，本文档只记结构与已知例外，不抄录完整 62 域 / 56 域名单）：

   | 类别 | 优先级 | 条数 | 内容 |
   |---|---|---|---|
   | Allow | 700 | 1 项（父域） | 父域范围放行（含子域），尚未收窄，收窄待 Leo 确认清单；不要写成已收窄到确切自有子域 |
   | Allow | 750 | 62 域 | 误拦放行名单（见下第 5 点），排在 Block 1000/1001 之前 |
   | Block | 1000 / 1001 | 2 | 安全威胁 / 广告拦截 |
   | Override | 9990 / 10000 | 各 56 域 | CF ECH 两条：9990 只匹配 HTTPS 类型、CNAME 到 e1；10000 匹配其他类型、CNAME 到 e2，给直接用 Gateway（不用 doh-server）的设备兜底。注意同名要求：CNAME 后名字与原名不一致时，直接设备未必会启用 ECH，此用途未经实测确认 |
   | Override | 10010 | 32 域 | Google（上表 g1） |
   | Override | 10020、10025、10026、10030、10040、10050、10060、10061、10062、10063、10064、10065、10066 | 13 | 遗留站点规则：Reddit、BBC、Mastodon、Twitch、Pinterest、HuggingFace、Spotify、Brave Search、Guardian、DW、Tumblr media、Tumblr、Dropbox（子域见上表） |
   | Override | 10070 | 13 域 → 10 个 IP | Meta 直连 IP 覆盖；`57.144.26.1`、`57.144.26.34` 只是已记录的两个例子，线上共 10 个 IP |
   | Override | 10071 | 1 域 → 2 个 IP | NodeLoc 直连 IP 覆盖，节点在香港 AS136907；用途为推测性记录，未确认前不按遗留规则自动删除 |
   | Resolve | 20000 / 20001 | 99 + 22 域 | 国内域名分流到 DNSPod（见下第 4 点）；`maimai.cn` 在两条中重复出现，属冗余，可作后续清理候选 |

   合计 2 + 2 + 18 + 2 = 24 条。注：遗留 13 条的逐条优先级编号、Meta 10 个 IP、NodeLoc 2 个 IP/AS、Resolve 重复项、9990/10000 的类型选择器与目标等细节据基线快照记录，成员逐值以控制台为准、未逐项复核。
4. 国内分流：Gateway → Resolver policies，选择器 Domain 或「Content categories」匹配国内域名，上游填 `119.29.29.29`。DNSPod 会遵从 ECS；阿里 DNS 实测会把淘宝解析到海外。线上为两条 Resolve 规则（20000 / 20001，合计 99 + 22 域，`maimai.cn` 两条重复）；该分流在免费版上是否实际生效未验证，不要把它当作已确认生效的路径。
5. 内容分类会误拦正常站，用优先级高于 Block 的两条 Allow 放行：700 为父域范围放行（清单 1 项，按父域匹配、含子域），尚未收窄，收窄待 Leo 确认清单，不要当作已收窄到确切自有子域；750 是误拦放行名单（本例 62 域），两者都排在安全/广告拦截（1000/1001）之前。最初只放行百度等国内站（baidu.com、shifen.com、wshifen.com）与少数开发服务；2026-12-18 审计 246 个候选域名，136 个被拦回 `0.0.0.0`、另 ping.pe 回空答案，其中广告/追踪 90 个保留拦截，误拦 47 个加入 Allow——VPN/代理 17 个（wireguard.com、openvpn.net、torproject.org 等，整类被分进代理类别）、IP 工具 3 个（ifconfig.me、ip.sb、ping.pe）、开发/分析 24 个、salesforce.com、plex.direct、safebrowsing.apple 3 个——Allow 名单由 15 个扩到 62 个。注意 bootcdn.net、plex.direct、footprintdns.com、nr-data.net、safebrowsing.apple 裸域上游本无 A 记录（或回 `0.0.0.0`），放行是否生效看子域（如 cdn.bootcdn.net）。`scripts/check-gateway.sh` 的 `ALLOW_DOMAINS` 是这条规则的哨兵子集（每类取代表），任一回 `0.0.0.0` 或空答案即 FAIL，避免下次误拦靠人肉发现。
6. 可选：保留一组 Override 把 CF 站点指向开代理的子域，给只用 Gateway、不用 doh-server 的设备兜底（具体客户端是否查询、采用 HTTPS 记录未验证，不应当作 DoT 必然拿不到 HTTPS 记录）。线上已有 9990/10000 两条 CF ECH 规则承担这件事（HTTPS 类型与其他类型分别 CNAME，见上表）；同名不一致时对直接设备的 ECH 是否生效未实测。

### 取 IP
用 wire 格式 DoH 带 ECS（例如联通 `112.96.51.0/24`）查询公共 DNS，取返回的 A 记录。dnspython 示例：

```python
import dns.message, dns.edns, base64, urllib.request
q = dns.message.make_query("www.theguardian.com", "A", use_edns=0,
        options=[dns.edns.ECSOption("112.96.51.0", 24)]); q.id = 0
u = "https://dns.google/dns-query?dns=" + base64.urlsafe_b64encode(q.to_wire()).decode().rstrip("=")
req = urllib.request.Request(u, headers={"accept": "application/dns-message"})
print(dns.message.from_wire(urllib.request.urlopen(req).read()).answer)
```

加规则前要验证两件事：
1. 用 `scripts/probe-cn-reach.sh <IP>` 确认这个 IP 在国内可达。
2. 在 GitHub runner 上用 `scripts/probe-h3.py` 验证每个（主机名，IP）组合的证书和 h3，输入格式为每行一个 `host ip`。有 HTTP 代理的沙箱发不了 UDP，`curl --resolve` 在那里也不生效，所以这一步不能在沙箱里做。

## 二、doh-server 侧

先按 README「需要 Service Binding 或想把域名写进配置」一节，从 `wrangler.prod.example.toml` 复制出 `wrangler.prod.toml`（该文件已被 gitignore），再在它的 `[vars]` 里写：

```toml
DOH_UPSTREAM = "https://<id>.cloudflare-gateway.com/dns-query"
DOH_FALLBACK = "dns.google"   # Gateway 出错时回退
ECS = "on"                    # 把客户端 /24 带给 Gateway，国内站才能分流到国内节点
STEALTH = "1"
```

注意变量优先级：用 `wrangler.prod.toml` 部署时，同名 `[vars]` 以该文件为准。下面只列 Gateway 部署需要改的几项，不要把模板 `[vars]` 整段替换成只剩这几项——模板里的 `BEST_IP_URL`（优选池地址）在用优选池时不能丢，丢了会改走别的取值来源、没有池可用时回退上游 IP。

`ECH_PATH` 用 `wrangler secret put ECH_PATH` 设置。部署：`wrangler deploy -c wrangler.prod.toml`。

工作方式：doh-server 先向 Gateway 查询 A 记录，判断是否 CF 站点（被 Gateway CNAME 到 DNS-only 子域、且 IP 属于 CF 段的也算）。是 CF 站点时，自己合成同名 HTTPS 记录（ech + alpn + 优选 IP 提示）和 A 记录；不是 CF 站点时，原样透传 Gateway 的应答，包括它的 h3 改写和国内分流结果。如果 Gateway 没有给出 HTTPS 记录，或者只给了仅含 `ipv4hint`、不带 alpn 的记录（覆盖 IP 规则），doh-server 会合成或补上 `alpn=h3,h2`（见 README 里的 `H3_ALL`；`?isp=cm` 在默认 `ECH_ALPN_BY_ISP` 下只用 h2，不补），所以 Gateway 主要处理「必须换 IP」的站点；上游已有 HTTPS 记录但不含 h3 的站点（含裸 `1 .` 记录）不会被补 h3，仍需 Override。 优选池与 ECHConfig 刷新失败时按负缓存退避（60 秒起翻倍、300 秒封顶）重试；未超过续用上限（`STALE_MAX_AGE_MS`，默认 60 分钟）的旧池/旧 ECHConfig 继续用，超过上限丢弃降级（负缓存命中返回旧值前同样查年龄，超限当场清掉旧值）：池回退上游 IP、ECH 不再注入旧 `ech`，解析照常（见 README「优选 IP」与配置表）。

## 三、客户端

Brave / Chrome「使用安全 DNS」→ 自定义：`https://<host>/<ECH_PATH>?isp=cu&no6=1`（电信用 `ct`，移动用 `cm`）。
- `no6=1`：只对 CF 站点生效，不合成 AAAA 记录，也不给 ipv6hint（v6 没有优选池，原生 v6 常被路由到很远的节点）。非 CF 站点仍然原样透传 Gateway 返回的 AAAA；如果要全局禁用 v6，需要在系统或浏览器里关掉。
- 纯 IPv6 隧道里改用 `?isp=cu&v6=1`，并且必须删掉 `no6=1`（两个同给时 `no6` 优先，`v6` 不生效）。`v6=1` 只动 AAAA：绕过 Gateway 的 Override（CNAME 到只有 A 记录的主机、Override IP 规则都会让 AAAA 为空），经 `DOH_FALLBACK` 拿真实 AAAA（走缓存，独立键、TTL 按上游应答，不每次回源 fallback）；A 和 HTTPS 查询与直连时完全一样。切回直连时把 `v6=1` 换回 `no6=1`。前提：doh-server 的主机名本身要有 AAAA 记录，否则隧道里连 DoH 都连不上；本身没有真实 AAAA 的站点（如 github.com）在纯 v6 隧道里仍然打不开，需要 DNS64 合成地址，那不在本方案范围内。
- 主机名不要带 doh、dns 这类字样，也不要公开 `/dns-query` 路径（容易被按 SNI 阻断），所以要开 STEALTH。

## 四、自检

`.github/workflows/gateway-check.yml` 每 6 小时跑一次 `scripts/check-gateway.sh`（cron `20 */6 * * *`）：

| 名称 | 类型 | 内容 |
|---|---|---|
| `GW_DOH` | Variable | Gateway 的 DoH 地址 |
| `MIRROR_URLS` | Variable | 镜像地址，用空格分隔，要求返回 200（可选） |
| `DOH_ECH_URL` | **Secret** | `https://<host>/<ECH_PATH>`，含密钥路径，所以必须设为 Secret（可选） |

`GW_DOH` 必须是 **Variable**（不能存成 Secret）：工作流只读 `vars.GW_DOH` 注入脚本。若缺失或误存为 Secret，`GW_DOH` 为空，班次会打印 "skipping" 并以成功（exit 0）结束——看起来全绿、其实根本没查，排查时先确认变量存在且类型正确。

设置 `DOH_ECH_URL` 后，脚本会经 doh-server 检查 ECH 域名：同名 HTTPS 记录要带 ech，并在 runner 上用返回的优选 IP 发请求，确认没有 1034。还会用 `v6=1` 查 `V6_DOMAINS`（默认 `www.google.com www.facebook.com`，都是 AAAA 被 Override 吃掉、但真实 AAAA 存在的站）的 AAAA，要求拿到真实 AAAA 且应答标记 `info.v6`，盯住纯 IPv6 隧道模式不被改坏。

个别域名经优选池 IP 从 runner 连接会回 1034、但真实客户端正常（例如 nodeseek.com，2026-12-15 起）：脚本对这类域名把 1034 记为 `warn` 不挂整班，名单由 `DOH_1034_WARN` 覆盖，默认 `nodeseek.com`；同名 ech 缺失、连接超时等其他失败照样 FAIL。2026-12-17 曾试过给 Worker 加 `ECH_EXCLUDE=nodeseek.com` 走透传，自检变绿但手机端接口挂掉，当日回滚——真实使用优先于自检好看。

## 五、DNS 做不到的
- 按 IP 判断地区的服务（Gemini 1060、ChatGPT 登录、Claude）：只能走代理。
- 不在 CF 上、也不支持 h3 的站点：TCP 握手时域名以明文出现在 SNI 里，会被重置，所以只能反代（见 `mirror/`）或走代理。
- IP 本身被封、又没有其他节点的服务（Telegram 等）：只能走代理。
- DuckDuckGo 屏蔽 Workers 出口，Startpage 有人机验证，反代都不可用；可以改用 Brave Search（h3）或 Ecosia（在 CF 上，自动 ECH）。
