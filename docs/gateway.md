# 联合 Zero Trust Gateway 使用（推荐架构）

doh-server 单独使用时就能做 CF 站点的 ECH 改写。默认上游 cloudflare-dns.com 不支持 ECS，国内站不会分流回国内节点；换成支持 ECS 的上游（如 README 里 `DOH_UPSTREAM=dns.google` 加 `ECS=on`）可以解决这一点。但无论用哪个上游，都没法给非 CF 站点（Google、Reddit 这类）注入 h3，也没法按域名指定解析器。
Cloudflare Zero Trust 免费版的 Gateway DNS 正好补上这两块。两者串起来用：

```
浏览器 ──DoH──> doh-server (<host>/<ECH_PATH>?isp=..&no6=1)
                  │  CF 站点：同名 HTTPS 记录 + 实时 ECHConfig + 优选 IP（自动，不用列清单）
                  └─上游──> Gateway DoH (<id>.cloudflare-gateway.com/dns-query)
                              │  非 CF 站点：Override 规则 → 自有子域上的 A + HTTPS(alpn=h3)
                              │  国内域名：Resolver 规则 → DNSPod 119.29.29.29（带 ECS）
                              └─ 其他：Cloudflare 递归
```

为什么不只用 Gateway：Gateway 的 Override 只能把一个名字 CNAME 到另一个主机名，HTTPS 记录和 A 记录分别指向不同子域时，名字对不上，Chromium 不会启用 ECH，明文 SNI 会被重置。doh-server 负责合成同名记录，所以 ECH 交给它，Gateway 只管 h3 和分流。

## 一、Gateway 侧

1. Zero Trust 控制台 → Gateway → DNS locations，新建一个 location，记下 DoH 地址 `https://<id>.cloudflare-gateway.com/dns-query`。
   - 打开 EDNS Client Subnet。
   - 不要绑定源 IP 限制 DoH（doh-server 从 Workers 出口访问，源 IP 不固定）。
2. 在自己的 zone 里为每组站点建一个 **DNS-only（灰云）** 子域，写 A 记录和一条手写的 HTTPS 记录：
   - A：目标 CDN 的节点 IP（用带国内 ECS 的查询取离国内近的节点，见下文「取 IP」）。
   - HTTPS：`1 . alpn="h3"`。
   - Fastly 的 IP 按客户区分，所以每个使用 Fastly 的站点都要单独建一个子域，不能共用。
3. Gateway → Firewall policies → DNS，按站点建 Override 规则（选择器 Domain，动作 Override，目标填上一步的子域）：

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

   不要放进 Google 组的：go.dev、kaggle.com、firebaseapp.com、web.app（在 GFE IP 上证书校验失败）。
   不支持 h3 的（加了反而更差）：imgur、nytimes、CloudFront 上的 nicovideo/soundcloud/flickr/deviantart/reuters/wsj、Akamai 上的 voa/rfa/steam。
4. 国内分流：Gateway → Resolver policies，选择器 Domain 或「Content categories」匹配国内域名，上游填 `119.29.29.29`。DNSPod 会遵从 ECS；阿里 DNS 实测会把淘宝解析到海外。
5. 广告分类可能误拦百度（baidu.com、shifen.com、wshifen.com），用一条优先级更高的 Allow 放行。
6. 可选：保留一组 Override 把 CF 站点指向开代理的子域，给只用 Gateway、不用 doh-server 的设备兜底（手机私人 DNS 走 DoT，本来就拿不到 HTTPS 记录，所以这组规则只对 DoH 有意义）。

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

加规则前，先在 GitHub runner 上用 `curl --resolve host:443:IP` 和 aioquic 对每对（主机名，IP）验证 TLS 证书和 h3（有代理的沙箱里 `--resolve` 不生效）。

## 二、doh-server 侧

先按 README「需要 Service Binding 或想把域名写进配置」一节，从 `wrangler.prod.example.toml` 复制出 `wrangler.prod.toml`（该文件已被 gitignore），再在它的 `[vars]` 里写：

```toml
DOH_UPSTREAM = "https://<id>.cloudflare-gateway.com/dns-query"
DOH_FALLBACK = "dns.google"   # Gateway 出错时回退
ECS = "on"                    # 把客户端 /24 带给 Gateway，国内站才能分流到国内节点
STEALTH = "1"
```

`ECH_PATH` 用 `wrangler secret put ECH_PATH` 设置。部署：`wrangler deploy -c wrangler.prod.toml`。

工作方式：doh-server 先向 Gateway 查询 A 记录，判断是否 CF 站点（被 Gateway CNAME 到 DNS-only 子域、且 IP 属于 CF 段的也算）。是 CF 站点时，自己合成同名 HTTPS 记录（ech + alpn + 优选 IP 提示）和 A 记录；不是 CF 站点时，原样透传 Gateway 的应答，包括它的 h3 改写和国内分流结果。如果 Gateway 没有给出 HTTPS 记录，doh-server 会合成 `alpn=h3,h2`（见 README 里的 `H3_ALL`），所以 Gateway 的 h3 规则只需要处理「必须换 IP」的站点，比如 Fastly 按客户区分 IP 的情况，以及需要选更近节点的情况。

## 三、客户端

Brave / Chrome「使用安全 DNS」→ 自定义：`https://<host>/<ECH_PATH>?isp=cu&no6=1`（电信用 `ct`，移动用 `cm`）。
- `no6=1`：只对 CF 站点生效，不合成 AAAA 记录，也不给 ipv6hint（v6 没有优选池，原生 v6 常被路由到很远的节点）。非 CF 站点仍然原样透传 Gateway 返回的 AAAA；如果要全局禁用 v6，需要在系统或浏览器里关掉。
- 主机名不要带 doh、dns 这类字样，也不要公开 `/dns-query` 路径（容易被按 SNI 阻断），所以要开 STEALTH。

## 四、自检

`.github/workflows/gateway-check.yml` 每 6 小时跑一次 `scripts/check-gateway.sh`（cron `20 */6 * * *`）：

| 名称 | 类型 | 内容 |
|---|---|---|
| `GW_DOH` | Variable | Gateway 的 DoH 地址 |
| `MIRROR_URLS` | Variable | 镜像地址，用空格分隔，要求返回 200（可选） |
| `DOH_ECH_URL` | **Secret** | `https://<host>/<ECH_PATH>`，含密钥路径，所以必须设为 Secret（可选） |

设置 `DOH_ECH_URL` 后，脚本会经 doh-server 检查 ECH 域名：同名 HTTPS 记录要带 ech，并在 runner 上用返回的优选 IP 发请求，确认没有 1034。

## 五、DNS 做不到的
- 按 IP 判断地区的服务（Gemini 1060、ChatGPT 登录、Claude）：只能走代理。
- 不在 CF 上、也不支持 h3 的站点：只能反代（见 `mirror/`）或走代理。
- DuckDuckGo 屏蔽 Workers 出口，Startpage 有人机验证，反代都不可用；可以改用 Brave Search（h3）或 Ecosia（在 CF 上，自动 ECH）。
