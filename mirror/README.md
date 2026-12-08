# site-mirror

只读反代，用于 ECH / h3 直连都到不了的站点。子域前缀到上游的映射见 `worker.js` 的 `MAP`；页面里出现的上游地址会改写成镜像子域，并去掉 CSP、HSTS 和 report-to，cookie 去掉 domain。

- 不支持登录，仅自用；对维基等站点存在 ToS 风险。
- DuckDuckGo 屏蔽 Workers 出口（html/lite 522，主站搜索报错），Startpage 卡在人机验证，所以都不能用；映射保留，便于以后换出口。
- 部署：见 `wrangler.example.toml`。
