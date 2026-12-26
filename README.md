# ip-lookup

查询 IP 的类型（家宽 / 移动 / 机房 / CDN / 教育 / 企业 / 政府）、用途标记（Tor、VPN、代理、iCloud 专用代理、商业租赁网段、爬虫、公共服务、任播）、原生或广播、纯净度评分、**人机流量探测及比例分布**，以及同网段邻居信誉、伪家宽流量方向核验、地理位置、ASN、路由、注册信息等资料。

部署后通过自己的域名访问；以下命令以 `ip.example.com` 为例。

```
curl ip.example.com              # 查询自己的出口 IP（含人机流量与当前客户端探测），纯文本
curl ip.example.com/8.8.8.8      # 查询指定 IP
curl ip.example.com/json/8.8.8.8 # 完整 JSON
```

## 客户端自查与统计口径

打开 `/#client` 可单独查看“我的客户端”。页面把原始 HTML 导航、最近一次本人查询和主动刷新分开展示。直接打开该页不会发起 IP 查询、地图、STUN 或第三方探测。浏览器可见的屏幕、能力、语言和计时保留在本页；详细平台提示、本站存储测试、五次本站请求及位置对照需单独点击。位置对照需有本人出口定位和浏览器授权，只在本机计算距离范围。

窗口缩放、屏幕方向和网络状态变化会更新本机读数，保留已有检测结果。导航性能显示首字节与首次内容绘制；最近查询按快速、完整两个阶段列出耗时、协议及失败原因。浏览器若未提供资源计时，相关字段会留空。五次本站请求可以中途停止，成功率以已完成的请求为分母，耗时统计只用成功样本。停止多目标联测也会保留已完成的结果。

`GET /api/probe?tls=0` 只刷新本站请求，不做 443 回探。`request_probe.proto` 为 Go 收到的协议；`request_probe.info.http`、`tls`、`alpn` 表示直连或可信入口所见。出口 443 回探与外站协议仅代表各自路径。`method=heuristic` 表示规则判断，旧字段 `human_share`、`automation_share` 仅为兼容保留，不代表概率，不参与 IP 评分。

默认不读取新增的入口头。使用本机反代时，先按 `deploy/nginx.conf.example` 在 HTTP 和 HTTPS 两处覆盖全部 `X-Edge-*` 请求头，确保 Nginx 支持相应变量（`$ssl_alpn_protocol` 需要 1.21.4+），执行 `nginx -t` 并重载。然后启用 `TRUST_PROXY=1` 和 `TRUST_EDGE_METADATA=1` 并重启服务。仅信任回环对端；有前置 CDN 时入口数据描述 CDN 回源。未配置时入口字段留空。

网页每次查询生成独立的 `X-Lookup-ID`。相同域名、来源、目标与编号的一对成功 fast/full 在一分钟内只计一次查询，两个请求都计入请求量。未携带编号的单次调用各自计数。总请求包括统计范围内的页面、查询、探测和失败请求。终端分布、耗时和 IP 汇总均从全站最近 1,000 条请求中按域名筛选。IP 汇总按实际请求数排序，展示前 100 项。服务端耗时按请求类型列出样本数、平均值、P50、P95 和 HTTP 错误率（状态码 ≥ 400）。耗时包含失败请求，分位数取排序后对应百分位向上取整的样本。

独立 IP 按 UTC+8 每日、每域分别用 4,096 个 HyperLogLog 寄存器聚合，合并最近 7/30 日估算去重 IP（大样本相对标准误差约 1.6%），重启后可继续合并。升级前的每日计数仍可查看，跨天估算不累加旧数字，缺少寄存器时标示覆盖不完整。历史汇总没有查询配对编号，不能追溯合并。HLL 访客摘要使用独立的 `site-usage.key` HMAC，数据备份需与 `site-usage.json` 一起保存（文件权限 0600）。密钥缺失或不匹配时需恢复同一份备份中的两个文件。

## 工作方式

「网络信息」新增两种逐项观测，复用原有查询，不增加公共接口调用或 DNS 预算：

- **路由起源**：`network.bgp_origins` 列出 RIPE RIS 在相同精确前缀上观察到的所有起源 ASN（排序、去重）。多起源不等于劫持，不因此扣分；RPKI 只对应 `network.rpki_asn` 与 `network.rpki_prefix` 这一对，不代表其他起源。
- **正反向 DNS 核验**：`network.fcrdns_checks` 显示每个 PTR 名称是否回指原 IP、指向其他地址、无同族记录、查询失败或未核验。最多正查三个去重名称，已有匹配即停止。任一匹配为 `fcrdns: true`，全部查实不匹配才为 `false`，无匹配且证据不完整时省略该字段。第三方提供的主机名不算已验证。

DNSBL 以有效回答为分母，错误、拒答单列；IPv6 不运行此组 IPv4 名单。离线名单未加载、未取得蜜罐计数和明确返回零分别展示。STUN 的公网反射候选才与同族 HTTP 地址比较，主机或中继候选不当成 STUN 出口。

正查只看到其他地址且含有基准测试地址（如本地 DNS 的 Fake-IP）时，逐项状态为 `benchmark_answer`，不能据此断言公网正反解不匹配。不为此自动更换解析器。

页面采用四层对称双栏情报版面，兼顾信息纵深与零重复秩序：第一层核心摘要卡左侧展示 IP 类型结论、ASN、经多源共识投票优选出的**单一最佳匹配地址**及原生/广播核验，右侧上方为 5 档语义纯净度圆环，下方紧接**人机流量比例面板**（含可选桌面端/移动端占比）；第二层直达安全核心，左栏为**风险与技术核验**（威胁综述三宫格、2×3 匿名/租赁/伪家宽核验矩阵与交叉审计说明），右栏为**IP 黑名单与同段脏邻居**（同 `/24` 或 `/48` 脏邻居 32 格密度谱、14 家实时 DNSBL、离线恶意黑名单库、垃圾注册与蜜罐遥测，以及公网暴露端口与组件/CVE 指纹）；第三层左栏为**业务场景可用性参考**（TikTok、社媒运营、AI 应用、免盾浏览 10 段量表及诊断说明），右栏为**实时连通与终端接口**工作台（支持按需内联展开 `:443` Reality 伪装与多目标分流实测，并提供 `curl` / JSON 一键复制）；第四层左栏为地理位置与按需地图，右栏统一收口 ASN 规模指标与 BGP 路由注册画像。手机上 IP 与评分圆环并排放在首屏。支持输入其他 IP、查我的 IP、复制地址。

Go 在首屏直接输出 IP，不等待在线评分，页面响应使用 `Cache-Control: private, no-store`。浏览器并发发起 `fast` 与 `full` 查询，先用快速查询呈现离线基础资料，再以完整结果更新。纯净度等待 `full` 结果，不先显示预设的 100 分；完整查询失败时保留 IP 和已经取得的基础资料，并将纯净度显示为未知（页面文案为“未能评估”）。

点击评分区的“评分详情”可查看本次 IP、扣分明细、原始风险读数和实际计分值、深度审计与流量信号、DNSBL 返回码与错误，以及来源状态和观察说明。详情按需打开，可关闭或按 Escape 返回；切换查询会关闭并清空旧详情。API 与 curl 纯文本继续提供详细结果；各数据源的响应状态和耗时在 API 结果的 `sources` 字段里。

首页默认不自动加载 `connection.js` 连接检测脚本，不自动执行 STUN 或向 ChatGPT、Claude 等目标发起连接探测。仅当用户主动点击「开始连接与 443 实测」按钮时，才按需运行服务端 `:443` 证书回探与浏览器多目标出口/DNS/WebRTC 探针。有效经纬度可用时，查询结果页会自动加载本站提供的 Leaflet 组件，并请求 OpenStreetMap 图块；地图仍会产生浏览器端的第三方请求，署名保留在地图控件中。

服务端每次查询会汇总四类检测能力，再由打分与流量评估规则得出结论：

- **离线数据与网段连带审计**：服务端按数据集定期检查更新（多数每天一次，Tor 出口每小时，代理与攻击源每 6 小时；带 ETag 的条件请求，没变就不重新下载）。Tor / 代理名单超过 3 天、滥用名单超过 7 天没有变化即停用，查询时直接读取本地文件，耗时在毫秒级。
  - 地理库：Merged-IP（合并了 GeoLite2、IPinfo Lite 和 DB-IP）、DB-IP Lite、ip2region。
  - AS 分类：bgp.tools 的 AS 分类和标签，以及任播前缀名单。
  - IP 名单：Tor 出口、iCloud 专用代理、VPN 与机房网段、公开代理、各云厂商官方网段、搜索引擎爬虫、Spamhaus DROP、FireHOL Level 1、IPsum、blocklist.de 爆破源、CINS Army 恶意扫描、GreenSnow、StopForumSpam 近 7 天垃圾源等，共 60 多份。
  - 同段邻居信誉密度：对所有已加载的滥用、公开代理、VPN 与 Tor 离线名单做区间并集去重，统计目标地址所在 `/24`（IPv4，共 256 地址）或 `/48`（IPv6）内的风险命中密度，识别“单 IP 未上榜但所在 C 段高度污染”的连坐风险。
- **在线接口**：使用匿名接口或已配置账户的额度，各接口设有超时和缓存，并按来源限制请求量。
  - 地理与网络类型：ip-api、ipwho.is、ip.sb、ipapi.is、ipinfo、IPinfo Blackbox v3、ipapi.co、IP2Location.io、纯真、百度。
  - 风险与威胁行为：proxycheck、ipyou、IPQuery、GreyNoise、StopForumSpam（垃圾注册/表单提交频次）、SANS DShield（蜜罐捕获扫描包与目标数）、AlienVault OTX（威胁脉冲，含基础设施白名单过滤）、Tor Onionoo（精确 Tor 出口/中继昵称及同网段节点）。
  - 可选 ipdata.co：直接查询目标 IP 的地理、ASN / Company 类型及 Tor、VPN、代理、中继、机房和滥用信号。只有显式安全相关布尔值或合法的 `trust_score` 才计入信誉覆盖。
  - 可选 Cloudflare Radar（`CF_RADAR_TOKEN`）：按自治系统（ASN）拉取近 7 天真实观测的 HTTP **真人 vs 自动化机器人流量占比**及**桌面端 vs 移动端流量分布**（按 ASN 缓存 12 小时）。未配置 Token 时，自动回退到基于多源行为与网络特征的信号推算模式，并在界面与 JSON `traffic.mode` 中明确区分。
  - 开放端口与同 IP 域名：Shodan InternetDB、HackerTarget。
  - 注册、路由、ASN 规模与租赁/伪家宽审计：RDAP（含 `autnum` 自治系统注册日期与企业注册主体）、RIPEstat（宣告前缀去重 IPv4 地址总量、路由可见度、RPKI、RIR 统计）、PeeringDB（预估带宽与互联规模）。自动识别 IPXO、InterLIR、Cloud Innovation、LARUS、Heficed 等商业地址租赁平台，并结合 PeeringDB 入出向流量比（`Heavy Outbound` / `Mostly Outbound`）核验“声称家庭宽带但呈现机房出向特征”的伪家宽网段。
- **DNS 查询**：反向解析并做正反解校验（FCrDNS），通过 Team Cymru 查 ASN，另查 14 个 DNSBL 黑名单（含 SpamCop、Barracuda、UCEPROTECT、DroneBL、blocklist.de、Mailspike、dan.me.uk Tor 等）。
- **实时人机特征与按需连接探测**：
  - 查询访客自身 IP 时，服务端实时核验本次 HTTP 握手的 `User-Agent`、`Sec-Fetch-*` 安全上下文、`Sec-CH-UA*` 客户端提示与系统一致性、语言压缩协商及正向代理透传头，结合浏览器端零外联环境检测（`navigator.webdriver`、自动化注入钩子、语言栈、无头视口特征）逐项展示当前连接的自动化标记与待核对项。
  - 用户点击「开始连接与 443 实测」后，服务端仅针对访客自身公网出口 IP 执行只读 `:443` TCP/TLS 握手，识别非大厂自治系统借用 Microsoft / Apple / Yahoo / Google / Cloudflare 等官网域名证书的 **VLESS-Reality / ShadowTLS 伪装节点**；同时浏览器按需加载 `web/static/connection.js` 并发检测双栈出口、Cloudflare / ChatGPT / Claude / 国内目标分流、DNS / EDNS 子网、WebRTC / STUN 候选与 TCP 系统指纹。

## 判定规则

- **类型**：每个数据源给出带权重的证据，同一数据源对同一结论只计一次，汇总库转载的名单不重复计，按总分最高者定类型。
  - CDN 节点在多数数据源里被标成机房，所以 CDN 先和机房合并比较，胜出后再按 CDN 证据细分。
- **家宽核验（`verdict.access`）**：类型为家宽或移动时，单独说明这个结论是否可靠，与纯净度分开。
  - `disputed`（存疑）：至少一个来源明确判定该地址为机房，或地址属于骨干网 AS 且没有任何家庭接入业务的证据。置信度降为低；有机房证据扣 25 分，仅骨干网扣 15 分。
  - `confirmed`（可信）：没有上述矛盾，且至少两个独立来源支持。ip-api.com 的“均为 false”只是没有发现，不计入。
  - `unverified`（待核实）：没有矛盾，但支持来源不足两个。
- **用途标记**：一个强证据（例如命中 Tor 官方出口列表或商业地址租赁商），或两个互相印证的中等证据，就会打上标记。
- **原生 / 广播**：比较 RIR 登记国家和地理定位国家，两者一致为原生 IP，不一致为广播 IP。
- **人机流量分布（`traffic`）**：
  - `mode = "radar"`：来自 Cloudflare Radar 对该自治系统近 7 天 HTTP 请求的实测统计（`human_pct` / `bot_pct` 及可选 `desktop_pct` / `mobile_pct`）。
  - `mode = "estimated"`：未配置 `CF_RADAR_TOKEN` 或该 ASN 无采样记录时，综合网络类型基线、PeeringDB 入出向流量比、爬虫/Tor/代理标记、StopForumSpam 垃圾提交、DShield 扫描包、OTX 脉冲及同 `/24` 脏邻居密度推算机器流量倾向，并列出命中的 `bot_signals`。
- **纯净度与语义色严格对应**：从 100 分开始扣分，扣分项包括 Tor/代理/VPN、机房、滥用记录、商业租赁网段、伪家宽流量冲突、同 `/24` 高密度风险邻居、DNSBL 命中和第三方风险分。
  - 分档与颜色对应：90–100 极度纯净（深翠绿）、78–89 纯净（健康绿）、55–77 一般（琥珀橙黄，提示存在机房或共享风险特征）、30–54 风险偏高（深橙红）、0–29 可疑（警示红）。
  - 场景评估：结合网络类型、原生性、地区可用性、黑名单与人机流量占比，对 TikTok、社媒运营、AI 应用及免盾浏览提供 10 分制参考评级。
  - ipdata 的 `threat.scores.trust_score` 越高越可信，以 `100 - trust_score` 转为风险读数；IPQuery 低基线读数（`<15`）与 ipyou 极低风险区间（`<20`）保留 `risk[].value` 原始读数并以 `effective_value: 0` 避免正常宽带误扣分。

评分包含 `score.data_status`（`complete` / `limited` / `unavailable`）与 `score.coverage`（`received` 为有效信誉源数，`total` 为本轮请求涉及的相关信誉源数）。只有实际返回、类型正确的安全相关布尔值或 0–100 风险读数（含 0）才计为有效信誉数据；地理或 ASN 数据、HTTP 200、空事件记录、DNSBL 子查询错误均不当作安全证据。`unavailable` 下的数值基线并非实测结果，网页和 curl 在此时显示未知（页面使用“未能评估 / 数据不足”）。

风险计分保留原始读数，并区分来源语义：GreyNoise 的 `unknown` 只表示观察到扫描、尚未判定恶意或安全，不生成固定风险 50，也不算有效的干净信誉检查；`benign` 不因良性活动生成风险 10；`malicious` 仍保留风险 90 和滥用证据。参见 [GreyNoise 分类说明](https://docs.greynoise.io/docs/understanding-greynoise-classifications) 与 [ipyou 风控值说明](https://ipyou.net/zh/wiki/ip-risk-score)。

## API

| 路径 | 说明 |
| --- | --- |
| `GET /api/lookup?ip=&mode=full\|fast` | 不传 `ip` 时查询访客自己（自动附带 `traffic.request_probe`）。`fast` 只用离线数据（<50ms），`full` 会加上在线接口和 DNS（最长约 10 秒） |
| `GET /json`、`GET /json/{ip}` | 等同于 `mode=full` |
| `GET /api/probe` | 对访客自身连接执行实时 HTTP 人机特征核验与公网出口 `:443` TLS / Reality 借证伪装探查（加 ?tls=0 可跳过 443；每客户端限流，443 结果带缓存，不接受第三方目标 IP） |
| `GET /api/ip` | 返回访客 IP |
| `GET /api/sources` | 返回各数据集的条目数、更新时间，以及在线接口的配额使用情况 |
| `GET /`、`GET /{ip}` | 浏览器访问返回网页，curl、wget、HTTPie 返回纯文本 |

查询别人的 IP 时，每个客户端（IPv6 按 /64 计）每分钟最多 20 次 full 查询。查询自己不受这个限制。

## 独立管理后台

在服务配置中将 `IP_ADMIN_PASSWORD_FILE` 指向只有服务可读的凭据文件（可用 systemd `LoadCredential`）。凭据文件支持三行键值格式（`gate_key: <随机令牌>`、`username: admin`、`password: <登录口令>`）或兼容单行随机长口令。配置 `gate_key` 后启用两层隐身防护：未携带正确 `?k=<gate_key>` 访问 `/admin` 直接返回 `404`，携带有效 `?k=` 解锁后展示管理员账号与密码登录页；登录后可在「账号安全」页直接在线修改密码、一键轮换 `?k=` 访问链接或解除防爆破封锁（持久化至 `DATA_DIR/admin-auth.json`）。未配置 `IP_ADMIN_PASSWORD_FILE` 时不启动后台，也不采集后台统计。

使用仓库提供的 `ip-lookup.service` 时，将凭据保存到 `/etc/ip-lookup-admin/admin.password`（`0600`），把 [`deploy/admin.conf.example`](./deploy/admin.conf.example) 安装为 `/etc/systemd/system/ip-lookup.service.d/40-independent-admin.conf`，执行 `systemctl daemon-reload` 后重启。该配置在私有运行目录生成 `0400` 副本，兼容使用 ACL 和 `0440` 传递原始凭据的 systemd 版本。使用此方式时不要在 `/etc/ip-lookup.env` 再设置 `IP_ADMIN_PASSWORD_FILE`，空值也会覆盖单元配置。

后台提供仪表盘、实时访问流、趋势与地区/运营商/客户端分布分析、在线配额与离线情报库监控及账号安全管理。按 UTC+8 自然日统计：磁盘 `DATA_DIR/site-usage.json` 仅持久化聚合计数、去重摘要和密钥标识（不落盘访客 IP、查询目标或原始浏览器标识）；最近 1,000 条实时访问明细仅驻留进程内存环形缓冲，重启即清空。管理、健康检查、静态资源及 /api/ip、/api/sources 不计入流量。

## 部署

编译需要 Go 1.27.1 或更高版本。离线数据约 330MB，放在 `DATA_DIR` 里，运行时内存大约 50 到 150MB。

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o ip-lookup ./cmd/ip-lookup
useradd --system --no-create-home --shell /usr/sbin/nologin iplookup
install -D -m 755 ip-lookup /opt/ip-lookup/ip-lookup
install -m 600 deploy/ip-lookup.env.example /etc/ip-lookup.env
install -m 644 deploy/ip-lookup.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now ip-lookup
```

在服务器本地更新用 `sudo deploy/update.sh`，加 `--ipdata` 可同时配置 ipdata.co 代理。

### 从 Mac 更新服务器

连接 Tailscale，在 Mac 的 `ip-lookup` 仓库根目录运行。脚本编译本地代码，默认通过 SSH 连接 `root@100.75.58.83`，沿用本机 SSH 配置。

```sh
git pull --ff-only origin main && bash deploy/publish-mac.sh
```

只检查服务器可运行 `bash deploy/publish-mac.sh --check`。它会检查 Linux 架构、`/opt/ip-lookup/ip-lookup`、`/etc/ip-lookup.env`、`ip-lookup.service` 和 curl，不编译、上传或重启。首次安装请按上面的步骤操作。

发布时，脚本会先执行相同的检查，再在 Mac 上编译 Linux amd64 或 arm64 程序，上传程序和 `deploy/update.sh`。更新前会备份旧程序；重启或服务器本机的 `/api/ip` 健康检查失败时自动回滚。

也可以指定 SSH 目标。要同时配置 ipdata.co 代理，第二个参数传入 HTTPS 地址，密钥在服务器终端隐藏输入：

```sh
bash deploy/publish-mac.sh 用户@服务器
bash deploy/publish-mac.sh root@100.75.58.83 https://代理地址
```

### 服务配置

服务首次启动时，会在后台用几分钟下载全部数据集。数据还没就绪时也能查询，只是缺少的数据会显示为空。nginx 配置可以参考 `deploy/nginx.conf.example`。环境变量说明见 `deploy/ip-lookup.env.example`：

- `CF_RADAR_TOKEN`（可选）：具有 `Account -> Cloudflare Radar -> Read` 只读权限的 Cloudflare API Token，配置后启用自治系统近 7 天实测人机流量与桌面/移动设备占比。
- `IPDATA_API_KEY`（可选）：保存在服务端私有环境文件中，按精确 IP 缓存 24 小时并自限每天 100 次请求。
- `IPDATA_URL` + `IPDATA_KEY`（可选）：经自建代理查询 ipdata.co，两者都填才启用，并取代 `IPDATA_API_KEY` 直连。地址必须是 https，密钥只放在请求头。超时 2.5 秒，成功结果缓存 24 小时；仅命中同网段缓存时只采用 ASN 与机构信息，VPN / 代理 / Tor 记为未测。失败或未测不影响评分覆盖。

## 验证

```sh
go test ./...
node --test web/connection.test.cjs
CHROMIUM_PATH="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" node --test web/app.ui.test.cjs web/admin.ui.test.cjs
```

浏览器测试需要已安装的 Playwright 与 Chromium / Chrome；支持通过 `CHROMIUM_PATH` 指定浏览器，不自动下载依赖。首页测试使用合成数据验证首屏 IP、摘要与人机流量及多维审计、地理及网络资料、纯净度等待、失败及数据可用性状态、查询与复制操作、按需主动探测与 `:443` Reality 伪装核验、地图按需加载、评分详情及 393px / 390px 手机首屏布局。

## 数据来源与许可

本项目代码采用 MIT 许可。数据不随代码分发，由服务端从各来源下载，使用时请遵守原始许可：

- GeoLite2、IPinfo Lite（经 Merged-IP 合并）：CC BY-SA 4.0。DB-IP Lite：CC BY 4.0。
- ip2region：Apache-2.0。lord-alfred/ipranges：CC0。axpwx/IP-Data、monosans/proxy-list：MIT。stamparm/ipsum：Unlicense。proxifly/free-proxy-list：GPL-3.0。
- X4BNet/lists_vpn、FireHOL（含 blocklist.de / CINS Army / GreenSnow / StopForumSpam 子集）、bgp.tools、Spamhaus DROP、各云厂商网段：按各自网站的使用条款。
- 地图：Leaflet 1.9.4（BSD-2-Clause，随代码放在 `web/static/vendor/leaflet/`），底图来自 OpenStreetMap（ODbL）。
- ip-api.com 的免费接口仅限非商业用途，商业部署需要购买它的 Pro 版，或者从 `internal/sources/all.go` 中移除这个数据源。
