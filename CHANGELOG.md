# 更新记录

## 2026-12-26 客户端自查与统计修正

- 新增“我的客户端”，区分原始导航、查询 API、可信入口、回源和外站；本机读数不回传。人机检查改为证据列表。
- 多目标检测补充协议、用时、状态和分类依据。本站握手、多目标联测、本人出口 443 可分别触发。
- 合并网页同一次查询的 fast/full，单列实际请求量。共享出口展示终端分布；按日和域名合并估算近 7/30 日独立 IP。
- 入口协议透传需先更新 Nginx 两个 location，再启用 TRUST_EDGE_METADATA=1。

## 2026-12-26 ipdata.co 代理接入

- 新增 `IPDATA_URL` / `IPDATA_KEY`：经代理查询 ipdata.co，启用后取代直连源，避免同一家投两票。
- `scope=network` 只采用 ASN、机构与类型；`null` 一律按未测处理，不计入信誉覆盖。
- `asnType` / `companyType` 为 `hosting` 或 `threat.datacenter=true` 判为机房；`datacenter=false` 不作为家宽证据。
- 429 暂停到 UTC 0 点；401 记录告警并暂停 1 小时；失败不影响其他来源和评分。
- 同一 IP 的并发查询合并为一次上游请求。
- 新增 `deploy/update.sh`：一键更新、配置 ipdata 代理并验证，启动失败自动回滚。
- 新增 `deploy/remote.sh`：在 Mac / Linux 本机编译、上传并更新服务器。

## 2026-12-26 数据准确性

用公开真值实测后修正。真值为 Tor 官方中继目录，以及 RIPE Atlas 标注为家宽 / 机房的 2366 个探针（位置由探针主人填写，本身有少量错误）。

### 修正

- **Tor 中继不再误判为出口**：Merged-IP 的 `is_tor` 覆盖所有运行中的中继，原先 5915 个非出口中继有 5905 个被标成「Tor 出口」并扣 60 分。现在只有 Tor 官方名单能确认的出口才计分，中继记入 `audit.activity.tor_relay`；目录确认只是中继时，忽略其他来源的 Tor 标记。Shodan 的 `tor` 标签降为需要佐证。
- **同源证据不重复计票**：Merged-IP 已并入 X4BNet、iCloud 专用代理和 bgp.tools 任播前缀，命中这些名单时不再把它的 `is_vpn` / `is_hosting` / `is_cdn` 当成第二个独立来源。
- **国家核对**：至少 5 个独立来源投票、三分之二以上一致时，可以推翻 Merged-IP 的国家。32 个离线库互相冲突的地址，正确数由 18 升到 28；抽查的 16 个原本正确的地址无变化。原生 / 广播判定随之更准。
- **城市核对**：过半来源落在 50 公里内、而当前坐标在圈外时，改用多数位置。按坐标而不是名字比较，不受语言影响；中国大陆仍以 ip2region 为准。
- 补城市时同步更新坐标，不再出现「城市是 A、地图指向国家中心」。
- 在线来源按返回先后写入，平票时同一 IP 的结果会变；现在固定排序。
- 同段邻居：名单同时含 `x.x.x.0/32` 与 `x.x.x.0/24` 时只数到 1 个地址，现在按外层网段计。
- rDNS：`telecolombia` 不再因含 `colo` 判为机房，`g1` 不再判为移动网络。
- OpenDNS 的 IPv6 地址原先写成整个 `2620:119::/32`，改为具体地址。
- 补充 `3fff::/20`、`5f00::/16`、`64:ff9b::/96` 三段特殊用途地址。

### 新增

- 云厂商（DigitalOcean、Linode、Vultr）与 iCloud 专用代理自己发布的 geofeed（RFC 8805）用于定位，优先级最高。
- 数据集：Tor 出口（Onionoo，含 IPv6）、bgp.tools 任播前缀（精确到前缀，原先只有 AS 级标签）。
- `geo.basis`：`geofeed` 或 `consensus`，说明位置依据；沿用 Merged-IP 时省略。
- 名单时效：Tor 出口、公开代理超过 3 天、滥用名单超过 7 天内容没有变化就停用，`/api/sources` 显示 `stale`。Tor 出口改为每小时检查，代理和攻击源每 6 小时。
- 名单条目突然少一半以上时保留旧数据，3 天后仍如此才接受。

### 借鉴

- [ipanalytics/GeoForge](https://github.com/ipanalytics/GeoForge)：多源共识、按距离比较、运营商 geofeed 优先。只参考思路，没有使用其代码。
- [NetworkCats/Merged-IP-Data](https://github.com/NetworkCats/Merged-IP-Data)：据其构建代码确认各标志的真实来源。
- 评估后没有采用：geolocatemuch 的 geofeed 汇总（77 万条）。在 379 个重合样本上国家正确 372 个，不如现有的 374 个。
