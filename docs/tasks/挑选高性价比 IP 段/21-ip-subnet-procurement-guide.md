# IPv4 网段采购、尽调与播发策略指南（面向 RU 等强审查环境）

> **沉淀日期**：2026-11-30（**最近更新**：2026-12-29，补充“近期租客 ASN 上游与短命刷段画像”反查规则及自动化脚本升级）  
> **适用范围**：为服务端节点（`sing-box-v1.13-server` / Sirius）租用或购买 IPv4 `/24` 网段（IPbnb、IPXO、Larus、LIR 直采等渠道），以及后续 BYOIP 播发与灰度验收。  
> **关联文档**：[20-latency-survival-and-protocol-design.md](20-latency-survival-and-protocol-design.md)（线上连通率表结构与按运营商拆解方法）

---

## 1. 核心结论与“一票否决”红线（买前 30 秒速查）

俄罗斯 2025~2026 年的 TSPU（深度包检测与动态流控）已从传统的“单 IP 公开名录封禁”演进为**不公开的大 CIDR（`/21`~`/18`）机房段拦截、16KB~20KB 连接截断与按运营商区域化丢包**。因此，**交易平台标注的 “Clean”（通常只查 Spamhaus/邮件黑名单）以及公开 RKN `reestr` 为 0 命中，完全不代表该段在俄罗斯可用。**

### 1.1 硬红线（一票否决 — 经 15 个 >90% 线上高连通率段回测零反例）

1. **沾过欧洲/主流高危 VPS 机房退租史**：历史 ASN 属于 WorldStream（`AS8315`/`AS25525`）、Vultr（`AS20473`）、Hetzner（`AS24940`）、OVH（`AS16276`）、DigitalOcean（`AS14061`）、Contabo（`AS51167`）、Scaleway（`AS12876`）、Datacamp/CDN77（`AS212238`）、M247（`AS9009`）、InterServer（`AS19318`）、Leaseweb、Aeza 等——**即便已拆成 `/24` 换到全新 ASN，仍会因历史大 CIDR 规则和归属库残留被连坐**。
2. **本段或同 `/20` 邻居大面积染毒 / 被大厂包夹**：本 `/24` 命中 RU 封禁库，或同一个 `/20`（16 个 `/24`）内有 **≥ 3 个邻居**（尤其是左右紧邻 `/24`）近期被上述大厂播过 / 在 RU 封禁库命中。**中间空出来的 `/24` 看似干净，实测极易被 TSPU 按 `/21` 或 `/20` 汇总连坐**（见 §2.3 `201.24.202.0/24` 实证；回测 15 个 >90% 段全部满足 `/20` 命中 ≤ 2）。
3. **敏感冲突地区 ISP 残留**：如乌克兰宽带商历史段（容易同时遭遇 RU 侧过滤 + MaxMind 长期残留 `UA`）。
4. **当前仍在被他方在 `/24`~`/20` 细粒度播发**：`prefix-overview` 仍有他人正在播发本 `/24`（如 `M247`），或前任机房的 `/22`~`/20` 路由尚未撤出（⚠️ 区分于 Larus `AS35916` 长期挂 `/14`~`/17` 大池兜底聚合，后者在回测中不影响 91%~95% 连通率）。
5. **近 6 个月前任短租客挂过俄区同行高危上游，或属“短命刷段大户” ASN**（2026-12-29 实战新增）：
   * **原理**：俄罗斯 TSPU 的 16KB 截断与运营商级 CIDR 丢包**不进公开黑名单**；IPXO 等平台最短租期仅 1 个月，大量俄区跨境代理/VPN 同行月租盲盒试跑后，一旦发现段被暗封就会满月弃段回流货架。仅看本段公开库为 0，极易接盘同行刚被打残的“隐性脏段”。
   * **上游硬红线**：近 6 个月内曾短期租用（1~3 个月）并退租本 `/24` 的前任 ASN，若其 BGP 上游包含 **Zenlayer（`AS62610`/`AS21859`/`AS29752`）、靠谱云（`AS138915`）或 OVH（`AS16276`）等**高危跨境/VPS 上游（如 2026-12-29 实查中的 `AS218780 KINGNIU`、`AS214483 FiberPower`、`AS137410`、`AS147281`、`AS152726` 等），**直接一票否决**。
   * **短命滚筒 ASN 硬红线**：反查该近期前任 ASN 自身近 6 个月（180 天）播发的全部 IPv4 前缀生命周期——若同时满足 **总播发前缀数 ≥ 30** 且 **≤45 天短命前缀占比 ≥ 60%（或平均存活天数 < 45 天）**，说明该 ASN 本身就是高频刷段/短命消耗大户（例如 `AS402265 Mutanet` 近半年播发 639 个 `/24`、100% ≤45 天退租、平均存活仅 `10.8` 天；`AS198584 PIO-Hosting` 播发 152 个、76.3% ≤45 天、平均 `44.6` 天），即便不走 Zenlayer 也应**直接淘汰**。
   * **对照正例**：稳定长持型中小 ASN（如 `AS211484` 半年播 46 段、平均存活 `100.5` 天、RU 封禁率 `3.1%`；`AS137517` 半年播 50 段、平均存活 `167.2` 天、RU 封禁率 `5.1%`，且均不走 Zenlayer/靠谱云/OVH）可放行进入后续核验。

### 1.2 软预警项（降级复核，不直接一票否决 — 经 15 段回测校准）

* **历史换手 ≥ 4 个 ASN**：需要**看“谁租过”而非只看次数**。如果是 IPXO + 欧美廉价 VPS 商反复倒手（如 `45.149.27`、`192.145.52`），直接淘汰；但若是 **AFRINIC/Larus 大池**（过去 6 年由普通企业/教育网/运营商/小众云轮租、未沾高危 VPS 大厂且同 `/20` 命中 ≤ 1），实测 8 个段换手 4~7 次照样跑出 **90.55%~95.15%**。
* **`ip-api` 标 `proxy=True` / `hosting=True`**：这是**商业反欺诈库视角**（影响访问欧美站点验证码/流媒体风控），**不直接等价于 RU TSPU 封禁**。实测 `107.148.66.0/24`（`AS36137 PEG TECH`）虽然 `proxy=True`，但在 51.5 万样本下 RU 连通率达 **93.22%**（其同 `/20` 在 RU 库为 0 命中、仅 PEG 自用未高频倒手）。若只追求 RU 通道连通率，此项记为**次级预警**而非硬淘汰；若同时要求低风控出口（ChatGPT/流媒体），再按硬条件过滤。

---

## 2. 线上实测对照与踩坑复盘（2026-11 真实数据）

以下结论全部来自 2026-11-30 对线上 19 个在跑 `/24`、同 ASN 对照段以及 IPbnb 市场 31 个在售 `/24` 的实查（RIPEstat BGP 历史 + RDAP + 莫斯科 `RRC13` Looking Glass + MaxMind / ip-api + 公开 RU 封禁聚合库）。

### 2.1 对照组 A：同 Zenlayer `AS62610` 上游，连通率相差 ~20 个百分点

| IP 段 | 归属 | 线上连通率 | 上游 / 莫斯科 `RRC13` 路径 | 历史出身与现状 |
|---|---|---|---|---|
| `149.170.180.0/24`<br>`149.170.182.0/24`<br>`149.170.183.0/24` | 外部 `ufo` | **95.32%**<br>**95.15%**<br>**92.11%** | `AS62610`（经 `AS21859` 德法骨干直达） | **2018~2025-10 连续 7 年属英国学术网 `AS786`（JANET）**，LEGACY 首次拆出，三库全为 `DE 柏林`，非机房 |
| `23.251.51.0/24` | 外部 `ufo` | **93.13%** | `AS62610`（经 `AS21859`） | ARIN 法兰克福段，非欧洲常见 TSPU 靶子 VPS 大厂 |
| **`83.98.210.0/24`**<br>**`89.30.146.0/24`** | **自有 `zenlayer`** (`AS218661`) | **74.40%**<br>**72.01%** | `AS62610`（经 `AS29752` SDN，带 `62610:174`） | **2018~2026-11-14 长达 8 年属荷兰 WorldStream（`AS8315`/`AS25525`）**，经 `IPBNB-MNT` 租出；`ip-api` 至今仍标 `WorldStream B.V.`；2026-11-03 切入时与 `AS8315` 父段重叠了 11 天 |

**现象特征**：`83.98.210` 和 `89.30.146` 平均延迟仅 `125~126 ms`，`500~1000 ms` 慢包占比仅 `1.1%`——说明**不是跨境拥堵导致的慢，而是“要么毫秒直通、要么干脆彻底不通”的二元截断**，高度符合 TSPU 按机房 CIDR 丢包/重置特征。

### 2.2 对照组 B：同 Kaopu `AS138915` 上游，小 ASN + AFRINIC 大池 vs 滚筒段 + 大 ASN

| IP 段 | 归属 | 线上连通率 | 当前 ASN（名下 v4 前缀数） | 历史出身 |
|---|---|---|---|---|
| `45.204.72.0/24`、`154.81.4/5.0/24`、`154.95.125.0/24` 等 8 段 | 外部 `sweetsugar` | **90.41% ~ 95.27%** | 拆散在 `AS218682`(**4个**)、`AS154711`(**6个**)、`AS218572`(**2个**) | **AFRINIC + Larus/CIL 大池**（母段长期 `AS35916`），不在欧美 VPS 机房名单内，均非 `hosting/proxy` |
| `103.23.109.0/24` / `131.143.243.0/24` | 外部 `sweetsugar` | **92.47% / 91.37%** | `AS152611`(**4个**) / `AS203023`(**4个**) | 分别出身 **台湾固网 `AS9924`（8 年正规 ISP）** 与 **1993 老 ARIN Legacy `/8`** |
| `107.148.66.0/24` | 外部 `sweetsugar` | **93.22%**（51.5万大样本；短窗曾88.7%） | `AS36137` PEG TECH (18) | **`ip-api` 标 `proxy=True`**，但仅 PEG 自用（2 个 ASN）且本段与同 `/20` 在 RU 封禁库均为 **0 命中**——证明 `proxy=True` 不直接等于 RU 封禁 |
| **`45.149.27.0/24`** | **自有 `red hat`** | **85.96% ~ 86.39%** | **`AS140666` Any Digital (222 个!)** | **2020~2025 属乌克兰 ISP `AS34661`（Briz）**，MaxMind 至今仍为 `UA`；2018 至今换过 **13 个 ASN**（经 IPXO/IPbnb 倒手 ReliableSite、VPSROBOT 等）；紧邻 `45.149.26.0/24` 在 RU 封禁库里 |

### 2.3 对照组 C（决定性铁证）：同厂商、同 ASN、同莫斯科 BGP 路径，相差 27.8 个百分点

| 维度 | `45.149.27.0/24`（**86.39%**） | `201.24.202.0/24`（**58.60%**） |
|---|---|---|
| 厂商 / ASN / 切入时间 | `red hat` / `AS140666` / `2026-11-19` | `red hat` / `AS140666` / `2026-11-17` |
| 莫斯科 `RRC13` 5 个 peer 路径 | 5/5 走 `AS138915 → AS140666` | **与前者逐字节完全一致** |
| RPKI / IRR / 平均延迟 | `valid` / 有 RIPE IRR / `133.74 ms` | `valid` / 有 RIPE IRR / `137.30 ms` |
| **同 `/20` 邻居污染度** | 仅 1 个邻居（`45.149.26.0/24`）在 RU 库 | **同 `/20`（`201.24.192.0/20`）16 个 `/24` 里有 11 个（69%）在 RU 库！** |
| **致命根因** | 自身历史杂，但邻居未被大厂包场 | 原巴西 `AS8167`（V.tal）`2026-03-19` 退网块；**2026-08-27 ~ 10-11 期间，Vultr（`AS20473`）把其左边 `.200/.201`、右边 `.203` 及同 `/20` 绝大部分全租走播过一遍**，`.202` 夹在 Vultr 雷区正中央被连坐！ |

> **实证教训**：同批次巴西 `AS8167`（V.tal）在 `2026-03-19` 流出的 `189.31.*`、`201.24.*` 在市场上非常多且便宜（~$86），但绝大部分已被 Vultr 和短租商挑烂；哪怕空出个别没被 Vultr 播过的 `/24`（如 `189.31.211.0/24`、`201.24.202.0/24`），也绝对不能抱侥幸心理去买。

### 2.4 15 个高连通率（>90%）线上段的规则回测结果（防止误杀校准）

用大样本窗口（15 万 ~ 158 万次探测）里的全部 15 个 >90% 高连通率段对本指南做回测，结果如下：

* **硬红线 100% 命中（15/15 零反例）**：
  * 全部 **0 个**出身欧美高危 VPS 大厂（WorldStream / Vultr / Hetzner / OVH / DigitalOcean / Contabo / Scaleway / M247 / Datacamp）；
  * 全部 **0 个**本段命中 RU 封禁库，且同 `/20` 邻居命中全部 **≤ 2**（11 段为 0、2 段为 1、2 段为 2）；
  * 全部 **0 个**出身乌克兰 ISP；全部 **0 个**塞进 200+ 前缀的共享大 ASN。
* **两类“历史并不纯白、但照样跑出 91%~95%”的段（已将对应规则校准为软预警）**：
  1. **`sweetsugar` 的 8 个 AFRINIC/Larus 段（90.55%~95.15%）**：过去 6 年真实换手过 **4~7 个 ASN**，且 `AS35916 MULTACOM` 至今挂着 `/14`~`/17` 大池聚合路由。它们依然高连通的原因在于**历任租客多为北美/亚太/非洲普通企业、教育网或小众云，从未进过 RU TSPU 重点拉黑的欧美 VPS 大厂，且同 `/20` 邻居命中全是 0~1**。
  2. **`107.148.66.0/24`（93.22%，51.5 万样本）**：被 `ip-api` 标了 `proxy=True`（`AS36137 PEG TECH`），但仅 PEG 自用未高频倒手，同 `/20` RU 库命中为 0。证明商业风控库的 `proxy=True` 影响目标站风控，不直接等于 RU TSPU 封禁。

---

## 3. 选段红黑榜（分级采购策略）

### 第一梯队：首选“一手剥离”的非机房段（目标连通率 92%~95%+）
1. **传统企业 / 学术科研 LEGACY 老段**：
   * 特征：2018~2025/2026 长期单一归属某大学、科研网或传统非托管企业（如英国学术网 JANET `AS786`、金融零售企业 NCR Voyix `AS14962`、沉睡多年无播发历史的 `130.78.*` 等），`status: LEGACY`，首次拆出上架。
   * 优势：从未跑过 VPS/VPN，几乎不可能躺在任何 TSPU 历史机房表里，往往价格反而更便宜（例如 2026-11-30 IPbnb 上 `135.126.47/50/53.0/24` 仅 $86.40，比同站 WorldStream 二手段 $90 和 IPXO 滚筒段 $122.40 更低）。
2. **正规非敏感国宽带/固网 ISP 一手退网段**：
   * 特征：长期单一归属本地电信运营商（如台湾固网 `AS9924`、英国 Sky `AS5607`、日韩/西欧/北美正规宽带商），且退网后尚未经过多轮短租。
   * 注意：**排除乌克兰 ISP**（如 `AS34661` Briz），避开被 Vultr/OVH 批量扫货的巴西 V.tal（`AS8167`）批次。

### 第二梯队：高性价比批量复制池（目标连通率 90%~95%）
* **AFRINIC / Larus（Cloud Innovation）等非欧美机房大池**（如 `45.192~222.*`、`154.81.*`、`154.95.*`）：
  * 优势：货源充足、成本较低；母段长期不在欧美主流 VPS 机房名单中，实测在 RU 连通率表现极稳。
  * 代价与用法：MaxMind 等商业库常显示 `SC`（塞舌尔）或非洲国家，对 RU 连通率基本无负面影响，但部分对地理风控严的欧美站点（如 ChatGPT、流媒体、金融类）可能会有偏差，需配合 **RFC 8805 GeoFeed** 或单独划分业务池。

### 黑名单：坚决避开的 7 类高危货源
1. **欧洲高危 VPS/独服大厂退租池**：`MNT-WORLDSTREAM`（`83.98.*`、`89.18.*`、`89.30.*`）、Hetzner、OVH、DigitalOcean、Vultr、Contabo、Scaleway、Datacamp/CDN77、M247、InterServer、Leaseweb、Aeza。
2. **被大厂连片扫货的 `/20` 夹心段**：如巴西 `AS8167`（V.tal）流出的 `189.31.208.0/20`、`201.24.192.0/20`，以及英国 Virgin Media 退网块中已被 OVH/Vultr/Leaseweb/Datacamp 扫占 5~8 个邻居的 `82.41.48/64/80.0/20`（2026-12-29 实查：本段看似仅 2 个 ASN，但左右已被 OVH/Datacamp 包夹）。
3. **IPXO/IPbnb 高频短租滚筒段**：如 2018 至今换过 5~13 个 ASN 的 `45.149.27.0/24`、`192.145.52/55.0/24`、`89.126.229.0/24`，以及伊朗 Shatel/TCI 经 IPXO 反复倒手的 `31.56~59.*`、`151.241~247.*`、`37.202.*`。
4. **近期经 Zenlayer/靠谱云/OVH 同行或“短命刷段大户”短租退回的疑似暗封弃段**：即便本段仅过手 1 家且公开 RU 库为 0，只要近 6 个月前任租客上游含 Zenlayer/靠谱云/OVH（如 `AS218780`、`AS214483`、`AS137410`、`AS147281`），或该 ASN 半年内挂大量前缀且平均存活 < 45 天（如 `AS402265` 平均 `10.8` 天、`AS198584` 平均 `44.6` 天），一律按疑似俄区暗封弃段避开。
5. **带 `proxy=True` 标签且业务要求低风控出口的段**（次级避坑）：如 `PEG TECH`（`AS36137`）历史段（`103.86.37.0/24`、`107.148.66.0/24`）。注意大样本下 `107.148.66.0/24` 的 RU 连通率仍达 93.22%，故该项只对“兼顾欧美网站/流媒体低风控”构成淘汰，不直接代表 RU 不可用。
6. **当前仍未停播 / 路由残留段**：如 `87.232.231.0/24`（上架时仍被 `AS9009 M247` 播发）。
7. **高价但脏的“伪精品”段**：市场标价高（如 $122 的 GB/TR 段，或 $98~$100 的 WorldStream/Leaseweb/Vultr 残段）完全不等于干净，必须以脚本尽调数据为准，不看标价和平台“Clean”徽章。

---

## 4. 下单前 6 步尽调 SOP 与自动化体检脚本

### 4.1 6 步核查门槛

| 步骤 | 检查项 | 通过标准 | 淘汰 / 预警条件 |
|---|---|---|---|
| **1. 查历史 ASN 与前租客画像** | RIPEstat `routing-history`（2018 至今）+ 近期租客 `asn-neighbours` & 半年 `routing-history(AS)` | 剔除路由泄漏噪声（`AS7029`/`AS8881`/`AS3549`/`AS9498` 等）后，无高危 VPS 大厂、无乌克兰 ISP；优选 ≤ 2~3 个 ASN 的一手剥离段；**近 6 个月曾细粒度（`/20`~`/24`）播发本段的前任租客，上游不含 Zenlayer/靠谱云/OVH，且非短命刷段大户** | **硬淘汰**：① 沾过欧美高危 VPS 大厂或乌克兰 ISP；② 近 6 个月前租客上游含 Zenlayer（`AS62610`/`AS21859`/`AS29752`）、靠谱云（`AS138915`）或 OVH（`AS16276`）；③ 近 6 个月前租客半年播发前缀 ≥ 30 且 ≤45 天短命占比 ≥ 60%（或平均存活 < 45 天）；**软预警**：换手 ≥ 4 家时须逐一核对租客背景（如 Larus 大池普通企业轮租可放行，IPXO 廉价 VPS 滚筒直接淘汰） |
| **2. 查当前播发** | RIPEstat `prefix-overview` + `routing-status` | `cur_asns = []`，且无 `/20`~`/24` 细粒度父段未撤 | **硬淘汰**：本段仍在播或细粒度父段重叠；**软预警**：`/14`~`/17` 大池母段聚合（如 Larus `AS35916`）属正常现象 |
| **3. 查 WHOIS / ROA** | RIPE/ARIN/APNIC/LACNIC RDAP & WHOIS | 确认 `mnt-by` 真实上游来源；确认平台支持签发精确 `/24` RPKI ROA 与 IRR | **硬淘汰**：`MNT-WORLDSTREAM` 等高危维护者；无法签精确 `/24` ROA |
| **4. 查多库归属** | MaxMind + `ip-api` + WHOIS `country` | 无敏感国（`UA`）或高危 VPS 名称残留；低风控出口优先 `hosting=False` & `proxy=False` | **硬淘汰**：归属库残留高危 VPS 大厂名称；**软预警**：`proxy=True`/`hosting=True` 影响目标站风控，但不直接等于 RU 封禁 |
| **5. 扫本段 + 同 `/20` 邻居** | `eduard256/russia-blocked-ips` + `antifilter.download` + `FireHOL L1/L2` + **同 `/20` 邻居 2026 历史 ASN** | 本 `/24` 命中 = 0；同 `/20` 命中 **≤ 1~2** 且左右紧邻未刚被 Vultr/OVH/WorldStream 播过 | 本段命中，或同 `/20` 有 ≥ 3 段命中 / 左右被大厂包夹 |
| **6. 上线前 RU 实测** | 从 RU 主流运营商发真实 TLS 流量（**≥ 100KB~1MB**） | 4 大运营商（MTS / MegaFon / Beeline / Rostelecom）固网+移动均无 16KB 截断且连通率 > 90% | 握手通但 16KB~20KB 断流，或某大运营商全挂 |

> **⚠️ 关于第 6 步的重要提醒**：不要只用 `ping` 或单次 TCP 握手 / `/generate_204` 验收新段！TSPU 的 **16KB 截断** 会在握手和前几个数据包全部放行后才掐断连接，必须下载 ≥ 100KB 载荷验证。

### 4.2 一键批量体检脚本（Python 3，零第三方依赖）

将候选 `/24` 填入 `CANDIDATES`（或经命令行参数传入），直接运行即可输出全维度红绿灯报告（含同 `/20` 邻居 RU 封禁密度与高危 ASN 预警）：

```python
#!/usr/bin/env python3
"""
IPv4 /24 买前尽调批量体检脚本（面向 RU 环境）
用法: python3 check_subnets.py 135.126.47.0/24 130.78.24.0/24
"""
import sys, json, collections, ipaddress, urllib.request, concurrent.futures
from datetime import date, timedelta

HIGH_RISK_KEYWORDS = (
    "worldstream", "hetzner", "ovh", "digitalocean", "vultr", "constant company",
    "contabo", "scaleway", "datacamp", "cdn77", "m247", "interserver", "leaseweb",
    "aeza", "ipxo", "briz", "breeze-network", "vpsrobot", "reliablesite",
)
# 常见全球路由泄漏噪声 ASN（统计历史换手次数时可人工识别剔除）
LEAK_NOISE_ASNS = {"7029", "8881", "3549", "9498", "15962", "32098"}
# 俄区跨境同行高频 BYOIP / 高危机房上游 ASN（用于反查近 6 个月前任租客的 BGP 上游）
SUSPICIOUS_UPSTREAM_ASNS = {
    "62610": "Zenlayer",
    "21859": "Zenlayer-ECN",
    "29752": "Zenlayer-SDN",
    "138915": "Kaopu",
    "16276": "OVH",
    "20473": "Vultr",
    "9009": "M247",
    "212238": "Datacamp/CDN77",
    "8315": "WorldStream",
    "25525": "WorldStream",
}

def fetch_any(urls, timeout=20):
    last_err = None
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read().decode("utf-8", errors="ignore")
        except Exception as e:
            last_err = e
    raise last_err

def fetch_json(url):
    return json.loads(fetch_any([url]))

def parse_cidrs(txt):
    out = []
    for line in txt.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        tok = line.split()[0]
        try:
            net = ipaddress.ip_network(tok if "/" in tok else tok + "/32", strict=False)
            if net.version == 4:
                out.append((net, tok))
        except Exception:
            pass
    return out

def build_octet_index(net_pairs):
    by8 = collections.defaultdict(list)
    for net, tok in net_pairs:
        fo = int(net.network_address) >> 24
        lo = int(net.broadcast_address) >> 24
        for o in range(fo, lo + 1):
            by8[o].append((net, tok))
    return by8

def find_overlaps(target_net, by8):
    o = int(target_net.network_address) >> 24
    return [tok for n, tok in by8.get(o, ()) if target_net.overlaps(n)]

def inspect_prefix(pfx):
    res = {"pfx": pfx}
    try:
        ov = fetch_json(f"https://stat.ripe.net/data/prefix-overview/data.json?resource={pfx}")["data"]
        res["cur_asns"] = [(a["asn"], a["holder"]) for a in ov.get("asns", [])]
    except Exception as e:
        res["cur_asns"] = f"err:{e}"
    try:
        rs = fetch_json(f"https://stat.ripe.net/data/routing-status/data.json?resource={pfx}")["data"]
        res["less_specifics"] = [(x["prefix"], x["origin"]) for x in rs.get("less_specifics", [])]
        v4 = rs.get("visibility", {}).get("v4", {})
        res["vis"] = f"{v4.get('ris_peers_seeing')}/{v4.get('total_ris_peers')}"
    except Exception as e:
        res["vis"] = f"err:{e}"
    try:
        rh = fetch_json(f"https://stat.ripe.net/data/routing-history/data.json?resource={pfx}&starttime=2018-01-01T00:00:00")["data"]
        hist = []
        for b in rh.get("by_origin", []):
            ps = []
            for p in b.get("prefixes", []):
                tl = p.get("timelines", [])
                if tl:
                    ps.append((p["prefix"], tl[0]["starttime"][:10], tl[-1]["endtime"][:10]))
            hist.append((str(b["origin"]), ps))
        res["hist"] = hist
    except Exception as e:
        res["hist"] = []
        res["rh_err"] = str(e)
    try:
        geo = fetch_json(f"https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource={pfx}")["data"]
        res["maxmind"] = [(l.get("country"), l.get("city")) for l in geo.get("located_resources", [{}])[0].get("locations", [])]
    except Exception as e:
        res["maxmind"] = f"err:{e}"
    try:
        wh = fetch_json(f"https://stat.ripe.net/data/whois/data.json?resource={pfx}")["data"]
        d = {}
        for rec in wh.get("records", [])[:1]:
            for kv in rec:
                k = kv["key"].lower()
                if k in ("inetnum", "netname", "country", "status", "mnt-by", "created", "last-modified", "source"):
                    d.setdefault(k, []).append(kv["value"])
        res["whois"] = d
    except Exception as e:
        res["whois"] = {"err": str(e)}
    return res

def inspect_recent_tenant_asn(asn, since_iso):
    """反查近期租客 ASN 的 BGP 上游及近 6 个月前缀存活分布（识别 Zenlayer/靠谱云同行弃段与短命刷段大户）"""
    info = {"asn": asn, "bad_upstreams": [], "total_v4": 0, "short45": 0, "short45_ratio": 0.0, "avg_days": 0.0}
    try:
        nb = fetch_json(f"https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS{asn}")["data"]
        nbs = {str(x["asn"]) for x in nb.get("neighbours", [])}
        if asn in SUSPICIOUS_UPSTREAM_ASNS:
            nbs.add(asn)
        info["bad_upstreams"] = [f"AS{a}({SUSPICIOUS_UPSTREAM_ASNS[a]})" for a in sorted(nbs & set(SUSPICIOUS_UPSTREAM_ASNS))]
    except Exception as e:
        info["nb_err"] = str(e)
    try:
        rh = fetch_json(f"https://stat.ripe.net/data/routing-history/data.json?resource=AS{asn}&starttime={since_iso}T00:00:00")["data"]
        days_list = []
        for b in rh.get("by_origin", []):
            for p in b.get("prefixes", []):
                if ":" in p["prefix"]:
                    continue
                tl = p.get("timelines", [])
                if not tl:
                    continue
                d1 = date.fromisoformat(tl[0]["starttime"][:10])
                d2 = date.fromisoformat(tl[-1]["endtime"][:10])
                days_list.append(max(0, (d2 - d1).days))
        if days_list:
            info["total_v4"] = len(days_list)
            info["short45"] = sum(1 for d in days_list if d <= 45)
            info["short45_ratio"] = round(info["short45"] / len(days_list), 3)
            info["avg_days"] = round(sum(days_list) / len(days_list), 1)
    except Exception as e:
        info["rh_err"] = str(e)
    return asn, info

def main():
    prefixes = sys.argv[1:]
    if not prefixes:
        print("用法: python3 check_subnets.py <cidr1> [cidr2 ...]")
        sys.exit(1)

    print("正在拉取 RU 封禁聚合库与 FireHOL 黑名单...")
    ru_by8 = build_octet_index(parse_cidrs(fetch_any([
        "https://cdn.jsdelivr.net/gh/eduard256/russia-blocked-ips@main/ip.txt",
        "https://raw.githubusercontent.com/eduard256/russia-blocked-ips/main/ip.txt",
    ])))
    af_by8 = build_octet_index(parse_cidrs(fetch_any(["https://antifilter.download/list/ip.lst"])))
    fh_by8 = build_octet_index(parse_cidrs(
        fetch_any([
            "https://cdn.jsdelivr.net/gh/firehol/blocklist-ipsets@master/firehol_level1.netset",
            "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
        ]) + "\n" +
        fetch_any([
            "https://cdn.jsdelivr.net/gh/firehol/blocklist-ipsets@master/firehol_level2.netset",
            "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset",
        ])
    ))

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(inspect_prefix, prefixes))

    all_asns = sorted({o for r in results for o, _ in r.get("hist", []) if o.isdigit()}, key=int)
    def get_holder(asn):
        try:
            return asn, fetch_json(f"https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}")["data"].get("holder", "")
        except Exception as e:
            return asn, f"err:{e}"
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        holders = dict(ex.map(get_holder, all_asns))

    # 收集近 6 个月内以 /20~/24 细粒度播发过候选段的租客 ASN，批量反查其上游与半年短命率
    since_6m = (date.today() - timedelta(days=180)).isoformat()
    recent_tenant_asns = sorted({
        o for r in results for o, ps in r.get("hist", [])
        if o.isdigit() and o not in LEAK_NOISE_ASNS and o != "834"
        and any(end >= since_6m and int(p.split("/")[1]) >= 20 for p, _, end in ps)
    }, key=int)
    tenant_profiles = {}
    if recent_tenant_asns:
        print(f"正在反查 {len(recent_tenant_asns)} 个近期租客 ASN 的上游与近 6 个月存活分布...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            tenant_profiles = dict(ex.map(lambda a: inspect_recent_tenant_asn(a, since_6m), recent_tenant_asns))

    ipapi = {}
    try:
        payload = json.dumps([
            {"query": str(ipaddress.ip_network(p).network_address + 1),
             "fields": "query,countryCode,city,isp,org,as,hosting,proxy"}
            for p in prefixes
        ]).encode()
        req = urllib.request.Request("http://ip-api.com/batch", data=payload, headers={"Content-Type": "application/json", "User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=15) as r:
            ipapi = {prefixes[i]: x for i, x in enumerate(json.loads(r.read().decode()))}
    except Exception as e:
        print(f"⚠️ ip-api 批量查询失败（跳过商业库标签检查）: {e}")

    for r in results:
        pfx = r["pfx"]
        n24 = ipaddress.ip_network(pfx)
        n20 = n24.supernet(new_prefix=20)
        ru_ex = find_overlaps(n24, ru_by8)
        ru_20 = find_overlaps(n20, ru_by8)
        af_ex = find_overlaps(n24, af_by8)
        fh_20 = find_overlaps(n20, fh_by8)
        ia = ipapi.get(pfx, {})

        hard_flags, soft_flags = [], []
        if r.get("cur_asns"):
            hard_flags.append(f"仍在播发:{r['cur_asns']}")
        for lp, lo in r.get("less_specifics") or []:
            plen = int(lp.split("/")[1])
            if plen >= 20:
                hard_flags.append(f"细粒度父段未撤:{lp}(AS{lo})")
            else:
                soft_flags.append(f"大池母段聚合:{lp}(AS{lo})")
        real_asns = [(o, holders.get(o, ""), ps) for o, ps in r.get("hist", []) if o not in LEAK_NOISE_ASNS]
        if len(real_asns) >= 4:
            soft_flags.append(f"历史换手较多({len(real_asns)}个ASN，需核查租客背景)")
        for o, h, ps in real_asns:
            if any(k in h.lower() for k in HIGH_RISK_KEYWORDS):
                hard_flags.append(f"高危历史ASN:AS{o}({h})")
            # 近期细粒度租客的上游与短命滚筒排查
            if o in tenant_profiles and any(end >= since_6m and int(p.split("/")[1]) >= 20 for p, _, end in ps):
                tp = tenant_profiles[o]
                if tp["bad_upstreams"]:
                    hard_flags.append(f"近期租客AS{o}挂高危上游:{','.join(tp['bad_upstreams'])}")
                if tp["total_v4"] >= 30 and (tp["short45_ratio"] >= 0.60 or tp["avg_days"] < 45):
                    hard_flags.append(
                        f"近期租客AS{o}属短命刷段大户(半年{tp['total_v4']}段,≤45天占比{tp['short45_ratio']*100:.0f}%,均活{tp['avg_days']}天)"
                    )
        ia_text = f"{ia.get('isp','')} {ia.get('org','')} {ia.get('as','')}".lower()
        if any(k in ia_text for k in HIGH_RISK_KEYWORDS):
            hard_flags.append(f"归属库残留高危商:{ia.get('isp')}/{ia.get('org')}")
        if ia.get("proxy") or ia.get("hosting"):
            soft_flags.append(f"商业库标签:hosting={ia.get('hosting')},proxy={ia.get('proxy')}(影响目标站风控，不直接等于RU封禁)")
        if ru_ex or af_ex:
            hard_flags.append(f"本段命中RU库:{ru_ex or af_ex}")
        if len(ru_20) >= 3:
            hard_flags.append(f"同/20大面积染毒({len(ru_20)}段):{ru_20[:5]}")

        if hard_flags:
            verdict = "🔴 硬红线淘汰"
        elif soft_flags:
            verdict = "🟡 软预警(需复核租客/风控需求后决定)"
        else:
            verdict = "🟢 绿灯初筛通过(待补查同/20近期ASN+RU实测)"
        print("=" * 88)
        print(f"{pfx} | {verdict}")
        if hard_flags:
            print("  🔴 硬红线:", " ; ".join(hard_flags))
        if soft_flags:
            print("  🟡 软预警:", " ; ".join(soft_flags))
        print(f"  CurASN={r.get('cur_asns')} | Vis={r.get('vis')} | LessSpec={r.get('less_specifics')}")
        print(f"  Geo: MaxMind={r.get('maxmind')} | ip-api={ia.get('countryCode')}/{ia.get('city')} hosting={ia.get('hosting')} proxy={ia.get('proxy')} isp={ia.get('isp')} org={ia.get('org')}")
        print(f"  Whois: {r.get('whois')}")
        print(f"  历史ASN(不含泄漏共{len(real_asns)}个):")
        for o, ps in r.get("hist", []):
            tag = " [路由泄漏噪声]" if o in LEAK_NOISE_ASNS else ""
            tp_note = ""
            if o in tenant_profiles:
                tp = tenant_profiles[o]
                tp_note = f" | 半年画像: {tp['total_v4']}段, ≤45天={tp['short45']}({tp['short45_ratio']*100:.0f}%), 均活={tp['avg_days']}天, 高危上游={tp['bad_upstreams']}"
            print(f"    AS{o} ({holders.get(o)}){tag}: {ps}{tp_note}")
        print(f"  RU库: exact={ru_ex} | /20({n20})={len(ru_20)} {ru_20[:6]} | pureRKN={af_ex} | FireHOL/20={len(fh_20)}")

if __name__ == "__main__":
    main()
```

---

## 5. 采购组合、播发架构与上线灰度策略

买到干净的段只成功了一半，播发架构和放量节奏同样决定能否长期稳在 92%+：

### 5.1 采购分散原则
* **跨 `/16`、跨 `/20` 隔号拿段，严禁连号全包，且需同步分散“原上游退网池”**：
  * 同一 `/20` 下如果选多段，间隔拿号（如 `.47` + `.50` + `.53`，不要连买 `.49/.50/.51`），并尽量与在册现网段跨 `/16` 乃至跨 `/8`；
  * **特别警惕“表面跨 `/8`、实则同源退网池”的隐性集中**：例如 `109.64~65.*` 与 `79.183.*` 表面上数字相隔很远，但实查历史同属以色列 `AS8551 Bezeq International` 退网池。采购时既要看 CIDR 距离，也要核对原上游运营商/出租方，避免超过半数主力段押在单一退网池上。
  * 理由：即便干净 `/16` 里的其他 `/24` 后续被 OVH/Vultr 租走或某批退网池被 TSPU 集中收紧，跨 `/16` + 跨上游池能把连坐爆炸半径压到最小。
* **先月租试跑，达标再长期锁段 / 买断**：不要对未经 RU 真实流量验证的新池子一次性签长约。

### 5.2 ASN 与机房播发策略（对标 `sweetsugar` 与 `ufo`）
1. **小 ASN 分仓，绝不塞进 200+ 前缀的共享大 ASN**：
   * 单个业务 ASN 建议控制在 **4~8 个 `/24` 以内**（参考 `sweetsugar`：`AS218682` 4 段、`AS154711` 6 段、`AS218572` 2 段），避免把新买的纯白段放进类似 `AS140666`（222 个前缀混居）的大池子里，防止被其他租户或脏段按 ASN 级连坐。
2. **落地机房地域分散，压缩荷兰占比**：
   * 优先德国（法兰克福/柏林）、法国（巴黎）、波兰/中东欧或亚洲低延迟出口；荷兰（尤其是 Naaldwijk / 阿姆斯特丹老机房区）是 RU TSPU 高敏区，不要把主力段扎堆在荷兰。
3. **核对莫斯科入向 BGP 路径（RIPEstat `RRC13`）**：
   * 播发后立刻查 `RRC13`（MSK-IX）全部 peer 的 AS Path：
     * 走 Zenlayer 时，优先选择走 `AS4229/AS20485(TTK) → AS21859(ZEN-ECN) → AS62610` 的德国骨干落地，对比核验走 `AS29752(ZEN-SDN)` 的荷兰路径质量；
     * 走 Kaopu（`AS138915`）等欧洲中转时，确保 `RRC13` 5/5 可见且 RPKI `valid` + RIPE IRR 完备。

### 5.3 上线冷却、灰度与验收标准
1. **留出父段撤出与 GeoIP 刷新窗口**：
   * 确认前任父段已完全撤出 BGP 后再上生产；若新段在 `ip-api`/MaxMind 仍有旧国家残留，及时提交 **RFC 8805 GeoFeed** 并留出 1~3 周自然刷新，不要在切段过渡期把路由抖动误判成 IP 失效。
2. **控制单段首发 IP 密度**：
   * 避免刚上线就把一个 `/24` 铺满 50~60 个高并发节点（容易触发 TSPU 按 `/24` 聚合的流量行为告警）；新段先放 **3~5 个 IP 灰度跑 1~2 周**，连通率稳在 > 90% 后再逐步扩量。
3. **异常排查双维度拆解（复用 `node_connectivity_hourly`）**：
   * 一旦某段连通率显著偏低（如 < 85%），先按 [20-latency-survival-and-protocol-design.md](20-latency-survival-and-protocol-design.md) 拆两张表，1 分钟区分“IP 段被封”还是“工程故障”：
     * **按俄罗斯运营商（`client_asn`）拆**：若某 1~2 家大运营商接近 0%、其余正常 > 85% → 坐实 TSPU 运营商级 CIDR 拦截，直接止损退段；
     * **按单 IP 拆**：若段内全部 IP 均匀偏低 → 整段受限；若一半 90%、一半 0% → 优先排查机器过载、端口或配置问题。
