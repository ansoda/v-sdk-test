# 俄罗斯–德国双跳 Nginx 中转至 BI 链路需求与设计文档

> **文档状态**：已落地实施并通过全链路端到端验收（选项 A：纯 Nginx + HTTP/1.1 热连接池满额优化，可交付）  
> **编制日期**：2026-12-08  
> **实施与验收记录**：两机已完成部署并稳定承接 7 台前置入口机（Yandex Cloud 5 台：`dramacloud.click`、`finefuzzy.click`、`tech52.org`、`basearena.click`、`finedaily.click`；靠谱云 `kaopucloud` 2 台：`mphmedia.pro`、`dramamore.click`）全量转发流量（峰值 ~1,800+ QPS，累计已破 1 亿请求、0 5xx、0% 丢包，7 台均已通过 `custom15` 真实 IP 透传、后端隐藏与关闭 QUIC/HTTP3 四层验收）；**2026-12-09 已完成 `game-de` 原始入口 `Host` 全链路透传改造**（修复因硬写 `Host: bi.livesea.click` 引发的收银台 `web_pay_pay_submit` → `invalid_checkout_origin` 故障，经 `game-de` 对 `47.88.6.81:8888` 抓包与线上 `POST /checkout/.../pay` 200 验收通过，见第 7.3 节）；RU↔DE 之间已旁挂部署自研轻量 Go `zstd` 流式压缩隧道（源码位于 `cmd/relay-zstd-tunnel`，实测**上行再省 66.7%、下行再省 24.5%**，专线峰值带宽由 ~22.8 Mbps 降至 ~13.3 Mbps，零延迟增量）；`game-ru` 已同步开放双入口——**`:80` 非压缩 HTTP 入口**与 **`:7443` 裸开放 `zstd` 流式压缩入口**（`relay-zstd-tunnel-in.service`，无来源 IP 白名单，供任意 CPU 充裕的自建前置机按需接入；注：`51.250.0.119` 因 4 核机器已被公网 443 HTTPS 占满至仅余 ~0.8~1.0 核，实测 50% 正常但 100% 切入 `:7443` 会触发 CPU 触顶与高并发 GC，故当前 7 台均统一走 `:80`，保留 `:7443` 待升配或按需启用）；全套服务（`relay-qdisc`、`relay-zstd-tunnel`、`relay-zstd-tunnel-in`、`nginx`、`logrotate.timer`、`relay-upstream-dns-watch.timer`）均已配置 `systemd` 开机自启与失败自动拉起并通过 `systemd-analyze verify` 零警告校验。仅余外部操作：在 UCloud 安全组将 `game-de` 入站 `80/tcp` 与 `18080/tcp` 收紧为仅放行 `10.39.105.193/32`。  
> **参考性能基线**：`ubuntu@51.250.0.119`（`sirius`，4C / 3.8GiB，Ubuntu 24.04.5 LTS，Nginx 1.24.0）

---

## 1. 背景与目标

俄罗斯地区 App 客户端需将业务/打点请求稳定转发至上游 BI 服务 `http://bi.livesea.click:8888`。为优化跨境链路质量、节省跨境带宽成本并彻底隔离/隐藏上游源站，在莫斯科与德国法兰克福两台云主机之间通过云商内网互通，构建两跳纯 Nginx HTTP 反向代理转发链路：

```text
App（俄罗斯） -> http://edge.venusedu.pro -> 莫斯科入口机 (game-ru)
             -> 云内网转发 -> 德国中转机 (game-de) -> http://bi.livesea.click:8888
```

本文档明确该链路的：
1. **核心业务与安全隐蔽需求**（真实 Client IP 透传、流量压缩省成本、不限/不显源 IP 并发量、对俄罗斯客户端彻底隐藏后端中转与上游源站）；
2. **网络与数据流拓扑**；
3. **Linux 内核 / BBR+`fq` / 无 `conntrack` 零损耗 / 句柄限额与 Nginx `epoll` + `reuseport` 高并发满额调优方案**；
4. **双节点完整 Nginx 配置模板、架构取舍（选项 A）、自下游向上游部署顺序与端到端验收标准**。

---

## 2. 主机清单与现状基线（已实查核实）

| 角色 | 主机名 / 资源 ID | 可用区 | 公网 IP | 内网 IP | 规格与系统 | 当前状态（实施前） |
|---|---|---|---|---|---|---|
| **莫斯科入口机** | `game-ru` / `uhost-1yn1sp4rjd4p` | 俄罗斯（莫斯科）可用区 A | `123.58.193.244` | `10.39.105.193` | 4C / 3.8GiB，Ubuntu 24.04.5，内核 `6.8.0-149` | 未装 Nginx；`cubic` + `fq_codel`；`ufw inactive`；`edge.venusedu.pro` 已解析至 `123.58.193.244`；内网 ping `10.29.162.182` 0% 丢包，RTT **33~37ms** |
| **德国中转机** | `game-de` / `uhost-1yn1qjwkjaz4` | 德国（法兰克福）可用区 A | `128.1.42.189` | `10.29.162.182` | 4C / 3.8GiB，Ubuntu 24.04.5，内核 `6.8.0-149` | 未装 Nginx；`cubic` + `fq_codel`；`ufw inactive`；`bi.livesea.click` 解析为 `47.88.6.81`，访问 `:8888` TCP 建连约 **148ms** |
| **性能参考机** | `sirius` | — | `51.250.0.119` | — | 4C / 3.8GiB，Ubuntu 24.04.5，内核 `6.8.0-151` | Nginx `1.24.0` 运行中；已启用 `bbr` + `fq`、16MB TCP 缓冲、upstream keepalive 160、JSON 审计日志 |
| **上游 BI 服务** | — | — | `47.88.6.81`（`bi.livesea.click`） | — | Nginx + Laravel | 端口 `8888`（HTTP）；注：根路径 `/` 返回 502 且带 Laravel Cookie，具体业务路径由 App 请求透传；**实施前需核实 BI 的 `TrustProxies`、单 IP 限流白名单、`keepalive` 参数与 `gzip` 状态** |

> 两台新机与参考机 `51.250.0.119` 的 CPU、内存及操作系统版本完全一致，内核均自带 `tcp_bbr` 模块，可复用并进一步增强其系统与 Nginx 性能配置。

### 2.1 已接入的前置入口机清单（共 7 台，已全部切换并验收）

以下 7 台俄罗斯前置入口机均承载对外 HTTPS 443 / HTTP 80 入口，已统一将 `upstream venusedu_origin` 指向 `edge.venusedu.pro:80`（`keepalive 160`、`keepalive_requests 10000`、`keepalive_timeout 55s`），原配置均留存 `.bak-20261208-switch-edge` 备份：

| 云商 | 实例名 / ID | 公网 IPv4（内网 IP） | 入口域名 | 规格 | Nginx 配置文件 | QUIC / HTTP/3 | 当前状态 |
|---|---|---|---|---|---|---|---|
| **Yandex Cloud** | `dramacloud`<br>`fhmub58v823b4g0979ip` | `51.250.0.119` | `dramacloud.click` | 4 vCPU / 4 GiB | `/etc/nginx/sites-available/dramacloud.click` | 已关闭 (`Alt-Svc: clear`) | 100% 生产主流量（~1,600 QPS），已切至 `edge.venusedu.pro:80` |
| **Yandex Cloud** | `finefuzzy`<br>`fhmcme9sk7adeqg9gior` | `84.201.172.157` | `finefuzzy.click` | 2 vCPU / 2 GiB | `/etc/nginx/sites-available/finefuzzy.click` | 已关闭 (`Alt-Svc: clear`) | 已切至 `edge.venusedu.pro:80`，`custom15` 端到端验收通过 |
| **Yandex Cloud** | `tech52`<br>`fhmnlgc4ge8a5nh8070b` | `89.169.134.109` | `tech52.org` | 2 vCPU / 4 GiB | `/etc/nginx/sites-available/tech52.org`<br>`/etc/nginx/conf.d/20-internal-egress-relay.conf` | 已关闭 (`Alt-Svc: clear`) | 两处配置均已切至 `edge.venusedu.pro:80`，`custom15` 端到端验收通过 |
| **Yandex Cloud** | `basearena`<br>`fhmonkbfoii0l5648qbi` | `89.169.145.64` | `basearena.click` | 2 vCPU / 2 GiB | `/etc/nginx/sites-available/basearena.click` | 已关闭 (`Alt-Svc: clear`) | 已切至 `edge.venusedu.pro:80`，`custom15` 端到端验收通过 |
| **Yandex Cloud** | `finedaily`<br>`fhmtvgs2fovedjc8vhnq` | `84.201.131.190` | `finedaily.click` | 2 vCPU / 2 GiB | `/etc/nginx/sites-available/finedaily.click` | 已关闭 (`Alt-Svc: clear`) | 已切至 `edge.venusedu.pro:80`，`custom15` 端到端验收通过 |
| **靠谱云 (`kaopucloud`)** | `game1`<br>`ecs-zt001s1h4t3w` | `204.3.213.107`<br>(`10.78.139.151`) | `mphmedia.pro` | 2 vCPU / 4 GiB | `/etc/nginx/sites-available/mphmedia.pro` | 已关闭 (`Alt-Svc: clear`) | 生产流量（~20 QPS，同城 RTT ~2.2ms），已切至 `edge.venusedu.pro:80`，`custom15` 验收通过 |
| **靠谱云 (`kaopucloud`)** | `game2`<br>`ecs-zt001s1h4t3x` | `204.3.213.143`<br>(`10.78.139.206`) | `dramamore.click` | 2 vCPU / 4 GiB | `/etc/nginx/sites-available/dramamore.click` | 已关闭 (`Alt-Svc: clear`) | 生产流量（~95 QPS，同城 RTT ~3.1ms），已切至 `edge.venusedu.pro:80`，`custom15` 验收通过 |

> **QUIC / HTTP/3 全量巡检记录（2026-12-09）**：
> - 以上 7 台入口机均已通过四层实测核实彻底关闭 QUIC / HTTP/3：机内 `ss -ulnp` 无 `443/udp` 监听、外部向 `443/udp` 发送 QUIC Initial 包均返回 `ICMP Port Unreachable`、`nginx -T` 均为 `listen 443 ssl;` + `proxy_hide_header Alt-Svc;` + `add_header Alt-Svc 'clear' always;`、权威 DNS（`1.1.1.1`）均无 `HTTPS/SVCB` 记录。
> - 另核查到 `https-cert/` 中还有 2 个 Yandex Cloud 域名：`eziontech.pro`（`188.72.112.1`，`AS215013`）与 `mainlive.click`（`37.230.168.172`，`AS200350`，`server: ycalb`），外部实测均走 `HTTP/2`、无 `Alt-Svc` 响应头、无 DNS `HTTPS` 记录且 `443/udp` 无应答；若后续继续面向 App 使用，需同步补齐内部/ALB 控制台核查并按 R9 要求下发 `Alt-Svc: clear`。

> **放量容量提醒**：当前 7 台中 `dramacloud`（~1,600 QPS）、`dramamore.click`（~95 QPS）、`mphmedia.pro`（~20 QPS）承接在线流量，其余 4 台 Yandex 机几乎空载（`< 0.03 Mbps`）。若后续向空闲节点导入大规模业务流量，请同步评估 UCloud `game-ru ↔ game-de` 当前 30 Mbps 跨境带宽上限；若单机 CPU 余量充裕（如靠谱云 2 台当前 load 仅 `0.13~0.19`）且有进一步节省前置机出流量与 `game-ru` 下行出流量的诉求，可按第 10 节说明按需接入 `edge.venusedu.pro:7443`。

---

## 3. 核心需求清单

| 编号 | 需求项 | 明确约定 |
|---|---|---|
| R1 | **入口协议与多入口中转** | 莫斯科入口机（`edge.venusedu.pro`，仅 IPv4）同时提供三个并行入口：① **`80/tcp`**：标准非压缩 HTTP 入口（供 7 台前置机等任意自建前置 server 转发，**不跳转 443**，并预留 `/.well-known/acme-challenge/` 供 Certbot 自动续期）；② **`443/tcp`**：`edge.venusedu.pro` HTTPS 入口（Let's Encrypt 自动续期证书，TLS 1.2/1.3，**按 R9 严格关闭 QUIC/HTTP3 且下发 `Alt-Svc: clear`**，非目标 SNI 走 `ssl_reject_handshake on` 拒绝，支持监控拨测 `https://edge.venusedu.pro/api/status/monitoring` 及直接 HTTPS 访问）；③ **`7443/tcp`**：裸开放 `zstd` 流式压缩入口（`relay-zstd-tunnel-in.service` -> 本机 `127.0.0.1:80`，不限来源 IP），供 CPU 余量充裕的前置机按需接入。 |
| R2 | **内网转发与双层隔离** | 德国中转机**仅监听内网地址 `10.29.162.182:80`**（注：云主机 EIP 经 1:1 DNAT 映射至内网 IP，故**云安全组阻断公网 `80/tcp`（L3/L4 必配）** + Nginx 校验原始 TCP 对端 `$realip_remote_addr == 10.39.105.193`（L7 纵深，其余直接 `444` 静音断连）构成双层隔离）。 |
| R3 | **上游地址与原始入口 Host 透传** | 德国机转发至 `http://bi.livesea.click:8888`；**透传 App 调用的真实前置入口域名作为 `Host` 头**（如 `dramacloud.click`、`tech52.org`、`dramamore.click`、`mphmedia.pro` 等，供 BI 侧收银台 `checkout_origin` 校验与分域名识别，避免 `web_pay_pay_submit` 报 `invalid_checkout_origin`）；仅当直连中转域 `edge.venusedu.pro` 或裸 IP 拨测时兜底为 `bi.livesea.click`。 |
| R4 | **请求体与超时** | 两台机器均设置 `client_max_body_size 5m;`；代理超时统一为 `proxy_connect_timeout 5s`、`proxy_send_timeout 60s`、`proxy_read_timeout 60s`。 |
| R5 | **客户端真实 IP 全链路透传** | 必须将俄罗斯 App 客户端的真实公网 IP 全链路传递至 BI（莫斯科、德国日志及 BI 源站均记录 App 真实 IP，而非 `10.39.105.193` 或 `128.1.42.189`），莫斯科侧强制覆写 `X-Real-IP` / `X-Forwarded-For` 防伪造；**BI 侧配置信任代理 `128.1.42.189` 纳入实施与验收闭环**。 |
| R6 | **不限且不显源 IP 并发量 + 彻底隐藏后端源站** | ① **不限制**：两台 Nginx 均不设 `limit_conn` / `limit_req` / `max_conns`（`keepalive 160` 仅是空闲热连接池而非并发上限），且 **BI 侧/WAF 须将德国出口 `128.1.42.189` 加入单 IP 并发与频控白名单**；② **不显示并发量**：`stub_status` 仅本机 Unix Socket 访问，公网/内网完全不可见；③ **隐藏后端 Server**：俄罗斯访问 `http://edge.venusedu.pro` 时，通过隐藏版本号、剥离上游指纹/转发响应头、改写 `Location`（同时覆盖域名与源 IP）与 `Set-Cookie` 域、确认 BI 关闭 `APP_DEBUG`，确保客户端看不到德国中转机及最终上游 `bi.livesea.click` / `47.88.6.81`。 |
| R7 | **三段流量极限压缩（省成本）** | 业务以**下行响应占大头**：莫斯科统一将不含 `gzip` 的 `Accept-Encoding` 改写为 `gzip` + 开启 `gunzip on` 兜底，两台机开启 `gzip_proxied any`（`level 6`、`min_length 256`），确保段 2（专线）100% 与段 1（莫斯科出口）走压缩且零重复压缩；**强烈建议同步在 BI 源站开启 `gzip_proxied any` 把段 3（德国出口）也一并省下**；若未来上行体量增大，由 App 端压缩上行 body、BI 解压，中转层零损耗透传。 |
| R8 | **Nginx + Linux 极限性能、`epoll` 与低延迟复用（选项 A）** | 使用 **`epoll` + `reuseport` + `worker_cpu_affinity auto` + `worker_connections 32768`**；补齐代理内存缓冲避免下行大包落盘；启用 **BBR + `fq`（含 `tc qdisc` 热切换）**、16MB TCP 缓冲、扩大临时端口池 `10240–65535`、默认不加载 `nf_conntrack` 消除每包跟踪开销；两跳均启用 HTTP/1.1 `upstream keepalive` 热连接池（RU→DE `45s/10000 < 65s/100000`；DE→BI 先保守取 `25s/500` 并按 BI 实测值对齐，彻底规避双段 502 竞态）；配合 `logrotate.timer` 小时级生效。 |
| R9 | **所有对 App 入口强制关闭 QUIC / HTTP/3（硬性基线）** | **全部面向 App 的入口**（含 Yandex Cloud、靠谱云、自建 Nginx 及任意托管 ALB/CDN，存量与后续新增均适用）必须彻底禁用 QUIC / HTTP/3：① **端口层**：禁止监听 `443/udp`（Nginx 禁止 `listen 443 quic` / `http3 on`，托管 ALB/CDN 必须关闭 HTTP/3 开关，安全组不放行 `443/udp`）；② **响应头层**：HTTPS 443 必须配置 `proxy_hide_header Alt-Svc;` 并显式下发 `add_header Alt-Svc 'clear' always;`（主动清除客户端本地残留的 `h3` 缓存）；③ **DNS 层**：禁止配置携带 `alpn="h3"` 的 `HTTPS/SVCB` DNS 记录；④ 新入口上线前必须按 9.2 节通过四层 QUIC/HTTP/3 关闭验收。 |

---

## 4. 系统拓扑图与数据流

### 4.0 全量生产架构矢量拓扑图（SVG）

![俄罗斯至德国多跳 Nginx + Zstd 流式压缩中转至 BI 生产拓扑图](./ru-de-bi-nginx-relay-topology.svg)

> 矢量图源文件：[ru-de-bi-nginx-relay-topology.svg](./ru-de-bi-nginx-relay-topology.svg)（完整覆盖 Yandex Cloud 5 台 + 靠谱云 2 台前置入口、UCloud `game-ru` `:80`/`:7443` 双入口、`RU↔DE` 内网 Zstd 隧道、`game-de` 与上游 BI 源站）。

### 4.1 网络架构拓扑图（Mermaid）

```mermaid
flowchart LR
    App["俄罗斯 App 客户端\n公网 IP: CLIENT_IP\n（黑盒视角：仅见 edge.venusedu.pro）"]

    subgraph RU["俄罗斯莫斯科可用区A - game-ru (4C/3.8G)"]
        RU_Nginx["Nginx 1.24 (入口 / epoll + reuseport)\n监听: 0.0.0.0:80 (仅HTTP，非目标Host 444)\n限额: body 5m | 内存缓冲 256KB | BBR+fq\n写入: X-Real-IP / XFF = CLIENT_IP\ngunzip 兜底 + 剥离后端响应头 + 不限并发"]
        RU_Eth["内网源 IP: 10.39.105.193\nupstream game_de (max_fails=0)\nHTTP/1.1 keepalive 160 (45s/10k)\nAccept-Encoding: 非gzip补gzip"]
        RU_Nginx --> RU_Eth
    end

    subgraph DE["德国法兰克福可用区A - game-de (4C/3.8G)"]
        DE_Listen["Nginx 1.24 (内网中转 / epoll + reuseport)\n仅监听: 10.29.162.182:80 (公网80关闭)\n安全组 + realip_remote_addr == 10.39.105.193\nkeepalive: 65s / 100k (防竞态)\nrealip 还原 remote_addr = CLIENT_IP\ngzip_proxied any (level 6) | BBR+fq | 不限并发"]
        DE_Out["公网出口 IP: 128.1.42.189\nupstream bi_origin (max_fails=0)\nHTTP/1.1 keepalive 160 (初值25s/500)\nHost: 透传前置入口域 (直连兜底 bi.livesea.click)\n改写 Location/Cookie 隐藏上游域与IP"]
        DE_Listen --> DE_Out
    end

    subgraph UP["上游业务源站（对外完全隐藏）"]
        BI["BI 服务 (Nginx + Laravel)\nhttp://bi.livesea.click:8888 (47.88.6.81)\n必做: 信任代理 + 并发白名单 128.1.42.189\n必做: APP_DEBUG=false | 建议: 开启 gzip"]
    end

    App -->|"公网 HTTP:80\nHost: edge.venusedu.pro\nDNS -> 123.58.193.244"| RU_Nginx
    RU_Eth -->|"云商内网 HTTP:80\n实测 RTT ~34ms"| DE_Listen
    DE_Out -->|"国际公网 HTTP:8888\n实测 TCP 建连 ~148ms"| BI
```

### 4.2 文本拓扑图（便于终端快速查阅）

```text
+-----------------------------------------------------------------------+
| 俄罗斯 App 客户端 (真实 IP: CLIENT_IP)                                |
| 可见范围：仅 http://edge.venusedu.pro (123.58.193.244:80)             |
| 不可见：德国机 IP/域名、上游 bi.livesea.click / 47.88.6.81、并发统计  |
+-----------+-----------------------------------------------------------+
            |  HTTP :80  |  Host: edge.venusedu.pro
            v
+-----------------------------------------------------------------------+
| 莫斯科入口机 game-ru (uhost-1yn1sp4rjd4p, 4C/3.8G, Ubuntu 24.04)      |
| 公网: 123.58.193.244   内网: 10.39.105.193                            |
| Nginx: epoll + reuseport + worker_cpu_affinity auto + 32768 conns     |
|        default_server: 0.0.0.0:80 (未知 Host 直接 444 静音断开)       |
|        client_max_body_size 5m | proxy_buffers 16x16k | BBR+fq        |
|        upstream game_de: keepalive 160 (45s / 10000 req, 不限并发)    |
|        X-Real-IP/XFF: 覆写为 CLIENT_IP | gunzip on | 剥离后端头       |
+-----------+-----------------------------------------------------------+
            |  云内网 HTTP :80 (10.39.105.193 -> 10.29.162.182)
            |  实测 RTT: 33~37ms，0% 丢包，热连接池复用 + 下行 gzip 压缩
            v
+-----------------------------------------------------------------------+
| 德国中转机 game-de (uhost-1yn1qjwkjaz4, 4C/3.8G, Ubuntu 24.04)        |
| 内网: 10.29.162.182    公网: 128.1.42.189 (公网 80 不监听+安全组阻断) |
| Nginx: epoll + reuseport + worker_cpu_affinity auto + 32768 conns     |
|        listen 10.29.162.182:80 | keepalive 65s / 100000 (防502竞态)   |
|        set_real_ip_from 10.39.105.193; real_ip_header X-Real-IP;      |
|        仅放行 $realip_remote_addr == 10.39.105.193 (否则 403)         |
|        gzip_proxied any (level 6) | BBR+fq | proxy_buffers 16x16k     |
|        upstream bi_origin: keepalive 160 (初值25s/500, 不限并发)      |
|        Host: $bi_upstream_host (透传真实入口域) | 改写 Location/Cookie |
+-----------+-----------------------------------------------------------+
            |  国际公网 HTTP :8888 (128.1.42.189 -> 47.88.6.81:8888)
            |  实测 TCP 建连: ~148ms，HTTP/1.1 热连接池复用
            v
+-----------------------------------------------------------------------+
| 上游 BI 服务: http://bi.livesea.click:8888 (47.88.6.81)               |
| 收到 TCP 源 IP: 128.1.42.189 (须加信任代理 & 单 IP 并发白名单)        |
| 收到请求头: Host=<真实入口域如 dramacloud.click>, X-Real-IP=CLIENT_IP,|
|             X-Forwarded-For=CLIENT_IP, X-Forwarded-Host=<真实入口域>  |
+-----------------------------------------------------------------------+
```

### 4.3 请求头、真实 IP 与压缩流转时序图

```mermaid
sequenceDiagram
    autonumber
    participant App as App客户端 (CLIENT_IP)
    participant RU as 莫斯科 Nginx (123.58.193.244 / 10.39.105.193)
    participant DE as 德国 Nginx (10.29.162.182 / 128.1.42.189)
    participant BI as 上游 BI (bi.livesea.click:8888)

    App->>RU: HTTP Request (TCP Src=CLIENT_IP, Host=edge.venusedu.pro)
    Note over RU: remote_addr = CLIENT_IP\n覆写 X-Real-IP/XFF 防伪造\n若 Accept-Encoding 不含 gzip 则改为 gzip
    RU->>DE: HTTP/1.1 Keep-Alive (45s/10k, TCP Src=10.39.105.193)\nHost: edge.venusedu.pro | Accept-Encoding: gzip\nX-Real-IP: CLIENT_IP | X-Forwarded-For: CLIENT_IP
    Note over DE: realip 还原 remote_addr = CLIENT_IP\n校验 realip_remote_addr == 10.39.105.193\nserver keepalive 65s/100k
    DE->>BI: HTTP/1.1 Keep-Alive (初值25s/500, TCP Src=128.1.42.189)\nHost: $bi_upstream_host (如 dramacloud.click) | Accept-Encoding: gzip\nX-Real-IP: CLIENT_IP | X-Forwarded-For: CLIENT_IP
    BI-->>DE: HTTP Response (BI 信任 128.1.42.189 拿到 CLIENT_IP；若 BI 开 gzip 则段3已省流)
    Note over DE: 若 BI 未压缩且为 JSON/文本 -> gzip level 6 压缩\n已有 Content-Encoding -> 零重复压透传\n剥离上游指纹头 + 改写 Location/Cookie 隐藏 bi.livesea.click 与 47.88.6.81
    DE-->>RU: HTTP Response (Content-Encoding: gzip，段2专线省流)
    Note over RU: 客户端支持 gzip -> 直接透传 (段1省流)\n客户端不支持 gzip -> gunzip 解压兜底\n再次兜底剥离后端头，客户端看不到德国机与 BI
    RU-->>App: HTTP Response
```

---

## 5. Linux 内核、BBR+`fq` 与系统限额调优设计（两台一致）

参考 `51.250.0.119` 性能基线，并结合两台主机 `ufw inactive`（由云安全组完成网络层隔离）的现状做了去冗余与强化。

### 5.1 内核模块持久化

文件：`/etc/modules-load.d/relay-tuning.conf`

```conf
tcp_bbr
```

> **性能取舍说明**：两台主机采用云安全组做 L3/L4 隔离、`ufw inactive` 且不做主机 NAT，**默认不加载 `nf_conntrack`**，可彻底免除内核每包的连接跟踪查表开销与约 180MB 不可换出内存占用。若后续启用主机防火墙（`ufw`/iptables/nftables），请按 5.5 节一并启用 `nf_conntrack` 与 `hashsize` 配置。

### 5.2 sysctl 网络与内核参数

文件：`/etc/sysctl.d/99-relay-tuning.conf`

```ini
# --- 拥塞控制与队列调度（BBR + fq） ---
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr

# --- 监听与网卡接收队列 ---
net.core.somaxconn = 8192
net.core.netdev_max_backlog = 16384
net.ipv4.tcp_max_syn_backlog = 8192
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_syn_retries = 3
net.ipv4.tcp_synack_retries = 4

# --- TCP / Socket 缓冲区（适配 4C / 3.8GiB，上限 16MB，按需自动扩缩） ---
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.optmem_max = 65536
net.ipv4.tcp_rmem = 4096 131072 16777216
net.ipv4.tcp_wmem = 4096 16384 16777216
net.ipv4.tcp_notsent_lowat = 131072
net.ipv4.tcp_moderate_rcvbuf = 1
net.ipv4.tcp_window_scaling = 1
net.ipv4.tcp_sack = 1
net.ipv4.tcp_timestamps = 1

# --- 跨境长链路与大并发出站端口复用优化 ---
net.ipv4.ip_local_port_range = 10240 65535
net.ipv4.tcp_max_tw_buckets = 65536
net.ipv4.tcp_max_orphans = 32768
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_no_metrics_save = 1
net.ipv4.tcp_rfc1337 = 1
net.ipv4.tcp_keepalive_time = 300
net.ipv4.tcp_keepalive_probes = 3
net.ipv4.tcp_keepalive_intvl = 20

# --- 文件句柄与内存保护 ---
fs.nr_open = 1048576
vm.min_free_kbytes = 65536
vm.swappiness = 10
```

**关键参数说明**：
- `tcp_congestion_control = bbr` + `default_qdisc = fq`：显著提升莫斯科↔德国（34ms）及德国↔BI（148ms）高 BDP / 跨境链路吞吐与丢包恢复速度。
- `tcp_slow_start_after_idle = 0`：防止 upstream keepalive 热连接在短暂空闲后回落慢启动窗口，保持热连接低延迟。
- `tcp_mtu_probing = 1`：自动探测路径 MTU，规避云内网隧道或跨境路由中的 PMTUD 黑洞。
- `ip_local_port_range = 10240 65535` + `tcp_tw_reuse = 1`：提供 **5.5 万+** 出站临时端口并加速复用，避免高并发短连接打满四元组端口。

### 5.3 内核参数生效与网卡 `fq` 热切换（必做）

`sysctl --system` 仅对**重启后或新创建的网卡**应用 `default_qdisc = fq`，不会替换当前运行中网卡的 `fq_codel`。实施时必须按以下顺序执行：

```bash
# 1. 先加载模块，再应用 sysctl（否则 bbr 参数会报错）
sudo modprobe tcp_bbr
sudo sysctl --system

# 2. 适配 UCloud net_failover 网卡拓扑（eth0 为 noqueue 主口，eth1 为备口，eth2 为 4 队列 mq 直通口）：
#    保留 eth0 noqueue 与 eth2 4 队列 mq，仅将底层队列切换为 fq
if ip link show eth1 >/dev/null 2>&1; then
    sudo tc qdisc replace dev eth1 root fq
fi
if ip link show eth2 >/dev/null 2>&1; then
    sudo tc qdisc replace dev eth2 root mq
fi

# 3. 校验所有底层队列已切为 fq（eth2 保持 mq 且 parent :1~:4 均为 fq）
tc qdisc show
```

> **开机持久化（已部署）**：Ubuntu 24.04 启动时网卡初始化早于 `systemd-sysctl.service`，仅写 `sysctl.d` 在重启后可能退回 `fq_codel`。两台机已部署 `/usr/local/sbin/relay-apply-qdisc.sh` 与 `/etc/systemd/system/relay-qdisc.service`（`After=network-online.target systemd-sysctl.service`，已 `enable --now`），确保重启后自动重新应用 `fq`。

> **4C 云机网卡软中断提示**：部署后执行 `ethtool -l <nic>` 查看网卡队列数；若仅为单队列（Combined=1）且后续观察到单核 `ksoftirqd` CPU 偏高，可将 `/sys/class/net/<nic>/queues/rx-0/rps_cpus` 设为 `f`（4 核均摊软中断），避免单核成为 PPS 瓶颈。

### 5.4 文件句柄与 systemd 限额

1. `/etc/security/limits.d/99-relay-limits.conf`：

```conf
* soft nofile 1048576
* hard nofile 1048576
root soft nofile 1048576
root hard nofile 1048576
* soft nproc 524288
* hard nproc 524288
root soft nproc 524288
root hard nproc 524288
```

2. `/etc/systemd/system/nginx.service.d/10-relay-limits.conf`（确保 systemd 启动的 Nginx 真正获得大句柄上限）：

```ini
[Service]
LimitNOFILE=131072:524288
```

### 5.5 可选：仅当启用主机防火墙（`ufw`/iptables/nftables）时追加 `nf_conntrack` 配置

> 若继续使用云安全组隔离、主机保持 `ufw inactive`，**跳过本节**。若开启主机防火墙，则按以下三步配齐（必须同时调大 `hashsize`，避免 524288 表项挤在默认小哈希表中退化性能）：
> 1. `/etc/modules-load.d/relay-tuning.conf` 追加 `nf_conntrack`；
> 2. 新建 `/etc/modprobe.d/nf_conntrack.conf`：`options nf_conntrack hashsize=131072`；
> 3. `/etc/sysctl.d/99-relay-tuning.conf` 追加：
>    ```ini
>    net.netfilter.nf_conntrack_max = 524288
>    net.netfilter.nf_conntrack_tcp_timeout_established = 7200
>    net.netfilter.nf_conntrack_tcp_timeout_time_wait = 30
>    net.netfilter.nf_conntrack_udp_timeout = 30
>    net.netfilter.nf_conntrack_udp_timeout_stream = 60
>    ```

---

## 6. Nginx 公共性能与日志配置（两台一致）

### 6.1 主配置 `/etc/nginx/nginx.conf`

```nginx
user www-data;
worker_processes auto;
worker_cpu_affinity auto;
worker_rlimit_nofile 131072;
pid /run/nginx.pid;
error_log /var/log/nginx/error.log warn;
include /etc/nginx/modules-enabled/*.conf;

events {
    worker_connections 32768;
    use epoll;
    multi_accept on;
    accept_mutex off;
}

http {
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    types_hash_max_size 2048;
    server_tokens off;

    include /etc/nginx/mime.types;
    default_type application/octet-stream;

    access_log /var/log/nginx/access.log combined buffer=256k flush=2s;

    # 反向代理下行响应压缩（覆盖 JSON/文本等；已有 Content-Encoding 的响应不会重复压缩）
    gzip on;
    gzip_vary on;
    gzip_proxied any;
    gzip_comp_level 6;
    gzip_min_length 256;
    gzip_buffers 16 8k;
    gzip_http_version 1.1;
    gzip_types
        text/plain
        text/css
        text/xml
        text/javascript
        application/json
        application/vnd.api+json
        application/javascript
        application/x-javascript
        application/xml
        application/xml+rss
        image/svg+xml;

    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/sites-enabled/*;
}
```

> **压缩与 `epoll` 说明**：
> - `use epoll; multi_accept on; accept_mutex off;` + 站点监听 `reuseport` + `worker_cpu_affinity auto;` 构成 Linux 6.8 下 Nginx 事件循环的最佳性能组合，4 核可支撑约 **6.5 万** 同时活跃代理连接（`4 × 32768 / 2`）。
> - `gzip_comp_level 6` 在 JSON/文本压缩率与 4C CPU 消耗间性价比极高；不将 `application/octet-stream`、图片、音视频或已加密密文列入 `gzip_types`，避免空耗 CPU。
> - 注意：Nginx `gzip_min_length 256` 仅在响应带 `Content-Length` 时生效；若 BI 返回极短的 `chunked` JSON 回执，可能会被压缩，上线后可通过审计日志 `body_bytes_sent` / `gzip_ratio` 观察。

### 6.2 性能、代理缓冲与本机状态监控 `/etc/nginx/conf.d/10-relay-performance.conf`

```nginx
# 连接复用、快速回收异常连接与超时收口（不设任何 limit_conn / limit_req，不限制源 IP 并发）
keepalive_timeout 30s;
keepalive_requests 10000;
reset_timedout_connection on;
client_header_timeout 15s;
client_body_timeout 30s;
send_timeout 30s;
client_max_body_size 5m;
client_body_buffer_size 128k;

# 代理内存缓冲（避免下行大 JSON 响应落盘临时文件 & 防止大 Cookie/Header 触发 502）
# 单活跃请求最大内存缓冲 ~256KB；按 3.8GiB 内存预留安全水位，兼顾高并发与零磁盘落盘
proxy_buffer_size 16k;
proxy_buffers 16 16k;
proxy_busy_buffers_size 64k;
proxy_temp_file_write_size 64k;
proxy_socket_keepalive on;

# 统一 JSON 审计日志格式（便于对比两跳耗时、连接复用与下行压缩比）
log_format relay_audit escape=json
    '{"time":"$time_iso8601","remote_addr":"$remote_addr","realip_remote_addr":"$realip_remote_addr",'
    '"host":"$host","method":"$request_method","uri":"$uri","status":$status,'
    '"body_bytes_sent":$body_bytes_sent,"content_encoding":"$sent_http_content_encoding",'
    '"gzip_ratio":"$gzip_ratio","upstream_addr":"$upstream_addr",'
    '"upstream_status":"$upstream_status","request_time":$request_time,'
    '"upstream_connect_time":"$upstream_connect_time","upstream_response_time":"$upstream_response_time",'
    '"xff":"$http_x_forwarded_for"}';

# 仅本机 Unix Socket 暴露 stub_status，不监听任何 TCP 端口，对外绝不显示并发量
server {
    listen unix:/run/nginx-performance-status.sock backlog=8192;
    server_name localhost;
    access_log off;
    location = /status { stub_status; }
    location / { return 404; }
}
```

### 6.3 Nginx 与系统日志轮转压缩（Ubuntu 24.04 两台一致）

1. **Nginx 日志轮转 `/etc/logrotate.d/nginx`**（`hourly` + `maxsize 500M` + `rotate 16` + `compress`）：

```conf
/var/log/nginx/*.log {
    hourly
    maxsize 500M
    missingok
    rotate 16
    compress
    delaycompress
    notifempty
    create 0640 www-data adm
    sharedscripts
    prerotate
        if [ -d /etc/logrotate.d/httpd-prerotate ]; then \
            run-parts /etc/logrotate.d/httpd-prerotate; \
        fi \
    endscript
    postrotate
        invoke-rc.d nginx rotate >/dev/null 2>&1
    endscript
}
```

2. **系统日志轮转压缩 `/etc/logrotate.d/rsyslog` 与全局压缩 `/etc/logrotate.conf`**：
   - 在 `/etc/logrotate.conf` 开启全局 `compress`（覆盖 `wtmp`/`btmp`/`cloud-init`/`dpkg` 等其余系统日志）；
   - `/etc/logrotate.d/rsyslog` 调整为按天且单文件上限 `100M` 强制轮转压缩、保留 7 份：

```conf
/var/log/syslog
/var/log/mail.log
/var/log/kern.log
/var/log/auth.log
/var/log/user.log
/var/log/cron.log
{
    daily
    maxsize 100M
    rotate 7
    missingok
    notifempty
    compress
    delaycompress
    sharedscripts
    postrotate
        /usr/lib/rsyslog/rsyslog-rotate
    endscript
}
```

3. **覆写 `logrotate.timer` 为每 30 分钟触发**（`/etc/systemd/system/logrotate.timer.d/hourly.conf`），确保高并发下 `maxsize 500M`（Nginx）与 `maxsize 100M`（rsyslog）及时切分压缩，避免单文件暴涨：

```ini
[Timer]
OnCalendar=
OnCalendar=*:00,30:00
RandomizedDelaySec=2m
```

4. **`systemd-journald` 压缩与硬上限**（`/etc/systemd/journald.conf.d/10-relay-journal.conf`）：

```ini
[Journal]
Storage=persistent
Compress=yes
SystemMaxUse=200M
SystemMaxFileSize=50M
MaxRetentionSec=7day
```

生效与校验命令：
```bash
sudo systemctl daemon-reload
sudo systemctl restart logrotate.timer systemd-journald
sudo logrotate -d /etc/logrotate.conf
systemctl list-timers logrotate.timer
journalctl --disk-usage
```

---

## 7. 双节点站点转发配置设计

### 7.1 莫斯科入口机（`game-ru`：`123.58.193.244` / `10.39.105.193`）

移除默认 `sites-enabled/default`，新建 `/etc/nginx/sites-available/edge.venusedu.pro` 并软链至 `sites-enabled/`：

```nginx
# 只要客户端 Accept-Encoding 不含 gzip（含空、identity、deflate、br 等），
# 统一向德国机请求 gzip；结合下方 gunzip on 兜底，确保专线（段2）始终走压缩流量
map $http_accept_encoding $upstream_accept_encoding {
    ~*gzip   $http_accept_encoding;
    default  "gzip";
}

# 优先保留前置自建 server 传来的真实入口协议与域名；直连时自动回落本机 $scheme / $host
map $http_x_forwarded_proto $relay_proto {
    default $http_x_forwarded_proto;
    ""      $scheme;
}

map $http_x_forwarded_host $relay_host {
    default $http_x_forwarded_host;
    ""      $host;
}

upstream game_de {
    # 4 端口分片走本机旁挂 zstd 流式压缩隧道（127.0.0.1:18080..18083 -> 10.29.162.182:18080..18083 -> DE 127.0.0.1:80），
    # 将单目标临时端口上限由 5.5 万扩至 22 万，实测上行省 ~66%、下行再省 ~24%；
    # 如需秒级回退直连，取消下方 10.29.162.182:80 注释并注释 18080..18083 即可
    server 127.0.0.1:18080 max_fails=0;
    server 127.0.0.1:18081 max_fails=0;
    server 127.0.0.1:18082 max_fails=0;
    server 127.0.0.1:18083 max_fails=0;
    # server 10.29.162.182:80 max_fails=0;
    # keepalive 仅是每 worker 空闲热连接池上限（4C 最多 2048 条），覆盖小幅上游抖动不落盘短连接
    keepalive 512;
    # 必须严格小于德国机 server 块的 keepalive_timeout (65s) 和 keepalive_requests (100000)，
    # 确保永远由莫斯科侧先优雅关闭空闲连接，避免触发 keepalive close race (POST 502)
    keepalive_requests 50000;
    keepalive_timeout 55s;
}

# 允许任意自建前置 server 或客户端转发至 http://edge.venusedu.pro（不限制 Host 与上游来源 IP）
server {
    listen 80 default_server reuseport backlog=8192;
    server_name _;

    # 覆写全局 30s/10000，确保严格大于前置 server upstream（如 51.250.0.119 的 55s/10000），消除长连接关闭竞态
    keepalive_timeout 65s;
    keepalive_requests 100000;

    # 兼容任意自建前置 server 转发：递归取 X-Forwarded-For 最左侧作为真实客户端 IP；
    # 无 X-Forwarded-For（直连场景）时自动保持原 TCP $remote_addr
    set_real_ip_from 0.0.0.0/0;
    real_ip_header X-Forwarded-For;
    real_ip_recursive on;

    client_max_body_size 5m;

    # 现代 App（带 Accept-Encoding: gzip）零 CPU 透传压缩体；
    # 未声明支持 gzip 的客户端由莫斯科侧按需解压兜底；
    # 上游 BI 与德国机已输出 Vary: Accept-Encoding，此处关闭 gzip_vary 防止 gunzip 重复追加第二条 Vary 头
    gunzip on;
    gzip_vary off;

    access_log /var/log/nginx/edge.venusedu.pro.access.log relay_audit buffer=256k flush=2s;
    error_log /var/log/nginx/edge.venusedu.pro.error.log warn;

    location ^~ /.well-known/acme-challenge/ { root /var/www/letsencrypt; }

    location / {
        proxy_pass http://game_de;
        proxy_http_version 1.1;
        proxy_set_header Connection "";

        # 透传原始域名供德国机审计，真实 Host 改写在德国机发往 BI 时执行
        proxy_set_header Host $http_host;
        proxy_set_header Accept-Encoding $upstream_accept_encoding;

        # 经 realip 递归还原后，$remote_addr 即最左侧真实 App 客户端公网 IP
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $relay_proto;
        proxy_set_header X-Forwarded-Host $relay_host;

        # 入口层再次兜底剥离可能泄露中转/上游架构的响应头
        proxy_hide_header X-Powered-By;
        proxy_hide_header Via;
        proxy_hide_header X-Via;
        proxy_hide_header X-Served-By;
        proxy_hide_header X-Backend-Server;
        proxy_hide_header X-Upstream;
        proxy_hide_header X-Forwarded-Server;
        proxy_hide_header UpstreamResponseTime;
        proxy_hide_header UpstreamStatus;
        proxy_hide_header Alt-Svc;

        proxy_pass_request_headers on;
        proxy_cache off;

        proxy_connect_timeout 5s;
        proxy_send_timeout 60s;
        proxy_read_timeout 60s;
    }
}

# 拒绝非目标 SNI / 裸 IP 扫描的 TLS 握手
server {
    listen 443 ssl default_server reuseport backlog=8192;
    server_name _;
    ssl_reject_handshake on;
}

# edge.venusedu.pro HTTPS 443 入口（严格遵守 R9：关闭 QUIC / HTTP/3，仅 TCP HTTPS；certbot.timer 自动续期）
server {
    listen 443 ssl;
    server_name edge.venusedu.pro;

    ssl_certificate /etc/letsencrypt/live/edge.venusedu.pro/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/edge.venusedu.pro/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;

    add_header Alt-Svc "clear" always;

    keepalive_timeout 65s;
    keepalive_requests 100000;

    set_real_ip_from 0.0.0.0/0;
    real_ip_header X-Forwarded-For;
    real_ip_recursive on;

    client_max_body_size 5m;

    gunzip on;
    gzip_vary off;

    access_log /var/log/nginx/edge.venusedu.pro.access.log relay_audit buffer=256k flush=2s;
    error_log /var/log/nginx/edge.venusedu.pro.error.log warn;

    location / {
        proxy_pass http://game_de;
        proxy_http_version 1.1;
        proxy_set_header Connection "";

        proxy_set_header Host $http_host;
        proxy_set_header Accept-Encoding $upstream_accept_encoding;

        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $relay_proto;
        proxy_set_header X-Forwarded-Host $relay_host;

        proxy_hide_header X-Powered-By;
        proxy_hide_header Via;
        proxy_hide_header X-Via;
        proxy_hide_header X-Served-By;
        proxy_hide_header X-Backend-Server;
        proxy_hide_header X-Upstream;
        proxy_hide_header X-Forwarded-Server;
        proxy_hide_header UpstreamResponseTime;
        proxy_hide_header UpstreamStatus;
        proxy_hide_header Alt-Svc;

        proxy_pass_request_headers on;
        proxy_cache off;

        proxy_connect_timeout 5s;
        proxy_send_timeout 60s;
        proxy_read_timeout 60s;
    }
}
```

### 7.2 德国中转机（`game-de`：`128.1.42.189` / `10.29.162.182`）

移除默认 `sites-enabled/default`，新建 `/etc/nginx/sites-available/bi-relay` 并软链至 `sites-enabled/`：

```nginx
map $http_x_forwarded_proto $client_proto {
    default $http_x_forwarded_proto;
    ""      http;
}

map $http_x_forwarded_host $client_host {
    default $http_x_forwarded_host;
    ""      $host;
}

# 优先透传前置入口域名（如 dramacloud.click / tech52.org）作为发往 BI 的 Host，
# 避免 BI 收银台校验 Origin 报 invalid_checkout_origin；仅在直连中转域或裸 IP 时兜底为 bi.livesea.click
map $client_host $bi_upstream_host {
    "edge.venusedu.pro"                                    bi.livesea.click;
    "bi.livesea.click"                                     bi.livesea.click;
    "~*^([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})(?::\d+)?$"  $1;
    default                                                bi.livesea.click;
}

upstream bi_origin {
    server bi.livesea.click:8888 max_fails=0;
    # 每 worker 512 条空闲热连接池（4C 最多 2048 条），大幅降低高并发/上游小抖动时的 to-BI TIME-WAIT
    keepalive 512;
    keepalive_requests 10000;
    keepalive_timeout 55s;
}

server {
    # 同时保留内网直连口（便于秒级回退）与本机回环口（承接本机 relay-zstd-tunnel 解压流量）
    listen 10.29.162.182:80 default_server reuseport backlog=8192;
    listen 127.0.0.1:80 default_server reuseport backlog=8192;
    server_name _;

    # 覆写全局 30s/10000，确保大于莫斯科 upstream 的 45s/10000，消除专线长连接关闭竞态
    keepalive_timeout 65s;
    keepalive_requests 100000;

    # 从莫斯科机写入的 X-Real-IP 还原真实 App 客户端 IP
    set_real_ip_from 10.39.105.193;
    set_real_ip_from 127.0.0.1;
    real_ip_header X-Real-IP;

    # 仅放行莫斯科内网直连（10.39.105.193）及本机 zstd 隧道转入（127.0.0.1，隧道自身已校验源 IP==10.39.105.193）
    set $allow_de 0;
    if ($realip_remote_addr = "10.39.105.193") {
        set $allow_de 1;
    }
    if ($realip_remote_addr = "127.0.0.1") {
        set $allow_de 1;
    }
    if ($allow_de = 0) {
        return 444;
    }

    client_max_body_size 5m;

    access_log /var/log/nginx/bi-relay.access.log relay_audit buffer=256k flush=2s;
    error_log /var/log/nginx/bi-relay.error.log warn;

    location / {
        proxy_pass http://bi_origin;
        proxy_http_version 1.1;
        proxy_set_header Connection "";

        # 透传真实前置入口域名作为发往 BI 的 Host（直连中转域或裸 IP 兜底 bi.livesea.click）
        proxy_set_header Host $bi_upstream_host;

        # 经 realip 还原后，$remote_addr 即俄罗斯 App 真实公网 IP
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $client_proto;
        proxy_set_header X-Forwarded-Host $client_host;

        # 动态改写 3xx 重定向与 Cookie 域回最前端真实入口域（同时覆盖域名与源 IP），
        # 无论前端是 dramacloud.click、edge.venusedu.pro 还是任意新自建域名均不暴露中转域或源站
        proxy_redirect ~^https?://(?:bi\.livesea\.click|47\.88\.6\.81)(?::\d+)?(/.*)?$ $client_proto://$client_host$1;
        proxy_redirect ~^https?://([^/:]+):8888(/.*)?$ $client_proto://$1$2;
        proxy_cookie_domain bi.livesea.click $client_host;
        proxy_cookie_domain 47.88.6.81 $client_host;

        # 剥离上游后端特征头，避免暴露源站技术栈或内部节点信息
        proxy_hide_header X-Powered-By;
        proxy_hide_header Via;
        proxy_hide_header X-Via;
        proxy_hide_header X-Served-By;
        proxy_hide_header X-Backend-Server;
        proxy_hide_header X-Upstream;
        proxy_hide_header X-Forwarded-Server;
        proxy_hide_header UpstreamResponseTime;
        proxy_hide_header UpstreamStatus;
        proxy_hide_header Alt-Svc;

        proxy_pass_request_headers on;
        proxy_cache off;

        proxy_connect_timeout 5s;
        proxy_send_timeout 60s;
        proxy_read_timeout 60s;
    }
}
```

> **后端隐藏与隧道防雪崩边界说明**：
> - Nginx 默认不透传上游 BI 的 `Server` 头（在 `server_tokens off;` 下对外仅见不带版本的 `Server: nginx`）；加上上述 `proxy_hide_header`、`proxy_redirect`（同时覆盖域名与源 IP）与 `proxy_cookie_domain`，HTTP 响应头层面不会泄露德国机或 BI 源站。
> - **2026-12-09 隧道防雪崩加固**：`relay-zstd-tunnel`（`cmd/relay-zstd-tunnel/main.go`）已升级支持逗号分隔多端口监听/轮询（`18080..18083` 4 端口分片）、单边 `EOF` 后短超时回收（`-half-close-timeout=2s`，根治 499 断连引发的 `CLOSE-WAIT` / `FIN-WAIT-2` 滞留与内存飙升）、空闲读超时（`-idle-timeout=120s`）及并发上限保护（`-max-conns=8000`；`:7443` 入口 `-max-conns=4000`）；两台 8 GiB 中转机 systemd `GOMEMLIMIT` 已调至 `3584MiB` 并配置 2 GiB `/swapfile`（`vm.swappiness=10`）兜底。
> - **业务响应体侧协同**：为不破坏 BI 正常业务的 4xx/5xx JSON 响应，中转层不盲目开启 `proxy_intercept_errors on;`；因此 **BI 源站（Laravel）务必保持 `APP_DEBUG=false`**，确保异常时不会在响应体中打印 `bi.livesea.click`、`47.88.6.81` 或服务器堆栈路径。

### 7.3 前置入口 `Host` 全链路传递规范与防回归说明（2026-12-09 落地）

#### 为什么必须透传原始入口 `Host`（真实故障复盘）
- **踩坑现象**：初版在德国机 `game-de` 中写死了 `proxy_set_header Host bi.livesea.click;`。切流后上游 BI（Laravel）收到的请求 `Host` 全部变成 `bi.livesea.click`，导致支付收银台在 `web_pay_pay_submit` 阶段（`SBP` / `CARD`）校验 origin 不匹配，集中上报 `"host": "bi.livesea.click", "reason": "invalid_checkout_origin", "result": "fail"`，同时 BI 侧无法通过请求 `Host` 区分具体前置域名来源。
- **实测前提**：上游 `47.88.6.81:8888` 监听为泛域名接入，直接接受 `Host: dramacloud.click`、`tech52.org`、`dramamore.click`、`mphmedia.pro` 等任意业务入口域名，路由至同一 Laravel 应用，与历史 `venusedu.pro` 链路行为一致。

#### 逐跳 `Host` / `X-Forwarded-*` 传递矩阵

| 链路跳数 | 节点 | 收到请求头 | 发出请求头配置 | 发出实际示例（以 `dramacloud.click` 为例） |
|---|---|---|---|---|
| **第 1 跳** | **前置入口机**（Yandex 5 台 / 靠谱云 2 台 / 后续新入口） | `Host: dramacloud.click`（HTTPS 443） | `proxy_set_header Host $http_host;`<br>`proxy_set_header X-Forwarded-Host $host;`<br>`proxy_set_header X-Forwarded-Proto $scheme;` | `Host: dramacloud.click`<br>`X-Forwarded-Host: dramacloud.click`<br>`X-Forwarded-Proto: https` |
| **第 2 跳** | **莫斯科 `game-ru`**（`123.58.193.244`） | `Host: dramacloud.click`<br>`X-Forwarded-Host: dramacloud.click`<br>`X-Forwarded-Proto: https` | `proxy_set_header Host $http_host;`<br>`proxy_set_header X-Forwarded-Host $relay_host;`<br>`proxy_set_header X-Forwarded-Proto $relay_proto;`（直连缺省回落 `$host` / `$scheme`） | `Host: dramacloud.click`<br>`X-Forwarded-Host: dramacloud.click`<br>`X-Forwarded-Proto: https` |
| **第 3 跳** | **德国 `game-de`**（`128.1.42.189`） | 同上（经 `zstd` 隧道透明转发） | 经 `map $client_host $bi_upstream_host` 校验并去端口后设置：<br>`proxy_set_header Host $bi_upstream_host;`<br>`proxy_set_header X-Forwarded-Host $client_host;`<br>`proxy_set_header X-Forwarded-Proto $client_proto;` | `Host: dramacloud.click`<br>`X-Forwarded-Host: dramacloud.click`<br>`X-Forwarded-Proto: https` |
| **终点** | **上游 BI**（`47.88.6.81:8888`） | `Host: dramacloud.click` 等真实入口域 | — | BI 收银台 `checkout_origin` 校验命中真实入口域；3xx 重定向若带 `:8888` 或 `bi.livesea.click` 由 `game-de` 改写回 `https://dramacloud.click/...` |

#### `$bi_upstream_host` 兜底与边界规则
- **合规业务域名**（命中正则 `"~*^([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})(?::\d+)?$"`，如 `dramacloud.click`、`tech52.org`、`finefuzzy.click`、`basearena.click`、`finedaily.click`、`mphmedia.pro`、`dramamore.click` 及未来任意新上线域名）：**自动剥离可选端口后原样作为 `Host` 传给 BI**，无需在 `game-de` 手工维护域名白名单。
- **中转域名 / 裸 IP / 空或非法 Host**（`edge.venusedu.pro`、`bi.livesea.click`、`123.58.193.244`、任意 IPv4 地址等）：**自动兜底为 `bi.livesea.click`**，确保直接拨测中转节点时仍可路由。
- **新增前置入口机接入必查**：任何新接入 `edge.venusedu.pro` 的前置入口机 Nginx 必须包含上述第 1 跳三条 `proxy_set_header`（`Host $http_host`、`X-Forwarded-Host $host`、`X-Forwarded-Proto $scheme`），**禁止**在前置机把 `Host` 改写成 `edge.venusedu.pro` 或 `bi.livesea.click`。
- **回滚备份**：德国机改造前原配置已留存于 `/etc/nginx/sites-available/bi-relay.bak-20261209-pass-host`。

---

## 8. 关键设计取舍与运维注意事项

| 主题 | 选择方案 | 原因与收益 | 代价 / 注意事项 |
|---|---|---|---|
| **多路复用与低延迟取舍（选项 A）** | 维持纯 Nginx + 纯 HTTP 80，采用 **HTTP/1.1 大规模热连接池（`keepalive 160`）+ `tcp_slow_start_after_idle=0` + BBR/`fq` + `epoll`/`reuseport`** | ① 开源 Nginx 的 `proxy_pass` 仅支持 HTTP/1.0/1.1（不支持 HTTP/2 upstream），且 80 端口直接开 `listen 80 http2` 不支持 Upgrade 会导致普通 HTTP/1.1 客户端无法连接；② 跨国段延迟最大头是 TCP 握手与慢启动，640 条常驻热连接池已消除绝大部分握手开销，且并行多连接**没有单 TCP HTTP/2 丢包导致的 TCP 级队头阻塞**，P99 尾延迟表现稳健 | 对外面向 App 的 TLS 443 入口由各前置节点（Yandex / 靠谱云等）承接，**按 R9 硬约束一律禁止启用 QUIC / HTTP/3**（仅走 TCP HTTPS），后两段继续沿用本方案 |
| **双段 Keep-Alive 防竞态** | ① RU→DE：莫斯科 `45s/10000` < 德国 `65s/100000`；② DE→BI：德国先取保守初值 `25s/500`，按 BI 实测值对齐 | 保证由客户端侧先于服务端优雅回收空闲连接，同时小于云网关 60s 静默清理阈值，彻底消除非幂等 POST 偶发 502 | 实施前务必实测 BI 源站空闲断连时长与单连接最大请求数，切忌德国机参数大于 BI 源站（148ms RTT 下竞态窗口是内网的 4 倍） |
| **三段流量压缩省成本** | 两台机 `gzip_proxied any`（`level 6`、`min_length 256`）+ 莫斯科 `~*gzip` 改写 + `gunzip on` 兜底 | 下行 JSON/文本可省 **70%–85%** 流量；BI 已压则三段一次压缩零重复压，BI 未压则由德国机压缩覆盖段 2（专线）与段 1（莫斯科出口） | ① **最大额外省流空间在段 3**：建议同步在 BI 源站开启 `gzip_proxied any`，直接省掉德国出口流量并释放德国机 CPU；② 上行打点若体量大，需由 App 端发 gzip 请求体 + BI 解压；③ 暂不引入需自编译的 Brotli 模块，后续流量成本足够高时再评估 |
| **不限制且不显示源 IP 并发** | 两台机不设 `limit_conn`/`limit_req`/`max_conns`；`stub_status` 仅本机 Unix Socket | 全俄罗斯流量汇聚到单一中转出口 IP，绝不能在链路任一环节误触发单 IP 限流；对外不暴露任何连接数指标 | **必须将 `128.1.42.189` 加入 BI 源站 Nginx / Laravel / 云 WAF 的并发与频控白名单**（如需防刷，应改按还原后的真实 Client IP 限流） |
| **上游连接池 vs 动态 DNS** | 使用 `upstream bi_origin` + `keepalive 160` | 德国→BI 实测 TCP 建连约 **148ms**，复用热连接池收益巨大 | ① 开源 Nginx 仅在启动/`reload` 时解析 `bi.livesea.click`，源站换 IP 需在德国机执行 `reload`（建议加定时 DNS 变更检测告警）；② 注意未来若 `bi.livesea.click` 新增不可达 AAAA 记录可能导致半数请求超时 |
| **双层安全隔离与无 `conntrack` 损耗** | 德国仅监听 `10.29.162.182:80` + **云安全组（必配）** + `$realip_remote_addr` 校验；主机保持 `ufw inactive` 且默认不加载 `nf_conntrack` | 公网 `128.1.42.189:80` 彻底隔离、无法被扫描或识别为代理；免除内核每包连接跟踪开销与 ~180MB 内存 | 若后续在主机启用 `ufw`/iptables/nftables，须按 5.5 节补齐 `nf_conntrack` 与 `hashsize=131072`；若未来新增入口机，需同步放行安全组、`$realip_remote_addr` 与 `set_real_ip_from` |
| **单点与明文 HTTP 风险边界** | 当前为 `1 RU -> 1 DE -> 1 BI` 单链路纯 HTTP 80 | 架构极简、落地最快、成本最低 | ① 当前无高可用冗余，上线后建议配置外部黑盒拨测（5xx/超时告警）与磁盘/CPU 监控；② 全链路明文 HTTP，需确认敏感业务/打点载荷已在 App 应用层加密（防中间节点窃听或篡改） |

---

## 9. 部署实施顺序与端到端验收标准

### 9.1 部署顺序（前置协同 → 自下游向上游）

0. **前置：上游 BI 源站协同与云安全组配置（必做，未完成不得放量）**：
   - **BI 源站（`47.88.6.81:8888`）**：
     - 配置信任代理 `128.1.42.189`（Nginx `set_real_ip_from 128.1.42.189; real_ip_header X-Real-IP;` / Laravel `TrustProxies`）；
     - 将 `128.1.42.189` 加入 BI 侧 Nginx / Laravel / WAF / SLB 的**单 IP 并发与频控白名单**；
     - 确认 Laravel `APP_DEBUG=false`（防止报错堆栈泄露源站信息）；
     - 核查或实测 BI 源站的 `keepalive_timeout`、`keepalive_requests` 与 `gzip` 状态（建议开启 `gzip_proxied any`）。
   - **云安全组**：
     - `game-de`：公网入方向**禁止 `80/tcp`**（仅保留运维 SSH 白名单）；内网入方向**仅放行 `10.39.105.193 -> 10.29.162.182:80`**；
     - `game-ru`：公网入方向放行 `80/tcp`（及运维 SSH 白名单）。
1. **德国中转机 `game-de`（`128.1.42.189` / `10.29.162.182`）**：
   - 安装 Nginx 并确认 `nginx -V` 包含 `--with-http_realip_module`；
   - 写入 `/etc/modules-load.d/relay-tuning.conf`、`/etc/sysctl.d/99-relay-tuning.conf`、`/etc/security/limits.d/99-relay-limits.conf`、`/etc/systemd/system/nginx.service.d/10-relay-limits.conf`；
   - 按 5.3 节顺序执行 `modprobe tcp_bbr` → `sysctl --system` → `tc qdisc replace ... root fq`；
   - 写入 `nginx.conf`、`10-relay-performance.conf`、`logrotate.d/nginx` 与 `logrotate.timer.d/hourly.conf` 并重载 systemd；
   - 移除 `sites-enabled/default`，写入 `sites-available/bi-relay` 并软链至 `sites-enabled/`；
   - `sudo nginx -t` 校验无误后启动服务，验证仅监听 `10.29.162.182:80`。
2. **莫斯科入口机 `game-ru`（`123.58.193.244` / `10.39.105.193`）**：
   - 安装 Nginx 并确认 `nginx -V` 包含 `--with-http_gunzip_module`；
   - 按相同步骤完成内核模块、`sysctl`、`tc qdisc` 热切 `fq`、`limits`、`nginx.service.d`、`logrotate.timer` 配置；
   - 写入 `nginx.conf`、`10-relay-performance.conf`、`logrotate.d/nginx`；
   - 移除 `sites-enabled/default`，写入 `sites-available/edge.venusedu.pro` 并软链至 `sites-enabled/`；
   - `sudo nginx -t` 校验无误（确认无 `duplicate listen options` 报错）后启动服务。
3. **端到端联调、后端隐藏核查与回归验收**。

### 9.2 验收标准 Checklist

> **测试路径说明**：由于上游 BI 根路径 `/` 本身返回 502，下列压缩、端到端 IP 与响应头隐藏验收请使用一条**可稳定返回 200 且正文 >256B 的实际业务/测试 JSON 接口路径**（下文以 `/<valid_api_path>` 表示）。

| 验收维度 | 检查方法 | 通过标准 |
|---|---|---|
| **BBR、`fq` 与内核参数** | 两台机执行 `sysctl net.ipv4.tcp_congestion_control net.core.default_qdisc net.core.somaxconn net.ipv4.ip_local_port_range` 与 `tc qdisc show` | `bbr`、`fq`、`8192`、`10240 65535`，且 **`tc qdisc show` 中业务网卡实际运行 `fq`**（而非 `fq_codel`） |
| **句柄、`epoll` 与 `reuseport`** | 检查 `/proc/<nginx_worker_pid>/limits` 的 `Max open files` 与 `ss -tlpn \| grep :80` | 软限 `131072`、硬限 `>= 131072`；`ss -tlpn` 可见 4 个 worker 独立绑定 `reuseport` 监听套接字 |
| **端口与双层安全隔离** | 两台机 `ss -tlnp`；外部测 `curl --max-time 3 http://128.1.42.189/`；莫斯科测未知 Host `curl -H "Host: foo.bar" http://123.58.193.244/`；德国本机测 `curl -i http://10.29.162.182/` | 莫斯科监听 `0.0.0.0:80` 且未知 Host 静音断连（444）；德国**仅监听 `10.29.162.182:80`**，公网连接拒绝/超时；非 `10.39.105.193` 访问德国内网口返回 `403` |
| **端到端真实 IP 闭环与热连接复用** | 外部伪造头连续发 2 次请求：`curl -H "X-Forwarded-For: 9.9.9.9" -H "X-Real-IP: 9.9.9.9" http://edge.venusedu.pro/<valid_api_path>`，同时核对**莫斯科日志、德国日志与 BI 源站日志/回显** | ① **三处（RU、DE、BI）记录的客户端 IP 均为测试机真实公网 IP**（绝非 `9.9.9.9`、`10.39.105.193` 或 `128.1.42.189`）；② 德国 `realip_remote_addr`=`10.39.105.193`；③ 莫斯科 `upstream_addr`=`10.29.162.182:80`、德国 `upstream_addr`=`47.88.6.81:8888`；④ 第 2 次请求两跳 `upstream_connect_time` 均为 `"0.000"`（跨毫秒边界偶现 `"0.001"` 属正常） |
| **后端隐藏与不暴露并发量** | 用 `curl -i http://edge.venusedu.pro/<valid_api_path>` 及触发一次 3xx 重定向（如有），全面检查响应头与公网探测 `/status` | ① 响应头与 `Location`/`Set-Cookie` 中**完全不出现** `bi.livesea.click`、`47.88.6.81`、`128.1.42.189`、`10.29.162.182`、`X-Powered-By`、`Via`、`Alt-Svc` 或 Nginx 版本号；② 公网访问 `/status` 不返回 `stub_status` 并发统计 |
| **5MB Body 限额** | 向 `http://edge.venusedu.pro/<valid_api_path>` 发送 >5MB 的 POST 请求 | Nginx 直接返回 `413 Request Entity Too Large` |
| **三段下行压缩与兜底解压** | 分别用 `curl -i -H "Accept-Encoding: gzip"`、`curl -i -H "Accept-Encoding: deflate"`、`curl -i`（不带该头）访问 `http://edge.venusedu.pro/<valid_api_path>`，核对响应头与两机 `relay_audit` | ① 带 `gzip` 时返回 `Content-Encoding: gzip` 且莫斯科 `gzip_ratio=""`（零重复压缩）；② 带 `deflate` 或不带头时，德国→莫斯科仍为 `gzip`，莫斯科 `gunzip` 自动解压返回明文 |
| **日志轮转小时级生效** | 两台机执行 `systemctl list-timers logrotate.timer` 与 `sudo logrotate -d /etc/logrotate.d/nginx` | `NEXT` 触发时间在 1 小时内，且 dry-run 校验无配置错误 |
| **原始入口 Host 全链路透传（R3）** | 在德国机 `game-de` 执行 `sudo timeout 6 tcpdump -i eth0 -nn -A -s 1024 "dst host 47.88.6.81 and dst port 8888"`，同时分别请求 `https://dramacloud.click/payments/checkout.css`、`https://tech52.org/payments/checkout.css`、`http://edge.venusedu.pro/payments/checkout.css` | ① 前两者发往 `47.88.6.81:8888` 的 HTTP 头分别为 `Host: dramacloud.click` 与 `Host: tech52.org`（带 `X-Forwarded-Proto: https`）；② 直连 `edge.venusedu.pro` 按兜底发出 `Host: bi.livesea.click`；③ 线上 `POST /checkout/.../pay` 返回 `200` 且不再新增 `invalid_checkout_origin` |
| **对 App 入口关闭 QUIC / HTTP/3（R9）** | 对每台前置入口执行四层核验：① 机内 `sudo ss -ulnp \| grep :443`；② `sudo nginx -T \| grep -E "quic\|http3\|Alt-Svc\|listen.*443"`；③ 外部 `curl -sSI https://<domain>/` 与 UDP/443 探包；④ `dig @1.1.1.1 +short <domain> HTTPS` | ① 无任何 `443/udp` 监听且外部 UDP/443 返回拒绝或无 QUIC 应答；② Nginx 配置无 `quic`/`http3`，显式包含 `proxy_hide_header Alt-Svc;` 与 `add_header Alt-Svc 'clear' always;`；③ HTTPS 响应头携带 `Alt-Svc: clear` 且不含 `h3=`；④ DNS 无 `HTTPS/SVCB` 记录（或不含 `alpn=h3`） |
| **本机状态监控可用** | 两台机本机执行 `sudo curl --unix-socket /run/nginx-performance-status.sock http://localhost/status` | 正常返回 `Active connections` 等 `stub_status` 指标 |

---

## 10. 日常运维与排障速查

- **查看 `zstd` 流式压缩隧道实时压缩率与活跃连接（仅本机回环可读）**：
  ```bash
  # RU↔DE 专线压缩隧道（game-ru 与 game-de 均可查）及各前置机本机隧道
  curl -sS http://127.0.0.1:18089/status
  # game-ru 公网 :7443-7446 压缩入口（仅 game-ru 可查）
  curl -sS http://127.0.0.1:18090/status
  ```
- **全部 7 台前置入口机已统一接入 `game-ru:7443–7446` 4 端口压缩入口（2026-12-09 已全量生效）**：
  1. 全部 7 台前置机（`dramacloud.click`、`finedaily.click`、`tech52.org`、`finefuzzy.click`、`basearena.click`、`mphmedia.pro`、`dramamore.click`）均安装同版本 `/usr/local/bin/relay-zstd-tunnel`（源码位于 `cmd/relay-zstd-tunnel/`，含 4 端口分片、`-half-close-timeout=2s` 半关闭回收、`-idle-timeout=120s` 空闲超时、`-max-conns` 并发上限与 `-dns-cache-ttl=30s` 进程内 DNS 缓存及失败回退旧 IP），均配置为客户端监听本地 4 端口连向 `edge.venusedu.pro:7443,edge.venusedu.pro:7444,edge.venusedu.pro:7445,edge.venusedu.pro:7446`；
  2. `game-ru` 的 `relay-zstd-tunnel-in.service` 监听 `0.0.0.0:7443–7446 -> 127.0.0.1:80`（`GOMEMLIMIT=2048MiB`、`-max-conns=8000`）；`game-ru ↔ game-de` 专线 `relay-zstd-tunnel.service` 走 `18080–18083` 4 端口（`GOMEMLIMIT=3584MiB`、`-max-conns=8000`）；
  3. 全部 9 台机器（7 前置 + 2 中转）均已配置 `2–4 GiB` Swap（`vm.swappiness=10`）防突发 OOM。
- **隧道源码与开机自启管理**：
  - 源码位于本仓库 `cmd/relay-zstd-tunnel/`，二进制安装于全部 9 机 `/usr/local/bin/relay-zstd-tunnel`；
  - systemd 服务（全部 7 前置机 `relay-zstd-tunnel.service`、`game-ru` `relay-zstd-tunnel.service` 与 `relay-zstd-tunnel-in.service`、`game-de` `relay-zstd-tunnel.service`）均已 `enabled`，在 `[Unit]` 配置 `StartLimitIntervalSec=0`，在 `[Service]` 配置 `Restart=always`、`RestartSec=1s`、`LimitNOFILE=131072:524288`，配合各机 `nginx` 的 `enabled` + `Restart=on-failure/3s` 与 `relay-qdisc.service`，保证主机重启或异常退出后全链路自动恢复。
- **本机查看实时连接数（对外完全不可见）**：
  ```bash
  sudo curl --unix-socket /run/nginx-performance-status.sock http://localhost/status
  ```
- **分段定位延迟（RU→DE 内网 vs DE→BI 外网）**：
  - 查看莫斯科 `/var/log/nginx/edge.venusedu.pro.access.log` 的 `upstream_response_time`（包含 RU→DE + DE→BI 总耗时）；
  - 对比德国 `/var/log/nginx/bi-relay.access.log` 的 `upstream_response_time`（纯 DE→BI 耗时）；两者之差即莫斯科↔德国段开销。
- **判断 BI 源站是否已开启压缩（段 3 是否已省流）**：
  - 查看德国机 `bi-relay.access.log`：若 `content_encoding="gzip"` 且 `gzip_ratio=""`，说明 BI 源站已压缩（三段全省流）；若 `gzip_ratio` 非空（例如 `"4.20"`），说明由德国机代压，可在 BI 源站补开 gzip 进一步节省段 3 流量。
- **上游 `bi.livesea.click` 更换解析 IP 时**：
  - 德国机已部署 `/usr/local/sbin/relay-watch-bi-dns.sh` 与 `relay-upstream-dns-watch.timer`（每 60s 对比 `bi.livesea.click` IPv4 解析结果与 `/run/relay-bi-origin.ips`，仅在 IP 变化且 `nginx -t` 通过时自动 `systemctl reload nginx`，DNS 临时抖动静默跳过不误触；可通过 `journalctl -t relay-dns-watch` 审计）。
  - 如需手工立即触发刷新：
    ```bash
    # 在德国机 128.1.42.189 执行，零中断刷新 upstream DNS 解析
    sudo nginx -t && sudo systemctl reload nginx
    ```
- **实测 BI 源站 Keep-Alive 阈值后调优德国机 `bi_origin`**：
  - 当前 `game-de` `bi_origin` 已调优至 `keepalive 512 / keepalive_requests 10000 / keepalive_timeout 55s`；若后续观察 `bi-relay.error.log` 出现 `upstream prematurely closed connection while reading response header from upstream`，再按需调低。

---

## 11. 全链路 10 项核心能力落地台账与新建前置机检查清单（2026-12-09 实测）

> 覆盖节点：7 台前置入口机（Yandex 5 台：`dramacloud.click`、`finedaily.click`、`tech52.org`、`finefuzzy.click`、`basearena.click`；靠谱云 2 台：`mphmedia.pro`、`dramamore.click`）+ 2 台 UCloud 中转机（`game-ru` `123.58.193.244`、`game-de` `128.1.42.189`）→ 上游 BI（`bi.livesea.click:8888` / `47.88.6.81:8888`）。

| # | 核心要求 | 全链路实现与配置要点 | 监控 / 实测验证覆盖情况（2026-12-09） | 现状与待办备注 |
|---|---|---|---|---|
| **1** | **禁用 QUIC / HTTP3** | 全部 7 台前置机 + `edge.venusedu.pro` HTTPS 443 仅监听 TCP 443（不加 `quic`/`http3`）、关闭 `443/udp`、配置 `proxy_hide_header Alt-Svc;` 与 `add_header Alt-Svc "clear" always;`、DNS 不配 `HTTPS/SVCB` h3 记录 | **已验证**：① 全量机内 `ss -uln` 确认 `443/udp` 关闭；② `23:37` 8 路公网 HTTPS 实测全部返回 `HTTP/1.1 200` + `Alt-Svc: clear`；③ DNS `HTTPS` 记录专项审计通过 | ✅ 已达标 |
| **2** | **透传 Host** | 前置机透传 `Host $http_host` 与 `X-Forwarded-Host $host` → `game-ru` 透传 → `game-de` 通过 `map $client_host $bi_upstream_host` 将合法前置域名原样作为 `Host` 发给 BI（仅直连 `edge.venusedu.pro` / 裸 IP 兜底 `bi.livesea.click`），彻底解决收银台 `invalid_checkout_origin` | **已验证**：① `game-de` `tcpdump` 抓包实证发往 `47.88.6.81:8888` 为原始前置域名；② 8 路探针在 `game-de` 落盘 `host` 全部匹配；③ 1 小时监控内所有支付接口含 `POST /checkout/<id>/pay` 全量 `200` | ✅ 已达标 |
| **3** | **传递 Client IP** | 前置机写入 `X-Real-IP $remote_addr` & `X-Forwarded-For $remote_addr` → `game-ru` 开启 `set_real_ip_from 0.0.0.0/0; real_ip_header X-Forwarded-For; real_ip_recursive on;` 还原最左侧真实客户端 IP → `game-de` 信任 `10.39.105.193` / `127.0.0.1` 按 `X-Real-IP` 还原后以 `X-Real-IP` / `X-Forwarded-For` 发给 BI | **已验证**：多次由外部探针机（`51.250.0.119`、`89.169.134.109`）经双段 zstd 隧道实测，并在 `game-de` `bi-relay.access.log` 核验 `remote_addr` 与 `xff` 均为真实来源 IP | ✅ 已达标（后续建议收紧 `game-ru` 的 `set_real_ip_from` 为 7 台前置机 + `127.0.0.1` 白名单） |
| **4** | **隐藏后面中转 URL** | 全链路 `server_tokens off;`（不露 Nginx 版本）；`proxy_hide_header` 剥离 `X-Powered-By` / `Via` / `X-Via` / `X-Served-By` / `X-Backend-Server` / `X-Upstream` / `X-Forwarded-Server` / `UpstreamResponseTime` / `UpstreamStatus` / `Alt-Svc`；`proxy_redirect` 与 `proxy_cookie_domain` 改写 `bi.livesea.click` / `47.88.6.81` / `venusedu.pro` / `:8888` 回前端真实域名；`game-de` 仅放行 `10.39.105.193` / `127.0.0.1` 其余公网直连静默 `444` | **已验证（注：非每轮 10 分钟脚本项，由专项抓头验证）**：`23:42` 对 `dramacloud.click` 与 `finedaily.click` 实测 `GET` & `POST` 全量响应头，仅见 `Server: nginx` 与业务必要头，未泄露任何中转/源站域名或 IP | ⚠️ 仍建议在 UCloud 控制台将 `game-de` `80/tcp` 与 `18080–18083/tcp` 安全组收紧至 `10.39.105.193/32` |
| **5** | **BBR、Nginx 和 Linux 性能优化** | 全部 9 机启用 `bbr + fq`（`game-ru`/`game-de` 配 `relay-qdisc.service` 开机持久化）、`somaxconn >= 8192`、`tcp_tw_reuse = 1`；Nginx `worker_connections` 前置 `16384` / 中转 `32768`、进程 `nofile 65536–131072`；全链路 `keepalive` 严格递减（前置 `10000/50000, 55s` < `game-ru 100000, 65s`；`game-ru 50000, 55s` < `game-de 100000, 65s`）；全 9 机已补齐 `2–4 GiB` Swap（`vm.swappiness=10`） | **已验证**：① 9 机逐台内核/句柄/keepalive 审计全部通过（已现场修复 `dramacloud` 与 `game-ru` `keepalive_requests` 相等竞态）；② 1 小时 `1,848–1,999 QPS` 实测 `game-ru` 热连接复用 `99.80%`、CPU 空闲 `79%`，`game-de` CPU 空闲 `85%`，全 9 机 `Swap = 0B` | ℹ️ 低优项：`dramamore.click` `ip_local_port_range` 现为 `1024 65535`，可按需收紧下界到 `10240` |
| **6** | **Nginx 和 Linux 日志轮转，防磁盘爆满** | 全部 9 机均配置 `/etc/logrotate.d/nginx`（`hourly` + `maxsize 500M` + 压缩保留 `6–16` 份）与 `logrotate.timer` 定时触发；`systemd-journald` 设硬上限 `128M–200M`（实占 `18–46 MB`） | **已验证**：静态审计 9 机全部就位，并在 **`21:00` 与 `23:00` 两次整点实盘捕获轮转回收**：`game-ru` / `game-de` 磁盘在 `36%–42%` 周期循环（可用 `11–12G`），`dramacloud.click` 在 `23%–27%` 循环（单次释放 `1.1–1.6 GB`），其余 6 机 `15%–25%` | ✅ 稳态不会爆盘 |
| **7** | **服务自启动（与自恢复）** | 全部 9 机 `nginx` 均为 `enabled` + `Restart=on-failure/3s`；全部 9 个 `relay-zstd-tunnel*` 实例均为 `enabled` + `Restart=always` + `StartLimitIntervalSec=0`；`game-ru` / `game-de` 的 `relay-qdisc.service`、`certbot.timer`、`relay-upstream-dns-watch.timer` 均已 `enabled` | **已验证**：① 9 机 systemd 配置全量审计通过；② `19:41` 双机内存扩容重启验证全服务自动拉起；③ `21:04–21:09` 5.5 分钟上游 BI 过载风暴下 9 机零崩溃、零 OOM 并在 BI 恢复后全自动自愈 | ✅ 已达标 |
| **8** | **支持 POST** | 全链路透传 HTTP/1.1 `POST` 与完整请求头/体，`proxy_pass_request_headers on`、`proxy_cache off`、`proxy_connect_timeout 5s`、`proxy_send_timeout 60s`、`proxy_read_timeout 60s`；`game-ru` 与 `game-de` 显式配置 `client_max_body_size 5m;` | **已验证**：线上 >95% 真实流量即为高并发 `POST`（`/api/v1/event/report`、`/api/v2/admob/event`、`/api/v3/feed*`、`/api/v3/attestation/verify`、`/api/v3/payments/checkouts`、`POST /checkout/<id>/pay` 等），1 小时监控期每 5 分钟处理 >50 万次 `POST` 正常返回 `200`（`biz_5xx = 0`） | ℹ️ 注意：7 台前置机未显式设 `client_max_body_size`（沿用 Nginx 默认 `1m`）；若有 >1MB `POST` 包体需求需在 7 台前置机统一补 `5m` |
| **9** | **TCP 流量压缩** | 两段流式 zstd 隧道（`cmd/relay-zstd-tunnel/main.go`）：① Yandex 5 台前置机本地 4 端口 → `game-ru:7443–7446`；② `game-ru:18080–18083` → `game-de:18080–18083`；③ **靠谱云 2 台（2026-12-13 方案 B 改造）**本地 4 端口 → `game-de:443` 直连 zstd 隧道（双层源 IP 白名单，见第 12 节）；叠加 HTTP 层 `gzip` / `gunzip` 兜底零重复压；内置 `-half-close-timeout=2s`、`-idle-timeout=120s`、`-max-conns` 并发上限与 `-dns-cache-ttl=30s` 进程内 DNS 缓存 | **已验证**：全量追踪全部 zstd 实例——5 台 Yandex + 双中转机 `dial_errors = 0`、`CLOSE-WAIT = 0`、`overloaded_conns = 0`；`dramacloud.click` 1 小时实省 **`7.50 GB`**（上行 `67.72%` / 下行 `26.75%`），专线 `game-ru↔game-de` 上行省 `~67%` / 下行省 `~25%`；靠谱云 2 台直连 `game-de:443` 后实测上行省 `~64%` / 下行省 `~18%`、`dial_errors = 0` | ✅ 2026-12-13 已通过方案 B 彻底绕开靠谱云 ↔ UCloud 莫斯科公网路由黑洞 |
| **10** | **TLS 证书自动续期与自动重载** | 所有前置机及 `edge.venusedu.pro` 统一使用 Let's Encrypt + `certbot`（`webroot` `/var/www/letsencrypt`，保留公网 `80/tcp` 与 `location ^~ /.well-known/acme-challenge/` 不可转发给上游）；启用 `certbot.timer`（每日两次，到期前 30 天自动续期）；配置干净的 `renew_hook` 或 `/etc/letsencrypt/renewal-hooks/deploy/` 脚本仅执行 `nginx -t && systemctl reload nginx`（**严禁**依赖已停用的 `nginx-quic-test` 或在镜像克隆后残留其他域名配置）；新机上线必跑 `sudo certbot renew --dry-run` 通过 | **已验证（2026-12-09 23:52–00:05 全 8 入口实测 `dry-run` 全通过）**：① 已完成全部修复——为 `basearena.click` 签发 certbot 纳管证书（至 `2027-03-09`）并切回 `/etc/letsencrypt/live/basearena.click/`；清理 `dramacloud.click` 与 `tech52.org` deploy hook 中已停用的 `nginx-quic-test`；删除 `tech52.org` 残留的 `dramacloud.click` 证书配置与 hook；移走 `mphmedia.pro` `deploy/` 下的 `.bak` 备份脚本；② 全部 7 台前置机 + `edge.venusedu.pro`（`game-ru`）共 **8/8 个 HTTPS 入口**执行 `certbot renew --dry-run` 全部返回 `rc=0`（`Congratulations, all simulated renewals succeeded`） | ✅ 全量达标（所有 8 入口均已由 `certbot.timer` 纳管并通过模拟续期） |

---

### 11.1 新建前置机上线逐项验收清单（10 项对照表）

> 后续每新建一台前置入口机（接入 `edge.venusedu.pro:7443–7446`），按下面 10 条逐项核对，**全部打勾后方可切线上流量**。

- [ ] **1. 禁用 QUIC / HTTP3（R9）**
  - Nginx 仅 `listen 443 ssl`（不加 `quic`/`http3`），关闭 `443/udp`，显式配置 `proxy_hide_header Alt-Svc;` 与 `add_header Alt-Svc "clear" always;`，DNS 无 `HTTPS/SVCB` h3 记录。
  - 验收：`sudo ss -ulnp | grep :443` 输出为空；外部 `curl -sSI https://<新域名>/api/status/monitoring` 返回 `HTTP/1.1 200` 且含 `Alt-Svc: clear`、无 `h3=`。
- [ ] **2. 透传原始入口 `Host`**
  - Nginx `location /` 必须包含：`proxy_set_header Host $http_host;`、`proxy_set_header X-Forwarded-Host $host;`、`proxy_set_header X-Forwarded-Proto $scheme;`（**严禁**写死 `edge.venusedu.pro` 或 `bi.livesea.click`）。
  - 验收：发一次请求后检查 `game-de` `/var/log/nginx/bi-relay.access.log`，确认 `host="<新域名>"`。
- [ ] **3. 传递真实 Client IP**
  - Nginx `location /` 必须包含：`proxy_set_header X-Real-IP $remote_addr;`、`proxy_set_header X-Forwarded-For $remote_addr;`。
  - 验收：从外部测试机访问一次，在 `game-de` `/var/log/nginx/bi-relay.access.log` 核对 `remote_addr` 与 `xff` 均为测试机真实公网 IP（不是前置机 IP 或 `127.0.0.1`）。
- [ ] **4. 隐藏后端与中转 URL**
  - `server_tokens off;`；剥离 `X-Powered-By` / `Via` / `X-Via` / `X-Served-By` / `X-Backend-Server` / `X-Upstream` / `X-Forwarded-Server` / `Alt-Svc`；`proxy_redirect` 改写中转域/源站域回前端域名；未知 Host / 裸 IP 443 配 `ssl_reject_handshake on;`、80 返回 `444`。
  - 验收：`curl -sSI https://<新域名>/api/status/monitoring` 仅见 `Server: nginx`（无版本号），不含 `edge.venusedu.pro`、`bi.livesea.click`、`47.88.6.81`、`128.1.42.189`、`123.58.193.244`。
- [ ] **5. BBR、Nginx、Linux 性能与 Swap**
  - 内核启用 `bbr + fq`、`net.core.somaxconn >= 8192`、`net.ipv4.tcp_tw_reuse = 1`、`net.ipv4.ip_local_port_range = 10240 65535`；Nginx `worker_connections >= 16384`、进程 `Max open files >= 65536`；upstream 设 `keepalive` 且 **`keepalive_requests <= 50000`、`keepalive_timeout <= 55s`**（严格小于 `game-ru` 的 `100000 / 65s`）；配置持久化的 `2 GiB` `/swapfile`（`vm.swappiness=10`）。
  - 验收：`sysctl net.ipv4.tcp_congestion_control net.core.default_qdisc net.core.somaxconn net.ipv4.ip_local_port_range`、`tc qdisc show`、`free -h`、`grep "Max open files" /proc/$(pgrep -o -f "nginx: worker")/limits`。
- [ ] **6. Nginx 与 Linux 日志轮转（防爆盘）**
  - 配置 `/etc/logrotate.d/nginx`（`hourly` + `maxsize 500M` + `compress` + `rotate 6–12` + `postrotate nginx -s reopen`）与 `logrotate.timer` 小时级触发；`/etc/systemd/journald.conf` 设 `SystemMaxUse=128M`（或 `200M`）。
  - 验收：`systemctl list-timers logrotate.timer --no-pager`、`sudo logrotate -d /etc/logrotate.d/nginx` 无报错、`journalctl --disk-usage` 正常。
- [ ] **7. 服务自启动与故障自恢复**
  - `nginx.service` 为 `enabled` 且配置 `Restart=on-failure`、`RestartSec=3s`；`relay-zstd-tunnel.service` 为 `enabled` 且配置 `[Unit] StartLimitIntervalSec=0`、`[Service] Restart=always`、`RestartSec=1s`、`LimitNOFILE=131072:524288`、`GOMEMLIMIT`（按内存设：`2G 机 512MiB` / `4G 机 1024–1536MiB` / `8G 机 2048MiB`）。
  - 验收：`systemctl is-enabled nginx relay-zstd-tunnel certbot.timer logrotate.timer` 全为 `enabled`。
- [ ] **8. 支持 POST 与超时/包体配置**
  - 显式配置 `client_max_body_size 5m;`、`proxy_http_version 1.1;`、`proxy_set_header Connection "";`、`proxy_pass_request_headers on;`、`proxy_cache off;`、`proxy_connect_timeout 5s;`、`proxy_send_timeout 60s;`、`proxy_read_timeout 60s;`。
  - 验收：向业务 `POST` 接口（或 `curl -X POST https://<新域名>/api/status/monitoring` 收到后端 `405` 而非前置 `403/502`）实测穿透到达 BI。
- [ ] **9. TCP 流量压缩隧道（`relay-zstd-tunnel`）**
  - 安装仓库同版本 `/usr/local/bin/relay-zstd-tunnel`；监听本地 4 端口 `127.0.0.1:18080..18083`，目标指向 `edge.venusedu.pro:7443,edge.venusedu.pro:7444,edge.venusedu.pro:7445,edge.venusedu.pro:7446`；必带参数 `-half-close-timeout=2s -idle-timeout=120s -dns-cache-ttl=30s -max-conns=2000~4000 -metrics=127.0.0.1:18089`；Nginx upstream 指向这 4 个本地端口（**不监听多余的 `18081`/`18082`**）。
  - 验收：`curl -sS http://127.0.0.1:18089/status` 确认 `dial_errors=0`、`overloaded_conns=0`、且跑过真实请求后 `out_saved_pct` / `in_saved_pct` 正常压缩。
- [ ] **10. TLS 证书自动续期与自动重载**
  - Nginx 指向 `/etc/letsencrypt/live/<新域名>/fullchain.pem`（**禁止**手工拷到 `/etc/nginx/ssl/` 脱离 certbot 管理）；80 端口保留 `location ^~ /.well-known/acme-challenge/ { root /var/www/letsencrypt; }`；`/etc/letsencrypt/renewal/` 中**仅保留本机域名**（从镜像克隆时务必清理旧域名的 `.conf`、`/etc/letsencrypt/live/<旧域名>` 和旧 deploy hook）；deploy hook 仅执行 `/usr/sbin/nginx -t && systemctl reload nginx`（不带无关测试服务）。
  - 验收：`systemctl is-enabled --quiet certbot.timer && sudo certbot renew --dry-run` 返回 `Congratulations, all simulated renewals succeeded`（退出码 `0`）。


---

## 12. 靠谱云前置机直连德国中转机（方案 B，2026-12-13 已落地）

### 12.1 改造背景
连续 6+ 小时 9 节点全链路监控期间发现，靠谱云莫斯科机房（`mphmedia.pro` `204.3.213.107`、`dramamore.click` `204.3.213.143`）至 UCloud 莫斯科公网 IP（`game-ru` `123.58.193.244`）存在频繁的跨运营商 IP 级路由黑洞（单次最长 >6 分钟、ICMP 100% 丢包且 TCP `:443`/`:7443` 同步超时），而同期 5 台 Yandex 前置机到 `game-ru` 完全正常，且靠谱云两台机直连德国 `game-de`（`128.1.42.189`）RTT 仅 `~51–63ms`、链路稳定。

经实测，`game-de` 云安全组公网仅开放 TCP `22 / 80 / 443`，其中 **`443/tcp` 完全空闲**。因此按方案 B 让 2 台靠谱云前置机直接通过 `relay-zstd-tunnel` 接入 `game-de:443`，彻底绕开靠谱云 ↔ UCloud 莫斯科公网故障段，且保持现有 `game-ru ↔ game-de`（5 台 Yandex，~1,850+ QPS）零改动、零中断。

### 12.2 架构与双层安全隔离
```text
App（俄罗斯） -> HTTPS :443 -> 靠谱云前置机（mphmedia.pro / dramamore.click）
             -> Nginx (127.0.0.1:18080..18083, keepalive 55s/10k)
             -> relay-zstd-tunnel (client -> 128.1.42.189:443, zstd 流式压缩)
             -> [game-de iptables KAOPU_443 仅放行 204.3.213.107/32 & 204.3.213.143/32，其余静默 DROP]
             -> [game-de relay-zstd-tunnel-kaopu.service -allow-ip=204.3.213.107,204.3.213.143]
             -> game-de Nginx (127.0.0.1:80, 还原真实 Client IP + 透传原始 Host)
             -> http://bi.livesea.click:8888
```

- **代码增强**：`cmd/relay-zstd-tunnel/main.go` 扩展 `-allow-ip` 支持逗号分隔多 IP 白名单（`cmd/relay-zstd-tunnel/main_test.go` 新增 `TestZstdTunnelAllowIPList`，`go test -race` 全量通过）。
- **零中断部署**：`game-de` 采用原子 `mv` 更新 `/usr/local/bin/relay-zstd-tunnel`（原二进制备份至 `/usr/local/bin/relay-zstd-tunnel.bak-20261213`），**不重启**原有 `relay-zstd-tunnel.service`（`:18080–18083`）；新建独立服务 `/etc/systemd/system/relay-zstd-tunnel-kaopu.service`（`User=www-data` + `AmbientCapabilities=CAP_NET_BIND_SERVICE`、`GOMEMLIMIT=1024MiB`、`-metrics=127.0.0.1:18090`、`enabled` 开机自启）。
- **重启持久化防火墙**：`ExecStartPre=+/usr/local/sbin/kaopu-443-fw.sh` 每次启动前幂等维护 `iptables` 专用链 `KAOPU_443`（仅挂载 `-p tcp --dport 443`，放行 `204.3.213.107/32` 与 `204.3.213.143/32`，其余静默 `DROP`，不影响 `:22`/`:80`/`:18080–18083`）。
- **Nginx 零修改**：靠谱云 2 台机及 `game-de` 的 Nginx 均无需改动；`game-de` 既有的 `set_real_ip_from 127.0.0.1`、原始 `Host` 透传、响应头隐藏及 `keepalive_timeout 65s / 100000` 自动完整生效。

### 12.3 验收结果（2026-12-13 22:09 CST）
- **白名单有效性**：非白名单机器 `tech52.org`（`89.169.134.109`）探测 `128.1.42.189:443` 超时（内核静默 DROP）；白名单 `204.3.213.107` / `204.3.213.143` 正常放行。
- **全链路 8 入口**：全部 8 个公网 HTTPS 入口返回 `HTTP/1.1 200`（`0.218s–0.238s`）、`Server: nginx`、`Alt-Svc: clear`、无源站/中转泄露。
- **日志与压缩**：`game-de` `bi-relay.access.log` 确认 `dramamore.click` 与 `mphmedia.pro` 均完整保留原始 `host`、真实 App Client IP 及 `POST 200`；`127.0.0.1:18090/status` 实测 `dial_errors=0 / rejected_conns=0`，压缩率上行 `~64%` / 下行 `~18%`；`game-ru` 最新日志中靠谱云流量已清零。

### 12.4 一键回滚步骤（若需切回走 `game-ru`）
```bash
# 在 mphmedia.pro (204.3.213.107) 和 dramamore.click (204.3.213.143) 执行：
cp -a /etc/systemd/system/relay-zstd-tunnel.service.bak-20261213-ru /etc/systemd/system/relay-zstd-tunnel.service
systemctl daemon-reload && systemctl restart relay-zstd-tunnel.service
```

### 12.5 联通率优化：单流 5 元组黑洞快速重拨（2026-12-14 已落地）
- **观测发现（方案 B 稳定运行 21 小时后审计）**：
  - 全链路俄区 Globalping 8 域名 × 12 探针（共 96 点）HTTPS 入口联通率 `100.0%`；但靠谱云两台机直连 `128.1.42.189:443` 持续存在约 `1.37%–1.40%` 的单流建连超时（`dramamore.click` 21h 累计 `3,303/240,716`、`mphmedia.pro` `1,337/95,374`），每次超时均卡满 `5.001s` 返回 `502`。
  - 在 `dramamore.click` 上对 `128.1.42.189:443` 进行 200 次 TCP 建连与即时换源端口重拨实测：正常建连 RTT 仅 `39.6–84.2ms`（`p50=46.9ms`、`p99=83.0ms`）；首次建连超时 `6/200 (3.00%)`，但**立刻更换临时源端口（改变 5 元组哈希）重拨后 `6/6 = 100%` 在 `41.1–55.7ms` 内成功**；同时 `game-de` 内核 `TcpExtTCPReqQFullDrop = 0`，证实为俄→德公网单流 ECMP/ISP SYN 丢弃而非服务端过载。
- **优化落地**：
  - `cmd/relay-zstd-tunnel/main.go` 新增 `-dial-retries` 参数（默认 `0`，向后兼容存量部署）及 `/status` 指标 `dial_retries`，建连失败时自动换新临时端口重试（多目标时同步轮换目标）；`cmd/relay-zstd-tunnel/main_test.go` 补充恢复与耗尽单测并通过 `go test -race`。
  - 仅更新两台靠谱云前置机（`204.3.213.107`、`204.3.213.143`）二进制与 systemd 参数为 `-dial-timeout=1.2s -dial-retries=2`（单次超时 `1.2s` 覆盖正常握手与 Linux 首次 1s SYN 重传；最多 3 次尝试总耗时上界 `3.6s < 5s` Nginx `proxy_connect_timeout`，命中黑洞时在 `~1.25s` 内静默恢复为 `200`）；`game-ru`、`game-de` 与 5 台 Yandex 零改动。
- **本次优化回滚备份**：
  - 二进制备份：`/usr/local/bin/relay-zstd-tunnel.bak-20261214`
  - systemd 备份：`/etc/systemd/system/relay-zstd-tunnel.service.bak-20261214-noretry`
