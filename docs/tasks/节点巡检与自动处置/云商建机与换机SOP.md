# 云商建机、换机、弹性 IP 轮换与销毁 SOP（靠谱云 + Zenlayer）

> **文档定位**：本手册是 [执行手册.md](执行手册.md) 的配套基础设施操作指南，覆盖**靠谱云（Kaopu Cloud）**、**Zenlayer 弹性计算（ZEC）**、**Zenlayer 虚拟机（Legacy VM + BYOIP VLAN）**三套架构的**建新机、申领/换 EIP、销毁退订、协议落位与上线 5 步硬验收**。  
> **零外部依赖说明**：所需凭据与历史防复用 IP 台账全部收口在本任务目录的 `config/` 与 `state/` 下，**新会话仅凭本目录即可独立完成建机、换机与防复用操作**；回复与日志中严禁打印任何明文密钥、密码、AK/SK、Token 或 UUID。

---

## 一、本目录基础设施凭据与台账映射

以下路径均相对任务根目录 `TASK_DIR="docs/tasks/节点巡检与自动处置"`：

| 云商 / 系统 | 凭据路径（`config/`） | 永久防复用 IP 台账（`state/`） | 说明 |
| --- | --- | --- | --- |
| **靠谱云（Kaopu FRA）** | `config/kaopu.env`（`KAOPU_ACCESS_KEY_ID` / `KAOPU_ACCESS_KEY_SECRET`） | `state/allocated_*.json`（6 份：5 活跃段 + `201.24.202` 退役段，共 561 历史 IP） | 巡检与自动换 IP 脚本直接读写 `state/allocated_*.json` |
| **Zenlayer（ZEC + Legacy VM）** | `config/zenlayer.json`（`access_key_id` / `access_key_password`） | `state/zenlayer/allocated_*.json`（6 份历史/在役段，共 227 历史 IP） | 同一份凭据同时管理 ZEC 与 Legacy VM；独立放在 `state/zenlayer/` 子目录，不干扰靠谱云 60 节点脚本扫描 |
| **BI 数据库（`upn_turbo`）** | `config/bi_mysql_pwd` + 跳板机 `root@47.77.226.229` → `172.31.29.125:4000` | — | 节点注册核对、GeoIP 纠偏与连通率监控 |

> **⚠️ IP 网段动态性铁律**：文档中列出的 `/24` 网段与镜像 ID 均为**已知基线参考**，后续随时会新增或切换。动手前**必须**先调云端只读接口（靠谱云 `DescribeCidrBlocks` / `DescribeEips` / `DescribeAvailableIps`；Zenlayer `DescribeCidrs` / `DescribeEips` / `DescribeImages`）与本地台账交叉核实最新实况。

---

## 二、跨云通用工程底线与防 IP 复用机制

### 2.1 六条不可违背的工程底线
1. **先查实况、先出计划（Dry-Run First）**：任何创建、换 IP、销毁写操作前，先只读核对云端现网资源与本地永久台账，列出目标清单再执行。
2. **金丝雀先行（Canary First）**：批量建机/换 IP（≥ 2 台）或首次调用新接口（如退订/销毁实例），**必须先只跑第 1 台**，打通「创建 → 绑 IP → 开机 → SSH → `sirius` 启动 → 外部连通/握手」全链路后再并发跑其余机器。
3. **状态落盘 + 幂等续跑**：批量任务写操作前先将计划（`instance_name`、`cidr`、`target_ip`、`image_id`、固定 `ClientToken`）落盘，每推进一阶段即原子写回；中途限流/超时直接续跑，绝不重复下单。
4. **永久 IP 台账只增不减（Append-Only）**：
   - 每个启用 `/24` 维护一份 `allocated_<a>_<b>_<c>.json`，`allocated_ips` **只增不减、永不复用**；
   - 仅在云端确认 EIP 真实落成后写盘（异步落空严禁污染台账），写入一律采用「写 `.tmp` → `os.replace`」原子替换；
   - 每次更新后必须满足：`active_ips ∩ retired_ips == ∅` 且 `active_ips ∪ retired_ips == allocated_ips`。
5. **严禁同 IP 原地改协议 / SNI / `ws_path` / 端口**：控制面短期不会覆盖同 IP 客户端缓存参数，原地改配置会触发大量失败并污染数据；要换协议、样式或端口，**一律配全新未用 IP 或新建实例**。
6. **先起后撤 + 2C4G 必补 2GB Swap**：
   - 替换旧实例时先拉起新机完成 5 步硬验收并稳定接量，再停服/销毁旧机；
   - 所有 2C4G 实例上线后统一幂等补齐 `2GB /swapfile` + `vm.swappiness=10`（写入 `/etc/fstab` 与 `/etc/sysctl.d/99-swappiness.conf`），防止突发高并发 OOM 杀进程。

### 2.2 分桶分散随机选址算法（禁止顺序连号 `.4, .5, .6`）
1. 拉取目标 `/24` 云端可用地址，剔除：① 对应 `allocated_*.json` 的全部 `allocated_ips`；② 历史 BI 曾出现过的同段地址；③ 保留位（限制末段 `oct4 ∈ [4, 253]`，避开 `.0/.1/.255`）。
2. 将剩余候选按末段升序均匀切为 `N` 个桶（`N` = 本次需分配台数）。
3. 每桶内计算各候选与**现网活跃 IP 末段**的最小距离 `min_dist`，在距离最远的 Top-K（5–8 个）中用密码学随机源（`random.SystemRandom` / `crypto/rand`）抽 1 个。
4. 若同一 `/24` 做 2 组 A/B 对照，将抽出的 `N` 个地址按末段排序后**奇偶交错分配**，消除网段局部位置偏差。

---

## 三、靠谱云（Kaopu Cloud）全生命周期 SOP

> **默认机房**：法兰克福 `RegionCode=ger-frankfurt-1` / `ZoneCode=ger-frankfurt-1-a`  
> **经典子网**：`NetworkType=CLASSIC_NETWORK`、`VSwitchUUID=vnet-79001s1gkfap`（`10.52.207.0/24`）  
> **共享带宽包**：`BwpUUID=bwp-zt001s1gkfqe`（单 IP 限速 `3000 Mbps`）  
> **API 机制**：全部 `GET` + HMAC-SHA1 签名（`Version=2014-05-26`），可直接复用 `scripts/kaopu_common.py` 中的 `KaopuClient`（已内置 ESA 网关空 200 的 15 次自动重试）。

### 3.0 靠谱云 API 5 大避坑点
1. **写请求关闭长连接 + 固定 `ClientToken`**：`Connection: close` + UUID 幂等令牌。
2. **分页上限 `PageSize <= 50`**：`DescribeInstances` / `DescribeEips` 传 `100` 会直接报 `InvalidPageSize`。
3. **共享带宽包必须加互斥锁串行（`bwp_lock`）**：并发调用 `AddBandwidthPackageIp` / `RemoveBandwidthPackageIp` / `ModifyBandwidthPackageIpSpec` 会触发 `InvalidBwpIpFrequently`（锁定 5 分钟）；每次操作前必须轮询 `DescribeBandwidthPackage` 确认 `Status=AVAILABLE && PendingStatus=NONE`。
4. **只有后付费（`POST_PAID`）EIP 才能入共享带宽包**：预付费建机时**严禁**传入 `BandwidthType` / `IpAddress` 等公网参数。
5. **异步落空识别**：`CreateInstance` / `AllocateEip` 返回 UUID 后前 3–8 秒查 `NotFound` 属正常；若 **30–60 秒仍 `NotFound`** 且目标 IP 仍在 `DescribeAvailableIps` 中，或实例为 `CreateFailed`，通常是**账户余额/配额不足**，立刻停手查控制台余额。

### 3.1 镜像建机 → 绑后付费 EIP → 开机（标准顺序）

先建纯内网实例（默认 `STOPPED`）→ 申领后付费 EIP 并入共享包改 `3000 Mbps` → 绑定为 `MAIN` → 最后 `StartInstance` 开机（保证 `sirius` 首启即上报最终公网 IP）。

| 参数 | 实测基线值 | 说明与注意 |
| --- | --- | --- |
| `RegionCode` / `ZoneCode` | `ger-frankfurt-1` / `ger-frankfurt-1-a` | 与共享带宽包同地域 |
| `NetworkType` / `VSwitchUUID` | `CLASSIC_NETWORK` / `vnet-79001s1gkfap` | 经典网络 |
| `InstanceType` / `InstanceSpec` | 2C4G：`s2` / `ecs.u2.m4`（现网 20 台）；4C8G：`s2` / `ecs.u4.m8`（现网 40 台） | 已实测 `DescribeInstances` 核对现网 60 台生产规格 |
| `Cpu` / `Memory` | `2` / `4`（或 `4` / `8`） | 单位：核 / GB |
| `SystemDiskCategory` / `SystemDiskSize` | `LOCAL_SSD` / `50` | 对齐 50GB 自定义镜像 |
| `ImageUUID` | 现网在用：`img-40001s1hojsa`（21 台）、`img-40001s1hojsp`（20 台）、`img-l6001s1hls7z`（19 台）；建前先查最新可用镜像 | 开机后按第六节校验 `v1.0.44` 二进制并统一切换为现行 `B2 (vless_grpc:2083)` |
| `HostName` / `InstanceResourceUUID` | 如 `game-vsw-<mmdd>-<n>` / 唯一随机串 | 建完核对 `InstanceName`，不一致补调 `ModifyInstanceAttribute` |
| `InstanceChargeType` / `BillingCycle` / `Period` / `AutoRenew` | `PRE_PAID` / `MONTH` / `1` / `INFINITE` | 包月自动续费；**严禁传公网参数** |
| `ClientToken` | 固定 UUID | 幂等防重 |

1. 轮询 `DescribeInstance(InstanceUUID)` 至 `Status == "STOPPED"`。
2. 按 3.2 申领后付费 EIP + 入包 + 改 `3000 Mbps`。
3. 绑定主 EIP：`AssociateEip(EipUUID=<newEip>, InstanceUUID=<instId>, EipBindLevel="MAIN")`，轮询至 `IpBindLevel == "MAIN"` 且 `AVAILABLE/NONE`。
4. 开机：`StartInstance(RegionCode, ZoneCode, InstanceUUID)`，轮询至 `Status == "RUNNING"`。
5. SSH 登机按第六节升级为 `B2 (vless_grpc:2083)`、补 2GB Swap（2C4G）并完成 5 步硬验收。

### 3.2 申领后付费 EIP 并加入共享带宽包（唯一可靠 3 步）
1. **`AllocateEip`**：`RegionCode=ger-frankfurt-1`、`CidrBlock=<目标/24>`、`IpAddress=<选定IP>`、`Bandwidth=300`、`BandwidthType=BGP`、`InstanceChargeType=POST_PAID`、`InternetChargeType=PAY_BY_TRAFFIC`、`EipSeries=Normal`、`BillingCycle=DAY`、`Period=1`、`ClientToken=<UUID>` → 轮询 `DescribeEip` 至 `EipStatus == "AVAILABLE" && EipPendingStatus == "NONE"`。
2. **串行入包**：等 `DescribeBandwidthPackage(bwp-zt001s1gkfqe)` 为 `AVAILABLE/NONE` → `AddBandwidthPackageIp(BwpUUID, EipUUID)` → 轮询确认生效。
3. **串行提速至 `3000 Mbps`**：`ModifyBandwidthPackageIpSpec(BwpUUID, EipUUID, Bandwidth=3000)` → 轮询确认生效。
4. 全部成功后原子写入 `state/allocated_*.json`。

### 3.3 靠谱云单机换主 IP（1-out → 1-in 零残留；区分同网段 vs 跨网段）
- **同网段换主 IP（现网 60 台常规换 IP 直接用本目录脚本）**（见 [执行手册.md](执行手册.md) 第五节）：
  ```bash
  TASK_DIR="docs/tasks/节点巡检与自动处置"
  python3 "$TASK_DIR/scripts/prep_upgrade_to_b2.py" <old_ip>
  python3 "$TASK_DIR/scripts/swap_eip_keep_config.py" --label b80-<subnet>-b2 --reason "<原因>" --ips <old_ip> --skip-pre
  ```
  > ⚠️ **脚本适用边界**：`swap_eip_keep_config.py` **仅支持同网段 `MAIN` EIP 替换**（遇 `SECONDARY` 会主动拒绝，不支持自动跨网段）。
- **跨网段换主 IP 或故障手动续跑（底层 6 步 API 顺序）**（例如宿主机单网段二层 ARP 故障，或 `45.149.27.0/24` fresh IP 耗尽需迁往 `109`/`79` 时）：
  `UnassociateEip` → 串行 `RemoveBandwidthPackageIp` → 等 2–3s 后 `UnsubscribeEip`（遇 `ResourceNotAllowToUnsubscribe` 间隔 4–5s 重试）→ 若停在 `EXPIRED` 补 `ReleaseEip` → 按 3.2 在**目标 `/24`** 申领新 EIP 入包改 3000M → `AssociateEip(MAIN)` → **同步原子更新源网段与目标网段两份 `state/allocated_*.json`**（旧 IP 在源网段转入 `retired_batches` 并从 `active_allocations` 移除；新 IP 写入目标网段的 `allocated_ips` 与 `active_allocations`）→ SSH 启动 `sirius` → 5 步验收 + `scripts/audit_eips.py` 对账。

### 3.4 销毁 / 退订靠谱云实例 `[首用须金丝雀]`
遵循 **「先清全部 EIP → 关机 → 退订 → 释放」** 四步，严禁直接删机留下孤儿计费 EIP：
1. 将该实例绑定的全部 EIP（含 `MAIN` 与 `SECONDARY`）依次 `UnassociateEip` → `RemoveBandwidthPackageIp` → `UnsubscribeEip` → `ReleaseEip`，并记入 `state/allocated_*.json` 的 `retired_batches`。
2. 关机：`StopInstance(RegionCode, ZoneCode, InstanceUUID, ForceStop=true)` → 轮询至 `Status == "STOPPED"`。
3. 退订包月实例：`RefundInstance(InstanceUUID, ClientToken=<UUID>)`（⚠️ 官方 Action 为 **`RefundInstance`**，不是 `UnsubscribeInstance`）。
4. 若退订后仍处于待释放/到期状态，补调 `ReleaseInstance(InstanceUUID)` → 轮询 `DescribeInstance` 至不存在。

> **靠谱云早期已退役旧段备注（严禁复用）**：除 `state/allocated_201_24_202.json`（Beeline `/24` 封锁已全退，90 历史 IP）外，历史早期测试段 `185.23.181.0/24`、`154.93.124.0/24`、`85.189.100.0/24` 均已全退，不建议重新用于 RU。

---

## 四、Zenlayer 弹性计算（ZEC）全生命周期 SOP

> **凭据**：`config/zenlayer.json`（`access_key_id` / `access_key_password`，文件权限 `0600`；签名算法为 **`ZC2-HMAC-SHA256`**，也兼容控制台 `access_token` Bearer 认证；文件中若含其他辅助字段如 `ips`/`keep_resources`/`wait` 仅作历史 CLI 配置参考，调用时读取凭据字段即可）  
> **强制 SDK / API 版本**：官方 Go SDK `github.com/zenlayer/zenlayercloud-sdk-go v0.2.53` 的 **`zec20250901`**（⚠️ **严禁降级到 `zec20240401`**，否则 `ReleaseInstances` 会静默忽略 `DependResource=true`，导致 EIP 和磁盘继续扣费！参考文档：`https://docs.console.zenlayer.com/api-reference/cn/compute/zec/instance`）  
> **客户端安全铁律**：初始化 SDK 客户端时务必显式设 **`Debug = false`**（防外部 `DEBUG=on` 环境变量把 `Authorization` 明文打印到 stderr）、单次超时设 `60s`（覆盖 SDK 默认 300s）、写操作保持 `AutoRetry = false`（仅对 `429` 限流退避，绝不盲目重发销毁/建机请求）；每次接口单批最多 100 个 `InstanceIds`。  
> **默认地域 / 可用区**：法兰克福 `europe-central-1` / `europe-central-1a`（仅 `1a` 有效）  
> **共享带宽组**：`Frankfurt-Standard-BGP`（`ClusterId=1690378003101658441`）  
> **历史防复用台账**：`state/zenlayer/allocated_*.json`（已有 `135_126_30`、`79_182_226`、`79_182_227`、`84_75_1`、`89_18_182`，动前须先 `DescribeCidrs` / `DescribeEips` 核查最新可用段）。

### 4.1 镜像创建 ZEC 实例 + 直接绑定指定网段主 EIP

Zenlayer 自持 `/24` 若已预切为 `UNBIND` 状态 EIP，在 `CreateZecInstances` 直接传 `EipIds` + `EipBindType="FullNat"`，**开机即带最终公网 IP**（支持 4–6 路并发，约 40–70s 就绪）：

| 参数 | 实测基线值 | 说明与避坑 |
| --- | --- | --- |
| `ZoneId` | `europe-central-1a` | 法兰克福唯一可用区 |
| `ImageId` | 先调 `DescribeImages(ZoneId="europe-central-1a")` 确认 `AVAILABLE` | 历史基线镜像：`1829728896573247264`（`v1.0.44` mix）、`1829731959899958304`（`v1.0.44` non443） |
| `InstanceType` | `z2a.cpu.2`（2C4G）或对应 4C8G 规格 | 按需选用 |
| `SystemDisk` | `DiskSize: 20`, `DiskCategory: "Basic NVMe SSD"` | 对齐 20 GiB 镜像 |
| `NicNetworkType` | **`Auto`** | ⚠️ 传 `VirtioOnly` 会直接报 `OPERATION_DENIED_NIC_NETWORK_TYPE_NOT_SUPPORT` |
| `SubnetId` | `1490360730346850005`（VPC `1490360730346849749`） | 现网标准 VPC 子网 |
| `SecurityGroupId` | `1490360797522830037`（`Sirius-Security-Group`） | 已放行 `443/2083/2443/8443` 等常用代理端口 |
| `ResourceGroupId` | `eca8be44-5528-49d6-9bbe-e738caf926a8` | Default Resource Group |
| `KeyId` | `key-Rl9zHkWn` | SSH 密钥 |
| `EnableAgent` / `EnableIpForward` | `true` / `true` | 与现网一致 |
| `EipIds` / `EipBindType` | `[]string{chosenEipID}` / `"FullNat"` | 单 `/32` 必用 `FullNat`（整段 Block 才用 `Passthrough`） |

- 轮询 `DescribeInstances(InstanceIds=[id])` 至 `Status == "RUNNING"` 且 `PublicIpAddresses`、`Nics` 非空。
- 立即更新 `state/zenlayer/allocated_*.json`，SSH 登机补 2GB Swap（2C4G）、按需切换为 `B2 (vless_grpc:2083)`，执行第六节 5 步硬验收。

### 4.2 当目标 CIDR 尚未预切 `UNBIND` EIP 时新建 EIP
1. `DescribeCidrs` 获取目标 `cidrId`、`availableCount` 与线路类型。
2. `CreateEips` 指定 `CidrId`、`InternetChargeType="BandwidthCluster"`、`ClusterId="1690378003101658441"`、`NetworkLineType="StandardBGP"` 批量生成 `UNBIND` EIP。
3. 释放孤立无用 EIP：确认 `UNBIND` 后调 `DeleteEip(EipId=...)`（若属自持 `/24` 预建池可保留 `UNBIND`，但务必写入 `state/zenlayer/allocated_*.json` 的 `retired_ips` 永不再分配）。

### 4.3 ZEC 原地换主 EIP（不重建实例）
1. `DescribeInstances` 取 `Nics[0].NicId`、`Nics[0].PrimaryIpv4`（`LanIp`）与旧公网 IP；`DescribeEips(CidrIds=[...])` 反查 `oldEipId`。
2. 按 2.2 从目标 `/24` 选出 `Status == "UNBIND"` 且不在 `allocated_ips` 的 `newEipId`。
3. **解绑旧 EIP**：`UnassociateEipAddress(EipIds=[oldEipId])`（批量每 5 个分块、间隔 800ms），轮询至 `UNBIND`。
4. **绑定新 EIP**：`AssociateEipAddress(NicId=nicId, LanIp=privIP, EipIds=[newEipId], BindType="FullNat")`，轮询至 `ASSOCIATE` / `BINDED`。
5. 原子更新 `state/zenlayer/allocated_*.json`（旧 IP 入 `retired_ips`，新 IP 入 `allocated_ips` & `active`）。
6. SSH 登录新 IP 刷新配置/重启 `sirius`（`systemctl restart sirius`），完成第六节 5 步验收与 BI GeoIP 纠偏。

### 4.4 销毁与变配 ZEC 实例
- **销毁前必做本地 IP 归属二次核验**：调用 `DescribeInstances` 拿到目标实例后，**必须逐台检查返回对象的 `PublicIpAddresses` / `PrivateIPAddresses`（含 CIDR Block EIP 包含关系）确实包含目标 IP**，绝不盲信服务端过滤参数。
- **销毁**：使用 `zec20250901` 的 `ReleaseInstances(InstanceIds=[...], DependResource=true)`（联动释放关联 EIP/磁盘/辅网卡）；若实例进入回收站（API 状态可能返回 **`RECYCLE`** 或 **`RECYCLED`**，轮询须同时兼容两者），须对同一批 `InstanceIds` **再次调用 `ReleaseInstances` 彻底 Purge**；销毁前先把旧 IP 记入 `state/zenlayer/allocated_*.json` 的 `retired_ips`。
- **变配**：`StopInstances` → 等 `STOPPED` → `ModifyInstancesType`（状态为 `RESIZING` 期间不可执行其他操作，等待回到 `STOPPED`）→ `StartInstances` → 验证 SSH 与 `sirius active`。

---

## 五、Zenlayer 虚拟机（Legacy VM + 公有 VLAN BYOIP）全生命周期 SOP

### 5.0 ZEC vs Legacy VM 本质差异（操作前必分清）

| 对比项 | Zenlayer ZEC（弹性计算，如 FRA） | Zenlayer Legacy VM（经典网络，如 `AMS-F`） |
| --- | --- | --- |
| **API / SDK** | `zec20250901` | `vm20230313` / `vm20260401`（共用 `config/zenlayer.json`） |
| **IP 绑定方式** | API 绑 `EipIds` (`FullNat`)，机内免配公网 IP | **无弹性 EIP**；BYOIP `/24` 挂在公有 VLAN（如 `PuVI_AMS-F`），**须 SSH 进 Ubuntu 在 `eth0` 手动配 Netplan + 策略路由 + GARP** |
| **防冲突机制** | 云端保证唯一 | **控制台不检冲突**，全靠 `state/zenlayer/allocated_*.json` + VLAN 内 ARP 查重 |
| **换 IP 速度** | API 解绑 + 绑定（30–60s） | **走管理 IP SSH 改 Netplan + `netplan apply` + GARP（~10 秒热切换，零云 API 调用）** |

### 5.1 创建 Legacy VM 实测参数（`AMS-F` 示例，`[API 建机首用须金丝雀]`）
- `ZoneId`: `AMS-F`（公有 VLAN `PuVI_AMS-F`，ID `1833067249729142997`；BYOIP 段 `79.176.180.0/24`，台账 `state/zenlayer/allocated_79_176_180.json`）
- `InstanceType`: `v2a.cpu.2`（2C4G）；`ImageId`: `img-fLKOVVAQ`；`SystemDisk`: `30GB SSD`
- `SubnetId`: `1833072531532294357`（`Network-AMS-F-Default`）；`KeyId`: `key-Rl9zHkWn`
- `InstanceChargeType`: `POSTPAID`；`InternetChargeType`: `BandwidthCluster`；`Nic`: `WanName="eth0", LanName="eth1"`
- ⚠️ 开机自带 1 个 `/29` 管理公网 IP（`sirius` 会先用它上报 BI），应尽快按 5.2 绑业务 BYOIP 并重启 `sirius`。

### 5.2 机内首次绑定 BYOIP（双 IP 对称策略路由，防止失联与 uRPF 丢包）
**⚠️ 严禁删掉开机 `/29` 管理 IP，也严禁只 `ip addr add` 不改路由！**
1. 查 `state/zenlayer/allocated_*.json` 选全新 `BIZ_IP`（避开 `.0/.1/.255`），确认 VLAN 内无 ARP 响应。
2. 禁用 `cloud-init` 网络覆写并备份：
   ```bash
   echo 'network: {config: disabled}' > /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg
   cp -an /etc/netplan/50-cloud-init.yaml /etc/netplan/50-cloud-init.yaml.orig
   ```
3. 写入 `/etc/netplan/50-cloud-init.yaml`（权限 `0600`）：`main` 表默认路由走业务网关（如 `79.176.180.1`），`table 100` + `routing-policy (from <MGMT_IP>/32)` 固定走 `/29` 管理网关：
   ```yaml
   network:
     version: 2
     ethernets:
       eth0:
         match:
           macaddress: "<eth0_MAC>"
         set-name: "eth0"
         dhcp4: false
         dhcp6: false
         addresses:
           - "<BIZ_IP>/24"
           - "<MGMT_IP>/29"
         nameservers:
           addresses: [8.8.8.8, 8.8.4.4]
         routes:
           - to: default
             via: <BIZ_GW>
             metric: 100
           - to: <MGMT_CIDR>
             scope: link
             table: 100
           - to: default
             via: <MGMT_GW>
             table: 100
         routing-policy:
           - from: <MGMT_IP>/32
             table: 100
             priority: 100
       eth1:
         match:
           macaddress: "<eth1_MAC>"
         set-name: "eth1"
         dhcp4: false
         dhcp6: false
         addresses:
           - "<LAN_IP>/24"
   ```
4. `netplan apply`，并用 `arping` 或 Python `AF_PACKET` 向 `eth0` 发送 3 次 Gratuitous ARP（Request + Reply）刷新上层交换机 ARP 表。
5. 补 2GB Swap（2C4G 必做），校验 `ip route get 1.1.1.1` 与 `curl -s4 https://api.ipify.org == <BIZ_IP>`、管理 IP 与业务 IP 双通道 SSH 均通，随后重启 `sirius` 并更新台账。

### 5.3 Legacy VM 10 秒热换 IP
1. 从 `state/zenlayer/allocated_*.json` 选出全新未用 `new_ip`。
2. **走永不失联的 `/29` 管理 IP SSH 登录** → 替换 `/etc/netplan/50-cloud-init.yaml` 中的 `<old_ip>/24` 为 `<new_ip>/24` → `netplan apply` → 发 GARP → 校验 `curl -s4 https://api.ipify.org == <new_ip>` → 按需更新 `sirius` 配置并 `systemctl restart sirius`。
3. 原子更新台账并走第六节 5 步硬验收（阿姆斯特丹节点执行 `NL/Amsterdam` GeoIP 纠偏）。

### 5.4 销毁 Legacy VM `[首用须金丝雀]`
1. SSH 停服 `systemctl stop sirius`，台账中将业务 IP 移入 `retired_ips`（保留在 `allocated_ips`）。
2. 调用 `vm20230313` / `vm20260401`：`StopInstances` → 等 `STOPPED` → `TerminateInstance` → `ReleaseInstances` → `DescribeInstances` 确认消失。

---

## 六、现行协议落位、上线 5 步硬验收与 BI GeoIP 纠偏

### 6.1 协议落位基线、二进制对齐与 B2 配置规范（已对齐现行生产标准）
- **现行生产主力协议**：**`B2`（`vless_grpc:2083`）**，二进制标准为 `/usr/bin/sirius` `Agent: v1.0.44`（sha256 `810caa47ba3250c3cbc4a5e743315c5bbc4922dd80d302ac1821ff6efdbd4be4`）。
- **全新/重置机器安装或校正 `sirius v1.0.44`**：
  - 跳板机 `47.77.226.229:/var/www/html/pkg/v1.0.44/` 留存 3 份完整部署包（**严禁删除**）：
    - `sirius-v1.0.44-vless-reality-vision-style-ru-firefox.tar.gz`
    - `sirius-v1.0.44-vless-selfsigned-ws-style-ru-ws-mix.tar.gz`
    - `sirius-v1.0.44-vless-selfsigned-ws-style-ru-ws-non443.tar.gz`
    包内均含 `./sirius`、`./sirius.service`、`./deploy.sh`、`./sysctl.conf`、`./configs/` 等文件及同名 `.sha256` 校验文件。
  - 若镜像重置后 `/usr/bin/sirius` 版本回退，可直接在目标机停服后从健康生产机（如 `109.64.216.51`）gzip 流式覆盖 `/usr/bin/sirius`（并校验 sha256 == `810caa47...`），或从跳板机解压上述部署包中的 `./sirius` 覆盖并执行 `systemctl daemon-reload`。
- **`B2 (vless_grpc:2083)` 配置落位规范**（靠谱云单机直接执行 `scripts/prep_upgrade_to_b2.py <ip>`；Zenlayer 或新机按以下字段同步修改 3 个文件，权限均为 `0600`）：
  1. `/etc/sirius/config.json` 的 `inbounds[0]`：`tag="vless-in"`、`listen_port=2083`、移除 `tls`、`custom_info_required` 以及 `users[*].flow`、设置 `transport={"type": "grpc", "service_name": "service-<10位随机hex>"}`；
  2. `/etc/sirius/config.outbounds.tmpl.json` 与 `/etc/sirius/config.outbounds.json` 的 `outbounds[0]`：`tag="vless-in"`、`server_port=2083`、移除 `flow`、`custom_info_required`、`tls`、设置同值 `transport={"type": "grpc", "service_name": "<同上>"}`；
  3. 停用可能残留的前置 `caddy`（如存在）→ 跑 `/usr/bin/sirius check -D /etc/sirius -c /etc/sirius/config.json` 校验通过 → 启动 `systemctl restart sirius`。
- 若未来需要重新做协议/样式 2×2 A/B 对照，须遵守历史已验证红线：
  1. 严禁在非 `:443` 端口使用任何 `*.steampowered.com` SNI（RU TSPU 静默丢包 ~95%）；
  2. 旧镜像若渲染出 `www.turkishairlines.com` 须立刻重刷替换；
  3. 仅可在全新未用 IP 上做样式切换，严禁对在跑流量的旧 IP 原地改端口/SNI/`ws_path`。

### 6.2 每次建机 / 换机 / 换 IP 必过的 5 步硬验收

| 步骤 | 检查方法 | 通过硬标准 |
| --- | --- | --- |
| **1. 主机与进程健康** | SSH 登机 + DE 干净邻机（如 `109.64.216.51`）拨测目标端口 | `sirius == active`（`v1.0.44`）、egress == 目标公网 IP、2C4G 已配 `2GB swap` 且 `swap_used == 0M`、DE 邻机 TCP 端口通 |
| **2. 外部协议握手 / Globalping** | Globalping API `RU=8, DE=2`（`vless_grpc:2083` 测 TCP:2083；`:443/:8443` REALITY 额外测 `HTTPS HEAD` + 真实 `tls_server_name` SNI） | `RU=8/8, DE=2/2`；新 BYOIP 额外查 RIPEstat 确认全局路由可见且 `RPKI valid` |
| **3. BI 注册与 GeoIP 纠偏** | 查 `upn_turbo.nodes` 确认 `status=10, health=10`、执行 6.3 纠偏 SQL，**等 ≥60s 下一心跳复核无回弹** | `country_code` / `city_name` 精确落位且不回弹 |
| **4. BI 俄区调度下发** | 查 `node_delivery_assignments` | 目标节点 `country_key='RU'` 生效（`1/1`） |
| **5. 台账与云端对账** | 原子更新 `state/`（靠谱云额外跑 `scripts/audit_eips.py`） | 满足 2.1 三条台账断言；靠谱云严格 `62/62/0 (MAIN=60, SEC=2, diff=0)`（扩缩容变更基线时须同步更新执行手册基线数字） |

### 6.3 BI `upn_turbo.nodes` GeoIP 纠偏 SQL 模板

新段或 BYOIP 首次上报常见 MaxMind 地理错位（如错落 `US/Atlanta`、`IL/Tel Aviv`、`PL`、`US/Delaware`），须在实例上报后立即纠偏：

```sql
-- 法兰克福（DE，靠谱云 FRA / Zenlayer ZEC FRA）
UPDATE nodes
SET country_code = 'DE', country_name = 'Germany', region_name = 'Hesse',
    city_name = 'Frankfurt', latitude = 50.110924, longitude = 8.682127,
    name = CONCAT('DE', SUBSTRING(name, 3))
WHERE server LIKE '<网段前三段>.%' AND status = 10;

-- 阿姆斯特丹（NL，Zenlayer Legacy VM AMS-F）
UPDATE nodes
SET country_code = 'NL', country_name = 'The Netherlands', region_name = 'North Holland',
    city_name = 'Amsterdam', latitude = 52.371600, longitude = 4.888300,
    name = CONCAT('NL', SUBSTRING(name, 3))
WHERE server LIKE '<网段前三段>.%' AND status = 10;
```

> 换下/停服的旧 IP 在 `nodes` 中 `status` 保持 `10` 属正常，`turbo.vorigins.pro` 按 `last_beat_at` 判断存活，**不要手工乱改历史行 `status`**。

---

## 七、后续把 Zenlayer 节点并入 10 分钟定时巡检的扩展要点

当正式新增 Zenlayer 节点并纳入本目录持续巡检时，按以下 4 步平滑接入，不破坏现有靠谱云 60 台逻辑：
1. **台账隔离**：Zenlayer 的 `/24` 台账继续放在 `state/zenlayer/allocated_*.json`，不混入 `state/allocated_*.json`（或先改造 `kaopu_common.py` 按 `cloud` 字段分流后再统一读取）。
2. **凭据复用**：直接读取本目录已就绪的 `config/zenlayer.json`。
3. **巡检扩展**：在 `scripts/` 中新增 Zenlayer 巡检/换 IP/对账脚本（或扩展 `monitor` / `scan_cpu_mem_bw.py` 分 `kaopu` / `zenlayer` 两组汇总），并接入 `run_patrol_round.sh`。
4. **更新基线**：同步更新 [执行手册.md](执行手册.md) 中的规模基线、网段清单与 EIP 对账断言。
