# libbox SDK 发布冒烟测试与验收基线（iOS）

本页用于核对同一批次的 Swift SDK、`.xcframework`、`LibboxDemo` 和 Packet Tunnel 扩展，覆盖 **`plain` 联调版**（原版 `BoxLibrary` + `Libbox.xcframework`，默认测试分支 `sdk-v2-test`）与 **`obf` 混淆交付包**（例如 `custom15-ios` 产出的 `StarNetBridge` + `StarCore.xcframework`，混淆 Demo 测试分支 `sdk-v2-test-obf`）。开始前先读 [iOS 开发与测试环境安全规范](<./iOS 开发与测试环境安全规范.md>)。文档只说明测试方法，未记录本轮执行结果，也不授予构建、签名、设备或联网权限。

## 验收分层与放行范围

| 层级 | 范围 | 适用与放行要求 |
| --- | --- | --- |
| 1. 前置核对 | 分支、提交号、配置生效值、二进制 SHA-256、授权与初态 | **每次必做**；来源不明或产物不符直接阻断受影响项 |
| 2. 离线检查 | 配置文件格式、Swift 离线单测、框架绑定或 `obf` 产物核对 | **每次必过**；不依赖真机、签名和网络 |
| 3. 真机核心验收 | T1～T6、T7a、T8（T7b 物理切网需专项授权单列） | **发布必测**；未获真机授权时仅能出具离线检查结论 |
| 4. 业务专项 | Go 内核共用业务能力（线路展示、自举、故障回退、协议等） | **按本轮变更触发**；仅对 iOS 已暴露或受控可观测的项执行 |

## 测试前核对分支与产物

- [ ] 依照[开发与远程测试流程](<./iOS 开发与远程测试流程.md>)注明本轮为快速调试或正式验收。核对远端实际提交及额外差异，快速调试记录不得直接作为正式放行证据。
- [ ] 对照[默认测试分支与产品配置](<./iOS 开发与测试环境安全规范.md#默认测试分支与产品配置>)核对涉及仓库的分支、提交号、本地未提交差异及 `custom15-ios` 经 `extends` 合并后的生效配置。用户明确指定的例外按本次范围单列。
- [ ] 核对 Go 客户端源码来源（含 `ClientAgentVersion` / 构建清单中的实际提交）、Swift SDK 实际导出来源，以及测试 Mac 上 Demo 对应的提交与归档 SHA-256。来源不明或与目标不符时，将受影响的验收项记为 `BLOCKED`。
- [ ] 核对主 App 与扩展的版本、Bundle ID 和 App Group 配置是否匹配，不改测试机专属配置。无法确认已安装 Demo 对应本轮产物时，不能用该 Demo 的结果为本轮放行。
- [ ] 对照安全规范的[操作授权分级](<./iOS 开发与测试环境安全规范.md#操作授权分级与环境边界>)分别确认构建、签名、安装、启动、联网、VPN 操作、App Attest 及物理切网的授权范围。先评估测试隧道对其他流量的影响；缺少授权的项单列，不影响独立离线检查。

## 离线检查

### 1. 原版仓 / `plain` 联调包检查

在目标版本的 `libbox-sdk-ios` 根目录执行。运行前先静态审阅 `Tests/run_swift_tests.sh`、测试替身和依赖。归档缺失时只阻断依赖该归档的绑定检查，不为补齐结果自行构建或替换 SDK。

```bash
git branch --show-current
git rev-parse HEAD
git --no-optional-locks status --short
shasum -a 256 Libbox.xcframework/ios-arm64/Libbox.framework/Libbox
plutil -lint BoxLibrary/PrivacyInfo.xcprivacy LibboxDemo/Info.plist BoxTunnel/Info.plist LibboxDemo.xcodeproj/project.pbxproj
bash Tests/run_swift_tests.sh
bash Tests/run_swift_tests.sh --check-bindings
```

| 证据 | 可以确认的范围 | 不能替代的内容 |
| --- | --- | --- |
| 分支、提交、工作区及 SHA-256 | 确认本轮输入。更换产物后另起一轮 | 仅凭 Git 提交号不能代替归档指纹 |
| `plutil` | plist / pbxproj / 隐私清单格式可读 | 实际签名能力、Entitlements 生效和设备授权 |
| `run_swift_tests.sh` | Stage A 检查 Apple SDK 编译与扩展边界；Stage B 用模拟依赖执行 Swift 运行时用例。保留退出码、汇总及首个失败 | 真实 `Libbox.xcframework` 行为、真机 NE 生命周期 |
| `--check-bindings` | 对照未混淆 arm64 `Libbox` 归档的关键符号与头文件做类型检查 | 无法确认归档包含了某次 Go 修复（需另核构建记录与 Go 提交），也不替代真机隧道与业务请求 |

### 2. `obf` 混淆交付包核对（如 `custom15-ios`）

`Tests/run_swift_tests.sh --check-bindings` 硬编码检查未混淆的 `Libbox` 归档与 `_Libbox*` 符号，**不适用于 `obf` 混淆产物**。验收 `obf` 交付包时在保留 `LibboxDemo` 工程的混淆测试分支（默认 `sdk-v2-test-obf`，与 `iosSdkObf.sdkPushBranch` 纯交付树分支独立）之外，另核对以下离线证据：

- **二进制归档指纹**：记录实际 `<objcPrefix>.xcframework/ios-arm64/<objcPrefix>.framework/<objcPrefix>`（`custom15-ios` 为 `StarCore.xcframework`）的 SHA-256 及同批次构建记录中的 Go / Swift 提交号。
- **Stage 2 类型检查与符号边界**：核对 `obfuscate` Stage 2 对混淆后 Swift SDK 执行的 Full、AppOnly、ExtensionOnly 三组 `swiftc -typecheck -warnings-as-errors` 通过结果及残余明文符号检查。
- **交付包洁净度与文档一致性**：核对纯交付 Swift SDK ZIP 仅含 `<PkgName>/` 下的混淆 `*.swift`、`PrivacyInfo.xcprivacy` 与脱敏 `target-split.json`（不含原名映射表、盐值与 `INTEGRATION.md`）；若随批生成 `INTEGRATION.md`，核对其公开符号与 `mapping-ios-sdk.json` 一致。

## 真机验收

沿用 `libbox-sdk-ios/docs/integration-and-upgrade-guide.md` 的 T1～T8 编号（将 T7 拆为 `T7a` / `T7b` 以区分默认必测与需专项授权项）。只在授权的测试 iPhone 上执行，逐项记录触发条件、操作时间、应用回执、扩展状态及结果，不以一次连接成功代替其他分支。

| 编号 | 级别 | 操作与前置 | 通过条件与证据 |
| --- | --- | --- | --- |
| T1 | 发布必测 | 全新安装（或经授权删除既有 Demo VPN 配置后）冷启，分别验证托管、直连、自建首连；首次系统 VPN 授权弹窗停留超过 15 秒再允许 | `setup` 不弹 VPN 授权。首连成功后同时核对系统状态、流量采样与一条可归因的新业务请求。若同机连续验三种首连，注明每轮前的 VPN 配置初态 |
| T2 | 发布必测 | 已连接时强杀主 App 再重开，执行 `setup` 并核对状态同步与 `syncConnectionState()` | 对照扩展实际存活状态，确认连接态、当前线路和流量监控恢复一致；执行断开后系统状态与界面及时归位 |
| T3 | 发布必测 | 使用明确限时策略连接，记录 `sessionExpiresAt`，锁屏跨过截止时间再亮屏唤醒 | 按墙钟到期断开，休眠跨过截止点则唤醒瞬间先断开（`-10`），不先恢复转发。对照截止时间、扩展事件与实际转发终局；未过期前断开仍保留锁定截止时间 |
| T4 | 发布必测 | 截止前依次切线（`.duration` / `.keepExisting`）、切 `.direct`（缺省）、断开重连，再显式 `.reset` 与 `.unlimited` | 切线、切直连和断开重连均不延长原期限；`.reset` 合法重算；`.unlimited` 清除截止时间且旧定时器不误断 |
| T5 | 发布必测 | 在已获准操作的 Demo VPN 配置上从系统「设置 → VPN」尝试手动开启，再验证系统手动断开 | 缺少宿主启动参数时扩展拒启（`-1`）；系统手动断开后回前台刷新为未连接态，不影响设备上其他 VPN |
| T6 | 发布必测 | 预检期间断开、断开后立即重连、连续切换线路／国家 | 新连接不受旧回调或旧断开误杀，最终状态和线路收敛到最后一次操作，无多条活跃隧道 |
| T7a | 发布必测 | 反复退后台、锁屏与亮屏回前台保活 | 回前台后扩展存活、连接与流量恢复正常，无 `0xdead10cc`、50MB Jetsam 杀进程或崩溃记录 |
| T7b | 需专项授权 | Wi-Fi ↔ 蜂窝物理切网（**默认跳过**，须按安全规范取得专项授权） | 获准切网后以新业务请求验证数据面恢复，并核对扩展状态与恢复清理。缺专项授权记 `BLOCKED`；锁屏唤醒、服务恢复或 Mock 事件不得抵扣本项 |
| T8 | 发布必测 | 分别验证自动托管（`autoStart: true`）、延迟起池（`autoStart: false`）和纯自建（`.userLineOnly`）；仅在获准后执行 `removePermission()` 并重授重连 | 延迟模式在 `startPool()` 前零托管拉表、启动后恢复；纯自建全程零托管请求；删权限后可正常重新授权并建链 |

### 当前 `LibboxDemo` 测试入口现状与 `#if DEBUG` 命令行自动化方式

为避免引入独立 XCUITest Target（需额外签发 `UITests.xctrunner` 描述文件并改动测试机专属 `project.pbxproj`），**验证 Swift SDK 稳定性默认采用 `LibboxDemo` 内置 `#if DEBUG` 启动参数驱动方式**（仅保留在测试分支，不改动 `BoxLibrary/`，Release 与 `obf` 交付包自动剔除）：

- **驱动方式**：获真机测试授权后，通过 `xcrun devicectl device process launch --terminate-existing --console --device <DEV_ID> <BUNDLE_ID> -- --smoke <case> [参数]` 驱动真机直接调用真实 `BoxClient`、`Libbox.xcframework`/`StarCore.xcframework` 与 `BoxTunnel.appex`，并将结构化 `[SMOKE]` 结果与脱敏指标（出口仅记地区码与 8 位哈希，不落原始 IP）打印至控制台。
- **可全自动覆盖的范围**：
  - 核心冒烟：`t1-core`（既有授权态托管/直连/流量采样/HTTPS）、`t2-arm` + `devicectl process terminate` 真强杀 + `t2-reopen`（强杀重开与显式 `syncConnectionState()`）、`t3-wall-expiry`（墙钟到期 `-10`）、`t4-expiry-policy`（防白嫖限时全套策略）、`t6-races`（并发取消/立即重连/连续切线竞态）、`t8-deferred-pool`（`autoStart: false` 延迟起池与拉表探测）、`t8-user-line-only`（纯自建零托管请求）、`t-tun-diag`（纯 `.direct` 与托管代理 TUN 真实转发、出口切换、精确字节统计及 `sendHTTP`）。
  - 稳定性压力测试：`stress-churn`（多轮高频连断热切与在飞取消）、`stress-concurrency`（32 路并发 + 并发下载 + 48 唯一子域 FakeIP/DNS 风暴 + 16 路代理并发）、`stress-bad-endpoints`（坏 `biEndpoints` 并发启停、`.userLine` 隔离与回退）、`stress-soak --duration <秒>`（中长时连续在线保活浸泡，建议 `900`～`1800` 秒，并周期采样 `BoxTunnel` PID），以及多轮强杀恢复循环。
- **压测通过硬指标**：0 崩溃、0 次 `BoxTunnel` PID 意外重启（0 Jetsam）、扩展峰值内存 `< 38 MB`（距 50 MB Jetsam 红线留足余量）且压后/末段无单调爬升泄漏、状态机 100% 收敛、结束后无残留主 App 或扩展进程。
- **仍需按需人工抽验的 OS 级边界**（低频发版前抽验即可，不为此强行接入 XCUITest）：T1/T8 全新删权后的系统 VPN 首次授权弹窗、T3 物理锁屏休眠跨截止点唤醒、T5 系统「设置 → VPN」手动开关、T7a 物理锁屏/反复退后台保活；T7b 物理切网按安全规范默认跳过。

核对 `libbox-sdk-ios`（已统一的 `sdk-v2-test` 与 `sdk-v2-test-obf`）的 `LibboxDemo/ViewController.swift`，交互式按钮入口现状与缺口如下：

| 项目 | 当前 Demo 现状 | 验收处理 |
| --- | --- | --- |
| 同意弹窗与初始化 | 已有「初始化服务」与披露弹窗，点击“同意并继续”即自动托管初始化（内置默认 `biEndpoints`） | 联网前须核对目标端点及 App Attest 授权 |
| 托管／直连／自建／刷新 | 已有「连接 DE」「切换线路 (不续时)」「断开 VPN」「直连」「自动切换」「用户线路」「刷新探测线路」 | 可直接用于对应连接与拉表主路径 |
| Debug 限时与探测日志 | Debug 构建默认 `testMinutes = 5`（非 60 秒），提供「DE 重置 5m」「DE 不限时」「复制日志」及 `probeView` 实时探测记录面板（已与纯净 `sdk-v2` 对齐，不再内置仅测试分支私有的 `ExpiryProbe` / 仅计时调试钩子） | 若用例要求 60 秒或验证墙钟到期与防白嫖策略，优先使用 `--smoke t3-wall-expiry` / `t4-expiry-policy`；人工按按钮测 5 分钟时如实注明时长 |
| 流量与内存采样显示（T1/T2） | 顶部状态卡已接入 `observeTraffic`，实时展示上/下行速率、累计流量与扩展内存 | 可直接结合 `--smoke t1-core` / `t2-reopen` 与界面状态卡核对 |
| 显式 `syncConnectionState()`（T2） | 已有「同步连接态」与「刷新系统态」按钮，可显式调用 `syncConnectionState()` 与 `refreshTunnelStatus()` 并输出反馈 | 可直接用于人工或 `--smoke t2-reopen` 独立验证公开 API 返回值 |
| 延迟起池 / 纯自建 / 删权限（T8、T1 复用） | 交互式按钮未提供 `autoStart: false`、`.userLineOnly` 切换与 `removePermission()` 入口，但 `SmokeRunner` 已提供 `--smoke t8-deferred-pool`、`t8-user-line-only`、`t-release-edge` | 优先通过上述 `--smoke` 自动化入口验证；若仅做纯手点测试则将缺失按钮的子项记 `BLOCKED` |

## 业务专项（按变更触发）与历史对照

以下汇总 iOS 侧与 Go 内核共用的业务专项判据，按本轮变更涉及的范围选择执行。更细的子格与缺陷线索可查阅[原 Android / Go 内核业务判据历史参考](../archive/android-smoke-reference.md)（仅作业务判据追溯，其中的 Android 工具、ADB 指令与历史结果不适用于 iOS）。

### 1. iOS 侧可按变更触发的业务专项

| 专项场景 | 历史编号对照 | iOS 接口与观测点 | 关键放行判据 |
| --- | --- | --- | --- |
| 线路拉取、缓存与展示回退 | S02～S06、S17（不含开屏专用入口） | `fetchLinesResult(_:)`、`observeLineList`、`currentLineList()` | 分别记录同次快照、`fetchDone`、`fetchSkipped`、`fetchFailure` 与 `networkDelivered`。列表非空不能证明本轮有新网络交付；合并 feed 与 tnodes 局部失败/准入拒绝后合法自家表回退须分别取证 |
| 带外自举兜底（`bootstrap`） | S16、S17.01/S17.21～22 | `BoxConfiguration.PoolMode.managed(..., biConfig:)`、`updateConfig(biConfig:)`、`observeLineList(includeBootstrap: true)` | 观察自举回调必须显式传 `includeBootstrap: true`（默认过滤 `bootstrap`）。核对空自举不占位、网络新表接替后不再重发以及热更新/撤空回执 |
| 连接路由、数据面与 ICMP 回归 | S07～S12、S12.ICMP | `connect(to:expiry:)`、`sendHTTP`、受控服务端与入隧道抓证 | 分别核对连接意图、活跃隧道、受控出口与真实业务流量。`sendHTTP` 沿用多通道路由、可能直连，不能独自证明 VPN 转发；ICMP 崩溃回归须具备真实的入隧道证据 |
| 认证异常与多端点故障回退 | S13/H11、S14/H12、S14.CON | 受控后端 / Mock `AppAttestProvider`、`biEndpoints`、`updateConfig(biEndpoints:)` | 仅在独立受控端点或测试替身制造故障，禁止改动设备网络。分别取证认证异常后继续拉取、坏前缀回退与全不可达恢复；分开记录模拟层、真实 SDK 与真实平台覆盖 |
| BI 原文上传与 gzip 响应 | S15/H13 | 受控服务端收件记录与 `sendHTTP` / 控制面请求 | 核对有体请求保持原始正文且不带请求 `Content-Encoding`、响应支持 gzip 解压及字节保真 |
| 标准协议与 `custom_info_required` 门控 | S20 | `.userLine(outboundJSON:)`、受控服务端入站日志 | 核对经隧道的证书校验 HTTPS 与服务端入站命中一致；`custom_info_required` 门控须正反例同测（带合法段放行、无段硬拒且 Hysteria2 不泄露拒因）。UDP 按变更另列专项 |

### 2. 当前 iOS SDK 尚未暴露公开接口的项目

对照当前 `libbox-sdk-ios`（`BoxClient.swift`）与 `obfuscate/export_profiles/ios-sdk-v2.json`，以下原矩阵专项**在当前 iOS 公开 Swift API 中尚未暴露入口**：

- **`conn_type` 运行期设置与跨进程同步（原 S18）**：`BoxClient` 未暴露 `setConnType` / `connType`，`ios-sdk-v2` 导出清单亦未包含该符号。
- **开屏等待专用入口 `RequestOpeningLines`（原 S17.25～S17.32）**：`BoxClient` 仅暴露通用 `fetchLines` / `fetchLinesResult`，未单独暴露开屏专用入口。

**裁决规则**：若本轮变更未新增上述 iOS 接口，相关项不得当作缺陷报告，也不得编造通过结论——按当前能力边界记 `N_A` 并注明“iOS SDK 尚未暴露该公开接口”；若本轮任务明确要求在 iOS 新增或打通对应能力，但缺少可用入口或观测条件，则记 `BLOCKED`。

## 记录与放行

| 用例及子项 | 产物指纹与环境 | 授权范围及初态 | 操作与预期 | 实际结果与脱敏证据 | 状态及原因 | 清理与复测 |
| --- | --- | --- | --- | --- | --- | --- |
| 待填 | 待填 | 待填 | 待填 | 待填 | NOT_RUN | 待填 |

### 状态定义

- `PASS`：在授权范围内已实际执行，且满足全部通过条件并保留脱敏证据。
- `FAIL`：实际行为与判据不符，或出现崩溃、异常断连、清理失败。保留首次失败，复测另建记录，不得用后续成功覆盖首次失败。
- `BLOCKED`：缺授权、缺安全前置、缺测试入口/受控观测条件，或源码/产物来源无法确认。
- `NOT_RUN`：计划范围内尚未执行。
- `N_A`：确有明确的不适用依据（如本轮未涉及的按需专项、或当前 iOS SDK 尚未暴露的接口）。不得用 `N_A` 隐去因缺授权或缺入口而跳过的必测项。

### 放行红线

1. **完整发布放行**：本轮产物指纹链完整，所有适用离线检查全部 `PASS`，真机必测项（T1～T6、T7a、T8）及本轮变更触发的适用业务专项全部 `PASS`，所有异常已关闭，且环境清理核验通过（T7b 物理切网按是否取得专项授权单独标注）。
2. **仅出具阶段性／受限结论**：当未获真机授权（仅完成离线检查）、T7b 未获专项授权、Demo 缺部分入口导致子项 `BLOCKED`，或有适用必测项未完成时，**不得给出“完整放行”结论**，只报告已验证范围、剩余 `BLOCKED` / `NOT_RUN` 项及原因。
3. **阻断放行**：任一适用必测项 `FAIL`、源码/归档来源不匹配、未关闭缺陷残留，或测试后环境清理失败。遇到异常立即按安全规范暂停受影响步骤，撤销本轮获准操作并核对恢复。
