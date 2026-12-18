# libbox-sdk-ios 上线前代码 Review 与修复说明

> 本文保留 2026-11-27 的审核记录。文件位置、验证结果和待办均以当时的 `libbox-sdk-ios` 工作区为准，不能沿用为本轮验收结论。执行历史步骤前先核对[测试环境安全规范](<../iOS 开发与测试环境安全规范.md>)。

- **审查日期**：2026-11-27
- **审查范围**：当前工作区 `BoxLibrary/` 全部未提交改动（共 6 个 Swift 文件）及 `LibboxDemo/`、`BoxTunnel/`、`Libbox.xcframework` 头文件与底层 Go 侧调用契约。
- **同步仓库**：本仓 `BoxLibrary/` 下全部 6 个 Swift 文件的修复已与 `QD_WarpLane/WarpLaneLibrary/SwiftSDK/` 保持逻辑逐项一致。

---

## 一、改动文件总览

| 序号 | 文件路径 | 改动类型 | 核心关注点 |
| --- | --- | --- | --- |
| 1 | `BoxLibrary/Main/AppLine.swift` | 修复 P1 权限清理失效 + 连接/断开双竞态 | `removePermission` 清理条件与时序、`gestureGeneration` / `activeConnectDisconnectGen` 闭环 |
| 2 | `BoxLibrary/Main/BoxLineManager.swift` | 修复 P2 并发初始化提前回调 + 判空 | `writerStarting` 合并等待队列、`writerConnector` 判空 |
| 3 | `BoxLibrary/Traffic/BoxTrafficMonitor.swift` | 修复 P1 `defer` 误清活跃连接状态 | `finishConnectionAttempt` 令牌校验顺序、去除强解包 `!` |
| 4 | `BoxLibrary/NetWorkTunnel/ExtensionPlatformInterface.swift` | 修复 P2 `NWPathMonitor` 过期回调与取消卡顿 | `isCurrentMonitor` 校验、`monitorWaitCancel` 释放等待信号量 |
| 5 | `BoxLibrary/NetWorkTunnel/ExtensionProvider.swift` | 修复 P2 启动末尾世代复核与失败释放 | `okFlag` 分支复核 `lifecycleGeneration`、创建异常关闭、空回执兜底 |
| 6 | `BoxLibrary/NetWorkTunnel/ExtensionErrors.swift` | 修复 P2 启动失败回执丢失真实原因 | `ExtensionStartupError` 遵循 `LocalizedError` |

---

## 二、Review 发现的问题与修复明细（按优先级）

### 1. 【P1 高危】`AppLine.swift`：`removePermission` 清理条件恒假且晚于回调

- **代码位置**：
  - `BoxLibrary/Main/AppLine.swift`：`L178-L209`
- **修复前问题**：
  1. `NETunnelProviderManager.loadAllFromPreferences` 每次返回全新的 `NETunnelProviderManager` 对象实例，因此 `if self.mgr === mgr` 恒为 `false`，移除权限成功后缓存的 `self.mgr` 和 `statusObserver` 永远不会被清理。
  2. `completion(true)` 写在 `DispatchQueue.main.async` 之外，早于清理代码执行，调用方在回调中读取的仍是旧状态。
- **修复方案**：
  - 在 `removeFromPreferences` 前记录 `removedBundleID`；
  - 删除成功后，在 `DispatchQueue.main.async` 中按对象相等或 `providerBundleIdentifier` 匹配（`cachedBundleID == nil || cachedBundleID == removedBundleID || cachedBundleID == FilePath.tunnelBundleID`）清理 `self.mgr = nil` 并移除 `statusObserver`，清理完毕后再调用 `completion(true)`。
- **审核复核要点**：
  - 确认 `removePermission` 成功后 `self.mgr` 置空、`statusObserver` 移除，且发生在 `completion(true)` 之前。

---

### 2. 【P1 高危】`AppLine.swift`：`disconnect()` 与连接流程存在两个竞态窗口

- **代码位置**：
  - `BoxLibrary/Main/AppLine.swift`：`L63-L130`、`L235-L256`、`L511-L588`、`L671-L688`
- **修复前问题**：
  1. **断开后仍被旧连接拉起隧道**：`connectFastAuto` / `connectDirect` / `connectUserLine` 在 `connectQ` 进入 Go 层预检（耗时约 1~5s）期间，若用户点击断开，`disconnectGeneration` 已递增但 `activeStartCancel` 仍为 `nil`；预检结束进入 `startTunnelAndAwaitResult` 后，`registerActiveStartCancel` 读取了新世代号，无法感知先前断开，依然调用 `startVPNTunnel` 拉起隧道。
  2. **快速“断开 -> 重连”时旧断开误杀新连接**：排队的旧 `disconnectQ` 块运行时无条件检查 `self.mgr?.connection.status == .connecting` 就执行 `stopVPNTunnel()`，会杀死随后新发起的连接（破坏 Go 侧 `Disconnect()` 的 latest-wins 让位机制）。
- **修复方案**：
  - 在 `connectAttemptLock` 下引入 `gestureGeneration` 与 `activeConnectDisconnectGen`：
    - 每次连接入口通过 `beginConnectGesture()` 递增 `gestureGeneration` 并快照 `startDisconnectGen`；
    - 在 `connectQ` 调 `writerConnector` 连接方法期间用 `setActiveConnectDisconnectGeneration(startDisconnectGen)` + `defer` 绑定当前手势；
    - `registerActiveStartCancel` 检测到 `disconnectGeneration != activeConnectDisconnectGen` 时返回 `nil`，`startTunnelAndAwaitResult` 立即返回 `canceled` 而不启动隧道；
    - `cancelInFlightStartForDisconnect()` 同时递增 `gestureGeneration` 与 `disconnectGeneration` 并返回 `disconnectGestureGen`；`disconnectQ` 中先读取 `let currentMgr = self.mgr` 快照，仅在 `currentGestureGeneration() == disconnectGestureGen` 时才主动执行 `stopVPNTunnel()`。
- **审核复核要点**：
  - 核对“连接中（预检期）-> 断开”和“断开 -> 立刻重连”两条并发时序均已闭环；
  - 核对 `connectFastAuto` / `connectDirect` / `connectUserLine` 三条入口均正确设置和释放 `activeConnectDisconnectGen`。

---

### 3. 【P1 中高危】`BoxTrafficMonitor.swift`：`defer` 位置错误导致旧连接误清活跃连接状态

- **代码位置**：
  - `BoxLibrary/Traffic/BoxTrafficMonitor.swift`：`L66-L99`
- **修复前问题**：
  1. `finishConnectionAttempt` 中 `defer { isConnecting = false; connectTask = nil }` 位于 `guard token == activeConnectionToken` 之前。快速 `connect -> disconnect -> connect` 时，旧任务返回会误把新活跃连接的 `isConnecting` 置 `false`、`connectTask` 置 `nil`。
  2. `performConnection` 中 `LibboxNewCommandClient(...)!` 存在强制解包。
- **修复方案**：
  - 将 `isConnecting = false; connectTask = nil` 移至 `guard token == activeConnectionToken` 之后；
  - 将强解包 `!` 改为 `guard let client = ...`，失败时通过 `finishConnectionAttempt(token: token, client: nil)` 安全收尾。
- **审核复核要点**：
  - 确认旧 `token` 仅释放自身 `client` 后立即 `return`，不会覆盖当前活跃连接的状态。

---

### 4. 【P2 中危】`BoxLineManager.swift`：并发 `createWriteLineConnector` 提前返回/丢回调与 `nil` 漏判

- **代码位置**：
  - `BoxLibrary/Main/BoxLineManager.swift`：`L93-L208`
- **修复前问题**：
  1. 线程 A 将 `writerStarted = true` 提前置位后解锁构造 `writerConnector`，期间线程 B 调用 `createWriteLineConnector` 会命中 `if self.writerStarted` 直接 `return`（不回调 `complete` 且此时 `writerConnector` 仍为 `nil`）。
  2. 若 `LibboxNewLineConnector` 在 `err == nil` 时返回 `nil`，不会报错且 `writerStarted` 永久锁死为 `true`。
- **修复方案**：
  - 拆分为 `writerStarting`（创建中）与 `writerStarted`（已完成）：已启动时直接回调 `complete?(true)`；创建中将 `complete` 加入 `pendingCreateCompletions`，待 `_writerConnector` 赋值且配置完 `AppAttest` / `AppLineDispatch` 后统一回调全部等待者（失败同样重置状态并回调 `false`）。
  - 增加 `guard let writerConnector` 显式抛错兜底。
- **审核复核要点**：
  - 确认 `self._writerConnector` 赋值与 `self.writerStarted = true` 在同一 `connectorLock` 临界区完成；
  - 确认 `setLineDispatch` 在发布 `writerConnector` 之前执行，无发布竞态。

---

### 5. 【P2 中危】`ExtensionPlatformInterface.swift`：`NWPathMonitor` 过期回调与取消阻塞 5 秒

- **代码位置**：
  - `BoxLibrary/NetWorkTunnel/ExtensionPlatformInterface.swift`：`L256-L293`
- **修复前问题**：
  1. `closeDefaultInterfaceMonitor` / `reset()` / 重复 `startDefaultInterfaceMonitor` 取消旧 `NWPathMonitor` 后，已在 `monitorQueue` 排队的 `pathUpdateHandler` 仍可能向已停机的 `listener` 回调接口变化。
  2. 若 `monitor` 在首次 `pathUpdateHandler` 触发前即被 `cancel()`，`NWPathMonitor` 不会回调 `pathUpdateHandler`，导致 `semaphore.wait(timeout: .now() + 5)` 阻塞满 5 秒。
- **修复方案**：
  - 新增 `isCurrentMonitor(_:)` 在 `stateLock` 下比对 `nwMonitor === monitor`，仅当前 monitor 才调用 `onUpdateDefaultInterface`；
  - 引入 `stateLock` 保护的 `monitorWaitCancel` 与一次性 `signalOnce`（内部以局部 `NSLock` 保护 `didSignal`），在取消旧 monitor、`closeDefaultInterfaceMonitor` 或 `reset()` 时立即唤醒 `semaphore`。
- **审核复核要点**：
  - 确认 `signalOnce` 至多 `semaphore.signal()` 一次且不依赖 `NWPathMonitor` 不存在的 `cancelHandler` 属性，`wait` 返回后及时清理 `monitorWaitCancel`。

---

### 6. 【P2 中危】`ExtensionProvider.swift` & `ExtensionErrors.swift`：启动末尾未复核世代号与回执丢失错误详情

- **代码位置**：
  - `BoxLibrary/NetWorkTunnel/ExtensionProvider.swift`：`L165-L241`
  - `BoxLibrary/NetWorkTunnel/ExtensionErrors.swift`：`L10-L20`
- **修复前问题**：
  1. `startTunnel` 在 `handleDispatchMessage` 执行期间若已被 `stopTunnel` / `expireTimer` 触发 `teardownResources()`，即便返回 `okFlag == true` 也未复核 `lifecycleGeneration == startGeneration`，可能向系统假成功返回但核心对象均为 `nil`。
  2. `ExtensionStartupError` 未遵循 `LocalizedError`，写入 `ConnectResultStore` 的 `error.localizedDescription` 丢失原始 `message`。
  3. 构造 `server` / `readConnector` 时若对象非 `nil` 且 `error != nil` 未及时关闭；`handleDispatchMessage` 返回空串时缺少回执兜底。
- **修复方案**：
  - 让 `ExtensionStartupError` 遵循 `LocalizedError` 并返回 `errorDescription { message }`；
  - 在 `okFlag` 分支复核 `lifecycleGeneration == startGeneration`，不匹配则抛 `ExtensionStartupError`；
  - 补齐 `server.close()` / `readConnector?.close()` 失败释放与 `rawResultJSON.isEmpty` 回执兜底。
- **审核复核要点**：
  - 确认 `teardownResources(expectedGeneration: startGeneration)` 仅清理当前启动代资源，不会误伤后续重连。

---

## 三、已复核保留的原有未提交改动与注意点

- `BoxLibrary/Main/BoxLineManager.swift`：
  - `LineListener.hasErrorField` 正确排除空字符串与 `NSNull`；
  - `LogFVPrint` 对全局 `DateFormatter` 增加 `logFormatterLock` 保护，消除多线程格式化崩溃隐患；
  - `requestLines` / `request` 改用独立 `requestQueue` 并快照局部 `connector`。
- `BoxLibrary/NetWorkTunnel/ExtensionPlatformInterface.swift`：移除全部迭代器与可选值 `!` 强解包（已核对 Go 侧 `HasNext()` 幂等）。
- `BoxLibrary/NetWorkTunnel/ExtensionProvider.swift`：日志隐私级别改为 `.private`，拆卸顺序（`timer -> readConnector.close -> platformInterface.reset -> commandServer.close`）已对照 Go 侧实现核实无误。
- **历史现象备注（未改动）**：`BoxLibrary/Main/AppLine.swift` 中 `checkRiskInfo` 仍保留 Demo 侧原有的 `let trusted = true`（如需对外发布 SDK 请确认是否切回 `info?.trusted ?? false`）。

---

## 四、验证结果与上线前待办

### 本轮二次复核补充修复（结合 `sing-box-v1.13-client` 源码）

1. **`AppLine.swift`**：
   - `addStatusObserver()` 移除旧观察者后先判 `guard let connection = self.mgr?.connection else { return }`，修复 `removePermission` 清空 `mgr` 后注册 `object: nil` 通配监听的 P1 隐患，并在清理权限时同步 `liteweightTraffic.disconnect()`；
   - `startTunnelAndAwaitResult` 改为普通 `NSLock` 且不再持锁调用系统 IPC `startVPNTunnel` / `updateDisconnectTime` / `addStatusObserver`，消除锁序与跨线程死锁风险；
   - 引入 `ActiveConnectAttempt(gestureGen, disconnectGen)`，使 `connectFastAuto` / `connectDirect` / `connectUserLine` 异步回调均受 `gestureGeneration` 保护（防旧连接请求乱序覆盖最新连接），同时保留 `startVPNTunnel` 之后仅因 `disconnectGeneration` 变化才主动 `stopVPNTunnel()`。
2. **`ExtensionProvider.swift`**：
   - 将 `startTunnel(options:)` 入口门控从 `startOptions != nil` 收紧为 `(startOptions?["lib_key"] as? String) == "lib_value"`，严格拦截 iOS 系统设置或其他非 App 路径触发的隧道启动（即使系统传入非空选项字典），并与既有 App 侧传参 100% 向前兼容；
   - 将 `LibboxSetMemoryLimit(true)` 提前至 `LibboxNewCommandServer` 之前（对齐 Go 侧 `command_server.go:80` 在建服时快照 `memoryLimitEnabled`）；
   - 将 `startTunnel` / `stopTunnel` / `handleAppMessage` 的同步阻塞 Go 调用派发至并发 `workQueue`（通过 `withCheckedThrowingContinuation` / `withCheckedContinuation` 保持公开 `async` 签名不变），避免与 `openTun` 内 `runBlocking` 竞争 Swift Concurrency 合作线程池造成死锁；
   - `writeConnectReceiptIfCurrentStart` 在 `withLifecycleLock` 内原子完成世代检查与写盘；`startTunnel` 补齐 `dispatchErr != nil` 兜底；`handleAppMessage` 补齐 `connector == nil` 与 `err != nil || rawResultJSON.isEmpty` 的 `forward_failed` 兜底；在 `LibboxSetup` 后补设三目录 `.completeUntilFirstUserAuthentication`。
3. **`NetWorkConfig.swift`**：
   - 将目录保护级别降级移至 `LibboxSetup` 之后，确保首次冷启动已由 Go 侧 `os.MkdirAll` 创建目录后再设属性。
4. **`ExtensionPlatformInterface.swift`**：
   - `openTun0` 增加 `responds(to: NSSelectorFromString("socket"))` 前置检查防 `NSUnknownKeyException`；补充 `deinit` 兜底清理残留 `NWPathMonitor`；保留 `cancelMonitor` 与 `[weak self, weak monitor]` 防循环引用。

### 已通过的本地离线验证

当时从 `libbox-sdk-ios` 根目录执行以下检查。复核时用本地变量 `SDK_WORKSPACE_ROOT` 表示各仓库共同的上级目录。

```bash
bash Tests/run_swift_tests.sh
python3 "${SDK_WORKSPACE_ROOT:?请先指定工作区根目录}/QD_WarpLane/Tests/test_review_contracts.py"
```
结果：**22/22 Swift 单元测试全部通过**，跨仓契约测试 **10/10 全部通过**（Stage A 真实 Apple SDK `-warnings-as-errors` 零警告通过，不触发完整 App 编译、签名、模拟器或任何账号操作）：
- `Tests/run_swift_tests.sh`：Stage A 真实 Apple SDK 零警告类型检查 + Stage B 共 22 项真实 `BoxLibrary` 运行时并发/生命周期/回执/启动选项门控单元测试；
- `swiftc -parse`、独立 `ExtensionErrors.swift` 验证与跨仓一致性契约检查全部通过。

### 上线前仍需人工在 Xcode / 真机完成的验证

1. **Git 工作区卫生提醒**：本仓 `.gitignore` 当前为空文件，导致 `.DS_Store`、`Pods/.DS_Store`、`.idea/*` 与 `Libbox.xcframework/` 均处于 untracked 状态，提交时请按文件显式 `git add`，避免误提交本地产物或 IDE 配置。
2. **Xcode 全量编译检查**：编译 `LibboxDemo`、`BoxLibrary`、`BoxTunnel` 三个 Target，确认跨模块类型检查与链接无误。
3. **真机核心场景回归**：
   - 冷启动首次授权连接与断网重试；
   - 高频交互：“连接中（预检期）点击断开”、“断开后立刻再次连接”、“连续切换国家”；
   - `removePermission` 后重新授权并建立隧道；
   - 到期定时器触发自动断开、切网（Wi-Fi <-> 5G）时 `NWPathMonitor` 回调与流量监控启停。
