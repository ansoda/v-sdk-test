# `queryEcho` 暂缓接入归档与恢复参考实现

> 本文仅供内部设计复核。路径以各自的仓库根目录为准，接入方请以当前 SDK 的公开接口为准。

> **状态**：现阶段 `libbox-sdk-ios`（Swift SDK）已移除 `BoxClient.queryEcho()` 与 `EchoOutcome` 公开接口。本文档完整保留其移除前的 Swift 实现、业务调用样例与恢复检查清单，供后续需要时直接按步骤接回。

---

## 一、移除前的 Swift SDK 完整实现

### 1. 模型定义（原位于 `BoxLibrary/Models/BoxTypes.swift`）

```swift
/// `queryEcho` 纯查询结果（不再隐式启动线路池）。
public struct EchoOutcome: Sendable, Equatable {
    public let isReady: Bool
    public let level: Int?
    public let rawJSON: String

    public init(isReady: Bool, level: Int?, rawJSON: String) {
        self.isReady = isReady
        self.level = level
        self.rawJSON = rawJSON
    }
}
```

### 2. 门面查询方法（原位于 `BoxLibrary/Main/BoxClient.swift`）

依赖底层 Go 导出的 `LineConnector.QueryEchoResult(lang:ownConnected:)`（位于 `sing-box-v1.13-client/experimental/libbox/connector_mobile_helpers.go`）：

```swift
    /// 纯服务端环境查询接口（绝不隐式启动线路池；按需启动场景请在业务就绪后显式调用 `startPool()`）。
    public func queryEcho() async -> EchoOutcome {
        guard case .managed = core.value.poolMode else {
            return EchoOutcome(isReady: false, level: nil, rawJSON: "")
        }
        let status = await refreshTunnelStatus()
        let ownConnected = (status == .connected || status == .reasserting)
        return await withCheckedContinuation { (continuation: CheckedContinuation<EchoOutcome, Never>) in
            requestQueue.async {
                guard let connector = self.writerConnector,
                      let result = connector.queryEchoResult(Locale.current.identifier, ownConnected: ownConnected) else {
                    continuation.resume(returning: EchoOutcome(isReady: false, level: nil, rawJSON: ""))
                    return
                }
                let level = result.hasLevel ? Int(result.level) : nil
                continuation.resume(returning: EchoOutcome(isReady: result.ready, level: level, rawJSON: result.rawJSON))
            }
        }
    }
```

关键设计约束：
- **纯查询不隐式起池**：调用 `queryEcho()` 不会触发 `connector.start()`，是否启动托管线路池完全由业务侧显式调用 `BoxClient.shared.startPool()` 决定；
- **非托管模式短路**：`.userLineOnly` 模式下直接返回 `EchoOutcome(isReady: false, level: nil, rawJSON: "")`，不触碰底层网络；
- **语言参数取 `Locale.current.identifier`**：包含地区子标签（如 `en_US`、`zh_CN`），供 Go 侧 `riskLocaleRegion` 解析区域码；
- **带入当前自有隧道状态**：先只读刷新 `refreshTunnelStatus()`，把 `ownConnected`（`.connected || .reasserting`）传给 Go `flags` 字段，避免将自家 VPN 误判为第三方 VPN。

---

## 二、业务侧配合 `autoStart: false` 的调用样例

```swift
let config = BoxConfiguration(
    device: deviceInfo,
    mode: .managed(
        biEndpoints: biEndpoints,
        biConfig: biConfig,
        autoStart: false
    )
)
try await BoxClient.shared.setup(config)
if BoxClient.shared.isConnected {
    _ = await BoxClient.shared.syncConnectionState()
}

// 纯查询，绝不隐式启动托管池
let echo = await BoxClient.shared.queryEcho()
if echo.isReady {
    // level == 1：显式幂等启动托管线路池
    BoxClient.shared.startPool()
    await MainActor.run {
        showManagedHomeUI(rawEchoJSON: echo.rawJSON)
    }
} else {
    // level != 1：不调 startPool()，切至兜底/自建界面
    await MainActor.run {
        showCustomNodeUI(rawEchoJSON: echo.rawJSON)
    }
}
```

---

## 三、离线单测与 Mock 恢复要点

### 1. `Tests/Mocks/LibboxMock.swift`

```swift
public final class LibboxEchoResult: NSObject {
    public var ready: Bool = false
    public var level: Int32 = 0
    public var hasLevel: Bool = false
    public var rawJSON: String = ""
}
```

在 `LibboxLineConnector` Mock 中补回：

```swift
    public var onQueryEcho: ((String?) -> String)?
    public var onQueryEchoResult: ((String, Bool) -> LibboxEchoResult)?

    public func queryEcho(_ paramsJSON: String?) -> String {
        if let onQueryEcho {
            return onQueryEcho(paramsJSON)
        }
        return #"{"ipAddress":"","countryCode":"","countryName":"","cityName":"","langCode":"","level":0,"error":""}"#
    }

    public func queryEchoResult(_ lang: String?, ownConnected: Bool) -> LibboxEchoResult? {
        if let onQueryEchoResult {
            return onQueryEchoResult(lang ?? "", ownConnected)
        }
        let params = "{\"lang\":\"\(lang ?? "")\",\"flags\":\(ownConnected ? 1 : 0)}"
        let raw = queryEcho(params)
        let res = LibboxEchoResult()
        res.rawJSON = raw
        struct Payload: Decodable { let level: Int32 }
        if let lvl = try? JSONDecoder().decode(Payload.self, from: Data(raw.utf8)).level {
            res.hasLevel = true
            res.level = lvl
            res.ready = (lvl == 1)
        }
        return res
    }
```

### 2. `Tests/SwiftSDKUnitTests.swift` 需补回的断言
- `.managed(autoStart: false)` 下调用 `queryEcho()` 能正确解码 `level == 1`、`isReady == true`、透传 `lang` 与 `flags`，且 `deferredConnector.startCalls` 仍为 `0`；
- `.userLineOnly` 下调用 `queryEcho()` 不会进入底层 `connector.queryEcho`，直接返回 `isReady == false`。

---

## 四、后续重新接入时的联动检查清单

1. **Swift SDK**：按第一章恢复 `EchoOutcome` 与 `BoxClient.queryEcho()`，同步补回离线单测并通过 `bash Tests/run_swift_tests.sh` 与 `--check-bindings`。
2. **混淆工具链（`obfuscate`）**：确认 `cmd/obfctl/plan_ios_sdk.go` 的 `boxLibraryTopLevelPublicTypes` 包含 `"EchoOutcome"`，且 Go 层符号映射覆盖 `queryEchoResult` / `EchoResult`。
3. **Go 内核（`sing-box-v1.13-client`）**：宿主显式调用 `QueryEchoResult` 不受编译期开关 `productQueryEcho` 拦截（该开关仅控制 SDK 自动触发的兜底 echo 与公网 IP 自查），如需开启自动兜底再在产品配置中打开 `productQueryEcho`。
4. **文档同步**：在 `libbox-sdk-ios/docs/integration-and-upgrade-guide.md` 的顶层公开类型对照表补回 `EchoOutcome` 并更新对应接入示例。
