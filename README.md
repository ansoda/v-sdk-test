# v-sdk-test

本仓库用于 SDK 内部测试与验收。当前主线维护 iOS 规范与验收基线；测试对象、源码与测试脚本仍由各自仓库维护。

## iOS 验收顺序

先看 [iOS 开发与远程测试流程](<docs/ios/iOS 开发与远程测试流程.md>)，从[登录和仓库定位](<docs/ios/iOS 开发与远程测试流程.md#连接测试-mac>)进入。登录命令、主机公钥指纹和远端仓库位置见 [iOS 测试 Mac 连接信息](<docs/ios/iOS 测试 Mac 连接信息.local.md>)。

1. 先读 [iOS 开发与测试环境安全规范](<docs/ios/iOS 开发与测试环境安全规范.md>)，确认[默认测试分支与产品配置](<docs/ios/iOS 开发与测试环境安全规范.md#默认测试分支与产品配置>)、[操作授权分级](<docs/ios/iOS 开发与测试环境安全规范.md#操作授权分级与环境边界>)与测试环境初态。
2. 按 [iOS 冒烟测试与验收基线](<docs/ios/libbox SDK 发布冒烟测试与验收基线.md>)核对实际产物（区分 `plain` 联调版与 `obf` 混淆交付包）。`plain` 离线检查从 `libbox-sdk-ios` 仓库根目录执行。
3. 逐项记录[真机验收](<docs/ios/libbox SDK 发布冒烟测试与验收基线.md#真机验收>)的授权条件与结果，并按[记录与放行](<docs/ios/libbox SDK 发布冒烟测试与验收基线.md#记录与放行>)保留失败、受阻和复测证据。

开发人员使用的接入指南和基础自测说明留在 `libbox-sdk-ios/docs/`。向开发人员反馈问题时，只提供交付版本、公开接口、复现步骤和脱敏结果。实际 SSH 连接参数只在本私有仓库的指定连接页维护。个人绝对路径、原始日志、密码、私钥、令牌和签名材料不得入库。

## 历史参考

### iOS 历史归档（`docs/ios/archive/`）

| 资料 | 适用范围 |
| --- | --- |
| [上线前审核记录](docs/ios/archive/pre-release-review-fixes.md) | 追溯当时版本的生命周期、授权和并发修复 |
| [queryEcho 暂缓设计](docs/ios/archive/query-echo-deferred-design.md) | 供内部评估恢复方案，不能当作现有公开接口 |

### 跨平台 / 原 Android 历史参考（`docs/archive/`）

| 资料 | 适用范围 |
| --- | --- |
| [原 Android / Go 内核业务判据历史参考](docs/archive/android-smoke-reference.md) | 因 Android 与 iOS 共用 `sing-box-v1.13-client` 内核，保留原 Android 验收矩阵中的 S/H 编号、通用业务判据和缺陷线索供追溯；配套 Android 工具、ADB 步骤和报告未随迁，也不适用于 iOS 执行 |

历史资料不授予执行权限，也不代表当前版本已经通过验收。
