# iOS 测试 Mac 连接信息

本页仅在私有仓库 `v-sdk-test` 中维护，保留登录方式、主机公钥指纹和远端工程相对路径。不要写入密码、私钥、令牌或签名材料，不要复制到 SDK 仓库、交付包或测试报告。连接前逐次核对[操作授权](<./iOS 开发与测试环境安全规范.md#操作授权分级与环境边界>)，完整步骤见[开发与远程测试流程](<./iOS 开发与远程测试流程.md>)。

## 登录前

- 确认本机 RustDesk 已将 `127.0.0.1:18888` 转发至指定开发测试 Mac 的 SSH 服务。转发中断或目标不明时先停下，不改 Wi-Fi、网关、代理或 VPN。
- 远端用户为 `luckycookie`。使用本机既有 Ed25519 身份，远端已授权对应公钥。无需把登录密码或私钥写入任何文档、配置或命令行。
- 远端测试 Mac 的 `login.keychain-db` 解锁密码仅保存在本机仓库外权限为 `0600` 的文件 `~/.config/v-sdk-test/ios-test-mac-keychain.secret`（不入 Git 仓库、不复制到其他文件或日志）；获准在远端执行 `xcodebuild` 签名构建时可直接通过标准输入管道读取该文件完成单次解锁，用完即重新锁定钥匙串。
- 上次核对的服务器 ED25519 指纹为 `SHA256:no7Jk4p4gJLZ0nDlmaYumTd0EsnxipK6/4DonQ9aZoA`。此前仅确认当次连接。再次连接前，从可信的目标机控制台用 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` 核实。指纹不符、无法核实或端口转发对象变化时立即停止，不删除旧记录或跳过校验。

## 在本机终端登录

仅在已经核实目标、获准本次连接且采用临时主机校验时，使用下面的交互命令。逐字核对终端显示的指纹后再确认。该命令只用公钥认证，忽略个人 SSH 配置和个人主机记录，不建立持久信任。

```bash
ssh -F /dev/null -o UserKnownHostsFile=none -o StrictHostKeyChecking=ask \
  -o UpdateHostKeys=no -o HostKeyAlgorithms=ssh-ed25519 -o ForwardAgent=no \
  -o PreferredAuthentications=publickey -o IdentitiesOnly=yes -i ~/.ssh/id_ed25519 \
  -p 18888 luckycookie@127.0.0.1
```

如果已另行批准并保存了正确的主机信任记录，可用常规命令。若仍出现未知主机或密码提示，停止并检查转发和密钥，不接受意外提示。

```bash
ssh -p 18888 luckycookie@127.0.0.1
```

## 登录后在远端终端定位仓库

目标是远端账号桌面上的 `~/Desktop/libbox-sdk-ios`。下列 `$HOME` 由远端 shell 展开。先确认 `id -un` 输出与上面的用户名一致，路径或仓库根目录不符就停止。

```bash
id -un
cd "$HOME/Desktop/libbox-sdk-ios" &&
  test "$(git rev-parse --show-toplevel)" = "$PWD" &&
  git branch --show-current &&
  git rev-parse HEAD &&
  git --no-optional-locks -c core.fsmonitor=false -c core.hooksPath=/dev/null status --short --branch
```

按[默认分支表](<./iOS 开发与测试环境安全规范.md#默认测试分支与产品配置>)核对当前分支和本轮指定提交。工作区中曾有测试机专属的工程与权限配置，必须重新确认现状。Demo 工作区为 `LibboxDemo.xcworkspace`，离线测试脚本为 `Tests/run_swift_tests.sh`，均相对于此仓库根目录。以上操作不拉代码、不启动 Xcode、不操作 iPhone。

只读检查结束后在远端输入 `exit`。没有获得后续操作授权时到此为止。
