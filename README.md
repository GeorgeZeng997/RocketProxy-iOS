# RocketProxy-iOS

原生 iOS 版 **HTTPS 解密（MitM）+ 响应正文重写（Body Rewrite）+ JS 脚本引擎** 工具（类小火箭 Shadowrocket / Surge 架构），由 **SwiftUI + `NEPacketTunnelProvider`** 与 **Go `RocketCore.xcframework`** 驱动，通过 GitHub Actions `macos-15` 自动完成核心编译、iOS Simulator 单元测试与 `.ipa` 打包。

## 架构概览

- `core/`：Go 代理与重写引擎（动态 Root CA / Leaf 证书签发、HTTPS MitM、gzip/deflate/br 解压、Regex/Plain/JSON-Merge 正文重写、Goja JS 沙箱、`.conf` 解析），通过 `core/mobile` 导出 `RocketCore.xcframework`。
- `ios/PacketTunnel/`：`NEPacketTunnelProvider` 网络扩展，利用 `NEProxySettings` 将全机 HTTP/HTTPS 流量接管至本地 `127.0.0.1:8888`，并针对 iOS 50 MB 内存限制做了 Go GC 调优。
- `ios/RocketProxy/`：SwiftUI 原生界面（首页开关、实时抓包与前后正文对比、Body/URL/Header 规则管理、JS 脚本编辑与干跑沙箱、Safari 一键安装 `.mobileconfig` 根证书、`.conf` 导入导出），并内置**应用内本地代理模式**备用。
- `ios/RocketProxyTests/`：在 iOS Simulator 中运行的 Swift `XCTest`，验证 `RocketCore.xcframework` 的证书签发、Body Rewrite、JS 脚本执行和本地环回 HTTP/API 服务。

## 获取构建产物

前往仓库的 **Actions → Build & Test RocketProxy iOS**，下载 `RocketProxy-iOS-unsigned-ipa` 中的 `RocketProxy-unsigned.ipa`：

- **TrollStore（巨魔商店）**：直接导入未签名 `.ipa` 安装即可使用完整 `NEPacketTunnelProvider` 全局 VPN 隧道。
- **付费苹果开发者证书**：重签 App 与 `PacketTunnel` 扩展（需开启 `Network Extension` 与 `App Groups`）后安装。
- **免费个人 Apple ID 侧载**：因免费证书不支持 `Packet Tunnel` 权限，可在 App 首页启用「应用内本地代理模式」。
