# <img src="website/logo.svg" width="44" height="44" align="absmiddle" alt=""> UnEasyConnect

UnEasyConnect 支持 EasyConnect、aTrust、天融信 TopSAP 和 SSH 隧道，可在 macOS、Linux 和 Windows 上运行，无需安装官方客户端。

桌面版和命令行版均支持同时连接多个 VPN。系统TUN 需要管理员权限，本地 SOCKS5 无需提权。

[下载与使用说明](https://nemoalex.github.io/UnEasyConnect/) · [配置参考](CONFIGURATION.md) · [隐私说明](PRIVACY.md) · [贡献指南](CONTRIBUTING.md) · [<img src="https://img.shields.io/badge/Discord-5865F2?logo=discord&amp;logoColor=white" align="absmiddle" alt="加入 UnEasyConnect Discord 服务器">](https://discord.gg/bsmKzbW8V5)

## 桌面版

![桌面版连接概览示例，展示 aTrust 的系统路由和 EasyConnect 的 SOCKS5 地址](screenshots/desktop-overview.png)

## 命令行版

将 [EasyConnect](configs/easyconnect.example.yaml)、[aTrust](configs/atrust.example.yaml) 或 [天融信 TopSAP](configs/topsec.example.yaml) 的配置模板另存为 `vpn.local.yaml`，填写 VPN 服务器地址（含 `https://`）和登录信息。

也可以使用 [SSH 隧道模板](configs/ssh.example.yaml)，按 IP、网段、域名和端口直接转发 TCP。内置 SSH 支持账号密码、私钥、SSH Config 别名和多级 ProxyJump，无需安装 OpenSSH。也可用作 [VPN 上游](CONFIGURATION.md#ssh-隧道)。

模板默认使用 TUN 模式，请以管理员权限启动。

| 系统 | 启动命令 |
|---|---|
| macOS / Linux | `sudo ./uneasyconnect -config ./vpn.local.yaml` |
| Windows（管理员 PowerShell） | `.\uneasyconnect.exe -config .\vpn.local.yaml` |

「本机接入」支持以下模式：

- **系统TUN**：同一进程的多个 VPN 共用一张虚拟网卡。
- **[SOCKS5共享端口](CONFIGURATION.md#socks5共享端口)**：SSH 隧道和多个 EasyConnect、aTrust 账号可共用一个端口，按分流规则自动选择连接。
- **SOCKS5独立端口**：每个 VPN 单独监听一个端口。

系统TUN 和 SOCKS5共享端口使用相同的分流规则。多个 VPN 使用同一地址、网段或域名时，可在[本机接入 → 网络设置](CONFIGURATION.md#网络设置与冲突规则)中指定连接。

VPN 服务器检测、验证码和其他登录方式详见[配置参考](CONFIGURATION.md)。

## 各协议支持情况

### EasyConnect

| 功能 | 客户端支持情况 | 使用说明 |
|---|---|---|
| VPN 服务器认证方式探测 | 🧪 实验性 | [检测 VPN 服务器](CONFIGURATION.md#检测-vpn-服务器)可查看首选登录方式、密码登录是否被禁用及其他可识别的入口 |
| 账号密码登录 | ✅ 支持 | VPN 服务器要求改密时，按提示修改后客户端会用新密码重新登录 |
| 客户端证书直接登录 | 🧪 实验性 | [使用 PEM 或 P12/PFX 证书登录](CONFIGURATION.md#easyconnect)，留空用户名和密码，开启 VPN 服务器证书验证。仅支持系统TUN 和 SOCKS5独立端口 |
| 字符图片验证码 | ✅ 支持 | 桌面版点击「换一张」；命令行版默认通过临时网页完成，加 `-captcha terminal` 可在终端输入 `/refresh` |
| 短信二次验证 | ✅ 支持 | 可输入仍有效的验证码。VPN 服务器支持时，桌面版点击「重新发送」，命令行版输入 `/resend` |
| TOTP 动态口令 | ✅ 支持 | 已绑定的账号可手动输入口令，或配置密钥、[导入 TOTP 链接](CONFIGURATION.md#导入-totp-链接)自动生成 |
| 登录中途启用图形验证码与限制提示 | 🧪 实验性 | 可手动补充图形验证码。提示账号或 IP 锁定、在线人数和登录时段限制 |
| 多号码短信与首次绑定 | 🧪 实验性 | 按尾号选择接收号码。VPN 服务器允许时，可通过短信验证首次绑定手机号 |
| 短信与动态口令验证结果识别 | 🧪 实验性 | 根据 VPN 服务器状态区分验证成功、失败和需要继续验证。提交结果无法确认时请手动重连 |
| TOTP 首次绑定 | 🧪 实验性 | 用身份验证器扫码后输入首个六位口令。支持 SHA1、6 位、30 秒周期 |
| 新版 TOTP 验证与重绑 | 🧪 实验性 | VPN 服务器允许时，桌面版可在动态口令窗口点击「重新绑定」，命令行版输入 `/rebind` |
| RADIUS 挑战应答 | 🧪 实验性 | 按 VPN 服务器提示回答问题。如需其他验证，客户端会继续提示 |
| PEM 证书二次验证 | ✅ 支持 | 密码登录后使用 PEM 证书和配套私钥验证 |
| P12/PFX 文件证书 | 🧪 实验性 | 可用于直接登录或二次验证。只需选择证书文件，按提示输入解锁密码，密码不会保存 |
| 资源类型诊断 | 🧪 实验性 | 区分仅 WebVPN、仅 TCP 和 L3 资源，提示无可用资源、规则不支持或地址分配失败 |
| 设备验证与登记 | ✅ 支持 | 自动采集或手动填写[硬件特征码（HID）](CONFIGURATION.md#easyconnect)，登记后可能需要管理员审批 |
| 断线自动重连 | ✅ 支持 | 密码登录支持自动重连。证书直登或需要手动验证时请手动重连 |
| 资源信息 | 🧪 实验性 | 连接概览直接展示 VPN 服务器下发的资源，点击「显示更多」打开完整列表。命令行版使用 [`debug resources`](CONFIGURATION.md#资源信息) |
| 主动注销 | 🧪 实验性 | 桌面版点击「断开连接」或命令行按 `Ctrl+C` 时，尝试通知 VPN 服务器注销当前会话。网络中断时不会主动注销 |
| 其他登录与验证方式 | ❌ 不支持 | 客户端未接入图片点选、手机号短信登录、扫码登录或第三方登录 |

### aTrust

| 功能 | 客户端支持情况 | 使用说明 |
|---|---|---|
| SPA 安全码 | 🧪 实验性 | 在[配置](CONFIGURATION.md#atrust)中开启 SPA。支持可复用安全码、一次性激活码自动换发、多节点周期敲门、签名策略更新，以及部分网页应用和私有 DNS 线路的异端口敲门 |
| 账号密码登录 | ✅ 支持 | 自动获取[认证域](CONFIGURATION.md#atrust)，有多个时可选择并记住，桌面版可在连接概览中切换。VPN 服务器要求改密时，可按提示同时修改账号名 |
| 手机号短信登录 | ✅ 支持 | 需 VPN 服务器提供短信登录入口。用户名填手机号，密码留空，每次连接手动输入验证码 |
| 字符图片验证码 | 🧪 实验性 | 默认按图片比例预选验证方式，可在弹窗或[命令行](CONFIGURATION.md#atrust)切换 |
| 图片点选验证码 | ✅ 支持 | 桌面版和命令行版默认均支持点选和「换一张」；加 `-captcha terminal` 时可在终端输入坐标或 `/refresh` |
| 短信二次验证 | ✅ 支持 | 支持普通短信和自定义短信 |
| TOTP 动态口令 | ✅ 支持 | 手动输入或自动生成，可[扫码绑定](CONFIGURATION.md#atrust)。VPN 服务器允许时，可在手动输入口令时重新绑定 |
| 选择二次验证方式 | ✅ 支持 | VPN 服务器提供多种可识别且认证 ID 不同的方式时，可按提示选择 |
| 自定义令牌、RADIUS 二次验证 | ✅ 支持 | 按提示输入令牌码或 RADIUS 口令 |
| 设备验证与策略告警 | ✅ 支持 | 微信扫码获取六位设备码，可确认纯文本告警 |
| 资源信息 | 🧪 实验性 | 连接概览展示网页应用、L3VPN 地址和排除规则。命令行版使用 [`debug resources`](CONFIGURATION.md#资源信息) |
| 网页应用 | ✅ 支持 | 桌面版从资源信息打开 HTTPS 应用，命令行版可设置 `network.mode: web`。浏览器可能需要单独登录 |
| 断线自动重连 | ✅ 仅密码登录 | 桌面版自动重连时，可在弹窗中输入 RADIUS 口令继续验证。需要输入其他验证码或选择二次验证方式时，仍需手动重连 |
| 文件证书登录与二次验证 | 🧪 实验性 | 需验证 VPN 服务器身份并配置 PEM 证书和私钥，可直接登录或在密码登录后验证 |
| 手机扫码登录 | 🧪 实验性 | 需 VPN 服务器提供 `auth/qrcode` 入口。在手机上确认后自动继续登录 |
| CAS 登录 | 🧪 实验性 | 桌面版和本机交互式命令行可用 Chrome、Edge 或 Chromium 完成认证后[自动继续](CONFIGURATION.md#atrust)，保留手动回调 |
| OAuth2、自定义 HTTPS OAuth2 登录 | 🧪 实验性 | 需按提示[粘贴完整回调地址](CONFIGURATION.md#atrust)，地址须匹配当前 VPN 服务器和登录方式 |
| 企业微信登录 | 🧪 实验性 | VPN 服务器提供标准扫码配置时，在本机浏览器打开[扫码页](CONFIGURATION.md#atrust)，用企业微信扫码确认后自动继续 |
| 钉钉、浙政钉、飞书登录 | 🧪 实验性 | 支持新旧版钉钉。标准入口可在[本机扫码](CONFIGURATION.md#atrust)后自动继续，自定义入口按提示粘贴回调地址 |
| 一键登录与浏览器交接 | 🧪 实验性 | 本机官方客户端须已登录同一 VPN 服务器。需验证 VPN 服务器证书、留空认证域并[手动确认交接](CONFIGURATION.md#atrust) |
| U-Key 登录 | ❌ 不支持 | 目前仅支持文件证书 |

### 天融信 TopSAP

| 功能 | 客户端支持情况 | 使用说明 |
|---|---|---|
| 账号密码登录 | ✅ 支持 | 仅支持开启密码登录的 NG 型 VPN 服务器。按提示改密后，客户端会用新密码重新登录 |
| 字符图片验证码 | ✅ 支持 | 支持按需验证和始终验证。桌面版点击「换一张」；命令行版默认通过临时网页完成，加 `-captcha terminal` 可在终端输入 `/refresh` |
| 设备标识 | ✅ 支持 | 自动生成并复用，也可[手动指定设备 ID](CONFIGURATION.md#天融信-topsap) |
| [短信登录](CONFIGURATION.md#天融信-topsap) | 🧪 实验性 | 使用用户名或手机号收取短信验证码，可按 VPN 服务器要求先输入图形码 |
| 文件证书、证书加密码 | 🧪 实验性 | RSA 证书支持 PEM、P12、PFX，SM2 证书使用 PEM。按提示解锁证书 |
| 手机 TopSAP 扫码 | 🧪 实验性 | 用手机 TopSAP 扫码确认，客户端自动查询结果 |
| 企业微信、钉钉扫码 | 🧪 实验性 | 根据 VPN 服务器配置选择扫码方式，支持独立浏览器窗口或手动粘贴回调地址 |
| 浏览器单点登录 | 🧪 实验性 | 在浏览器中登录后自动继续连接 |
| 短信二次验证、RADIUS 挑战 | 🧪 实验性 | 密码或文件证书登录后按提示输入短信验证码或 RADIUS 口令 |
| TOTP 绑定与验证 | 🧪 实验性 | 首次用身份验证器扫码绑定，后续手动输入或[配置 TOTP 密钥](CONFIGURATION.md#导入-totp-链接)自动生成 |
| 登录冲突处理 | 🧪 实验性 | 账号已在其他设备登录时，可[确认结束旧会话](CONFIGURATION.md#天融信-topsap)或取消登录 |
| 断线自动重连 | ✅ 支持 | 仅账号密码登录支持，可使用已配置的动态口令。需要人工验证、确认登录冲突或改密时停止重连 |
| 资源信息 | 🧪 实验性 | 连接概览展示门户资源、分组和访问限制。命令行版使用 [`debug resources`](CONFIGURATION.md#资源信息) |
| 登录前客户端检查 | ❌ 不支持 | VPN 服务器必须关闭此项检查 |
| 其他登录与验证方式 | ❌ 不支持 | 尚未接入图片点选、硬件证书、企业微信动态口令、网络身份证或医网信扫码 |

## 注意事项

- **macOS/Windows TUN** TUN 模式需要管理员权限，桌面版会自动弹出授权请求。SOCKS5 模式无需提权。
- **Linux** TUN 模式需要 `ip`，桌面版还需要 `pkexec` 和 polkit 认证代理。自动配置系统 DNS 或使用域名映射需要 systemd-resolved 和 `resolvectl`。SOCKS5 模式无需提权。
- **网络限制** 仅支持 IPv4。VPN 断线期间不会自动阻断流量。

## 操作系统兼容性

| 操作系统 | 桌面版 | 命令行版（CLI） |
|---|---|---|
| macOS | macOS 13.0（Ventura）或更高版本 | macOS 13.0（Ventura）或更高版本 |
| Windows | Windows 10 或更高版本 | Windows 10 或更高版本 |
| Linux | 需要 GTK 4.14 或更高版本、Pango 和 Cairo（Ubuntu 24.04 LTS 以上，Debian 13 以上） | 无需 GTK 或图形界面 |

## 许可与致谢

项目采用 [AGPL v3](LICENSE)。协议实现参考 [zju-connect](https://github.com/Mythologyli/zju-connect) 和 [EasierConnect](https://github.com/lyc8503/EasierConnect)。aTrust 适配保留了[上游许可证](internal/atrustref/LICENSE)。SPA 接入适配自 [Nelan](https://github.com/Voemp/nelan/tree/a5268e8d07d4d192ea4e4b5b549fa407498089f3/internal/vpn)（AGPL-3.0）。桌面版使用 [NSGo](https://github.com/nsgo-dev/nsgo)。
