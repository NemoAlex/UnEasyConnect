# UnEasyConnect

UnEasyConnect 支持 EasyConnect、aTrust 和天融信 TopSAP（实验性），可在 macOS、Linux 和 Windows 10 及以上系统运行，无需安装官方客户端。

桌面版和命令行版均支持同时连接多个 VPN。系统 TUN 需要管理员权限，本地 SOCKS5 无需提权。

[下载与使用说明](https://nemoalex.github.io/UnEasyConnect/) · [配置参考](CONFIGURATION.md) · [贡献指南](CONTRIBUTING.md)

## 桌面版

点击菜单栏或系统托盘图标打开「连接概览」，可管理多个连接、查看系统路由或复制 SOCKS5 地址。左侧可新建配置或导入 YAML。填写网关地址后，可在保存前点击「检测网关」查看登录方式和兼容性，无需填写 VPN 账号密码。

桌面版启动时及之后每 12 小时会向 GitHub 检查最新稳定版，也可右键点击菜单栏或系统托盘图标，选择「检查更新」。有新版时，主窗口左下角的退出按钮左侧会出现下载图标。点击图标，再选择「下载并安装」即可校验并安装对应系统和架构的更新。当前连接会保持，退出并重新打开应用后生效。若安装目录不可写，可点击「发布页」手动更新。

## 命令行版

选择 [EasyConnect](configs/easyconnect.example.yaml)、[aTrust](configs/atrust.example.yaml) 或 [天融信 TopSAP](configs/topsec.example.yaml) 配置模板，保存为 `vpn.local.yaml`，填写 `vpn.server`（完整 HTTPS 地址）、`vpn.username` 和 `vpn.password`。aTrust 也可使用[手机号短信、CAS 或自定义 HTTPS OAuth2](CONFIGURATION.md#atrust)，无需填写 VPN 密码。

运行 `./uneasyconnect debug probe -summary -config ./vpn.local.yaml` 可[检测网关](CONFIGURATION.md#检测网关)。aTrust 会列出登录方式和认证域，并标注客户端尚未接入的方式。

模板默认使用 TUN 模式。连接多个 VPN 时可重复指定 `-config`。命令行版遇到图片验证码时默认启动临时网页（同时监听 `127.0.0.1` 与内网 IPv4，检测到图形会话时自动打开默认浏览器）；无法访问网页时可添加 `-captcha terminal` 改用终端输入。

| 系统 | 启动命令 |
|---|---|
| macOS / Linux | `sudo ./uneasyconnect -config ./vpn.local.yaml` |
| Windows（管理员 PowerShell） | `.\uneasyconnect.exe -config .\vpn.local.yaml` |

## 各协议支持情况

### EasyConnect

| 功能 | 客户端支持情况 | 使用说明 |
|---|---|---|
| 账号密码登录 | ✅ 支持 | 网关要求改密时，按提示修改后客户端会用新密码重新登录 |
| 字符图片验证码 | ✅ 支持 | 桌面版点击「换一张」；命令行版默认通过临时网页完成，加 `-captcha terminal` 可在终端输入 `/refresh` |
| 短信二次验证 | ✅ 支持 | 输入短信验证码 |
| TOTP 动态口令 | ✅ 支持 | 已绑定的账号可手动输入口令，或配置密钥、[导入 TOTP 链接](CONFIGURATION.md#导入-totp-链接)自动生成 |
| 客户端证书二次验证 | ✅ 支持 | 密码登录后使用 PEM 证书和私钥验证 |
| 设备验证与登记 | ✅ 支持 | 自动采集或手动填写[硬件特征码（HID）](CONFIGURATION.md#easyconnect)，登记后可能需要管理员审批 |
| 断线自动重连 | ✅ 支持 | 遇到需要手动验证的步骤时，需手动重连 |
| 首次绑定 TOTP | ❌ 未接入 | 请先通过网关或官方客户端[完成绑定](https://nic.imust.edu.cn/info/1021/1667.htm) |
| 其他登录与验证方式 | ❌ 不支持 | 客户端未接入图片点选、手机号短信登录、证书直接登录、扫码登录或第三方登录 |

### aTrust

| 功能 | 客户端支持情况 | 使用说明 |
|---|---|---|
| 账号密码登录 | ✅ 支持 | 自动获取[认证域](CONFIGURATION.md#atrust)，有多个时可选择。网关要求改密时，可按提示同时修改账号名 |
| 手机号短信登录 | ✅ 支持 | 需网关提供短信登录入口。用户名填手机号，密码留空，每次连接手动输入验证码 |
| 字符图片验证码 | 🧪 实验性 | 默认按图片比例预选验证方式，可在弹窗或[命令行](CONFIGURATION.md#atrust)切换 |
| 图片点选验证码 | ✅ 支持 | 桌面版和命令行版默认均支持点选和「换一张」；加 `-captcha terminal` 时可在终端输入坐标或 `/refresh` |
| 短信二次验证 | ✅ 支持 | 支持普通短信和自定义短信 |
| TOTP 动态口令 | ✅ 支持 | 手动输入或自动生成，可[扫码绑定](CONFIGURATION.md#atrust)。网关允许时，可在手动输入口令时重新绑定 |
| 选择二次验证方式 | ✅ 支持 | 网关提供多种可识别且认证 ID 不同的方式时，可按提示选择 |
| 自定义令牌、RADIUS 二次验证 | ✅ 支持 | 按提示输入令牌码或 RADIUS 口令 |
| 设备验证与策略告警 | ✅ 支持 | 微信扫码获取六位设备码，可确认纯文本告警 |
| 可信设备管理 | ✅ 支持 | 可提交设备申请、查看审批结果。名额已满时可选择旧设备解绑 |
| 网页应用 | ✅ 支持 | 桌面版从连接详情打开 HTTPS 应用，命令行版可设置 `network.mode: web`。浏览器可能需要单独登录 |
| 断线自动重连 | ✅ 仅密码登录 | 需要手动输入验证码或选择二次验证方式时，需手动重连 |
| 文件证书登录与二次验证 | 🧪 实验性 | 需验证网关身份并配置 PEM 证书和私钥，可直接登录或在密码登录后验证 |
| 手机扫码登录 | 🧪 实验性 | 需网关提供 `auth/qrcode` 入口。在手机上确认后自动继续登录 |
| CAS、OAuth2、自定义 HTTPS OAuth2 登录 | 🧪 实验性 | 需按提示[粘贴完整回调地址](CONFIGURATION.md#atrust)，地址须匹配当前网关和登录方式 |
| 企业微信登录 | 🧪 实验性 | 网关提供标准扫码配置时，在本机浏览器打开[扫码页](CONFIGURATION.md#atrust)，用企业微信扫码确认后自动继续 |
| 钉钉、浙政钉、飞书登录 | 🧪 实验性 | 支持新旧版钉钉。标准入口可在[本机扫码](CONFIGURATION.md#atrust)后自动继续，自定义入口按提示粘贴回调地址 |
| 一键登录与浏览器交接 | 🧪 实验性 | 本机官方客户端须已登录同一网关。需验证网关证书、留空认证域并[手动确认交接](CONFIGURATION.md#atrust) |
| U-Key 登录 | ❌ 不支持 | 目前仅支持文件证书 |

### 天融信 TopSAP（实验性）

| 功能 | 客户端支持情况 | 使用说明 |
|---|---|---|
| 账号密码登录 | ✅ 支持 | 仅支持开启密码登录的 NG 网关。按提示改密后，客户端会用新密码重新登录 |
| 字符图片验证码 | ✅ 支持 | 支持按需验证和始终验证。桌面版点击「换一张」；命令行版默认通过临时网页完成，加 `-captcha terminal` 可在终端输入 `/refresh` |
| 设备标识 | ✅ 支持 | 自动生成并复用，也可[手动指定设备 ID](CONFIGURATION.md#天融信-topsap) |
| 断线自动重连 | ✅ 支持 | 遇到图片验证码或强制改密时，需手动重连 |
| 登录前客户端检查 | ❌ 不支持 | 网关必须关闭此项检查 |
| 短信二次验证 | ❌ 未接入 | 暂不支持[登录后追加短信验证](https://xjzx.tjutcm.edu.cn/info/1037/1629.htm) |
| TOTP 绑定与验证 | ❌ 不支持 | TopSAP 配置不能填写 `vpn.totp_secret` |
| 其他登录与验证方式 | ❌ 不支持 | 客户端未接入图片点选、手机号短信登录、证书验证、扫码登录或第三方登录 |

## 注意事项

- **macOS/Windows TUN** TUN 模式需要管理员权限，桌面版会自动弹出授权请求。SOCKS5 模式无需提权。
- **Linux** TUN 模式需要 `ip`，桌面版还需要 `pkexec` 和 polkit 认证代理。自动配置系统 DNS 或使用域名映射需要 systemd-resolved 和 `resolvectl`。SOCKS5 模式无需提权。
- **网络限制** 仅支持 IPv4。VPN 断线期间不会自动阻断流量。

## 许可与致谢

项目采用 [AGPL v3](LICENSE)。协议实现参考 [zju-connect](https://github.com/Mythologyli/zju-connect) 和 [EasierConnect](https://github.com/lyc8503/EasierConnect)。aTrust 适配保留了[上游许可证](internal/atrustref/LICENSE)。桌面版使用 [NSGo](https://github.com/nsgo-dev/nsgo)。
