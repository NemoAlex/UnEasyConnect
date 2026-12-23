# UnEasyConnect 配置文件说明

命令行版通过 `-config` 读取 YAML 文件，桌面版可直接导入同一份文件。每份配置描述一个 VPN。首次使用可从 [EasyConnect](configs/easyconnect.example.yaml)、[aTrust](configs/atrust.example.yaml) 或 [天融信 TopSAP](configs/topsec.example.yaml) 模板开始，启动方法见 [README](README.md)。

| 配置段 | 用途 | 是否必填 |
|---|---|---|
| [vpn](#vpn) | 连接哪个网关、使用什么账号 | 必填 |
| [connection](#connection) | 客户端如何访问网关，包括代理、SSH、证书和重连 | 可省略，默认直连 |
| [network](#network) | 本机应用如何访问内网，包括 TUN、SOCKS5、路由和 DNS | 必填 |

## 最小配置

下面的示例使用 EasyConnect 直连网关，通过 TUN 接入内网。替换网关地址、用户名和密码后即可使用。此例未配置 VPN DNS，如需使用网关下发的 DNS，请在 `network` 下添加 `dns: {mode: auto}`。

```yaml
vpn:
  protocol: easyconnect
  server: "https://vpn.example.com:10443"
  username: "alice"
  password: "replace-me"

network:
  mode: tun
```

**填写规则**

- 文中的点号表示层级。例如 `vpn.server` 表示在 `vpn` 下缩进填写 `server`。后续示例都是局部片段，请合并到已有配置段中，避免重复定义。
- 每个文件只能包含一份 YAML 文档。不支持未知字段、重复键、YAML 别名或空值 `null`。可选字段可以省略。空字符串写成 `""`，空列表写成 `[]`，空映射写成 `{}`。
- `reconnect`、`use_proxy` 和 `verify` 使用不带引号的布尔值 `true` 或 `false`。其他标量及列表元素均为字符串。纯数字账号、密码、设备 ID 等请加引号，避免被识别为数字。
- 下表的默认值指省略字段时的行为。模板可能显式设置其他值。配置文件中可能包含密码和 TOTP 密钥，请妥善保管，分享前删除敏感信息。

## 字段来源

使用 1Password、Bitwarden 或 pass 时，请先阅读[密码管理器配置指南](desktop/PASSWORD_MANAGERS.md)。桌面版在「外部命令」中提供对应模板和离线说明。

桌面版和命令行版使用相同的配置。原有的值可以继续直接填写，也可以为单个字段指定一种来源。配置段仍按原有层级组织。

```yaml
vpn:
  protocol: atrust
  server: {env: VPN_SERVER}
  username: {env: VPN_USERNAME}
  password:
    command: ["op", "read", "op://Work/VPN/password"]
  totp_secret: {file: "./secrets/vpn-totp"}
connection:
  reconnect: {env: VPN_RECONNECT}
network:
  mode: socks
  socks_listen: "127.0.0.1:1080"
```

| 来源 | 填写方式 |
|---|---|
| `env` | 只写环境变量名。桌面版读取应用启动时继承的环境，可能与终端不同。 |
| `file` | 填写普通文件的绝对路径，或相对于 YAML 文件所在目录的路径。导入桌面版时会保留对原文件的引用。 |
| `command` | 只接受字符串数组。第一项为程序名或路径，其余每项为一个参数，含空格的参数也只写一项。程序直接执行，不自动启动 Shell，不展开变量、管道或通配符。 |

字符串字段直接使用文本，布尔字段返回 `true` 或 `false`。列表字段返回 JSON 字符串数组，例如 `["10.0.0.1","10.0.0.2"]`。域名映射和隧道指纹可按条目指定来源，也可整张表返回 JSON 字符串映射。每个来源最多读取 64 KiB UTF-8 文本。文件和命令标准输出会去掉末尾的换行，保留其他空格。取值为空、类型不符、命令超过 60 秒或退出码非零都会终止本次操作。

如果密码管理器直接提供当前六位动态验证码，可将上例中的 `password` 和 `totp_secret` 两项替换为以下配置。

```yaml
  password: {file: "/run/secrets/vpn_password"}
  totp_code:
    command: ["bw", "get", "totp", "Company VPN"]
```

请先安装并授权相应的密码管理器 CLI，确保它能在应用环境中运行。登录前读取账号和密码，网关要求验证时才读取 TOTP。检测网关不会读取这些登录凭据。取值失败不会回退到旧值。使用外部密码时，网关强制改密后请同步更新外部来源，客户端不会用新密码覆盖来源配置。

**桌面版** 在字段右侧点击「⋯」选择来源。命令框填写 JSON 字符串数组。TOTP 行选择外部命令时默认获取当前验证码，其他来源默认提供密钥。其他字段可在「VPN 网关 → 高级设置 → 其他字段来源」按完整路径配置，例如 `network.dns.servers`。打开、导入和保存配置不会执行取值命令，依赖外部值的检查会在连接时完成。

**授权** 桌面版在读取外部来源前请求确认。命令行版执行取值命令前会列出程序和参数，需要在交互式终端确认。授权仅对本次连接及其自动重连生效。请核对配置、网关和命令，只运行可信程序。不要把密码、令牌或密钥写入命令参数。无交互终端可使用环境变量或文件。

## vpn

| 字段 | 要求 | 说明 |
|---|---|---|
| `vpn.protocol` | 必填 | `easyconnect`、`atrust` 或 `topsec`，分别对应 EasyConnect、aTrust 和天融信 TopSAP。 |
| `vpn.server` | 必填 | HTTPS 网关入口，例如 `https://vpn.example.com:10443`。端口范围为 1–65535，省略时使用 HTTPS 默认端口 443。不要附加账号、登录页路径、查询参数或网址片段。 |
| `vpn.username` | 密码和手机号登录必填 | VPN 登录账号。aTrust 手机号登录时填带引号的手机号，浏览器登录时留空。 |
| `vpn.password` | 密码登录必填 | VPN 登录密码。直接填写密码时，网关确认改密成功后，桌面版和命令行版会将新密码写入当前配置。aTrust 继续本次验证，EasyConnect 和 TopSAP 使用新密码重新登录。 |
| `vpn.totp_secret` | 可选 | EasyConnect 和 aTrust 共用。填写 Base32 密钥或 `otpauth://totp/` 链接可自动生成动态口令。未配置密钥和动态验证码时，连接过程中会提示手动输入。 |
| `vpn.totp_code` | 可选 | EasyConnect 和 aTrust 支持。提供六位动态验证码，推荐按需从外部命令获取。与 TOTP 密钥互斥。 |

如果连接期间配置文件被其他程序修改、文件只读或无法写入，客户端会提示你手动更新 `vpn.password`，并继续使用新密码登录。即使重新登录失败，网关已确认的密码修改仍然有效。

EasyConnect 仍可读取旧字段 `vpn.easyconnect.totp_secret`。新旧字段都填写时，密钥必须一致。在桌面版配置编辑器中保存时会统一使用新字段。

### 导入 TOTP 链接

EasyConnect 和 aTrust 的「TOTP 密钥」可粘贴已绑定账号的标准链接，命令行版在 `vpn` 下填写同一个字段，示例使用虚构密钥。

```yaml
  totp_secret: "otpauth://totp/Office:demo?secret=JBSWY3DPEHPK3PXP&issuer=Office&algorithm=SHA1&digits=6&period=30"
```

支持 SHA1、6 位、30 秒周期，省略这三个参数时使用上述默认值。也可直接填写大小写 Base32 密钥，允许标准的末尾 `=` 填充。HOTP、其他算法、位数或周期会提示不兼容。格式检查无法确认密钥与账号是否匹配。

桌面版保存配置后只保留 Base32 密钥，命令行版读取时保留 YAML 原文。链接和密钥都应保密。导入链接不会在网关上完成首次绑定。

### 检测网关

桌面版填写网关地址后点击「检测网关」，可使用未保存的设置。命令行版运行 `./uneasyconnect debug probe -summary -config ./vpn.local.yaml`，省略 `-summary` 可获得 JSON。可留空 VPN 用户名和密码。检测沿用当前出站方式及证书设置，只访问公开登录接口，不发送验证码、不建立 VPN 隧道。

- EasyConnect 显示密码认证入口、版本和是否要求图形验证码。
- aTrust 列出网关提供的登录方式和认证域，标出尚未接入的方式，并检查当前选择。检测不会自动更换登录方式。
- TopSAP 显示密码认证策略、图形验证码策略、认证和数据通道类型。账号权限、实际二次验证要求及数据隧道兼容性仍需连接后确认。

### 验证码与登录设置

三个协议显示图片验证码时：

- 桌面版点击「换一张」。
- 命令行版默认启动零依赖临时网页（同时监听 `127.0.0.1` 与活跃的私有 IPv4 网卡地址并打印到 `stderr`，检测到本地图形会话时自动打开默认浏览器，无图形会话时可远程访问打印的内网地址）。图片验证码提交后，若仍需短信、动态口令、选择认证方式或改密等步骤，网页会提示返回终端继续完成后续验证。
- 无法访问网页时，可在启动命令中添加 `-captcha terminal` 保留原有终端输入方式，在验证码或坐标提示处输入 `/refresh` 并回车。

刷新后请按新图重新输入或点选。EasyConnect 和 aTrust 在能确定单个接收号码时显示短信尾号，无法确定时仍可输入验证码。

使用账号密码登录时，以下三个协议配置段均可省略。只保留与 `vpn.protocol` 匹配的段，切换协议时请删除原协议的配置段。

### EasyConnect

| 字段 | 默认值 | 说明 |
|---|---|---|
| `vpn.easyconnect.client_certificate.cert` | 空 | 客户端证书的 PEM 文件路径。 |
| `vpn.easyconnect.client_certificate.key` | 空 | 与客户端证书匹配的 PEM 私钥文件路径。 |
| `vpn.easyconnect.hid.id` | 自动采集 | 可选，手动指定 1–5 段拼接的 32 位十六进制硬件特征码（32/64/96/128/160 位）。 |
| `vpn.easyconnect.hid.mac` | 自动采集 | 可选，与 `hid.id` 同时填写，指定上报的 MAC 地址（支持冒号或短横线分隔）。 |
| `vpn.easyconnect.hid.hostname` | 自动采集 | 可选，与 `hid.id` 同时填写，指定上报的主机名原文（请求时自动 Base64 编码）。 |

网关要求硬件特征码认证（HID）时，客户端在 macOS、Linux 和 Windows 上默认自动采集本机硬件信息并完成验证，无需额外配置。若运行在无硬件信息的容器环境中，或需复用已绑定的特征码，可通过 `vpn.easyconnect.hid` 覆盖。桌面版在「VPN 网关」中开启「手动指定硬件特征码」即可填写这三项，关闭并保存后恢复自动采集。仅当填写了 `hid.id` 时才允许填写 `hid.mac` 或 `hid.hostname`。

证书和私钥必须同时填写或同时留空。相对路径以 YAML 文件所在目录为准。客户端证书用于向网关证明身份，验证网关证书所用的 CA 则填在 `connection.tls.ca`。

```yaml
vpn:
  protocol: easyconnect
  easyconnect:
    client_certificate:
      cert: "certs/client.pem"
      key: "certs/client.key"
```

### aTrust

密码登录和手机号登录默认按图片宽高比预选验证码类型。宽度至少为高度的 2.5 倍时优先显示字符输入，其他图片优先显示点选。请按图片内容自行输入或点选。

- 桌面版点击「改为字符」或「改为点选」。可在「VPN 网关 → 高级设置 → 图片验证码」设置首选方式。
- 命令行版默认在验证码网页点击「改为字符」或「改为点选」，点击「换一张」刷新。使用 `-captcha terminal` 时，在坐标提示处输入 `/text` 改为字符，在字符提示处输入 `/click` 改为点选，输入 `/refresh` 换一张。

切换方式会保留当前图片，不提交答案。本次登录换图或重试时会沿用手动选择，下次连接重新按配置判断。

网关要求点选验证码时，桌面版会弹出图片，命令行版默认启动临时网页供浏览器按顺序点选、撤销或清空后提交。使用 `-captcha terminal` 时，命令行版会提示打开临时图片，请按顺序输入原图像素坐标，例如 `[[12,34],[56,78]]`，左上角为 `[0,0]`。

| 字段 | 默认值 | 说明 |
|---|---|---|
| `vpn.atrust.login_method` | `password` | `password` 使用账号密码，`sms` 使用手机号短信，`cert` 使用文件证书，`qrcode` 使用扫码登录。浏览器和官方会话交接方式见下文。 |
| `vpn.atrust.captcha_type` | `auto` | `auto` 按图片比例预选，`text` 优先输入字符，`click` 优先点选。三种设置均允许手动切换。 |
| `vpn.atrust.client_certificate.cert`、`vpn.atrust.client_certificate.key` | 空 | PEM 证书链和私钥文件路径，需成对提供。 |
| `vpn.atrust.auth_domain` | 自动获取 | 只列出当前登录方式可用的认证域，只有一个时自动使用。存在多个时，桌面版显示单选列表，命令行版按编号选择。填写 `loginDomain` 可限定认证域。浏览器登录时，若同域有多个可用入口，仍需选择。 |
| `vpn.atrust.device_id` | 自动生成并复用 | 可手动填写 32 位十六进制设备 ID。手动值优先，留空后恢复使用当前配置的自动 ID。 |

**登录验证**

登录时选择的认证域在本次连接及其自动重连期间生效，不会写入配置。密码验证后，客户端可按网关要求提示输入普通短信验证码、自定义短信验证码、RADIUS 口令或自定义令牌码。网关同时提供多种带独立认证 ID 的短信、TOTP、RADIUS 或自定义令牌方式时，先按提示选择，再完成验证。后台重连遇到此选择会停止。这些口令不会写入配置。命令行版需要交互式终端。

**改密、设备验证和策略告警**

使用密码登录时，若网关要求改密，请按提示输入两次新密码。若同时要求修改账号名，还需填写新账号名。网关确认后，客户端会一起更新直接保存在配置中的账号名和密码。使用外部来源的字段保留原引用，请在对应来源更新。提交结果不明时，请先核对账号状态再连接。

设备验证要求用微信扫码获取六位码。若添加可信设备需要审批，请填写申请理由并提交。待审批时无需重复申请，通过后重新连接。若设备名额已满，请核对后再选择要解绑的旧设备。

出现策略告警时，请阅读内容，确认同意后输入「确认」。无法展示完整内容时请使用官方客户端。

**扫码与文件证书登录（实验性）**

`qrcode` 和 `cert` 均留空用户名和密码。选择 `qrcode` 后，用手机扫描客户端显示的二维码。客户端会自动查询扫码状态，手机确认后继续登录。二维码失效或两分钟内未确认时，请重新连接。

使用 `cert` 时请配置下方两个路径。密码后追加证书验证时保留 `password` 并配置相同字段。证书认证需要验证网关身份，暂不支持 U-Key。

```yaml
vpn:
  protocol: atrust
  server: "https://vpn.example.com"
  atrust:
    login_method: cert
    client_certificate:
      cert: "/path/to/client.pem"
      key: "/path/to/client.key"
```

**网页应用**

`./uneasyconnect debug apps -config ./vpn.local.yaml` 登录后列出网关应用及接入类型，无需建立隧道。只使用网页应用时可设置 `network.mode: web`，桌面版在连接详情展开「网页应用」。此模式维持网关会话，不接管浏览器网络。只展示可直接打开的 HTTPS 链接，去掉查询参数和片段。需要这些参数、专用工作空间或浏览器单点登录的应用请使用官方门户。VDI 仅标识类型。

**绑定动态口令**

首次绑定时，用手机上的身份验证器扫描桌面窗口或终端中的二维码，再输入 6 位动态口令。二维码含密钥，请勿截图分享。命令行版需要可显示二维码的交互式终端。客户端不会把二维码或新密钥写入配置。

网关允许重新绑定时，可在手动输入动态口令的窗口点击「重新绑定」，或在终端输入 `/rebind`。如果已配置自动生成口令，先清空 `vpn.totp_secret` 再手动连接。后台重连不会发起绑定或换绑。

**手机号短信登录**

网关须提供手机号登录入口，仅支持密码后短信验证的网关请保留 `password`。桌面版在「VPN 网关」选择「手机号短信」并填写手机号。切换登录方式会清空编辑器中的账号、密码和认证域。命令行版可将配置的 `vpn` 段替换为以下内容。

```yaml
vpn:
  protocol: atrust
  server: "https://vpn.example.com"
  username: "13812345678"
  atrust:
    login_method: sms
```

中国大陆手机号可直接填 11 位，也可填 `+8613812345678` 或 `86-13812345678`，发送和校验短信时均使用 `86-13812345678`。其他地区建议明确填写国际区号，例如 `852-12345678`。区号与号码合计最多 15 位数字，本地号码至少 5 位。未识别区号的纯数字或带 `+` 的连续号码保持原样。`vpn.password` 必须省略或留空。连接时请在桌面弹窗或交互式终端输入收到的验证码。手机号登录不自动重连，非交互运行和后台重连不会发送短信。

**浏览器登录（实验性）**

先点击「检测网关」或执行 `debug probe -summary`。登录方式和认证域分别对应网关返回的 `authType` 和 `loginDomain`。同一认证域可以有多个登录入口。请按入口名称选择，客户端会在网关刷新登录链接后按 `authId` 匹配原选择。如果入口已消失或无法区分，请重新检测网关。

| 网关类型 | 桌面版 | `login_method` | 网关回调路径 |
|---|---|---|---|
| `auth/oauth2` | OAuth2 | `oauth2` | `/passport/v1/auth/oauth2` |
| `auth/dingtalk` | 钉钉 | `dingtalk` | `/passport/v1/auth/dingtalk` |
| `auth/govDingtalk` | 浙政钉 | `govDingtalk` | `/passport/v1/auth/govDingtalk` |
| `auth/qywechat` | 企业微信 | `qywechat` | `/passport/v1/auth/qywechat` |
| `auth/feishu` | 飞书 | `feishu` | `/passport/v1/auth/feishu` |
| `auth/cas` | CAS | `cas` | `/passport/v1/auth/cas` |
| `auth/httpsOauth2` | HTTPS OAuth2 | `https_oauth2` | `/passport/v1/auth/httpsOauth2` |

```yaml
vpn:
  protocol: atrust
  server: "https://vpn.example.com"
  atrust:
    login_method: cas
    auth_domain: ""  # 留空自动获取，可填写网关返回的 loginDomain
```

省略或留空 `vpn.username` 和 `vpn.password`。浏览器登录需要手动发起连接，不支持无人值守及自动重连。

**第三方扫码**　企业微信、钉钉、浙政钉和飞书均可先检测网关。显示「本机扫码」时，桌面版点击「打开扫码页面」，命令行版在本机浏览器中打开终端显示的链接。核对网关后用对应应用扫码，在手机上确认。扫码页仅在本机开放，最长有效 5 分钟。网关规定更短时限时，以网关为准。请勿分享链接或二维码。

新旧版钉钉都使用 `dingtalk`。旧版钉钉和飞书扫码后，客户端还需通过 HTTPS 向对应登录站点换取网关回调地址。若站点需要浏览器内的登录状态或额外跳转，请重新连接，在扫码页展开「改用手动回调」。

**手动回调**　CAS、两种 OAuth2、第三方自定义登录页、SSH 终端或无法启动本机扫码页时，请按以下步骤登录。

1. 核对登录站点。桌面版点击「前往浏览器登录」或「复制登录链接」，命令行版在浏览器中打开交互式终端显示的链接。
2. 完成认证后，在原窗口或终端粘贴本次登录返回的完整 HTTPS 网关回调地址。输入会隐藏。请勿把链接、票据或授权码发给他人，也不要写入配置。
3. 回调必须与配置的网关主机、端口和上表路径匹配。若包含 `sfDomain`，必须与所选域一致。OAuth2 登录链接带有 `state` 时须原样返回。回调被拒、已过期或取消后，请重新发起登录。

如果浏览器直接完成跳转并消耗一次性票据，或只显示最终门户页，手动回调方式不可用。第三方登录失败时，可在 DEBUG 日志中查找对应的 `atrust.qywechat`、`atrust.dingtalk`、`atrust.govDingtalk` 或 `atrust.feishu`，再查看 `atrust.callback`，区分配置、扫码、临时码兑换和网关回调问题。

**通过官方客户端交接会话（实验性）**

`one_key` 使用本机官方客户端已经登录的会话。`portal` 可先打开浏览器门户完成登录并启动官方客户端。两者都需要留空账号、密码和认证域，启用网关证书验证。核对官方客户端显示的账号和地址后输入「确认」，无需复制浏览器回调。当前只连接本机官方服务的 HTTPS 54631 端口，验证服务证书和网关地址。服务未启动、端口不同或未授权交接时会停止。断开时不代替官方客户端注销。上述流程仍需真实网关联调。

**隧道换址**

使用 SOCKS5 或系统 TUN 时，若网关在连接中更换虚拟 IPv4 地址，客户端会保留本机接口地址，使用新地址重新申请 L3 授权。已有 TCP 连接可能中断，请在应用中重新连接。

**隧道选路**

桌面版和命令行版按网关下发的节点组自动选路，无需额外配置。客户端会一起测试内网和外网地址，并用 aTrust 隧道探测确认节点可用。网关可指定优先选择低延迟线路，或在延迟相近的线路之间分散连接。

连接期间会定期复测。持续高延迟或隧道故障会触发同组线路切换。切换时部分现有连接可能中断，应用需要重新连接。网关明确拒绝授权时，客户端会返回错误。

**断开连接**

macOS 上，aTrust 在检测到解锁或从休眠恢复后会提前检查连接状态。

结束独立登录的 aTrust 会话时，客户端会尝试注销当前网关会话，最多等待 2 秒。网络中断时可能无法确认注销结果。

**设备 ID**

首次连接时，客户端将自动生成的 ID 保存到配置文件旁，例如 `vpn.local.yaml.atrust-device-id`。首次生成时目录须可写，之后同一配置复用该 ID。移动或重命名配置时，请一并移动并对应重命名此文件。桌面版导入 YAML 会创建独立配置，不会复制旁边的 ID 文件。若要沿用原 ID，可在导入前填写 `device_id`。删除本地配置不会解绑网关上的设备。

**可信设备超限**

网关要求解绑时，客户端列出可解绑的设备及需要选择的数量。桌面版勾选后点击「确认解绑」。命令行版输入编号，多台用英文逗号分隔（如 `1,3`），核对列表后输入 `y` 确认。取消或留空会停止本次登录，不会提交解绑请求。解绑可能使旧设备需要重新验证。

### 天融信 TopSAP

| 字段 | 默认值 | 说明 |
|---|---|---|
| `vpn.topsec.device_id` | 自动生成并复用 | 可填写已有的 32 位十六进制设备标识，桌面版保存和命令行版读取配置时检查格式。 |

留空时，客户端在配置文件名后追加 `.topsec-device-id` 保存设备标识。例如 `vpn.local.yaml` 对应 `vpn.local.yaml.topsec-device-id`。首次生成时目录须可写，移动或重命名配置时请同步处理这个文件。

网关始终要求验证码或明确返回 `-40016` 时，客户端会提示输入图形验证码。按需验证模式下，首次未带验证码的请求返回 `-40026` 时也会提示验证。该错误码也可能表示密码错误。提交验证码后若仍被拒绝，请核对账号信息后手动重试。

## connection

### 出站方式和重连

| 字段 | 默认值 | 说明 |
|---|---|---|
| `connection.transport` | 由 `use_proxy` 决定 | `direct` 直连、`socks5` 通过已有代理、`ssh` 通过 SSH 隧道。 |
| `connection.use_proxy` | `false` | 未指定 `transport` 时，`true` 选择 SOCKS5，`false` 选择直连。显式指定 `socks5` 时可省略此项。 |
| `connection.proxy_url` | 空 | 仅 SOCKS5 出站时必填。使用 `socks5://` 或 `socks5h://`，两者都由代理解析网关域名。 |
| `connection.timeout` | `15s` | 连接和请求的超时时间。使用大于零、带单位的时长，例如 `500ms`、`30s` 或 `1m30s`。 |
| `connection.reconnect` | `true` | EasyConnect、aTrust 和 TopSAP 均支持 TUN 和 SOCKS5 自动重连。设为 `false` 可关闭，对应桌面版的「断线后自动重连」。 |

**自动重连**只用于持续运行的 VPN 连接。aTrust 手机号和浏览器登录时此设置不生效。aTrust 密码登录和 TopSAP 首次连接成功后，遇到临时网络故障会清理旧会话，重新登录并建立隧道。重试间隔从 1 秒开始逐次翻倍，最长 30 秒，连续连接满 1 分钟后恢复为 1 秒。手动断开或退出会停止重试。恢复后，应用需要重新建立已断开的连接。

- aTrust 和 TopSAP 重连时沿用当前设备 ID。aTrust 还会沿用本次选择的认证域，已配置 `vpn.totp_secret` 时可自动生成动态码。
- 需要人工验证时，自动重连会停止。aTrust 不会在后台发送短信或解绑设备，TopSAP 不会在后台要求输入图形验证码或修改密码。请手动重新连接以完成验证。
- 网关证书验证失败、登录被拒绝、提交密码后无法确认登录结果或旧连接清理失败时，请先检查错误提示再手动连接。

直连和 SSH 出站时，`use_proxy` 必须省略或设为 `false`，`proxy_url` 必须省略或留空。客户端不读取代理环境变量，代理或 SSH 隧道连接失败时不会回退直连。

### 通过 SOCKS5 代理访问网关

```yaml
connection:
  transport: socks5
  proxy_url: "socks5h://127.0.0.1:1080"
```

代理地址须包含主机和端口（1–65535），不能附加路径、查询参数或片段。需要认证时可写成 `socks5h://user:password@proxy.example.com:1080`。用户名和密码各为 1–255 字节，特殊字符使用 URL 百分号编码。

### 通过 SSH 隧道访问网关

仅当 `connection.transport` 为 `ssh` 时填写以下字段。保留原来的 `vpn.server`，把跳板机或出口主机信息放在 SSH 配置中。

| 字段 | 默认值 | 说明 |
|---|---|---|
| `connection.ssh.host` | SSH 出站时必填 | OpenSSH 主机别名或主机名，例如 `vpn-exit`。不要填写整条 SSH 命令。 |
| `connection.ssh.config_file` | OpenSSH 默认配置 | 自定义 SSH 配置文件路径。支持 `~/`，其他相对路径以 YAML 文件所在目录为准。 |
| `connection.ssh.executable` | `ssh` | 系统 OpenSSH 客户端命令名，也可指定可执行文件的绝对路径。 |

```yaml
connection:
  transport: ssh
  ssh:
    host: vpn-exit
    config_file: "~/.ssh/config"
```

先在终端运行 `ssh vpn-exit` 确认主机公钥，并配置密钥或 SSH Agent，确保可以免交互登录且服务器允许 TCP 转发。支持通过 `ProxyJump` 多级跳转。使用自定义 `ProxyCommand` 时，请将实际出口 IPv4 地址加入 `network.tun_routes.exclude`。只使用可信的 SSH 配置和可执行文件。

### 网关证书

桌面版保存和两端连接、检测网关时会检查正在使用的证书文件。自定义 CA 文件中至少要有一张当前有效的 PEM 证书。启用指纹白名单或关闭证书验证后，未使用的 CA 路径不参与检查。EasyConnect 的客户端证书链需在有效期内，私钥需与证书匹配。相对路径以 YAML 所在目录为准。

EasyConnect、aTrust 和 TopSAP 默认检查证书链、有效期和域名。如果无法验证证书，桌面版会显示网关地址、证书有效期和 SHA-256 指纹。先通过可信渠道与管理员核对，再点击「加入白名单并重试」。交互式命令行输入 `y` 确认，直接回车取消。确认后自动保存到当前配置。非交互运行、后台重连和 `debug check` 不会弹出确认或修改白名单。

网关白名单非空时，客户端只核对服务器证书的 SHA-256 指纹，不再检查 CA、有效期和域名。登录和隧道使用不同证书时，需要分别确认。TopSAP 国密连接要求签名和加密证书均在白名单内。证书变更后，连接会被阻止，确认新指纹后才会追加并重试。请在「VPN 网关 → 高级设置」或配置文件中移除不再使用的指纹。清空指纹即可恢复常规校验。如果已开启「忽略网关证书错误」，请先关闭该选项。

aTrust 登录门户与隧道节点可以使用不同的证书。手动连接时，如果同组没有可验证的备用节点，确认窗口会显示配置网关、隧道节点地址和端口、证书有效期及 SHA-256 指纹。确认后只为该节点保存指纹并重试，门户和其他节点的验证设置保持不变。取消不会保存证书。

隧道指纹按 `主机:端口` 保存在当前配置的 `vpn.atrust.tunnel_fingerprints` 中。已有专用指纹的节点只匹配自己的指纹。未配置专用指纹的节点沿用网关验证设置。证书更换时需要再次核对，确认会追加新指纹。可在「VPN 网关 → 高级设置」中按节点移除旧指纹。

| 字段 | 默认值 | 说明 |
|---|---|---|
| `connection.tls.verify` | `true` | 验证网关证书。设为 `false` 会跳过证书验证，存在连接到冒充网关的风险。 |
| `connection.tls.fingerprint` | 空 | 服务器证书 DER 内容的 SHA-256，64 位十六进制，可用冒号分隔字节，可带 `SHA256:` 前缀。多个指纹用英文逗号分隔，整项加引号。要求 `verify` 为 `true` 或省略。 |
| `connection.tls.ca` | 空 | 私有 CA 的 PEM 文件路径。相对路径以 YAML 文件所在目录为准。 |

```yaml
connection:
  timeout: 30s
  tls:
    verify: true
    ca: "certs/company-ca.pem"
```

## network

### 本机接入方式

| 字段 | 默认值 | 说明 |
|---|---|---|
| `network.mode` | 必填 | `tun` 使用系统虚拟网卡，需要管理员权限。使用 `socks` 时，由应用自行配置 SOCKS5 代理。aTrust 还可使用 `web` 仅显示网页应用。 |
| `network.socks_listen` | `socks` 模式必填 | 本机回环 IP 和端口，例如 `127.0.0.1:1081`。端口为 0–65535，填 `0` 自动分配。不能用 `localhost` 或 `0.0.0.0`。 |

`connection.proxy_url` 是客户端访问网关时使用的**已有代理**，`network.socks_listen` 是客户端提供给本机应用的**新代理**。两者可以同时使用，监听地址不能冲突。例如，客户端通过本机 1080 端口访问网关，浏览器通过 1081 端口访问内网。

```yaml
connection:
  transport: socks5
  proxy_url: "socks5h://127.0.0.1:1080"
network:
  mode: socks
  socks_listen: "127.0.0.1:1081"
```

aTrust 在 SOCKS5 模式下根据网关授权为 TCP 连接选择 TCP 隧道或 L3 隧道。请在应用中启用通过代理解析域名，以便匹配域名授权。按域名访问时，SOCKS5 和系统 TUN 都会检查应用排除规则。同一域名和端口同时有短隧道和 L3 授权时，优先短隧道。仅有域名授权的 L3 资源仍需能解析出 IPv4 地址。部分 TCP 资源可由网关直接解析域名。需要客户端解析时，依次使用手动映射、网关映射和 VPN DNS，不会回退到系统 DNS。禁用 VPN DNS 后，只有静态映射、可直接使用的域名资源或已授权的 IP 地址可用。仅有网页应用授权的站点请通过 `web` 模式查看。

### TUN 路由

| 字段 | 默认值 | 说明 |
|---|---|---|
| `network.tun_routes.mode` | `auto` | `auto` 使用网关下发的网段和旁路规则，`global` 选择全部 IPv4 网段，`manual` 仅使用自定义网段。 |
| `network.tun_routes.include` | `[]` | `manual` 时至少填写一个 IPv4 CIDR，例如 `10.20.0.0/16`。填写 `0.0.0.0/0` 可选择全部 IPv4 地址。其他模式保留该列表但不使用。 |
| `network.tun_routes.exclude` | `[]` | 需要绕过 VPN 的 IPv4 地址或 CIDR 网段列表，三种路由模式均可填写。 |

桌面版在「系统 TUN → 分流规则 → 路由模式」选择「网关下发」「全局代理」或「自定义」。点击「添加」逐条填写，点击行尾的减号删除。网段、排除地址、DNS 服务器、分域后缀和网关证书指纹可用中英文逗号或换行批量粘贴。批量导入域名映射时，在域名栏粘贴多条 `域名=IP`。

客户端自动剔除 `0.0.0.0/8`、`127.0.0.0/8`、`169.254.0.0/16`、`224.0.0.0/3` 和连接网关所需的出口地址。要让局域网直连，可在「排除地址」填写 `192.168.0.0/16` 等网段。

自定义模式不会根据网关域名解析结果追加路由。DNS 独立配置，启用后会为 VPN DNS 服务器补充单机路由，已排除的地址不会用作 VPN DNS。只想使用自定义网段时，可禁用 VPN DNS 或指定网段内的 DNS 服务器。

手动配置只改变本机路由，无法扩大网关授权范围。多条 TUN 连接同时运行时，路由网段不能重叠。

### aTrust 的 TUN 分流

aTrust 按应用授权中的目标、协议和端口选择隧道。TCP 资源开启 `enableTCPPrefL3` 时走 L3 长隧道，关闭或未下发时走 TCP 短隧道。同一目标和端口同时匹配两类 IP 授权时优先短隧道。UDP 和 ICMP 仍走 L3。网关拒绝某条短隧道连接时，其他连接可以继续使用。

仅下发域名的资源需要启用 VPN DNS，并让应用使用系统解析。客户端优先匹配完整域名，再匹配最具体的通配符授权。例如 `*.corp.example` 匹配 `app.corp.example`，不包括 `corp.example`。支持网关解析的 TCP 资源可直接使用原始域名。需要真实 IPv4 地址的资源依次使用手动映射、网关映射和 VPN DNS，解析失败不会转向公共 DNS。

系统查询这些域名时可能得到 `198.18.0.0/15` 内的虚拟地址。客户端借此区分共用服务器的不同域名，断开连接后释放映射。自动路由从中选取一段未占用的地址，通常为 `/24`，通配符授权通常为 `/20`。如果本地其他软件也使用该范围，可将冲突网段加入 `network.tun_routes.exclude`。

自定义路由不会自动添加虚拟网段。如果网关仅下发域名，或同一域名的不同服务使用不同的 IPv4 地址，请在 `include` 中加入一段可用的虚拟网段，例如 `198.18.8.0/24`，并包含需要客户端解析的真实目标网段。禁用 VPN DNS 后，客户端仍可用虚拟地址区分网关下发的静态映射。没有可用的虚拟网段时，仍可按 IP 授权或同一域名下各服务共用的静态映射访问。

### DNS

| 字段 | 默认值 | 说明 |
|---|---|---|
| `network.dns.mode` | `disabled` | `disabled` 禁用 VPN DNS，`auto` 使用网关下发的 DNS，`manual` 使用指定服务器。自动模式下网关未下发 DNS 时仅处理本地映射和可由网关解析的 aTrust 域名授权。 |
| `network.dns.servers` | `[]` | 仅 `manual` 时填写，至少一个单播 IPv4 地址。不能使用回环、组播或未指定地址。 |
| `network.dns.domains` | `[]` | 分域后缀列表，例如 `["internal.example"]`。不加 `*.` 前缀。留空表示不限定域名。 |

切换 DNS 模式后会保留手动填写的服务器和分域后缀。仅手动模式使用 `servers`，禁用 DNS 时忽略 `domains`。EasyConnect 和 aTrust 模板显式选择了 `auto`，TopSAP 模板选择了 `disabled`。TopSAP 在 SOCKS5 或手动路由的 TUN 模式下可独立设置 `network.dns.mode: auto`，无需网关提供可解析的分流 ACL。自动路由仍要求受支持的 ACL。TUN 模式配置系统 DNS，SOCKS5 模式在客户端内解析域名，请在应用中启用通过代理解析域名。

以下示例将 `10.20.0.0/16` 交给 TUN，排除 `10.20.0.8`，并让 `internal.example` 及其子域使用内网 DNS。

```yaml
network:
  mode: tun
  tun_routes:
    mode: manual
    include: ["10.20.0.0/16"]
    exclude: ["10.20.0.8"]
  dns:
    mode: manual
    servers: ["10.20.0.53"]
    domains: ["internal.example"]
```

### 静态域名映射

| 字段 | 默认值 | 说明 |
|---|---|---|
| `network.hosts` | `{}` | 域名到单个单播 IPv4 地址的映射。支持 macOS、Linux 和 Windows 10 及以上版本的 SOCKS5 和 TUN 模式。 |

```yaml
network:
  mode: socks
  socks_listen: "127.0.0.1:1081"
  hosts:
    app.internal.example: "10.20.0.8"
    wiki.internal.example: "10.20.0.9"
```

- 域名精确匹配，不支持通配符。忽略大小写和末尾的点，规范化后不能重复。目标地址不能是回环、链路本地、组播或未指定地址。
- 先查手动映射，再查 EasyConnect 或 aTrust 网关下发的映射，最后使用已配置的 DNS。禁用 VPN DNS 后映射仍然生效。
- TUN 下，网关下发的映射仅保留路由范围内的可用地址。手动映射的目标地址必须在本次 VPN 路由范围内，不能是排除地址、旁路地址或 VPN 自身地址。
- aTrust 在 SOCKS5 和 TUN 模式下都按应用授权、协议和端口选择网关下发的 IPv4 地址，只在同一条授权的多个地址之间轮询。手动映射优先，对该域名的所有已授权服务生效。两种模式都支持通配域名授权。
- Linux TUN 需要系统使用 systemd-resolved，且 `resolvectl` 支持指定 DNS 端口。映射与原有 VPN DNS 共用该网卡的本地解析服务，未命中时只转发给 VPN 路由范围内的 DNS 服务器。
- Windows TUN 通过 NRPT 为静态映射创建精确规则，为 aTrust 通配符授权创建后缀规则。同一进程的多个连接共用 `127.0.0.53:53`，需要 TCP 和 UDP 端口都可用。端口冲突或组策略阻止规则生效时，连接会报错。
- 上述 TUN 要求也适用于网关下发的映射。使用自带 DNS 解析器的应用可能绕过系统分域规则。
