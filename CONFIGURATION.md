# UnEasyConnect 配置参考

每份 YAML 配置对应一个连接。桌面版可直接导入，命令行版用 `-config` 指定文件。按 VPN 服务器类型查看模板：[EasyConnect](configs/easyconnect.example.yaml) · [aTrust](configs/atrust.example.yaml) · [天融信 TopSAP](configs/topsec.example.yaml) · [SSH 隧道](configs/ssh.example.yaml)。

## 最小配置

使用账号密码直连 EasyConnect，替换 VPN 服务器地址、用户名和密码即可。TUN 需要管理员权限。要用 VPN 服务器下发的 DNS，在 `network` 下加 `dns: {mode: auto}`。

```yaml
vpn:
  protocol: easyconnect
  server: "https://vpn.example.com:10443"
  username: "alice"
  password: "replace-me"

network:
  mode: tun
```

| 配置段 | 何时填写 |
|---|---|
| [vpn](#vpn) | 必填。选择协议、VPN 服务器和登录方式。 |
| [connection](#connection) | 默认直连。使用上游代理、SSH、私有 CA 或调整重连时填写。 |
| [network](#network) | 必填。选择系统TUN、SOCKS5共享端口、SOCKS5独立端口或网页应用，按需设置路由和 DNS。 |

表中默认值指省略字段时的行为，模板可能另有设置。`vpn.server` 表示在 `vpn` 下缩进填写 `server`。每个文件只放一份 YAML，合并示例时避免重复键。未知字段、别名和 `null` 会报错。布尔值写 `true` 或 `false`，纯数字账号、密码和设备 ID 要加引号。相对文件路径以配置文件所在目录为准。

## vpn

| 字段 | 填写方式 |
|---|---|
| `vpn.protocol` | 必填。[EasyConnect](#easyconnect) 用 `easyconnect`，[aTrust](#atrust) 用 `atrust`，[天融信 TopSAP](#天融信-topsap) 用 `topsec`，[SSH 隧道](#ssh-隧道) 用 `ssh`。 |
| `vpn.server` | SSH 填主机名、IP 或别名。其他协议填 VPN 服务器地址（HTTPS），默认端口 443。不要附加账号、登录页路径、查询参数或片段。 |
| `vpn.username` | 密码登录填账号。短信登录按协议填写手机号或用户名。 |
| `vpn.password` | 密码登录必填。可从[环境变量、文件或密码管理器](#字段来源)读取。 |
| `vpn.totp_secret` | 已绑定的 Base32 密钥或 [TOTP 链接](#导入-totp-链接)，用于自动生成动态口令。 |
| `vpn.totp_code` | 当前六位动态口令，建议用外部命令按需获取。与 `totp_secret` 二选一，两项都省略时手动输入。 |

默认使用账号密码登录，可省略协议专属配置段。切换协议时删除旧协议段。VPN 服务器要求改密后，客户端会更新直接保存在配置中的凭据。若写入失败或使用外部来源，请手动更新，VPN 服务器已确认的新密码仍然生效。

### EasyConnect

| 字段 | 默认值 | 说明 |
|---|---|---|
| `vpn.easyconnect.login_method` | `password` | 证书直接登录选 `cert`，留空用户名和密码，开启 VPN 服务器证书验证。密码后追加证书验证仍选 `password`。 |
| `vpn.easyconnect.client_certificate.cert` | 空 | PEM、P12 或 PFX 证书路径。 |
| `vpn.easyconnect.client_certificate.key` | 空 | PEM 证书需配套私钥路径，P12/PFX 留空。 |
| `vpn.easyconnect.hid.id` | 自动采集 | 手动指定硬件特征码时，拼接 1–5 段各 32 位的十六进制字符串。 |
| `vpn.easyconnect.hid.mac` | 自动采集 | 指定 `hid.id` 后可填 MAC 地址，用冒号或短横线分隔。 |
| `vpn.easyconnect.hid.hostname` | 自动采集 | 指定 `hid.id` 后可填主机名原文。 |

证书直接登录仅支持系统TUN 和 SOCKS5独立端口，断线后需手动重连。旧字段 `vpn.easyconnect.totp_secret` 仍可用，与 `vpn.totp_secret` 同时填写时须一致。

### aTrust

按[检测 VPN 服务器](#检测-vpn-服务器)列出的入口设置 `vpn.atrust.login_method`。除账号密码和手机号登录外，用户名和密码请留空。

**提交密码或手机号登录验证码时**，客户端会向 VPN 服务器发送设备 ID。验证服务器身份和本次认证数据后，还会加密发送电脑名称、系统及版本、设备厂商、网卡 MAC 地址和 UnEasyConnect 版本。Windows 会附带本机 aTrust 可读取的 EDR 代理标识。此步骤发生在登录成功前，与服务器按需请求的环境报告相互独立。

| 登录方式 | 配置值 | 要求 |
|---|---|---|
| 账号密码 | `password`（默认） | 密码后追加短信或证书验证也选此项。 |
| 手机号短信 | `sms` | VPN 服务器须提供独立短信入口。`vpn.username` 填手机号，如 `"13812345678"`，密码留空。 |
| 文件证书 | `cert` | 填写 PEM 证书和私钥，开启 VPN 服务器证书验证。 |
| 手机扫码 | `qrcode` | 用手机扫描客户端显示的二维码。 |
| 浏览器登录 | `cas`、`oauth2`、`https_oauth2` | 按入口选择。手动回调时粘贴本次登录返回的完整 VPN 服务器 HTTPS 回调地址。 |
| 第三方扫码 | `qywechat`、`dingtalk`、`govDingtalk`、`feishu` | 分别对应企业微信、钉钉、浙政钉、飞书。 |
| 官方客户端会话交接 | `one_key`、`portal` | 复用本机官方客户端会话，或从浏览器门户启动官方客户端。留空认证域，开启 VPN 服务器证书验证，核对账号和 VPN 服务器后确认交接。 |

| 字段 | 默认值 | 说明 |
|---|---|---|
| `vpn.atrust.auth_domain` | 自动获取 | 填 VPN 服务器返回的 `loginDomain` 可固定认证域。多个可选时，命令行输入编号会记住选择，输入 `!2` 仅本次选第 2 项。清空可恢复自动获取。 |
| `vpn.atrust.captcha_type` | `auto` | 自动判断图片验证码类型。`text` 优先字符，`click` 优先点选，均可手动切换。 |
| `vpn.atrust.client_certificate.cert` | 空 | PEM 证书链路径，须与 `key` 成对填写。 |
| `vpn.atrust.client_certificate.key` | 空 | 配套的 PEM 私钥路径。 |
| `vpn.atrust.device_id` | 自动生成并复用 | 可指定 32 位十六进制设备 ID。 |
| `vpn.atrust.tunnel_fingerprints` | 空 | 按 `主机:端口` 保存[隧道证书指纹](#vpn-服务器证书)。未单独指定的节点沿用 VPN 服务器验证设置。 |
| `vpn.atrust.spa_enabled` | `false` | VPN 服务器启用服务隐身时设为 `true`。仅支持直连，需允许 UDP 访问 VPN 服务器和隧道节点。 |
| `vpn.atrust.spa_code` | 空 | 区分大小写的 SPA 安全码或 10 位一次性激活码。启用 SPA 后留空会提示输入，无交互终端须预填。 |

**使用一次性激活码时请保留原码**，并开启 VPN 服务器证书验证。后续使用 SPA 换发凭据仍需原码和相同的设备 ID。清除凭据或更换设备 ID 后，可能需要重新激活。

**登录 Cookie 缓存**仅用于开启服务器证书验证的账号密码和手机号短信登录。客户端在账号和认证域确定后才使用缓存。检测服务器、其他登录方式和关闭证书验证时均不使用缓存。每份配置只保存一组持久 Cookie，配置路径、网关、设备 ID、账号、认证域或登录方式变化后不会加载原缓存。详见[本地存储数据](#本地存储数据)和[隐私说明](PRIVACY.md#atrust)。

### 天融信 TopSAP

仅支持 NG 型 VPN 服务器，需关闭登录前客户端检查。按下表设置 `vpn.topsec.login_method`，未用到的凭据留空。除密码登录外均为实验性功能。

| 登录方式 | 配置值 | 要求 |
|---|---|---|
| 账号密码 | `password`（默认） | 填写用户名和密码，可配置 TOTP。 |
| 短信 | `sms` | `vpn.username` 填用户名或手机号。 |
| 文件证书 | `cert` | 填写客户端证书。 |
| 证书加密码 | `twofactor` | 填写客户端证书和 VPN 密码。VPN 服务器能从证书识别账号时可省略用户名。 |
| 手机 TopSAP 扫码 | `qrcode` | 用手机 TopSAP 扫码确认。 |
| 企业微信或钉钉 | `qywechat`、`dingtalk` | 按 VPN 服务器提供的入口选择，必要时粘贴完整 VPN 服务器 HTTPS 回调地址。 |
| 浏览器单点登录 | `oauth2` | 浏览器授权后自动继续。 |

证书和第三方扫码登录需开启 VPN 服务器证书验证。遇到登录冲突时，确认登录会结束旧会话，取消则保留旧会话。

| 字段 | 默认值 | 说明 |
|---|---|---|
| `vpn.topsec.client_certificate.cert` | 空 | RSA 证书支持 PEM、P12、PFX，SM2 证书使用 PEM。 |
| `vpn.topsec.client_certificate.key` | 空 | PEM 证书需配套私钥路径，P12/PFX 留空。证书解锁密码在连接时输入。 |
| `vpn.topsec.device_id` | 自动生成并复用 | 可指定 32 位十六进制设备 ID。自动生成的 ID 保存在[本地存储数据](#本地存储数据)中。 |

### 导入 TOTP 链接

将已绑定账号的链接粘贴到桌面版「TOTP 密钥」，或在 YAML 中填写以下字段。仅支持 SHA1、6 位、30 秒周期。

```yaml
vpn:
  totp_secret: "otpauth://totp/Office:demo?secret=JBSWY3DPEHPK3PXP&issuer=Office"
```

首次绑定仍需用身份验证器扫码，客户端不会自动保存绑定密钥。请勿分享二维码、链接或密钥。

### 字段来源

每个字段可直接填值，也可选择一种外部来源。桌面版可在用户名、密码和 TOTP 旁的「⋯」中设置，其他字段的来源在 YAML 中修改。

```yaml
vpn:
  username: {env: VPN_USERNAME}
  password: {file: "./secrets/password"}
  totp_code: {command: ["bw", "get", "totp", "Company VPN"]}
```

- `env` 填环境变量名。桌面版继承的环境可能与终端不同。
- `file` 填普通文件路径。桌面版导入后仍引用原文件。
- `command` 填程序名和参数组成的字符串数组，不经过 Shell。先安装并授权对应的[密码管理器 CLI](desktop/PASSWORD_MANAGERS.md)，不要把密钥放在参数里。

**只导入可信配置。** 桌面版连接或检测时会直接执行所需命令。命令行版需在交互式终端确认，授权覆盖本次连接和自动重连。无人值守时用 `env` 或 `file`。

来源须返回非空 UTF-8 文本，最多 64 KiB。布尔值返回 `true` 或 `false`，列表和映射返回 JSON 字符串数组或对象。文件和命令输出会去掉末尾换行。命令超过 60 秒、退出码非零或取值失败时操作终止。

## connection

默认直连 VPN 服务器，不读取系统代理环境变量。代理或 SSH 连接失败时不会回退直连。

| 字段 | 默认值 | 说明 |
|---|---|---|
| `connection.transport` | 由 `use_proxy` 决定 | `direct` 直连，`socks5` 使用已有代理，`ssh` 使用 SSH 隧道。 |
| `connection.use_proxy` | `false` | 未指定 `transport` 时，`true` 选择 SOCKS5。直连和 SSH 请省略此项及 `proxy_url`。 |
| `connection.proxy_url` | 空 | 通过 SOCKS5 连接时必填，如 `socks5h://127.0.0.1:1080`。`socks5://` 和 `socks5h://` 均由代理解析 VPN 服务器域名。 |
| `connection.timeout` | `15s` | 连接和请求超时，填带单位的正数，如 `500ms`、`30s`。 |
| `connection.reconnect` | `true` | SSH 隧道及 VPN 账号密码登录支持自动重连。需要人工验证时停止重试。 |

### SSH 隧道

两种用法共用内置 SSH 客户端，均无需安装系统 OpenSSH，也不会额外监听本机代理端口。服务器需允许 TCP 转发。

**独立 SSH 隧道**直接访问目标资源。[完整模板](configs/ssh.example.yaml) 可导入桌面版。下例通过共享 SOCKS5 端口连接，用户名和密钥从 SSH Config 读取。

```yaml
vpn:
  protocol: ssh
  server: office
network:
  mode: unified_socks
  routes:
    mode: manual
    include: ["10.20.0.0/16", "*.internal.example:443", "db.example:3306"]
    exclude: ["10.20.0.9"]
```

- 可在 `vpn.username` 和 `vpn.password` 填写末跳账号密码。独立 SSH 请省略 `connection.transport`。使用 `debug login` 测试认证，`debug routes` 查看路由。
- 三种接入模式均仅转发 TCP。选择 `manual` 时必须填写目标，支持 IPv4、CIDR、完整域名和 `*.example.com`（不含根域），均可追加 `:端口`。选择 `global` 接管所有可路由 IPv4，SOCKS5 同时接受域名。仅独立端口 `socks` 可省略路由，默认全局。
- TUN 按地址安装路由，命中地址后不符合端口规则的流量会被拒绝。SSH 无法转发 UDP 和 Ping。仅需访问少数服务时建议选择自定义分流。
- 域名规则独立授权。TUN 为匹配域名分配虚拟地址，SOCKS5 请启用代理端解析。域名由 SSH 服务器解析，客户端无法用 IP 排除规则检查远端解析结果。需要限制实际 IP 时，用 `network.hosts` 指定地址，并在分流规则中允许该 IP 和端口。请省略 VPN DNS 配置。

**SSH 作为 VPN 上游**时，保留原有 VPN 协议、HTTPS 服务器和 VPN 凭据，在 `connection` 下配置 SSH。

```yaml
connection:
  transport: ssh
  ssh:
    host: vpn-exit
    username: deploy
    password: {env: SSH_PASSWORD}
```

| 字段 | 说明 |
|---|---|
| `connection.ssh.host` | 仅上游必填，主机名、IP 或 SSH Config 别名。 |
| `connection.ssh.username`、`password` | 仅上游使用，与 VPN 账号密码分开。 |
| `connection.ssh.port` | 末跳端口，例如 `"2222"`。未配置时使用 SSH Config 或 22。 |
| `connection.ssh.identity_file`、`passphrase` | 末跳私钥文件和可选的私钥口令。支持 `~/`。 |
| `connection.ssh.config_file` | 默认读取当前用户的 `~/.ssh/config`。可另选只含受支持指令的文件。 |
| `connection.ssh.known_hosts_file` | 指定每一跳使用的主机公钥文件，默认 `~/.ssh/known_hosts`。 |
| `connection.ssh.fingerprint` | 可选的末跳指纹，格式为 `SHA256:…`。指定后末跳仅核对此指纹，跳板仍逐跳核对公钥。 |

首次连接请通过可信渠道核对指纹。交互确认仅对本次连接及自动重连有效，不写入系统文件。无人值守时请提前准备好已知主机文件或指定末跳指纹。

服务器提供多种主机公钥时，内置 SSH 会逐跳根据 `known_hosts` 中对应主机和端口的记录选择公钥类型，再校验公钥。若公钥不匹配或已被撤销，连接会中止。请先通过可信渠道确认管理员是否更换了主机公钥。

**SSH Config 兼容范围**

```sshconfig
Host office
    HostName 10.0.0.8
    User deploy
    ProxyJump edge,relay

Host edge
    HostName gateway.example.com
    Port 2222

Host relay
    HostName 10.0.0.7

Host *
    User operator
    IdentityFile ~/.ssh/id_ed25519
    ServerAliveInterval 30
    ServerAliveCountMax 3
```

上例依次连接 edge、relay 和 office。也可以给 relay 配置 `ProxyJump edge`，再给 office 配置 `ProxyJump relay`。每跳分别读取匹配的 `Host` 段，支持通配符、`Include`、`UserKnownHostsFile` 和 `IdentitiesOnly`。将主机专用设置写在 `Host *` 之前。YAML 中的末跳凭据不会发给跳板。跳板请使用各自的私钥或 SSH Agent。

独立隧道和上游代理按相同规则处理 SSH Config。

| 设置 | 内置 SSH 的行为 |
|---|---|
| `ServerAliveInterval`、`ServerAliveCountMax` | 每跳独立检测。默认连续 30 秒未收到数据时发起探测，允许等待 3 个无响应周期。间隔设为 `0` 关闭探测。 |
| `ConnectTimeout`、`ConnectionAttempts` | 每跳的建连超时覆盖握手。建立 TCP 连接或跳板转发通道失败时，默认只尝试 1 次，可设置总尝试次数，每次重试前等待 1 秒。整条链路仍受应用总超时限制。主机验证或认证失败不会触发此重试。 |
| `TCPKeepAlive` | 控制本机到第一跳的 TCP 保活，可用 `no` 关闭。与 SSH 保活相互独立。 |
| `PasswordAuthentication`、`PubkeyAuthentication` | 支持 `yes` 和 `no`。禁用公钥认证时也不会尝试 SSH Agent。 |
| `PreferredAuthentications` | 支持 `password`、`publickey` 及两者用逗号分隔的顺序。只尝试列出且未禁用的方式。未设顺序时，只填密码就用密码，否则先尝试私钥和可用的 SSH Agent。 |
| `UseKeychain`、`AddKeysToAgent` | 可以保留。内置 SSH 不读写 macOS 钥匙串，也不会向 Agent 添加密钥。加密私钥可填写口令，或使用已加载密钥的 Agent。 |
| `HostKeyAlgorithms`、`PubkeyAcceptedAlgorithms` | 仅兼容 `+ssh-rsa` 这一追加写法，沿用内置库的算法策略。其他算法列表或限制会报错。 |

终端、会话环境和显示选项（如 `RequestTTY`、`SendEnv`、`SetEnv`、`LogLevel`）不影响 TCP 隧道。内置客户端会跳过连接复用、压缩等辅助设置，并在 DEBUG 日志中记录选项名。可保留 `IgnoreUnknown UseKeychain`。通配或用来跳过其他未知指令的 `IgnoreUnknown` 会报错。

内置客户端只读取用户配置或显式指定的文件。命中 `ProxyCommand`、遇到 `Match` 等不支持的配置时会报告文件、行号和指令，不执行外部命令，不回退直连。建议用 `ProxyJump` 代替 `ProxyCommand`。旧 YAML 中的 `connection.ssh.executable` 请删除。

### VPN 服务器证书

| 字段 | 默认值 | 说明 |
|---|---|---|
| `connection.tls.verify` | `true` | 默认验证证书链、有效期和域名。关闭后无法确认 VPN 服务器身份。 |
| `connection.tls.ca` | 空 | 私有 CA 的 PEM 文件路径。客户端身份证书填在对应协议的 `client_certificate` 下。 |
| `connection.tls.fingerprint` | 空 | VPN 服务器证书的 SHA-256 指纹，64 位十六进制，可用冒号分隔字节。多个用英文逗号分隔，整项加引号。须开启 `verify`。 |

**填写指纹后只匹配指纹，跳过 CA、有效期和域名检查。** 先通过可信渠道与管理员核对。证书更换后需重新核对并移除旧指纹，清空白名单可恢复常规验证。TopSAP 国密连接须同时信任签名和加密证书。aTrust 隧道节点有专用指纹时只匹配该节点的指纹。

## network

### 本机接入方式

`network.mode` 必填。使用 SOCKS5 时，在应用中设置代理并启用代理端域名解析，例如使用 `socks5h`。

| `network.mode` | 适用场景 | 需要的设置 |
|---|---|---|
| `tun` | 系统TUN，支持 IPv4 TCP、UDP 和 ICMP 回显 | 需要管理员权限。同一进程的多个 VPN 共用一张虚拟网卡。 |
| `unified_socks` | [SOCKS5共享端口](#socks5共享端口)，多个 VPN 共用，仅支持 TCP | 支持 SSH 隧道、EasyConnect 和 aTrust 账号密码登录。 |
| `socks` | SOCKS5独立端口，支持 TCP 和 UDP | 必填 `network.socks_listen`，只接受回环 IP 和端口，端口 `0` 表示自动分配。 |
| `web` | aTrust 仅查看和打开 HTTPS 网页应用 | 维持登录会话，不接管浏览器流量。 |

`connection.proxy_url` 指向访问 VPN 服务器的上游代理，`network.socks_listen` 供本机应用访问内网。两者可同时使用，端口不能冲突。

```yaml
connection:
  transport: socks5
  proxy_url: "socks5h://127.0.0.1:1080"
network:
  mode: socks
  socks_listen: "127.0.0.1:1081"
```

### 系统TUN 和 SOCKS5共享端口分流规则

以下为 VPN 协议规则。独立 SSH 的目标格式和域名解析见 [SSH 隧道](#ssh-隧道)。

| 字段 | 默认值 | 说明 |
|---|---|---|
| `network.routes.mode` | `auto` | `auto` 使用 VPN 服务器下发的网段和旁路规则，`global` 选择全部 IPv4，`manual` 仅使用指定网段。 |
| `network.routes.include` | `[]` | 仅 `manual` 生效，至少填一个 IPv4 CIDR。 |
| `network.routes.exclude` | `[]` | 三种模式均可排除 IPv4 地址或 CIDR。要让局域网直连，在所有可能接管它的 TUN 配置中排除。 |

分流规则不能扩大 VPN 服务器授权。除独立 SSH 外，SOCKS5独立端口忽略路由和分域后缀。旧键 `network.tun_routes` 会自动迁移，若与 `network.routes` 并存须先手动合并。

### DNS

**省略 DNS 设置时默认禁用 VPN DNS。** EasyConnect 和 aTrust 模板显式启用 `auto`。TUN 依赖系统解析，使用自带 DNS 的应用可能绕过分域规则。SOCKS5 只在客户端内解析，不修改系统 DNS。

| 字段 | 默认值 | 说明 |
|---|---|---|
| `network.dns.mode` | `disabled` | `disabled` 禁用，`auto` 使用 VPN 服务器下发的 DNS，`manual` 指定服务器。 |
| `network.dns.servers` | `[]` | 仅 `manual` 生效，至少一个非回环的单播 IPv4 地址。 |
| `network.dns.domains` | `[]` | 系统TUN 和 SOCKS5共享端口启用 VPN DNS 后生效。填域名后缀，不加 `*.`。留空表示不限域名。 |

例如，将 `10.20.0.0/16` 交给 TUN，排除 `10.20.0.8`，并让 `internal.example` 及子域使用内网 DNS。

```yaml
network:
  mode: tun
  routes:
    mode: manual
    include: ["10.20.0.0/16"]
    exclude: ["10.20.0.8"]
  dns:
    mode: manual
    servers: ["10.20.0.53"]
    domains: ["internal.example"]
```

### 静态域名映射

`network.hosts` 默认是空映射 `{}`。每个完整域名对应一个单播 IPv4 地址，不支持通配符。手动映射优先于 VPN 服务器映射和 DNS，禁用 VPN DNS 后仍生效。TUN 下目标必须在有效路由内，不能是排除地址、旁路地址或 VPN 自身地址。

```yaml
network:
  hosts:
    git.internal.example: "10.20.0.10"
```

- Linux TUN 使用映射需要 `systemd-resolved`，且 `resolvectl` 支持指定 DNS 端口。
- Windows TUN 使用 NRPT，需确保 `127.0.0.53:53` 的 TCP 和 UDP 端口可用。
- TUN 为保留原始域名可能返回 `198.18.0.0/15` 内的虚拟地址。若其他软件占用其中的网段，将其加入 `network.routes.exclude`。

### SOCKS5共享端口

每份配置设为 `network.mode: unified_socks`，默认共用 `127.0.0.1:17890`，无需填写 `socks_listen`。能访问该端口的本机程序都可使用这些连接。

```sh
./uneasyconnect -config office.yaml -config lab.yaml -network-settings network.yaml
curl --proxy socks5h://127.0.0.1:17890 https://git.example.com/
```

### 网络设置与冲突规则

系统TUN 和 SOCKS5共享端口各自在同一模式内自动选择 VPN。命令行版用一条命令重复传入 `-config`。**多个 VPN 同等匹配时，用冲突规则指定连接。**

- 按 IP 访问时检查分流规则和 VPN 服务器授权。按域名访问时优先匹配映射和域名资源，需要 DNS 时选后缀匹配最长的连接。应用自行解析后只能按 IP 和端口匹配。
- 同等匹配时拒绝请求。指定连接离线或无权访问时，已接管的请求不会改走其他 VPN。SOCKS5共享端口不会回退到系统 DNS 或直连。

桌面版打开「本机接入 → 网络设置」。命令行版用 `-network-settings` 指定**独立的网络设置文件**，默认位于用户配置目录的 `UnEasyConnect/profiles/settings/network.yaml`。修改后断开所有系统TUN 和 SOCKS5共享端口连接再重连。

```yaml
socks:
  listen: "127.0.0.1:17890"
routes:
  - target: 10.20.0.0/16
    profile: office
  - target: 10.20.1.5
    profile: lab
  - target: "*.corp.example"
    profile: lab
  - target: git.example.com
    port: 443
    profile: lab
```

| 字段 | 说明 |
|---|---|
| `socks.listen` | SOCKS5共享端口的回环 IP 和非零端口。只设置冲突规则时可省略整个 `socks` 段。 |
| `routes[].target` | IPv4 或 CIDR 按最长前缀匹配。完整域名优先于通配符，其次按最长后缀匹配。`*.corp.example` 不含根域本身。 |
| `routes[].port` | 可选 TCP 端口，范围 1–65535。目标相同时指定端口优先。UDP 和 ICMP 只用未指定端口的规则。 |
| `routes[].profile` | 对应 VPN 配置文件名去掉扩展名，如 `office.yaml` 填 `office`。同名文件在各自的 VPN 配置中设置不同的 `network.unified_id`，这里填对应标识。 |

## 本地存储数据

同一系统用户的桌面版和命令行版按 YAML 的绝对路径共享数据。每份配置对应一个 JSON 文件，文件名为路径的 SHA-256 摘要。移动或改名 YAML、导入配置和创建副本都会使用新路径。只修改桌面版的显示名称不影响数据。

| 系统 | 数据目录 |
|---|---|
| macOS | `~/Library/Application Support/UnEasyConnect/data/` |
| Windows | `%LOCALAPPDATA%\UnEasyConnect\data\` |
| Linux | `$XDG_DATA_HOME/UnEasyConnect/data/`，默认 `~/.local/share/UnEasyConnect/data/` |

桌面版启动、命令行版连接时会自动迁移配置旁的 `.atrust-device-id`、`.topsec-device-id` 和 `.atrust-spa` 文件，写入并校验成功后删除对应旧文件。仅检测服务器不会触发迁移。

**设备 ID 和持久 Cookie 以明文保存，请勿分享数据文件。** SPA 换发凭据沿用原有的激活码加密保护。

在桌面版的配置菜单中选择「本地存储数据…」，可查看设备 ID、Cookie 详情和 SPA 凭据状态，也可以定位文件。断开连接后可分项或全部清除。清除自动生成的 aTrust 设备 ID 会一并清除 Cookie 和 SPA 换发凭据。清除不会修改 YAML 或外部来源。删除配置时会一并清除其本地数据。

## 常用检查

### 检测 VPN 服务器

桌面版点击「检测 VPN 服务器」，命令行版运行以下命令查看登录方式和认证域。检测沿用当前连接方式和证书设置，启用 SPA 时需要安全码。无需提交账号密码，也不会建立隧道。

```sh
./uneasyconnect debug probe -summary -config ./vpn.local.yaml
```

遇到不受信任的证书时，先[核对指纹](#vpn-服务器证书)。桌面版加入白名单后需保存配置，交互式命令行确认后直接写入当前文件。

### 验证码与登录设置

命令行版默认启动临时验证码网页，链接有效期 3 分钟，可能通过局域网访问，请勿分享。可用 `-captcha terminal` 改为终端输入，输入 `/refresh` 换图。aTrust 可用 `/text` 或 `/click` 切换类型。短信、改密等人工操作仍需交互式终端。

### 资源信息

桌面版在「连接概览 → 资源信息」查看 VPN 服务器下发的资源。命令行版可登录后查询，无需建立隧道。省略 `-search 财务` 可列出全部资源。

```sh
./uneasyconnect debug resources -config ./vpn.local.yaml -search 财务
```

分享配置、查询结果或诊断日志前，请移除凭据、内部地址和资源名称。
