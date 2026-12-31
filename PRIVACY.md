# 隐私说明

本文列出 UnEasyConnect 桌面版和命令行版在检测服务器、登录和访问资源时，自动发送给 VPN 网关及接入节点的客户端信息。客户端不会把这些设备报告另发给项目开发者。

| 协议 | 服务器能收到哪些客户端信息 |
|---|---|
| [EasyConnect](#easyconnect) | 密码登录时发送系统类型。服务器要求设备验证或登记时，还会发送硬件特征码（HID）、主机名和 MAC 地址。 |
| [aTrust](#atrust) | 密码和手机号登录可能发送设备 ID、设备名称、系统、品牌和多张网卡的 MAC 地址。服务器另行要求环境报告时还可能收到机型和本地 IP。**启用 SPA 后，仅检测服务器也可能发送主机名。** |
| [天融信 TopSAP](#天融信-topsap) | 认证请求带有系统和客户端架构，多种登录方式还会发送设备 ID。当前实现不采集主机名、网卡 MAC 或硬盘序列号作为设备标识。 |

**以下示例使用同一台运行 macOS 15.4 的 MacBook Air（Apple 芯片，`arm64`）。** 电脑名称为 `Demo MacBook Air`，系统主机名为 `Demo-MacBook-Air.local`。设备标识和网络地址均为虚构值。

标为「固定」的值由客户端直接填写。`""` 和 `[]` 表示实际发送空字符串和空数组，「省略」表示请求里没有这个字段。Base64 可以直接解码。重复使用的设备 ID 和硬件特征码可以让服务器关联多次登录。

## EasyConnect

| 发送时机 | 字段 | 示例值 | 来源 |
|---|---|---|---|
| 检测服务器、登录等 HTTPS 请求 | `User-Agent` | `EasyConnect_windows` | 协议中的固定标识，在 macOS 上也发送这个值。 |
| 密码登录 | `dev` | `mac` | 按运行平台填写，macOS 对应 `mac`。 |
| 密码或证书登录 | `type` | `cs` | 固定的客户端类型。 |
| 设备验证 `login_hid.csp` | `hid` | `56C9293D5FF67D0D1CBF9604F4DF60CF…` | macOS 自动生成三段各 32 位的十六进制字符串。示例仅展示第一段。 |
| 设备登记 `submithid.csp` | `hid` | `56C9293D5FF67D0D1CBF9604F4DF60CF` | 只发送第一段主特征码。 |
| 设备验证和登记 | `macaddress` | `02-aa-bb-cc-dd-ee` | 默认自动选取一张网卡的 MAC 地址。 |
| 设备验证和登记 | `hostname` | `RGVtbyBNYWNCb29rIEFpcgo=` | macOS 自动采集时将电脑名称 `Demo MacBook Air` 连同命令输出末尾的换行符一起做 Base64 编码。 |

**只有服务器要求 HID 认证时，客户端才会验证或登记设备。** 手动连接时可能自动提交登记，无需再次确认。自动重连可以验证已有设备，不会提交新登记。

自动采集时，客户端在本机计算特征码，硬件序列号原文不会随 HID 表单发送。MAC 地址和主机名有独立的表单字段，服务器可以读取它们。

| 系统 | 在本机用于计算 HID 的信息 |
|---|---|
| macOS | 设备平台序列号、网卡 MAC 地址和电脑名称（`ComputerName`）。 |
| Linux | 可读取的磁盘序列号、网卡 MAC 地址和系统主机名。 |
| Windows | 根据可用性使用磁盘序列号、物理网卡或首选网卡的 MAC 地址、卷序列号和主机名。 |

**[只指定 HID](CONFIGURATION.md#easyconnect) 时，客户端仍会尝试自动补齐 MAC 地址和主机名。** 特征码可用时，缺失的 MAC 地址用 `00-00-00-00-00-00`，缺失的主机名用 `NOHOSTNAME` 的 Base64 编码 `Tk9IT1NUTkFNRQ==`。

## aTrust

### 登录和设备标识

首次登录时，客户端默认为每份配置生成独立的随机设备 ID（16 字节），以 32 位十六进制字符串保存在当前用户的[本地数据文件](CONFIGURATION.md#本地存储数据)中，后续连接复用。**[指定设备 ID](CONFIGURATION.md#atrust) 后，客户端仍会采集下述设备信息。**

使用账号密码或手机号短信登录时，客户端仅在开启服务器证书验证且确定账号和认证域后使用 Cookie 缓存。缓存按配置路径、网关地址和端口、设备 ID、账号、认证域及登录方式隔离。服务器检测和其他登录方式不使用此缓存。

- `sid`、`sid.sig`、`sid-legacy` 和 `sid-legacy.sig` 不跨登录保存。其他 Cookie 可能包含敏感标识。不带过期时间的 Cookie 仅保留在当前进程中，退出程序后丢弃。
- 带过期时间的 Cookie 与自动生成的设备 ID **以明文保存在同一个 JSON 文件中**，其中 Cookie 最多占 64 KiB。macOS 和 Linux 的数据目录权限为 `0700`，文件权限为 `0600`。Windows 数据目录仅向当前用户授予访问权限。同一用户运行的其他程序和拿到文件副本的人也能读取这些内容。
- SPA 换发凭据仍使用激活码派生的密钥加密保存。本地数据文件不额外保存激活码、账号密码或 TOTP 密钥。桌面版只显示 Cookie 的名称、作用域、有效期与安全属性，以及 SPA 凭据的保存状态和更新时间。
- 注销会处理服务器下发的删除指令，其他未过期的 Cookie 可能保留。登录失败时只处理已有 Cookie 的撤销，不保存失败响应中的新值。桌面版删除配置时会一并清理对应文件和内存缓存。

| 字段 | 示例值 | 发送时机和来源 |
|---|---|---|
| `clientType`、`lang` | `SDPClient`、`en-US` | 检测和认证等接口的固定查询参数。 |
| `platform` | `Mac` | macOS 在此查询参数中写作 `Mac`。 |
| `User-Agent` | `UnEasyConnect (darwin; arm64) SPCClientType` | 包含应用名称、运行平台和程序架构。`darwin` 表示 macOS。 |
| `mobileId` | `00112233445566778899aabbccddeeff` | 发起 `antiMITMRequest` 且会话已有设备 ID 时，使用同一 ID。 |
| `x-sdp-traceid`、`rnd` | `a1b2c3d4`、`1735689600000` | 部分请求使用的随机跟踪号、当前毫秒时间戳。 |

### 登录请求头中的设备信息

密码登录和手机号短信登录时，客户端会通过 `X-Sdp-Env` 请求头发送设备信息。**即使服务器没有要求 `reportEnv`，登录成功前也会发送这个请求头。** 仅检测登录方式、请求发送短信或注销时不带此请求头。

当客户端验证了网关证书或指纹，并通过本次登录配置的签名校验时，会把下列 9 个字段加密后发送给网关。若缺少已验证的登录配置，但登录仍可继续，该请求头只包含经 Base64 编码的设备 ID 对象，例如 `{"deviceId":"00112233445566778899aabbccddeeff"}`。

| 字段 | 加密前的示例值 | 来源 |
|---|---|---|
| `deviceId` | `00112233445566778899aabbccddeeff` | 上述配置对应的设备 ID。 |
| `deviceName` | `Demo MacBook Air` | macOS 优先取电脑名称（`ComputerName`），去掉末尾换行。取不到时使用系统主机名。 |
| `deviceOs`、`deviceOsVersion` | `macOS`、`15.4` | 系统类型和 macOS 产品版本。 |
| `subOs` | `macOS` | 在 Mac 上与 `deviceOs` 相同。 |
| `modelName` | `Apple` | 这个字段填写设备品牌，macOS 固定为 `Apple`。 |
| `mac` | `["02:11:22:33:44:55","02:aa:bb:cc:dd:ee"]` | macOS 优先取 `en0`、`en1` 等网卡的有效地址，排序去重，可能包括未启用的网卡。若没有匹配项，则取其他非回环网卡的一个有效地址，均不可用时发 `[]`。 |
| `edrAgentId` | `""` | macOS 和 Linux 固定为空字符串。Windows 会尝试从 aTrust 注册表项读取终端安全软件的代理标识 `EDRAgentid`。 |
| `clientVersion` | `0.9.3` | UnEasyConnect 版本号，去掉开头的 `v`。没有版本信息时填 `dev`。 |

### 服务器要求的环境报告

只有认证步骤返回 `data.env.need` 为 `true`、`1` 或 `"1"` 时，客户端才会向 `/controller/v1/public/reportEnv` 提交报告。多个步骤都要求时会分别提交。普通保活不会定时提交这份报告。

报告包含六个顶层字段。`deviceId` 为上述设备 ID，`ticket` 为服务器下发的本次票据（示例 `example-ticket`），`timing` 固定为 `pre-login`，`accessIp` 固定为 `""`，`failure` 固定为 `[]`，`env` 中的 24 个预定义字段见下方两张表。

**系统和网卡信息**来自本机，无法取得的字段会省略。即使顶层 `accessIp` 为空，`env` 中仍可能有本地 IP。登录请求头可以包含多张网卡的 MAC 地址，这份报告最多包含一张。

| `env` 中的字段 | 示例值 | 来源 |
|---|---|---|
| `endpoint.os.family` | `macOS` | 系统类型。 |
| `endpoint.os.version` | `15.4` | macOS 产品版本，读取自 `kern.osproductversion`。 |
| `endpoint.os.arch` | `arm64` | 本机硬件架构。即使通过 Rosetta 运行，也会优先识别 Apple 芯片。 |
| `endpoint.os.sub_os` | `macOS` | 在 Mac 上与 `endpoint.os.family` 相同。 |
| `endpoint.device_brand` | `Apple` | macOS 固定为 `Apple`。 |
| `endpoint.device_model` | `MacBookAir10,1` | 系统提供的机型标识符，读取自 `hw.model`。 |
| `endpoint.device.type` | `MacBookAir10,1` | 与 `endpoint.device_model` 相同。 |
| `endpoint.os.hostname` | `Demo-MacBook-Air.local` | 系统主机名，可能与登录时的电脑名称 `deviceName` 不同。 |
| `endpoint.client_ips` | `["192.168.1.23"]` | 网关 TCP 连接的本地单播地址，最多一个。回环地址会省略。 |
| `endpoint.mac_addresses` | `["02:aa:bb:cc:dd:ee"]` | 与该地址匹配的活动网卡的 MAC，最多一个。找不到匹配网卡或有效地址时省略。 |

**设备 ID、版本号、固定值和空值**也会放入 `env`。其中防火墙、杀毒软件、加域和沙箱相关字段由客户端固定填写，不能据此判断本机实际安全状态。

| `env` 中的字段 | 发送值 | 来源 |
|---|---|---|
| `endpoint.device_id` | `00112233445566778899aabbccddeeff` | 与顶层 `deviceId` 相同 |
| `endpoint.atrust_client.version` | `0.9.3` | 与登录时的 `clientVersion` 相同 |
| `endpoint.uem_client.version` | `""` | 空字符串 |
| `endpoint.sandboxType` | `None` | 固定字符串 |
| `endpoint.domain_name` | `""` | 空字符串 |
| `endpoint.edr_agentid` | `""` | 即使登录请求头中有 `edrAgentId`，这里也固定为空字符串 |
| `endpoint.uem_client.secure_events` | `[]` | 空数组 |
| `endpoint.security.is_firewall_enabled`、`endpoint.security.is_antivirus_enabled` | `false` | 固定 |
| `endpoint.security.is_domain`、`endpoint.antivirus.is_latest` | `false` | 固定 |
| `endpoint.uem_client.application.skip_check_sandbox_web_resource` | `false` | 固定 |
| `endpoint.uem_client.application.skip_check_platform_sandbox_web_resource` | `false` | 固定 |
| `endpoint.uem_client.application.skip_check_virtualnet_web_resource` | `false` | 固定 |

服务器还可以通过 `endpointStrategy` 追加检查项。客户端用 `name` 或 `name.bindId` 作为字段名，额外的检查项统一填 `false`，如 `endpoint.function.check.b1`。这份策略不筛选上面的预定义字段。若需要查询策略但查询失败，客户端会停止本次认证，不会继续提交环境报告。

### SPA 敲门

启用 [SPA](CONFIGURATION.md#atrust) 后，检测服务器、登录、连接接入节点或访问适用的网页应用时，客户端可能先向相应地址发送 UDP 敲门包。在线期间还可能周期性发送。**此过程独立于环境报告**，即使未登录或服务器未要求 `reportEnv`，敲门包也可能包含下列信息。

| 信息 | 示例值 | 来源 |
|---|---|---|
| 设备名称 | `Demo-MacBook-Air.local` | 系统主机名，放在加密扩展中。 |
| 设备 ID 摘要 | `de18ad43461381c9` | 由设备 ID 计算的 8 字节摘要，示例以十六进制显示。 |
| 完整设备 ID | `00112233445566778899aabbccddeeff` | 使用可复用安全码时放在加密扩展中。使用一次性激活码或换发凭据时，扩展中不含完整设备 ID。 |
| 时间和凭据标识 | `1735689600`、`abcde:1` | 当前秒级时间戳，以及安全码摘要或凭据 ID 和类型。 |

仅检测服务器时，SPA 通常使用临时随机 ID。使用一次性激活码且已有对应设备 ID 时可复用该 ID。

### 隧道访问授权

访问受保护资源时，aTrust 隧道节点还会收到连接信息。这些请求中的 `env.application.runtime` 描述进程，和登录时的环境报告分开发送。

| 字段 | L3 隧道示例 | TCP 应用隧道示例 |
|---|---|---|
| `deviceId`、`connectionId` | 同一设备 ID，连接 ID 由设备 ID 摘要和微秒时间戳组成，如 `B4377F7B…D3E19CD4-1735689600000000` | 同左 |
| `lang` | 如 `zh-CN`，依次读取 `ZJU_CONNECT_LANG`、`LC_ALL`、`LC_MESSAGES`、`LANG` 并转换格式，缺省为 `en-US` | 固定 `en-US` |
| `process.platform` | 按运行平台填写 `macOS` | 固定为 `Linux`，在 macOS 上也发送这个值 |
| `process.name`、`process.path` | 固定 `zju-connect`、`/usr/bin/zju-connect` | 目标端口为 22 时填 `ssh`、`/usr/bin/ssh`，其他端口填 `google-chrome-stable`、`/usr/bin/google-chrome-stable` |
| `process.fingerprint`、`procHash` | 上述路径字符串的 SHA-256 摘要，如 `51D7B829…6EF018A1` | 同样按路径计算，如 `D0195B96…33D0DCC3`（端口 22） |
| `process.digital_signature`、`process.description`、`process.version` | 均固定为 `TrustAppClosed` | 同左 |
| `process.security_env`、`process_trusted` | 固定为 `normal`、`TRUSTED` | 同左 |

**进程名、路径和指纹都不取自实际发起访问的应用。** 例如，在 Mac 上用 Safari 通过 TCP 应用隧道访问 443 端口，节点收到的进程名仍是 `google-chrome-stable`。客户端没有为这些字段读取本机进程列表或计算可执行文件的摘要。

L3 隧道授权请求还会携带连接的源地址 `srcAddr`（如 `10.8.0.12`）、源端口 `srcPort`（如 `51234`）和连接序号 `conntrackHash`（如 `1`）。

## 天融信 TopSAP

客户端默认为每份配置随机生成 16 字节的[设备 ID](CONFIGURATION.md#天融信-topsap)，以明文保存在当前用户的[本地数据文件](CONFIGURATION.md#本地存储数据)中，后续连接复用。TopSAP 和 aTrust 使用各自独立的设备 ID。

| 发送时机 | 字段 | 示例值 | 来源 |
|---|---|---|---|
| 检测服务器 `auth_param` | `User-Agent` | `Go-http-client/1.1` | Go HTTP 客户端默认值。检测请求不带 `S_CODE`。 |
| 登录及后续门户请求 | `User-Agent` | `VONE-AUTH,darwin,arm64,CLIENT,UnEasyConnect,NULL,NULL,VERSION=0.1` | `darwin` 表示 macOS，`arm64` 是示例中客户端的编译架构。`VERSION=0.1` 为固定值。 |
| 提交设备标识 | `S_CODE` | `ECEyQ1RldoeYqbrL3O3+Dw==` | 将十六进制 ID `102132435465768798a9bacbdcedfe0f` 还原为 16 字节后再作 Base64 编码。 |
| 部分登录表单 | `HASH` 或 `hash` | `""` | 固定空字符串。 |
| 建立数据隧道 | `User-Agent` | `VONE-NA` | 固定值。 |

密码、短信、证书验证、手机扫码换取会话、浏览器单点登录和钉钉回调等步骤会发送 `S_CODE`。企业微信回调请求不带这个字段。
