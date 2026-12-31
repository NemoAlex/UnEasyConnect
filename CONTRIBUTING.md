# 贡献指南

## 反馈问题

提交 Issue 时，请提供以下两项信息：

1. **复现步骤和实际现象**：请按顺序简述你的操作，并说明在哪一步出现了什么现象。
2. **DEBUG 日志**：请将复现问题时的 DEBUG 日志粘贴到代码块中，或直接上传日志文件。

## 获取 DEBUG 日志

- **桌面版**：复现问题后，点击对应连接的「日志」，切换到「DEBUG」标签，点击「复制报障日志」。
- **命令行版**：在原启动命令末尾加上 `-debug-log debug.log`，复现问题后附上生成的 `debug.log`。如果文件已存在，请换一个新文件名。

DEBUG 日志已自动脱敏。请保留首行，其中包含版本号和 VPN 协议。

## 本地检查

在仓库根目录运行 `sh tools/check.sh`。请使用满足 `desktop/go.mod` 的 Go 工具链，安装支持 Go 竞态检测的 C 编译器、Python 3 和 Node.js 22。测试需要本机回环网络。

脚本检查发布工具、官网脚本和演示表单，并分别对根模块与 `desktop` 模块运行 `go vet`、普通测试和竞态测试。根模块只扫描 `cmd` 和 `internal`，避免把本地 `dist` 构建目录中的临时程序当作源码。PR 和手动发布前的检查复用同一脚本。

验证码测试默认通过回环连接校验各监听地址的 Host。要验证本机能否通过指定网卡地址访问验证码页面，请将示例地址换成本机的私有 IPv4 地址。

```sh
UEC_TEST_CAPTCHA_LAN_IP=192.168.1.10 go test -count=1 -run '^TestCaptchaServerLANAccess$' ./internal/client
```

如需比较报文和路由处理的开销，在根目录运行以下微基准。

```sh
go test -run '^$' -bench 'Benchmark(ReadPacketInto|Routes)$' -benchmem ./internal/protocol ./internal/systemtun
```
