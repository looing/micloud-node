# 米白云 Xboard-Node 第二批验证记录

2026-12-16 · Windows amd64 · 本机回环地址 · Go 1.27.0 · GCC 16.2.0

## 本批范围

只修改 Xboard-Node。上批报告见 [LOCAL-VERIFICATION.md](LOCAL-VERIFICATION.md)。未修改 Panel、micloud-always、FlClash、WARP，未连接生产面板或部署。对 micloud-always 的上报处理逻辑做了只读核对。下文单位为字节，统计对象为应用载荷。TLS、协议头等线上传输开销不包含在这些预期值里。

## 已复现的故障

| 故障 | 修复前实测 | 修复后验收 |
|---|---|---|
| Xray 重载后漏记旧连接 | 跨路由切换的 4,096 + 8,192 每方向记为 0 | 上下行各 12,288，后续新旧实例同时传输及最后一段也逐段核对 |
| sing-box 整体替换实例时漏记 | 每方向收到 3,332，只记 2,234 | 旧连接的 987 + 111 与新连接的 2,234 合并为 3,332 |
| sing-box UDP 上传漏记 | 60 个等长回显报文共上传 35,520，记录为 0 | 改用非对称回显防止方向颠倒，两内核均记录上传 35,520、下载 35,100 |
| 关停时早于失败请求回退和末次采样 | 首次上报 4,096，之后再传 9,000，最终报告为空 | 首次返回 503 时最终各报 13,096，首次成功时只报新增的 9,000 |
| 在线用户全部离开 | 请求省略 online，接收端保留上次数据 | 未采样省略，确认无人在线发送空对象 |
| 重载时仍在使用的旧连接消失 | Xray 少记 1 条，sing-box 整体替换后只看到新连接 | 新旧连接合计 2 条，来自同一用户及 IP 的地址只计 1 个。关闭旧连接后回到 1 条 |
| sing-box VLESS 认证与用户增删并发 | 竞态检测定位到认证表同步读写 | 三轮 ConcurrentSync 通过。每轮每内核用 3 个并发客户端做 300 次握手，同时增删临时账号 80 次 |
| Windows 网卡状态由多个回调同时更新 | sing-tun 的 delayCheckUpdate 并发读写同一定时器，单次长测约 26 秒即触发 | 脚本构建应用同步补丁。用 32 个并发回调重复测试 5 轮 |

## 代码与测试对照

- [Xray](internal/kernel/xray/xray.go) 在新旧实例交接期间保留旧统计源，定期取出增量，旧实例回收前再收一次。同一服务实例内保留累计值。内置计数器按 user@ID 解析，只收取上传和下载两个方向，忽略无关计数。见 [Xray 单元测试](internal/kernel/xray/accounting_test.go)。
- [sing-box](internal/kernel/singbox/singbox.go) 在启动监听之前注册统计器。[连接跟踪](internal/kernel/singbox/conntracker.go) 让相同用户跨实例共享原子字节计数，保留各自连接生命周期，同时修正 UDP 读写方向，防止直接解包跳过计数。见 [sing-box 单元测试](internal/kernel/singbox/accounting_test.go)。
- [在线 IP 合并](internal/kernel/online.go) 按用户合并各实例的地址。采样语义见 [Tracker](internal/tracker/tracker.go) 和 [HTTP 客户端](internal/panel/client.go)，用 [请求体测试](internal/panel/online_test.go) 核对字段。
- [服务层](internal/service/service.go) 在最终报告前等待上一次请求完结，最多等 2 秒，随后补一次内核采样。该上限只针对等待上一次请求的时间。
- [VLESS 入站](internal/kernel/singbox/snapshot_vless.go) 由外层持有监听、TLS 和传输层，每次更新创建完整的原生认证处理器后原子切换。已建立的连接继续使用原处理器。高频更新大型用户表时需要额外的分配空间，尚未量化万人用户表开销。其他协议未做同时握手与增删的竞态专项测试。
- [集成测试](internal/service) 复用本机临时端口和合成账户。新增 Accounting、Protocols、FinalReport、UDP、ConcurrentSync、Soak 六组。go.mod 将集成测试直接引用的 sing-vmess 和 sing-shadowsocks 标为直接依赖，版本不变。
- [自查脚本](verify-local.ps1) 增加长测、指定内核、Linux 构建和测试组数量检查。长测和交叉编译独立执行。运行脚本不会覆盖仓库中的节点二进制。

## 本地自查

用 PowerShell 打开仓库。默认工具目录 E:\software\WinLibs-16.2.0。依赖使用本地 Go 模块缓存，临时文件和编译缓存放在工具目录。RemoteSigned 仅在当前子进程生效。每个命令执行完可用 $LASTEXITCODE 确认是否为 0。

```powershell
Set-Location E:\project\miCloud-Node
git status --short
git diff --check
git diff -- internal/kernel internal/tracker internal/panel internal/service go.mod
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\verify-local.ps1 -Stage All -Count 2
```

All 先执行 Windows 网卡回调专项测试、普通全量测试和 internal 竞态检测，再使用 -tags integration -race 运行 12 组本机测试两次。预期共 24 条顶层 TestLocal 通过记录。具体数据帧数和时间会随机器负载变化。新增未跟踪文件请通过 git status 查看，git diff 不会列出它们。

```powershell
# 单项复测，可把 Accounting 换成 Protocols、FinalReport、ConcurrentSync 或 UDP
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\verify-local.ps1 -Stage Accounting -Count 3
# 先跑单内核一分钟，确认环境，再决定是否执行长测
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\verify-local.ps1 -Stage Soak -Kernel xray -Minutes 1
# 两内核顺序跑，每个 120 分钟，合计约四小时
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\verify-local.ps1 -Stage Soak -Minutes 120
# Windows 本地构建保留带补丁的 exe，路径见 Built 行
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\verify-local.ps1 -Stage BuildWindows
# 编译 Linux 发布特性组合，检查两个 ELF 架构后清理临时产物
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\verify-local.ps1 -Stage BuildLinux
```

## Windows 构建差异

项目使用的 sing-box 分支需要 MyInterface 和 IncludeMACAddress 等接口。试升 sing-tun v0.8.12 后无法编译，已撤回，go.sum 无差异。Windows 验证脚本校验原 monitor_shared.go 的 SHA-256，再通过临时 modfile 引用 E 盘模块副本，给定时器初始化与重置加锁，并串行执行网络检查。[回调测试](internal/kernel/singbox/testdata/monitor_windows_test.go) 直接并发触发回调，不改变本机网卡。脚本退出时清理本次副本。依赖源码变更后需要复核补丁。

**直接 go build 或 go test 不含此 Windows 补丁**。Windows 本地构建请用 BuildWindows。已验证构建，未运行产出的 exe。Linux 构建继续使用仓库原始依赖。长期建议迁移至接口兼容且包含修复的上游版本。

## 两小时长测

[Soak](internal/service/soak_test.go) 为每个内核单独启动一个实例。8 条 VLESS TCP 连接全程不重连，每轮各发一帧带序号的 1,024 字节数据并逐字节核对回显。每 20 轮添加一个临时用户，验证新连接后移除。每 20 分钟核对主用户累计上下行字节并采样资源。Xray 在 Windows 网卡补丁引入前启动，补丁作用于 sing-box 使用的 sing-tun。Sing-box 使用修复后的 VLESS 处理器和 Windows 补丁重新完整运行。

| 内核 | 结果 | 校验帧数 | 主用户每方向字节 | 临时账号增删轮数 | goroutine 开始 → 收尾 | GC 后堆内存开始 → 收尾（字节） |
|---|---|---:|---:|---:|---:|---:|
| Xray | 7,201.06 秒通过 | 575,928 | 589,750,280 | 3,599 | 40 → 7 | 3,879,848 → 3,771,368 |
| sing-box | 7,200.52 秒通过 | 575,920 | 589,742,088 | 3,599 | 30 → 6 | 3,726,416 → 3,850,792 |

每方向字节按帧数 × 1,024 + 8 条连接各 1 字节的初始载荷计算。定时器受机器调度影响，按实际发送帧数验收。两次均通过全部六个检查点，关闭后连接数归零，竞态检测通过。收尾采样已关闭八条连接，不能据此推断长期内存上限。早期未加网卡补丁的 sing-box 两轮 120 分钟和一轮 45 分钟均因竞态检测失败，未计入通过结果。早期日志仅保留告警，无法逐一追溯到同一调用栈。

## 测试边界与结果

- All -Count 2 通过，集成部分耗时 108.588 秒，24 条顶层通过记录。每轮 Load 在每个内核保持 256 条并发连接，完成 5,120 次 1 KiB 回显和 20 次更新。go vet -p 3 -tags integration ./internal/... 与 git diff --check 通过。
- Accounting 回归时曾在关闭后 1 秒观察到 Xray 仍有两条连接。内核默认允许下行单向传输 1 秒。改为逐次等待旧连接回收，每次最多 5 秒，去掉固定等待，并核对两次关闭后无重复流量。连续 8 轮双内核通过。
- Protocols 用临时自签证书和独立信任池验证 VLESS + TLS、VLESS + WebSocket + TLS、Trojan + TLS，另测 VMess 和 Shadowsocks AES-128-GCM。四协议共五种配置分别跑两个内核。用户 1 上传 12,288、下载 2,331，用户 2 上传 4,096、下载 777。先删除用户 2 再取样，确认其已产生的流量保留。
- UDP 使用 VLESS TCP 隧道连接真实回环 UDP 回显端，60 个 64/512/1,200 字节数据报，每个回复少 7 字节。未覆盖原生 QUIC、Hysteria2、TUIC、WARP、公网丢包或乱序。
- FinalReport 验证真实连接到本地模拟 HTTP 接收端的 JSON 字段，直接调用关停上报函数。未实际终止进程。若上次请求超过 2 秒、最后一次上报失败、进程突然退出，仍有漏报风险。最后一次采样后继续传输的流量也不在本测试保证范围内。
- micloud-always 的 handlers/xbaord.go 根据节点倍率对两个方向分别换算后取整，部分存储错误只记日志，HTTP 成功不代表数据库成功。没有写入生产 Redis、数据库，也没有验证响应丢失后的跨服务幂等。上线前建议用隔离环境核对真实入账、倍率和重试。
- Linux 按 Makefile 功能标签交叉编译通过，amd64 为 69,976,224 字节，arm64 为 64,553,120 字节。检查 ELF 头后已清理。未在 Linux 实机运行，未签名和发布。
