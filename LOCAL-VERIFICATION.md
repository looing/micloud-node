# 米白云 Xboard-Node 本地验证报告

> 当前脚本的 All 包含 15 组集成测试。计费、协议、UDP、并发认证与关停上报见[第二批报告](ACCOUNTING-VERIFICATION.md)。

## VMess + WebSocket 回环验证

在仓库根目录运行 `powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\verify-local.ps1 -Stage VMessWS`。Linux 和 macOS 可按仓库说明准备内核后运行以下命令。

```bash
go test -race -v -count=1 -timeout 300s -tags "integration with_quic with_utls" -run '^TestLocal(VMessWS|Protocols)$' ./internal/service
```

- `VMessWS` 在临时回环端口启动项目的 Xray 和 sing-box，使用虚拟账号验证明文 WS 根路径、HTTP 升级和拒绝、控制帧、用户认证、并行连接、双向数据、连接关闭与重连。另查项目内核的用户增删和流量计数。目标端独立记录连接，HTTP 101 只说明 WS 升级成功。
- `Protocols` 还会在两个项目内核上验证自签测试证书、TLS 下的 `/echo` 和上下行字节数。该项不启动外部程序。`make integration` 与 `-Stage All` 都包含这两组。
- 如需对比独立上游程序，先将环境变量 `MICLOUD_TEST_SINGBOX`、`MICLOUD_TEST_XRAY` 分别设为已核验的官方可执行文件的绝对路径。已验证 sing-box 1.14.11 与 Xray 26.12.22。两项都未设置时仅测项目内核。只设一项或文件无效时对照测试会失败。
- 启用上游对照后，两个外部服务端运行同样的明文 WS 用例。两个外部客户端分别连接四个服务端，合计八种组合。临时配置只使用本机回环和指定回显端口。测试结束后关闭所启动的进程。各内核对 Host 的处理按各自上游断言，回收耗时仅作记录。

## 第一批历史数据

2026-12-15 · 对照版本 cc9c274 · Windows amd64 · Go 1.27.0 · GCC 16.2.0

## 结论

全量默认测试、internal 竞态检测和连续两轮带竞态检测的集成测试通过。最后两轮集成测试合计 69.724 秒。使用本机回环地址、真实 Xray 和 sing-box 内核、VLESS TCP、临时端口与合成用户。没有部署、连接生产面板、修改线上账户或调整 Windows 全局网络设置。

可以据此验证本地回归。上线前仍应在与生产一致的 Linux 环境验证底层网络丢包和长连接跨重载的计费准确性。

## 如何自查

在 PowerShell 中执行下列命令。当前电脑禁止直接运行脚本，RemoteSigned 只作用于该次 PowerShell 进程。脚本退出时恢复环境变量。GCC、临时文件和编译缓存默认位于 E:\software\WinLibs-16.2.0，依赖使用本地 Go 模块缓存，脚本不安装软件。

```powershell
Set-Location E:\project\miCloud-Node
git status --short
git diff --check
git diff -- internal/kernel internal/service internal/tracker internal/limiter
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\verify-local.ps1 -Stage All -Count 2
$LASTEXITCODE
```

期望退出码为 0，看到 15 组 TestLocal 测试各两次 PASS，最后显示 internal/service 的 ok。All 先跑一次普通测试和一次 internal 竞态检测，再重复集成测试。单项失败即停止。git diff 不含未跟踪的新文件，请结合 git status 查看新增脚本和用例。仓库使用 Windows 换行时可能显示 LF/CRLF 提示。

```powershell
# 单测重载，或将 Reload 换成下表中其他阶段名
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\verify-local.ps1 -Stage Reload
# 反复建连和重载
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\verify-local.ps1 -Stage Churn -Count 10
# 单独运行一万用户基准，观察 ns/op、B/op、allocs/op
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\verify-local.ps1 -Stage Bench -Count 3
```

直接运行 go test 时要加 -tags integration 才包含网络测试。故障注入用例会主动制造 503、地址占用和用户被拒绝的日志。检查最终断言与退出码。出现 DATA RACE、FAIL、超时或退出码非零均需排查。

## 两轮实测数据

| 阶段 | 测试文件（internal/service 下） | 通过条件与实测 |
|---|---|---|
| Continuity | continuity_test.go | 每轮每内核 25 次用户更新。两轮 Xray 829 帧，sing-box 828 帧，主连接无重连、无序号错乱。另测新增可用、删除后无法回显、保留用户可新建连接 |
| WeakLink | network_test.go | 每轮每内核 8 次下行延迟，依次为 20、150、300、50、500、1000、3000、10 毫秒。期间 4 次更新。原连接回显正确，强制关闭后通过新连接恢复 |
| Load | load_test.go | 每内核用最多 32 路并行拨号建立 256 条同账户长连接，每轮并发收发 20 批 1 KiB 数据，穿插 20 次增删用户。两轮两内核共 20,480 次回显，全部一致 |
| Reload | reload_test.go | 每内核 6 个场景，分别验证相同配置、同端口改路由、端口占用同时改路由、同端口更换地址冲突、换端口并切回、失败后重新推送。两轮共 24 个子用例通过。每个场景结束均验证已有连接和新连接 |
| PanelRecovery | recovery_test.go | 本地 HTTP 模拟面板连续 5 次返回 503，按调度次数推进，已有连接可用，恢复后拉取用户并实际连接新增账户 |
| ReportRecovery | recovery_test.go | 首次上报 100/200 字节失败。累计到 150/280 字节后成功补报，下一次未重复上报流量，在线 IP 随补报一起到达 |
| Churn | churn_test.go | 每轮每内核 340 次连接、40 次路由重载，20 组均验证保留连接可回显。最后检查当前内核活跃连接为零，进程 goroutine 数不超过起点加 16，记录 GC 后堆大小 |
| Regression | 全仓库 | go test -count=1 ./... 与 go test -race -count=1 ./internal/... 均通过 |

## 修改清单与复现依据

1. **Xray**，internal/kernel/xray/xray.go。修复同端口重载时旧监听占用端口，以及换端口后旧入口仍能接受新连接的问题。串行处理启动和关闭。同端口预先准备回退配置，释放监听再启动，失败尝试恢复。不同端口先启动再撤旧监听，旧实例继续排空已有连接。
2. **sing-box**，internal/kernel/singbox/config.go、singbox.go。遵守 ListenIP，空值仍用 ::。实测发现目标端口被占用后旧端口拒绝连接，组合测试还发现旧端口可用但误用新路由。现已调整监听替换顺序，并在创建失败时回退路由及必要的监听。路由更新失败向上返回错误。
3. **配置重试**，internal/service/service.go。原来重载和重启都失败后，相同的再次推送会被过滤。现在清除失败配置的去重值，运行中的旧节点恢复上次应用的配置引用。用真实端口占用和服务层配置事件验证。测试直接调用事件处理函数，未建立实际面板 WebSocket。
4. **面板失联**，internal/service/service.go。修复剩余等待次数清零后每次只跳过一个周期的问题。现在连续失败依次跳过 1、2、4、8、8 个调度周期，成功清零。代价是长时间失联后，面板恢复到下一次请求之间最多可能接近 9 个调度周期。
5. **在线快照**，internal/tracker/tracker.go。修复 HTTP 上报失败后相同 IP 不再补发的问题。HTTP 与 WebSocket 分开去重，返回独立快照，避免后续更新改写发送中的数据。失败后重新发送最新状态。internal/tracker/delivery_test.go 覆盖独立去重、发送中数据不变和过期 IP 不回流。
6. **前批次保留的性能改动**，internal/limiter/speedtracker.go、internal/tracker/tracker.go、internal/service/service.go。按用户数预分配切片，移除未读取的流量副本，复用全量用户哈希，已排序列表跳过复制和排序。基准详情见 [PERFORMANCE.md](PERFORMANCE.md)。测试辅助函数改为接受内核接口，真实内核和原单元测试可共用。

## 限制与上线注意事项

- 本机没有发现可用的 WSL Linux 发行版或 Docker。只在应用层延迟交付，未模拟 IP 级丢包、乱序、拥塞控制及真实跨境线路。未测试 TLS、UDP、QUIC、WARP 或其他协议。
- 并发数是测试负载，不代表承载上限或生产带宽。重载前后能回显不能证明切换瞬间所有新拨号都成功。同端口更换监听存在短暂窗口。Xray 旧实例已有最长约 5 分钟的排空期限，超过期限仍可能关闭连接。
- 补报只覆盖明确返回 HTTP 503 后重试成功。未覆盖服务端已入账但响应丢失、进程突然退出、跨实例计费及面板幂等。未修改 Panel 数据库或 API。
- 若线上已有显式 ListenIP，请在灰度前确认该 IP 存在于节点网卡。错误地址以前可能被忽略，现在会导致绑定失败。建议先用一台测试节点，核对旧端口关闭、新端口可用、面板用户数与流量，保留上一版二进制与配置以便回退。

## 追加 10 轮回收测试

使用 Churn -Count 10 在同一测试进程中运行 88.328 秒。每个子测试重新启动内核，两内核合计 6,800 次连接、800 次路由重载。十轮全部通过。Xray 每轮 goroutine 从 7 到 10，下一轮起点仍为 7；sing-box 每轮从 6 到 6。未观察到 goroutine 数逐轮累积。

| 进程采样时点 | 第一轮 GC 后堆字节 | 第十轮 GC 后堆字节 |
|---|---:|---:|
| Xray 用例结束、内核停止前 | 4,688,288 | 4,870,280 |
| sing-box 用例结束、内核停止前 | 4,332,688 | 4,640,016 |

两者共享测试进程，数字包含测试代码、运行时缓存及后台回收任务。末轮高于首轮，期间有波动。未据此判定不存在内存泄漏。长期验证需在同一内核实例上持续负载数小时，比较预热后多个时点的堆对象和连接数。
