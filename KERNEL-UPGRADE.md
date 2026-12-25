# Go Node 内核与出口设置

## 内核依赖

- [sing-box v1.14.11](https://github.com/SagerNet/sing-box/releases/tag/v1.14.11) 与 [Xray-core v26.12.22](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22)。Xray 在 go.mod 中按该标签的提交 cb0b20ee851d 固定为 Go 伪版本。
- `python3 tools/prepare.py` 校验 go.sum、复制官方模块，在仓库本地的 .kernels 目录应用 patches 下的修改，再生成 go.work。请保持 Go 工作区模式开启。已有的非生成 go.work 会被保留并提示改用独立工作树。若依赖或补丁变化，重新执行准备步骤。
- sing-box 的适配包括用户替换接口，sing-vmess 和 sing-quic 同步更新活跃用户表。Xray 增加停止监听并允许已接收连接排空的入口。Mieru 适配位于 internal/kernel/singbox/mieru，保留旧实现的来源说明。Xray 旧格式 servers 和 vnext 会被转换，多服务器或多凭据请先拆成独立出口。
- 工作流每周比对官方稳定版本并运行当前锁定版本的回归测试。发现新版本会提示人工审查。更新时在单独分支固定版本、复核补丁、执行 `make test integration build-all` 后再做灰度。不会自动更新生产二进制。

## 出口与检测

1. 先升级 Go Node、Gateway 与 Panel，确认目标节点均已使用支持快捷规则的版本。升级前保留旧二进制和路由版本。回退时先移除快捷规则并等节点同步。
2. 选择初级套餐独占的节点分组。按可识别的域名限制 ChatGPT、Claude 和 Gemini。直连 IP 或无法识别域名的连接可能不命中。共用分组会影响组内所有账户。
3. WARP 需预装并保持系统默认路由适用于其他节点。先在目标机器检查 `ip link show CloudflareWARP`，按实际网卡名配置，核对服务账户权限、IPv4/IPv6 和出站。所选落地节点使用同名网卡，已有更具体的出口规则仍优先。取消勾选恢复原出口。主机缺少网卡、网卡未启用或为回环时，Node 会拒绝新配置。网卡存在不保证能正常访问外网。
4. 在 Panel 的出口检测中创建并绑定探针，准备本机 `unlock-test -m 4`，确认输入 `0 11` 后有 Netflix、Disney+、YouTube Premium 等服务的 YES 或 NO 输出。服务端环境变量 `MICLOUD_PROBE_URL` 填 HTTPS 面板 API 根地址（例如 `https://panel.example.org/api`），`MICLOUD_PROBE_TOKEN` 使用专属检测密钥，用限制权限的环境文件保存。两项都不配置时不轮询。无需同时运行 service-probe.mjs。
5. 每分钟查询到期任务，正常间隔 6 小时，面板可手动复测。检测独立于用户转发和流量上报。检测进程走主机自身 IPv4 路由。若 WARP 仅绑定节点套接字，主机探针不能代表该节点的 WARP 出口，应绑定使用对应路由的独立探针。检测异常不会自动改动路由。

## 本机验证

Windows amd64，对照 main e732558。使用同机 5 轮 TestLocalLoad，每轮 256 个并发连接、5120 次 1 KiB 回显和 20 次用户更新。下表为开发期间的耗时中位数，不能作为公网吞吐量或长期稳定性保证。

| 场景 | 原版 | 升级后 |
| --- | ---: | ---: |
| Xray 本地负载 | 91.85 ms | 90.15 ms |
| sing-box 本地负载 | 91.32 ms | 86.91 ms |
| 流量处理 BenchmarkProcess | 594 µs | 625 µs |
| 限速桶更新 BenchmarkUpdateBuckets | 786 µs | 802 µs |
| 有序用户哈希 | 290 µs | 301 µs |
| 逆序用户哈希 | 671 µs | 566 µs |

微基准使用 `verify-local.ps1 -Stage Bench -Count 5`。初测流量处理耗时中位数增加约 5%。将两版测试程序分别编译后按交替顺序各测 8 轮，每轮 1 秒，1 万用户的处理耗时中位数为 596.6 和 589.7 µs，均为 35 次分配。两组耗时范围有重叠，尚未观察到可重复的退化。集成测试 TestLocalRate 在双向共用 128 KiB/s、突发 4 KiB 下核对收发字节与重复读取。上线前另行核对实际节点的连接、限速、网卡出口、流量增量和检测结果。
