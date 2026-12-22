# miCloud Node 机器模式

一个 Rust 进程按机器 ID 加载多个落地监听和四层转发。没有监听时只上报监控。机器注册一次即可，安装时无需选择角色。运行时不调用 Go、sing-box 或 Xray。

## 分批切换

1. 备份数据库、当前节点参数和凭据。在测试环境将 Panel、Gateway、Node 都切到 `codex/machine-rs`。先用 Panel 的 Flyway 执行 V24 至 V26，确认 `user.blocked_services` 和 `ss_node.relay_forward` 存在，再部署 Gateway 和 Panel。旧购买记录默认保留原有访问权限。
2. 在「服务器管理」建立一台测试机器。「机器接入」填写 Gateway 的 HTTPS 根地址，例如 `https://gateway.example.org`。网关前的反向代理应允许 `/api/v2/server/machine/agent` 的 WebSocket 升级，并转发 Authorization。
3. 在「节点管理」选择协议、绑定机器、填写用户连接地址和端口。仅当公网端口与机器监听端口不同才勾选单独设置服务端口。每台机器上的所有节点和转发入口使用独立端口。落地服务器地址须可从入口直接到达。TLS 模式提供完整 PEM 证书链、对应未加密私钥和匹配证书的 SNI。中转订阅仍使用落地的 SNI。
4. 迁移前逐台核对全部启用的节点。旧版 WS、gRPC、ECH、Mux、自定义出站 JSON、请求头取 IP、非内容型证书等设置需要先处理。将出站迁到分组路由，确认提示后再保存。旧线路不会自动改写或接管。请避免同时启用同端口的两套服务。
5. 先确认测试机器版本显示为 `rust/0.2.0`，再用真实客户端验证直连、入口、套餐、出口 IP 和账单。若失败，停用测试服务，恢复之前保存的节点配置，再启用原服务。旧版节点的安装包与配置保持独立。切回旧版前确认待重传的计费文件已处理。

## 构建及安装

在与目标服务器 CPU 架构及 glibc 兼容的 Linux 上构建。安装端使用 Bash、tar、sha256sum 和 systemd。

```sh
cargo build --release --locked
bash deploy/package.sh target/release/micloud-node
```

生成 `micloud-node-rs-linux-<架构>.tar.gz`。将可信安装包放在 Panel 主机的只读目录中，在 **Panel 后端进程** 设置 `MICLOUD_NODE_BUNDLE` 为此文件的绝对路径。当前一个 Panel 进程使用一种架构的安装包。通过「服务器管理 → SSH → 部署 Rust 机器服务」传输。同一 SSH 连接传入令牌及安装包，校验摘要后安装。需要 root 或免密 sudo。安装会重启已有的同身份 Rust 服务，遇到运行中的旧服务或不同机器 ID 会中止。安装成功仅表示 systemd 已启动，请继续检查监听和用户连接。

也可在目标机解压已验证的安装包，在该目录手动运行以下命令。先完成 sudo 认证，以免占用令牌输入。

```sh
sudo -v
read -rs -p 'Machine token ' token
printf '%s\n' "$token" | sudo -n bash ./install-machine.sh --panel https://gateway.example.org --token-stdin --machine-id 42
unset token
systemctl status micloud-node-rs
journalctl -u micloud-node-rs -n 80 --no-pager
```

服务从 `/etc/micloud-node-rs/machine.env` 读取 `MICLOUD_GATEWAY`、`MICLOUD_MACHINE_ID`、`MICLOUD_TOKEN`。不要将令牌提交到代码仓库或拼入 URL。自定义配置放在仅 root 可读的 `/etc/micloud-node-rs/local.env`，修改后重启服务。状态目录为 `/var/lib/micloud-node-rs`。

```ini
MICLOUD_BIND=0.0.0.0
MICLOUD_TRUSTED_PROXIES=192.0.2.10/32,192.0.2.11/32,192.0.2.12/32
```

示例为文档专用地址。换成入口连接落地时的**实际源 IP**，仅直连时省略可信列表。使用非 systemd 启动时可用 `MICLOUD_STATE` 指定持久化目录，默认是当前工作目录下的 `micloud-state`。

## 一期协议

| 选择 | 支持范围 | 约束 |
| --- | --- | --- |
| VMess | TCP 传输，TLS 可选，TCP / UDP 目标 | AEAD，AES-128-GCM 或 ChaCha20-Poly1305，alterId 为 0 |
| VLESS | TCP 传输，标准模式支持 TCP / UDP 目标 | 可选 TLS 或 REALITY。无 TLS 时流量为明文 |
| VLESS + REALITY | 填写 SNI，生成密钥对和 Short ID | 鉴权失败即关闭，不提供伪装站回落。仅支持单条 TLS 记录内的 ClientHello |
| Vision | VLESS 的可选流控 | 需要 TLS 或 REALITY，仅 TCP 目标 |
| Trojan | TLS，TCP / UDP 目标 | 使用标准 Trojan |
| AnyTLS | TLS，多路 TCP 流 | 可选填充方案，暂不支持 UDP over TCP 扩展 |
| Mieru | v3 默认 TCP 传输，TCP 和 UDP 目标 | 使用用户名提示，不支持 UDP 底层传输或自定义流量模式 |
| Hysteria 2 | QUIC / UDP 监听，TCP 与 UDP 目标 | 使用无混淆模式，无端口跳跃 |

## 组合线路和真实 IP

在「批量组合」选择三台入口和十二个落地节点，例如六台落地每台挂两个协议。每台入口从所选起始端口按落地顺序分配，得到最多 36 条线路。重复、同机或冲突的组合会跳过。可关闭落地的「加入订阅」，保留运行状态。转发依赖落地的协议、分组、地址、监听端口和计费倍率。停用或维护落地时对应转发也停止下发。转发变化可能中断已有连接。

### 中转线路独立授权

先完成 V26 迁移并升级所有 Gateway 和 Rust 落地，再开启「指定分组」。入口默认继承落地权限。指定分组后，用户须同时有落地权限并命中至少一个线路分组。例如落地允许基础和高级，香港一继承，香港二只选高级。基础用户即使得到香港二的地址，使用自己的凭据也无法建立代理会话。共享他人的有效凭据属于账号共享，仍按凭据所属用户鉴权。

同一落地、相同分组集合的线路共用一个内部端口，复用落地的用户索引、流量账单和出口策略。内部端口由 Panel 在 24000–31999 分配，编辑后核对最新端口。仅向对应入口放行该 TCP 端口（Hysteria 2 用 UDP），落地的 PROXY 信任范围只填实际入口源地址。切换策略后等入口和落地都收到新快照再验收。未同步的机器会保留旧策略，紧急收权限时应先停用入口并确认旧连接已关闭。禁止将受限线路手工指向普通落地端口。

入口只接收转发目标。TCP 入口发送 PROXY v2，落地可接收可信来源的 v1 或 v2。UDP 入口逐包发送 PROXY v2。Linux 合并接收多个 UDP 报文时，落地会逐包解析并还原各自的边界。来自可信 IP 的连接必须带有效头，其他来源默认按直连处理。勾选「只允许可信代理接入」后，TCP 和 Hysteria 2 节点均拒绝普通直连。可信网段不能为 /0。请在开放入口前配置好落地的可信网段，并按需设置防火墙。

## 套餐与出口

在商品每个周期的「限制访问的服务」中，给初级套餐勾选 AI、影视流媒体，需要时再勾选 YouTube 和 TikTok。中高级套餐保留允许访问的类别。激活时应用购买快照，历史用户不会因修改商品自动被限制。影视流媒体含 Netflix、Disney+ 和 HBO / Max。先匹配代理请求中的目标域名。套餐有限制时，还检查 TCP 首次 HTTP 请求的 Host 和能读取的 TLS ClientHello SNI，最多缓存 32 KiB。域名识别无法覆盖所有纯 IP、ECH、QUIC 或未收录的域名，不能保证识别所有第三方访问。允许访问也不保证第三方服务接受当前地区的出口。

套餐拒绝优先，随后按分组路由顺序取首条匹配规则。可按域名、后缀、IP 网段、服务分类和 TCP / UDP 筛选。可放行、拒绝、指定 Linux 网卡或走 SOCKS5。SOCKS5 可再指定连接代理的网卡，仅支持 TCP，遇到 UDP 请求会拒绝。网卡名或代理不可用时不会自动回落到默认出口。需要 UDP 的服务请为 UDP 单独指定可用的直连网卡。示例为下发给机器的单条规则。

```json
{"allUsers":false,"groupIds":[5],"match":{"rule_set":["ai","streaming"],"network":["tcp"]},"action":"route","protocol":"direct","settings":{"bind_interface":"eth1"}}
```

用户限速和去重 IP 设备数按本机所有监听共享。设备以实际来源 IP 计数，同一个 NAT 下的设备共享 IP。没有跨机器全局计数。

## 上线检查

- 0.2.0 需配套使用机器模式的 Gateway。只有实际绑定成功的节点和四层入口才随监控上报心跳。拉取快照返回 401 或 403 时立即停止监听，网络异常则保留上次有效配置并重试。旧的节点 API、旧隧道及 Agent 远程命令不参与这条链路。先在独立机器灰度，避免混用旧 Gateway。
- 默认拒绝直连回环、内网、链路本地、组播等目标，同时检查 TCP 域名解析结果和 UDP 对端。内网业务需要逐项评估，可在 local.env 的 MICLOUD_PRIVATE_TARGETS 用逗号分隔必要的 CIDR。不可填写全网。链路本地和云元数据地址不接受例外。配置的 SOCKS5 服务器和中转上游属于管理员指定的基础设施，SOCKS5 远端域名解析结果需由该出口自行限制。生产机器还应配置云防火墙，隔离管理面和元数据服务。
- 普通 TCP 代理会话连续 300 秒无双向业务数据会关闭。所有待计费流量先按节点生成不可变批次再发起网络请求。重试时沿用原批次号，仅重发计费部分。监控状态目录容量和过期批次，未确认的文件不得清空。上报失败时检查权限、数据库、所属机器及日志，修复后核对一次扣费。
- 使用人工下发的证书时，由运维监控有效期并在到期前更新，验证完整链、私钥、域名和客户端握手。正式变更前保留原三端版本与数据库备份。

## 运维和复测

启动时拉取机器快照。默认 WSS 每 10 秒发送 CPU、内存、磁盘及网络等样本，收到配置或用户版本变化后重新获取快照。每 60 秒兜底刷新。配置验证或预绑定失败会保留当前监听并重试，连续超过 180 秒无有效快照后停止监听。每 30 秒按落地节点上报流量、在线人数与 IP。非空计费批次先落盘再发送，重试使用相同批次号。异常断电可能损失尚未落盘的当前周期数据。

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --features interop --test interop
python3 tests/machine_smoke.py target/release/micloud-node
```

互通测试单独使用 Go 客户端。Linux 回环脚本使用模拟 Gateway、36 个 VMess / VLESS 监听、共享 1 万名用户和 100 条 VLESS 连接，检查监控、版本变更、撤权及计费。RSS 仅代表该测试负载，不能推算生产吞吐或相对旧版的降幅。
