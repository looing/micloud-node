# miCloud Node 机器模式

一个 Rust 进程按机器 ID 加载多个落地监听和四层转发。没有监听时只上报监控。机器注册一次即可，安装时无需选择角色。运行时不调用 Go、sing-box 或 Xray。

## 在现有站点只换一台落地机

0.2.1 支持两种机器接口。默认 `snapshot` 对接新版 Gateway。显式指定 `MICLOUD_MACHINE_API=legacy` 可对接原版 Gateway 的 v2 机器接口，沿用现有机器 ID、机器令牌、订阅和节点端口。两种模式之间不会自动切换。旧站点灰度无需部署新 Panel 或新 Gateway，也无需数据库迁移。旧版按单个节点 ID 和共享 WebAPI 密钥接入的服务器不适用。

切换单位是**一台机器上的所有直连落地监听**。先挑低流量、无旧隧道任务的一台，核对其所有启用节点。旧 Gateway 按 `type=1`、`node_type=0` 列出落地，列表不区分维护状态。旧版转发、线路独立授权和新版套餐限制不随本次切换启用。已有用户分组、限速、设备限制与支持的分组路由仍生效。请勿在旧面板对这台机器下发 Agent 运维任务或运行原来的一键部署。旧 Gateway 可能把任务交给监控连接，Rust 不执行这些任务。

### 切换前预检

1. 确认 CPU 和运行库与发行包匹配，备份旧服务配置、证书及启动状态，保留原二进制。使用同一台机器的接入令牌，不要使用用户 UUID 或全站密钥。
2. 核对 VLESS 使用 TCP、REALITY、`xtls-rprx-vision`，SNI、密钥对及 Short ID 与订阅一致。AnyTLS 使用 `cert_mode=content` 下发的 PEM 证书链和未加密私钥。仅有本机证书文件或 ACME 配置时先不要切换。预检会检查密钥与配置，证书有效期、客户端信任链和域名还需真实握手确认。
3. 反代对 `/api/v2/server/` 禁用缓存和请求体日志，保留 GET 的 JSON 请求体。旧接口通过请求体携带凭据，监控通过 WSS Bearer 鉴权。若网关丢弃 GET 请求体，预检会失败。先解决反代问题，切勿把令牌加到 URL。
4. 在临时目录解压经校验的 Linux 包，保留旧服务运行。把以下示例中的地址、机器 ID 替换成实际值。预检从当前 shell 读取可选参数，不加载 systemd 的 `local.env`。若需要可信中转地址，预检前导出相同的 `MICLOUD_TRUSTED_PROXIES`，部署前将此值写入仅 root 可读的 `/etc/micloud-node-rs/local.env`。旧版 AnyTLS 没有下发强制 PROXY 开关，限制直连还需防火墙。

```bash
sha256sum -c SHA256SUMS
./micloud-node --version
gateway=https://gateway.example.org
machine=42
args=(--panel "$gateway" --token-stdin --machine-id "$machine" --machine-api legacy)
read -rs -p 'Machine token ' token
printf '%s\n' "$token" | bash ./install-machine.sh "${args[@]}" --check
unset token
```

预检只拉取配置和用户，验证各节点的监听参数、证书、凭据和规则。它不绑定端口、不启动监控、不上报流量。**旧 Gateway 读取用户时会更新节点心跳**，面板在线不能证明服务可用。只有输出 `configuration valid`，且列出的协议、监听端口、用户数量均符合预期，才进入切换。部分配置失败、空机器、重复端口、旧自定义路由或不支持的传输都应先排查。预检不验证端口是否空闲。

### 切换与回退

保留上述 Bash 会话。示例假设原服务为 `micloud-node.service` 且原本开机自启。若使用其他服务名或启动方式，请按实际状态调整。先看旧服务的剩余计费及端口，选低峰时段。停止旧服务会断开现有连接。

```bash
old=micloud-node.service
systemctl is-active "$old"
systemctl is-enabled "$old"
sudo -v
read -rs -p 'Machine token ' token
sudo -n systemctl stop "$old" &&
    printf '%s\n' "$token" | sudo -n bash ./install-machine.sh "${args[@]}"
unset token
sudo journalctl -u micloud-node-rs -n 40 --no-pager
sudo ss -lntp
```

核对日志出现 `using Legacy API` 及 `configuration applied`，监听端口和节点 ID 符合预期。用真实订阅分别测试两个协议、用户权限、出口 IP 和流量明细。确认无误后对原本自启的旧服务执行 `sudo systemctl disable "$old"`，避免重启时争抢端口。保留旧程序与配置。更新时仍显式传入 `--machine-api legacy`。

如需回退，先停止 Rust，确认端口释放并核对待补账文件，再按原状态启动旧服务。示例最后一行仅适用于原本自启的服务。

```bash
sudo systemctl disable --now micloud-node-rs.service
sudo find -H /var/lib/micloud-node-rs -type f -name '*.json' -printf . | wc -c
sudo systemctl enable --now "$old"
```

待补账文件数大于零时保留整个状态目录。旧服务不能代为补报。恢复同一机器身份与 Rust 上报链路后再核对原批次。紧急回退可先恢复业务，勿手工重复扣量或删除待补账文件。旧服务恢复后再次验证客户端与账单。

### 灰度观察

可单独复制仓库的 [脱敏采集脚本](deploy/micloud-observe.py) 到服务器。脚本需要 Python 3，仅观察本机 systemd 状态、进程资源、计费文件计数及日志事件类别。每分钟记录一次，参数为小时数，最长 168 小时。它不写入原始日志、令牌、IP、机器 ID、账号或证书。输出仅 root 可读，重启系统后需要重新启动采集。

```bash
sudo install -m 0700 micloud-observe.py /usr/local/sbin/micloud-observe.py
sudo systemd-run --unit=micloud-observe --collect /usr/bin/python3 -I -B /usr/local/sbin/micloud-observe.py 168
sudo journalctl -u micloud-observe -n 10 --no-pager
```

输出路径为 `/var/log/micloud-observe-*.jsonl`。重点观察是否持续重启、内存或文件描述符持续增长、配置报错、监控掉线、计费文件持续堆积。分析时只分享该统计文件，另行记录客户端问题的发生时间和协议。

## 全站迁移到新版 snapshot 接口（单机灰度跳过）

1. 备份数据库、当前节点参数和凭据。在测试环境将 Panel、Gateway、Node 都切到 `codex/machine-rs`。先用 Panel 的 Flyway 执行 V24 至 V26，确认 `user.blocked_services` 和 `ss_node.relay_forward` 存在，再部署 Gateway 和 Panel。旧购买记录默认保留原有访问权限。
2. 在「服务器管理」建立一台测试机器。「机器接入」填写 Gateway 的 HTTPS 根地址，例如 `https://gateway.example.org`。网关前的反向代理应允许 `/api/v2/server/machine/agent` 的 WebSocket 升级，并转发 Authorization。
3. 在「节点管理」选择协议、绑定机器、填写用户连接地址和端口。仅当公网端口与机器监听端口不同才勾选单独设置服务端口。每台机器上的所有节点和转发入口使用独立端口。落地服务器地址须可从入口直接到达。TLS 模式提供完整 PEM 证书链、对应未加密私钥和匹配证书的 SNI。中转订阅仍使用落地的 SNI。
4. 迁移前逐台核对全部启用的节点。旧版 WS、gRPC、ECH、Mux、自定义出站 JSON、请求头取 IP、非内容型证书等设置需要先处理。将出站迁到分组路由，确认提示后再保存。旧线路不会自动改写或接管。请避免同时启用同端口的两套服务。
5. 先确认测试机器版本显示为 `rust/0.2.1`，再用真实客户端验证直连、入口、套餐、出口 IP 和账单。若失败，停用测试服务，恢复之前保存的节点配置，再启用原服务。旧版节点的安装包与配置保持独立。切回旧版前确认待重传的计费文件已处理。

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

## 组合线路和真实 IP（组合线路需新版）

在「批量组合」选择三台入口和十二个落地节点，例如六台落地每台挂两个协议。每台入口从所选起始端口按落地顺序分配，得到最多 36 条线路。重复、同机或冲突的组合会跳过。可关闭落地的「加入订阅」，保留运行状态。转发依赖落地的协议、分组、地址、监听端口和计费倍率。停用或维护落地时对应转发也停止下发。转发变化可能中断已有连接。

### 中转线路独立授权

先完成 V26 迁移并升级所有 Gateway 和 Rust 落地，再开启「指定分组」。入口默认继承落地权限。指定分组后，用户须同时有落地权限并命中至少一个线路分组。例如落地允许基础和高级，香港一继承，香港二只选高级。基础用户即使得到香港二的地址，使用自己的凭据也无法建立代理会话。共享他人的有效凭据属于账号共享，仍按凭据所属用户鉴权。

同一落地、相同分组集合的线路共用一个内部端口，复用落地的用户索引、流量账单和出口策略。内部端口由 Panel 在 24000–31999 分配，编辑后核对最新端口。仅向对应入口放行该 TCP 端口（Hysteria 2 用 UDP），落地的 PROXY 信任范围只填实际入口源地址。切换策略后等入口和落地都收到新快照再验收。未同步的机器会保留旧策略，紧急收权限时应先停用入口并确认旧连接已关闭。禁止将受限线路手工指向普通落地端口。

入口只接收转发目标。TCP 入口发送 PROXY v2，落地可接收可信来源的 v1 或 v2。UDP 入口逐包发送 PROXY v2。Linux 合并接收多个 UDP 报文时，落地会逐包解析并还原各自的边界。来自可信 IP 的连接必须带有效头，其他来源默认按直连处理。勾选「只允许可信代理接入」后，TCP 和 Hysteria 2 节点均拒绝普通直连。可信网段不能为 /0。请在开放入口前配置好落地的可信网段，并按需设置防火墙。

## 套餐与出口（套餐服务限制需新版）

在商品每个周期的「限制访问的服务」中，给初级套餐勾选 AI、影视流媒体，需要时再勾选 YouTube 和 TikTok。中高级套餐保留允许访问的类别。激活时应用购买快照，历史用户不会因修改商品自动被限制。影视流媒体含 Netflix、Disney+ 和 HBO / Max。先匹配代理请求中的目标域名。套餐有限制时，还检查 TCP 首次 HTTP 请求的 Host 和能读取的 TLS ClientHello SNI，最多缓存 32 KiB。域名识别无法覆盖所有纯 IP、ECH、QUIC 或未收录的域名，不能保证识别所有第三方访问。允许访问也不保证第三方服务接受当前地区的出口。

套餐拒绝优先，随后按分组路由顺序取首条匹配规则。可按域名、后缀、IP 网段、服务分类和 TCP / UDP 筛选。可放行、拒绝、指定 Linux 网卡或走 SOCKS5。SOCKS5 可再指定连接代理的网卡，仅支持 TCP，遇到 UDP 请求会拒绝。网卡名或代理不可用时不会自动回落到默认出口。需要 UDP 的服务请为 UDP 单独指定可用的直连网卡。示例为下发给机器的单条规则。

```json
{"allUsers":false,"groupIds":[5],"match":{"rule_set":["ai","streaming"],"network":["tcp"]},"action":"route","protocol":"direct","settings":{"bind_interface":"eth1"}}
```

用户限速和去重 IP 设备数按本机所有监听共享。设备以实际来源 IP 计数，同一个 NAT 下的设备共享 IP。没有跨机器全局计数。

## 上线检查

- 新版快照模式只为实际绑定成功的节点和四层入口上报心跳。旧接口的心跳有上述差异。两种模式拉取配置遇到 HTTP 401 或 403 均立即停止监听。其他错误会保留上次有效配置并重试。
- 默认拒绝直连回环、内网、链路本地、组播等目标，同时检查 TCP 域名解析结果和 UDP 对端。内网业务需要逐项评估，可在 local.env 的 MICLOUD_PRIVATE_TARGETS 用逗号分隔必要的 CIDR。不可填写全网。链路本地和云元数据地址不接受例外。配置的 SOCKS5 服务器和中转上游属于管理员指定的基础设施，SOCKS5 远端域名解析结果需由该出口自行限制。生产机器还应配置云防火墙，隔离管理面和元数据服务。
- 普通 TCP 代理会话连续 300 秒无双向业务数据会关闭。所有待计费流量先按节点生成不可变批次再发起网络请求。重试时沿用原批次号，仅重发计费部分。监控状态目录容量和过期批次，未确认的文件不得清空。上报失败时检查权限、数据库、所属机器及日志，修复后核对一次扣费。
- 使用人工下发的证书时，由运维监控有效期并在到期前更新，验证完整链、私钥、域名和客户端握手。正式变更前保留原三端版本与数据库备份。

## 运维和复测

启动时拉取配置。WSS 每 10 秒发送 CPU、内存、磁盘及网络等样本。新版接收版本变化通知，另有 60 秒兜底刷新。旧版约每 60 秒轮询机器列表、各节点配置及用户，整轮最多 45 秒、64 MiB。任一步失败均不应用半份配置。旧接口无法保证多次读取来自同一数据库版本，紧急撤权应额外核对实际连接。旧版上报请求体上限为 1 MiB。配置验证或预绑定失败会保留当前监听并重试，连续超过 180 秒无有效快照后停止监听。每 30 秒按落地节点上报流量、在线人数与 IP。非空计费批次先落盘再发送，重试使用相同批次号。异常断电可能损失尚未落盘的当前周期数据。

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --features interop --test interop
python3 -I -B tests/observe.py
python3 tests/machine_smoke.py target/release/micloud-node
```

互通测试单独使用 Go 客户端。Linux 回环脚本使用模拟 Gateway、36 个 VMess / VLESS 监听、共享 1 万名用户和 100 条 VLESS 连接，检查监控、版本变更、撤权及计费。RSS 仅代表该测试负载，不能推算生产吞吐或相对旧版的降幅。
