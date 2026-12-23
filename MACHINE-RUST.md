# miCloud Node 机器模式

一个 Rust 进程按机器 ID 加载多个落地监听和四层转发。没有监听时只上报监控。机器注册一次即可，安装时无需选择角色。运行时不调用 Go、sing-box 或 Xray。

## 已有 Rust Node 一键升级

适用于由机器模式安装脚本安装的 `micloud-node-rs.service`。从同一份 Release 下载与 `uname -m` 对应的 `.run` 和 `SHA256SUMS`。在两者所在目录执行以下命令。核对来源后再使用 root 权限运行。

```bash
file="micloud-node-rs-upgrade-linux-$(uname -m).run"
grep -F "  $file" SHA256SUMS | sha256sum -c - && sudo bash "./$file"
```

如果已经解压新版完整安装包，直接运行 `sudo bash install-rust-node.sh --upgrade` 即可。两种方式都可以在末尾加 `--check` 仅预检。已经使用 root 登录时可省略 sudo。无需重新输入 Gateway、机器 ID、令牌或 API 模式。

- systemd 按原顺序读取 `/etc/micloud-node-rs/machine.env` 和可选的 `local.env`。升级程序只替换 `/usr/local/bin/micloud-node-rs`，保留原服务文件、开机启用状态和数据目录。请先确认新配置与版本兼容。旧 Gateway 预检可能更新节点心跳。
- 预检失败时不切换。相同程序跳过重启。升级前会显示旧程序的备份路径，位于同一目录。服务原本已停止时保持停止。运行中的服务会重启，短暂中断本机所有节点连接。
- 程序通过 systemd 本次启动的日志确认配置已生效。如果重启失败、进程反复退出或 180 秒内没有看到 `configuration applied`，升级脚本会尝试恢复备份并重启原服务。需要 systemd-run、journalctl、flock 和可用的 systemd 日志。升级完成后仍需用客户端验证实际业务。
- 初次迁移 Go Node 或更换机器身份时使用下方安装流程。不要用首次安装命令覆盖现有机器配置。

## 在现有站点只换一台落地机

0.3.6 支持两种机器接口。默认 `snapshot` 对接新版 Gateway。显式指定 `MICLOUD_MACHINE_API=legacy` 可对接原版 Gateway 的 v2 机器接口，沿用现有机器 ID、机器令牌、订阅和节点端口。两种模式之间不会自动切换。旧站点灰度无需部署新 Panel 或新 Gateway，也无需数据库迁移。旧版按单个节点 ID 和共享 WebAPI 密钥接入的服务器不适用。

切换单位是**一台机器上的所有直连落地监听**。先挑低流量、无旧隧道任务的一台，核对其所有启用节点。旧 Gateway 按 `type=1`、`node_type=0` 列出落地，列表不区分维护状态。旧版转发、线路独立授权和新版套餐限制不随本次切换启用。已有用户分组、限速、设备限制与支持的分组路由仍生效。请勿在旧面板对这台机器下发 Agent 运维任务或运行原来的一键部署。旧 Gateway 可能把任务交给监控连接，Rust 不执行这些任务。

### 切换前预检

Linux 包解压后，在目录内运行 `bash install-rust-node.sh legacy --check`。依次输入 Gateway 根域名、数字机器 ID 和机器令牌。默认只预检，两个身份字段都隐藏输入。完成下列核对并停用旧服务后，运行 `bash install-rust-node.sh legacy --install` 会再次预检，输入 `yes` 才执行安装。以下为详细步骤及非交互式脚本用法。

1. 确认 CPU 和运行库与发行包匹配，备份旧服务配置、证书及启动状态，保留原二进制。使用同一台机器的接入令牌，不要使用用户 UUID 或全站密钥。
2. 核对每个节点的传输、TLS、密钥和订阅一致。使用 REALITY 时检查 SNI、密钥对及 Short ID。使用 ECH 时下发内联 ECH KEYS。证书支持 PEM、Cloudflare DNS-01 或 HTTP-01，详见下方说明。预检只做本地配置检查，无法确认 DNS 令牌的实际权限、签发结果、端口或客户端信任链。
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

预检拉取机器配置和用户，并读取已指定的网络策略，验证各节点的监听参数、证书、凭据和规则。它不绑定端口、不启动监控、不上报流量。**旧 Gateway 读取用户时会更新节点心跳**，面板在线不能证明服务可用。只有输出 `configuration valid`，且列出的协议、监听端口、用户数量均符合预期，才进入切换。部分配置失败、空机器、重复端口、旧自定义路由或不支持的传输都应先排查。预检不验证端口是否空闲。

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

核对日志出现 `using Legacy API` 及 `configuration applied`，监听端口和节点 ID 符合预期。用真实订阅分别测试两个协议、用户权限、出口 IP 和流量明细。确认无误后对原本自启的旧服务执行 `sudo systemctl disable "$old"`，避免重启时争抢端口。保留旧程序与配置。后续使用 `--upgrade` 自动沿用当前 API 模式。

如需回退，先停止 Rust，确认端口释放并核对待补账文件，再按原状态启动旧服务。示例最后一行仅适用于原本自启的服务。

```bash
sudo systemctl disable --now micloud-node-rs.service
sudo find -H /var/lib/micloud-node-rs -type f -name '*.json' -printf . | wc -c
sudo systemctl enable --now "$old"
```

待补账文件数大于零时保留整个状态目录。旧服务不能代为补报。恢复同一机器身份与 Rust 上报链路后再核对原批次。紧急回退可先恢复业务，勿手工重复扣量或删除待补账文件。旧服务恢复后再次验证客户端与账单。

### 运行日志

在 `/etc/micloud-node-rs/local.env` 中按需设置以下三项，默认为下列值。保留已有配置，修改后重启服务会断开本机现有连接。

```ini
MICLOUD_LOG_LEVEL=warn
MICLOUD_LOG_ACCESS=false
MICLOUD_LOG_SUMMARY_INTERVAL=60
```

| 等级 | 连接日志 |
| --- | --- |
| error | 监听接收错误。保留启动、配置生效、监控与计费等服务诊断，供升级和故障排查使用。 |
| warn | 按节点和协议汇总非零异常与 REALITY 转发。无事件时保持安静。 |
| info | 另报认证成功数、活动会话、在线用户和新写入待上报文件的上下行字节。 |
| debug | 增加脱敏事件样本。临时排查后恢复 warn。 |

汇总周期为 5 到 3600 秒。只有显式打开 `MICLOUD_LOG_ACCESS=true` 才会采样认证成功事件，error 等级除外。所有协议每周期共享 64 条调试和访问样本额度，队列满时舍弃样本，汇总仍计数。连接诊断不输出账号、密码、地址、目标域名或凭据。日志级别不改变服务启动确认消息。

```bash
sudo journalctl -u micloud-node-rs -f -o cat
```

- `auth_failed` 为认证失败，`handshake_failed` 和 `handshake_timeout` 为握手错误和超时，`reality_forward` 表示转到目标站，包含普通 HTTPS 请求，不能直接据此判断恶意访问或节点故障。
- `denied` 为策略拒绝，`device_limit` 为设备限制，`dns_failed` 为解析失败，`connect_failed` 和 `connect_timeout` 为连接失败和超时。`io_failed` 包括其他未分类失败。`samples_suppressed` 为舍弃的逐条样本数。
- `active_connections` 统计已认证会话，`online_users` 按节点内账号去重。复用协议的一条会话可能承载多个子流。事件可来自子流，不能相加推算失败连接比例。
- `staged_up_bytes` 和 `staged_down_bytes` 为周期内新落盘的原始字节，按上报批次更新，不包含重传。以 Gateway 的计费结果为准。

### 灰度观察

发行包包含 [脱敏采集脚本](deploy/micloud-observe.py)。脚本需要 Python 3，仅观察本机 systemd 状态、进程资源、计费文件计数及日志事件类别。每分钟记录一次，参数为小时数，最长 168 小时。它不写入原始日志、令牌、IP、机器 ID、账号或证书。输出仅 root 可读，重启系统后需要重新启动采集。

```bash
sudo install -m 0700 micloud-observe.py /usr/local/sbin/micloud-observe.py
sudo systemd-run --unit=micloud-observe --collect /usr/bin/python3 -I -B /usr/local/sbin/micloud-observe.py 168
sudo journalctl -u micloud-observe -n 10 --no-pager
```

升级包只更换 Node 程序。若已单独安装采集脚本，需替换脚本并重启采集任务。新版兼容旧日志。JSONL 的 events 按汇总内次数累计，忽略调试和访问样本，node_metrics 按节点 ID 和协议分组，在线人数和连接数取最新值。仅在本采集窗口收到汇总时才有相应数据，窗口边界和服务周期可能不同。

输出路径为 `/var/log/micloud-observe-*.jsonl`。重点观察是否持续重启、内存或文件描述符持续增长、配置报错、监控掉线、计费文件持续堆积。分析时只分享该统计文件，另行记录客户端问题的发生时间和协议。

## 全站迁移到新版 snapshot 接口（单机灰度跳过）

1. 备份数据库、当前节点参数和凭据。在测试环境将 Panel、Gateway、Node 都切到 `codex/machine-rs`。先用 Panel 的 Flyway 执行 V24 至 V26，确认 `user.blocked_services` 和 `ss_node.relay_forward` 存在，再部署 Gateway 和 Panel。旧购买记录默认保留原有访问权限。
2. 在「服务器管理」建立一台测试机器。「机器接入」填写 Gateway 的 HTTPS 根地址，例如 `https://gateway.example.org`。网关前的反向代理应允许 `/api/v2/server/machine/agent` 的 WebSocket 升级，并转发 Authorization。
3. 在「节点管理」选择协议、绑定机器、填写用户连接地址和端口。仅当公网端口与机器监听端口不同才勾选单独设置服务端口。每台机器上的所有节点和转发入口使用独立端口。落地服务器地址须可从入口直接到达。TLS 模式提供完整 PEM 证书链、对应未加密私钥和匹配证书的 SNI。中转订阅仍使用落地的 SNI。
4. 迁移前逐台核对全部启用的节点。旧版 Mux、自定义出站 JSON、请求头取 IP、文件路径证书等设置需要先处理。将出站迁到分组路由，确认提示后再保存。旧线路不会自动改写或接管。请避免同时启用同端口的两套服务。
5. 先确认测试机器版本显示为 `rust/0.3.6`，再用真实客户端验证直连、入口、套餐、出口 IP 和账单。若失败，停用测试服务，恢复之前保存的节点配置，再启用原服务。旧版节点的安装包与配置保持独立。切回旧版前确认待重传的计费文件已处理。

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

## 0.3.6 协议与传输

| 选择 | 支持范围 | 约束 |
| --- | --- | --- |
| VMess | TCP / UDP 目标，可选 TLS | AEAD，AES-128-GCM 或 ChaCha20-Poly1305，alterId 为 0。支持长度认证、全局填充和 XUDP。现有 legacy Gateway 不为 VMess 下发 REALITY 密钥 |
| VLESS | TCP / UDP 目标，可选 TLS、REALITY、VLESS Encryption | 全部关闭时为明文 |
| REALITY | 接收完整的 server_name、private_key、public_key 和 short_id | 握手目标取 `dest` 或 `server_name`，端口依次取目标中的端口、`server_port`、443。普通 HTTPS 转给该固定目标。支持分段 ClientHello 和多个 Short ID |
| Vision | VLESS 的可选流控 | 支持 TCP 与 Mux 内 XUDP，直接 UDP 命令会拒绝。支持原始 TCP + TLS 或 REALITY，也可与 VLESS Encryption 同时启用。组合模式在内层切换，保留外层传输 |
| Trojan | TLS 或 REALITY，TCP / UDP 目标 | 使用标准 Trojan |
| AnyTLS | TLS，多路 TCP 流和 UDP over TCP | 支持 `padding_scheme` 或 `paddingScheme` 字符串数组。支持 UoT v1 和 v2 的固定目标及多目标请求 |
| Mieru | v3 默认 TCP 传输，TCP 和 UDP 目标 | 使用用户名提示，不支持 UDP 底层传输或自定义流量模式 |
| Hysteria 2 | QUIC / UDP 监听，TCP 与 UDP 目标 | 无混淆或 `obfs=salamander`，密码用 `obfs-password` 且至少 4 字节。无端口跳跃和 QUIC ECH |

REALITY 每次新握手都依赖目标站的 DNS、TCP 和 TLS 1.3。部署前核对目标站和端口，避免循环指向自身。内网目标仍受 `MICLOUD_PRIVATE_TARGETS` 限制。普通 HTTPS 请求直接由目标站处理，不建立用户会话。已认证连接使用 rustls，具体 TLS 扩展、记录长度、时序和 Go 内核可能不同。时间偏差限制为 120 秒，ClientHello 最多 64 KiB、64 条记录。每个 Mux 或 UoT 通道最多保留 64 个活动流。显式配置的 WS Host 会被校验，首包解码后最多 32 KiB。

VMess、VLESS 和 Trojan 共用以下传输。来源地址只取实际连接或受信任中转的 PROXY 头。经过 CDN 时，多个请求可能从不同 IP 到达，分拆传输要保证来源一致。没有可信转发时设备统计可能看到 CDN 的 IP。

- `tcp` 或 `raw` 支持无头以及 `header.type=http` 的请求、响应模板。WebSocket 使用 `ws` 的路径及 Host。支持 `max_early_data` 和 `early_data_header_name`，也读取对应的小驼峰字段。首包可放在路径后或指定请求头中，默认关闭。
- `h2` 或 `http` 接收 HTTP/2 POST，支持路径及 Host 数组。`grpc` 用 `serviceName` 指定标准 Tun 或 TunMulti 服务，消息不压缩。
- `xhttp` 或 `splithttp` 支持 HTTP/1.1、HTTP/2 和可选 HTTP/3，模式有 `auto`、`packet-up`、`stream-up`、`stream-one`。使用默认路径会话和序号、POST 正文上传、默认填充位置。可配置 `host`、`path`、`extra.xPaddingBytes`、`scMaxEachPostBytes`、`scMaxBufferedPosts` 和 `noSSEHeader`。非默认元数据位置和自定义填充混淆仍有限制。
- VLESS Encryption 在服务端读取 Gateway 的 `decryption`，支持 `mlkem768x25519plus` 的 native、xorpub、random 配置及 1 至 8 个密钥，使用默认填充。关闭时可省略或写 `none`。启用时订阅还需匹配的客户端 encryption。Rust 解析和握手模块来自 [rust-xhttp](https://github.com/jacek4yang/rust-xhttp/tree/8de99be3ed1b9446a23763d1b6c36976177eb124)，MPL-2.0 源码和许可证随包附带。

### XHTTP 与 HTTP/3

只在 XHTTP 节点的 `networkSettings` 增加 `"http3": true`，保留现有路径和模式。也接受 `networkSettings.extra.http3`，未明确设置开关时识别 `networkSettings.alpn` 或 `tls_settings.alpn` 中的 `h3`。显式 `false` 优先。预检应显示 `XHTTP HTTP/3`。

- 此模式使用常规 TLS 证书，VLESS / VMess 设置 `tls=1`。QUIC 不支持 REALITY 或 ECH。服务器在相同端口同时监听 TCP 与 UDP。检查安全组、主机防火墙和中转的 UDP 通路。原 TCP 客户端仍可连接。
- 两种协议共用会话、用户权限和计费。UDP 绑定失败时，同一节点及参与端口互换的节点一起回退。首次启动没有旧监听可用。预检不试占端口。
- 客户端需支持 XHTTP over HTTP/3 并选择 h3。普通 TCP 反代或仅 TCP 的四层入口不会转发 QUIC。仅在 Node 开启不会修改订阅或客户端。使用机器四层转发时，新 Gateway 对启用 HTTP/3 的目标下发 `dual=true`。入口与落地均需 0.3.1 及以上。
- 组合 Vision 时设置 `flow=xtls-rprx-vision` 及有效的服务端 `decryption`。客户端应同时配置对应 flow 和 encryption，不能把服务端私钥发给客户端。原有 VLESS REALITY Vision 无需为升级增加密钥。

### 二期网络策略

未设置 `MICLOUD_NETWORK_CONFIG` 时沿用系统 DNS 与原有套餐检查。通过本地绝对路径或 HTTPS 地址启用，兼容两种机器接口。每台机器一份策略。最小示例 `network.example.json` 启用域名识别、优先 IPv4 并使用系统 DNS，无外部配置站依赖。

在解压目录中可先单独预检。命令不会安装、重启或更改服务。

```bash
MICLOUD_NETWORK_CONFIG="$PWD/network.example.json" bash install-rust-node.sh legacy --check
```

若确认采用此示例，将文件放到 `/etc/micloud-network.json`，由 root 持有，模式 0644。服务使用 DynamicUser，无法读取权限 0700 的配置目录中的普通文件。请勿在网络策略里保存令牌。保留 `/etc/micloud-node-rs/local.env` 原有内容，新增或修改一行 `MICLOUD_NETWORK_CONFIG=/etc/micloud-network.json`。环境变量变更需重启服务。预检从当前 shell 获取变量。

也可将变量指向管理员控制的 HTTPS JSON。首载失败会阻止启动，运行时每 5 分钟重读，内容未变时沿用缓存，失败保留上次有效策略。成功更新供新连接使用。策略上限 512 KiB，HTTPS 超时 10 秒，不跟随跳转，远程配置禁止私网 DNS 地址。站点引导解析使用系统 DNS。

下例展示不同上游和规则的写法。地址和证书域名均为文档占位值，部署前按实际服务替换。只保留正在使用的上游和规则。

```json
{
  "sniff": true,
  "strategy": "ipv4_first",
  "cache_size": 1024,
  "ttl_cap_secs": 600,
  "default": "primary",
  "resolvers": {
    "primary": {"protocol":"doh","address":"192.0.2.1:443","server_name":"dns.example","path":"/dns-query"},
    "second": {"protocol":"dot","address":"192.0.2.2:853","server_name":"dot.example"},
    "regional": {"protocol":"udp","address":"192.0.2.3:53"},
    "stream": {"protocol":"tcp","address":"192.0.2.4:53"}
  },
  "rules": [
    {"domain":["www.example.org"],"resolver":"second"},
    {"suffix":["example.org"],"resolver":"regional"},
    {"suffix":["example.net"],"resolver":"stream"}
  ]
}
```

- DNS 规则按顺序匹配。精确域名用 `domain`，主域及其子域用 `suffix`。每个上游独立按 TTL 缓存，负缓存最多 60 秒。TCP 与 UDP 的直连域名按此解析，失败不会回退到其他上游。控制面、四层中转和 SOCKS 服务器本身使用系统 DNS。经 SOCKS 传递的目标域名仍由对端解析。
- `strategy` 可选 `auto`、`ipv4_first`、`ipv6_first`、`ipv4_only`、`ipv6_only`。双栈 TCP 首选地址仍未连接时，250 毫秒后尝试另一地址族，明确失败会立即继续。UDP 根据本地连接结果选址，无法根据回包超时判定另一条线路更快。客户端指定 IP 时不重解析。
- `sniff` 为 true 时，检查首个 HTTP Host、TLS ClientHello SNI 和 QUIC Initial 的公开域名。仅用于套餐检查和已有 `group_routes`，不改目标地址，不记录访问域名或载荷。原目标和识别域名任意一方被拒绝时停止转发。已有指定出口优先。识别规则不能替代 Gateway 未下发的套餐数据。
- 有域名判定需求时，TCP 等待首部最多 350 毫秒再按原目标连接。较晚到达的域名若要求不同出口，会关闭连接。首部上限 32 KiB。QUIC 最多暂存 8 个未完成的数据报且合计不超过 32 KiB。无法从 ECH 获取真实内层域名，纯 IP 或没有公开域名的流量仍按原目标判断。

### TLS 证书和 ECH

- `cert_mode=content` 需要 `cert_content` 证书链和 `key_content` 未加密私钥。无本机证书路径回退。
- `cert_mode=dns` 使用 `domain`、`email`、`dns_provider=cloudflare`、`dns_env.CLOUDFLARE_DNS_API_TOKEN`。令牌需要目标区域的 Zone Read、DNS Edit 权限。仅使用目标区域授权。首次启动会建立 Let's Encrypt 账户，添加验证 TXT，等候 30 秒后请求验证并清理本次记录。支持通配符。确保机器能访问 Cloudflare 和 ACME，切换前留出签发时间。
- `cert_mode=http` 使用 HTTP-01。域名公网 TCP 80 必须能访问本机挑战端口，默认 80，可用 `http_port` 指定映射后的端口。不要和业务监听共用挑战端口。
- 自动签发使用独立的 `MICLOUD_STATE/acme` 缓存，保留该目录以便重启复用。每次配置刷新检查有效期，剩余 30 天或生命周期三分之一时续期，取较短者。签发失败时保留仍有效的证书，10 分钟后重试。首次签发前，整组监听需等证书准备好才启用。预检不发起 ACME 请求、不验证令牌、不改 DNS。
- TCP TLS 开启 `tls_settings.ech.enabled` 后使用 TLS 1.3，服务端接收内联 X25519 `ECH KEYS`，如提供 `ECH CONFIGS` 则校验一致性。订阅还要分发正确的公开配置。服务端支持不带 ECH 的普通 TLS 1.3 客户端。使用 ECH 的握手由 Verilith TLS、Rust HPKE 和已有的 ring 后端处理。

## 组合线路和真实 IP（组合线路需新版）

在「批量组合」选择三台入口和十二个落地节点，例如六台落地每台挂两个协议。每台入口从所选起始端口按落地顺序分配，得到最多 36 条线路。重复、同机或冲突的组合会跳过。可关闭落地的「加入订阅」，保留运行状态。转发依赖落地的协议、分组、地址、监听端口和计费倍率。停用或维护落地时对应转发也停止下发。转发变化可能中断已有连接。

### 中转线路独立授权

先完成 V26 迁移并升级所有 Gateway 和 Rust 落地，再开启「指定分组」。入口默认继承落地权限。指定分组后，用户须同时有落地权限并命中至少一个线路分组。例如落地允许基础和高级，香港一继承，香港二只选高级。基础用户即使得到香港二的地址，使用自己的凭据也无法建立代理会话。共享他人的有效凭据属于账号共享，仍按凭据所属用户鉴权。

同一落地、相同分组集合的线路共用一个内部端口，复用落地的用户索引、流量账单和出口策略。内部端口由 Panel 在 24000–31999 分配，编辑后核对最新端口。仅向对应入口放行该 TCP 端口（Hysteria 2 用 UDP），落地的 PROXY 信任范围只填实际入口源地址。切换策略后等入口和落地都收到新快照再验收。未同步的机器会保留旧策略，紧急收权限时应先停用入口并确认旧连接已关闭。禁止将受限线路手工指向普通落地端口。

入口只接收转发目标。TCP 入口发送 PROXY v2，落地可接收可信来源的 v1 或 v2。UDP 入口逐包发送 PROXY v2。Linux 合并接收多个 UDP 报文时，落地会逐包解析并还原各自的边界。来自可信 IP 的连接必须带有效头，其他来源默认按直连处理。勾选「只允许可信代理接入」后，TCP 和 Hysteria 2 节点均拒绝普通直连。可信网段不能为 /0。请在开放入口前配置好落地的可信网段，并按需设置防火墙。

## 套餐与出口（套餐服务限制需新版）

在商品每个周期的「限制访问的服务」中，给初级套餐勾选 AI、影视流媒体，需要时再勾选 YouTube 和 TikTok。中高级套餐保留允许访问的类别。激活时应用购买快照，历史用户不会因修改商品自动被限制。影视流媒体含 Netflix、Disney+ 和 HBO / Max。先匹配代理请求中的目标域名。套餐有限制时，还检查 TCP 首次 HTTP 请求的 Host 和能读取的 TLS ClientHello SNI，最多缓存 32 KiB。域名识别无法覆盖所有纯 IP、ECH、缺少可识别 Initial 的 QUIC 或未收录的域名，不能保证识别所有第三方访问。允许访问也不保证第三方服务接受当前地区的出口。

套餐拒绝优先，随后按分组路由顺序取首条匹配规则。可按域名、后缀、IP 网段、服务分类和 TCP / UDP 筛选。可放行、拒绝、指定 Linux 网卡或走 SOCKS5。SOCKS5 可再指定连接代理的网卡，仅支持 TCP，遇到 UDP 请求会拒绝。网卡名或代理不可用时不会自动回落到默认出口。需要 UDP 的服务请为 UDP 单独指定可用的直连网卡。示例为下发给机器的单条规则。

```json
{"allUsers":false,"groupIds":[5],"match":{"rule_set":["ai","streaming"],"network":["tcp"]},"action":"route","protocol":"direct","settings":{"bind_interface":"eth1"}}
```

用户限速和去重 IP 设备数按本机所有监听共享。设备以实际来源 IP 计数，同一个 NAT 下的设备共享 IP。没有跨机器全局计数。

## 上线检查

- 新版快照模式只为实际绑定成功的节点和四层入口上报心跳。旧接口的心跳有上述差异。机器清单或全量快照返回 HTTP 401 或 403 时，立即停止整机监听。Legacy 的单节点配置或用户请求返回 401 或 403 时，只撤销该节点。清单中已移除的节点会停止监听。
- 默认拒绝直连回环、内网、链路本地、组播等目标，同时检查 TCP 域名解析结果和 UDP 对端。内网业务需要逐项评估，可在 local.env 的 MICLOUD_PRIVATE_TARGETS 用逗号分隔必要的 CIDR。不可填写全网。链路本地和云元数据地址不接受例外。配置的 SOCKS5 服务器和中转上游属于管理员指定的基础设施，SOCKS5 远端域名解析结果需由该出口自行限制。生产机器还应配置云防火墙，隔离管理面和元数据服务。
- 普通 TCP 代理会话连续 300 秒无双向业务数据会关闭。所有待计费流量先按节点生成不可变批次再发起网络请求。重试时沿用原批次号，仅重发计费部分。监控状态目录容量和过期批次，未确认的文件不得清空。上报失败时检查权限、数据库、所属机器及日志，修复后核对一次扣费。
- 使用人工下发的证书时，由运维监控有效期并在到期前更新，验证完整链、私钥、域名和客户端握手。正式变更前保留原三端版本与数据库备份。

### 账单和运行状态

- 先部署 Panel 和 Gateway，再升级 Rust Node。Panel 保留 7 天批次去重记录，新版 Node 和 Gateway 只允许不足 6 天的批次自动重试，保留一天时钟和清理余量。机器时钟应保持同步。旧格式文件缺少生成时间，使用文件修改时间，恢复备份必须保留原始时间，无法确认时人工核对。
- 当前账单先发送，历史账单每轮最多尝试 24 笔。损坏、过期、时间过度超前或被 Gateway 以 410、422 拒绝的账单保存在状态目录的机器 ID 子目录下，扩展名为 `.hold`。观察脚本的 `pending.held` 和服务器详情展示待核对数量。先备份，再按节点、原批次号、时间与数据库及备份核对。去重记录已过期时，数据库找不到批次也不能证明未扣量。不要直接改名重发或清空文件。
- 监控通道仅发布节点状态和刷新提示。Rust 版本未开放远程命令。面板展示监听协议、端口、版本、会话数、配置错误以及可用的证书有效期。活跃会话是检查时的样本，无法替代客户端端到端测试。仅全部配置就绪时输出升级成功标记，首次签发证书仍受升级脚本等待时间限制。

## 运维和复测

启动时拉取配置。WSS 每 10 秒发送 CPU、内存、磁盘及网络等样本。新版接收版本变化通知，另有 60 秒兜底刷新。旧版约每 60 秒轮询机器列表、各节点配置及用户，整轮最多 45 秒、64 MiB。最多并发读取 3 个节点，同一次更新按关联端口成组发布。旧接口无法保证多次读取来自同一数据库版本，紧急撤权应额外核对实际连接。旧版上报请求体上限为 1 MiB。单个落地节点校验或预绑定失败时，保留该组旧配置并约每 10 秒重试。连续失败满 180 秒后在下一轮检查停止该组监听。机器清单持续不可用仍执行整机失效保护。自动证书签发在后台执行，有效的旧证书优先继续服务。每 30 秒按落地节点上报流量、在线人数与 IP。非空计费批次先落盘再发送，重试使用相同批次号。异常断电可能损失尚未落盘的当前周期数据。

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --features interop --test interop
python3 -I -B tests/observe.py
cargo build --locked --release
python3 tests/machine_smoke.py target/release/micloud-node
go build -mod=readonly -tags interop,with_utls -o target/parity-client ./tests/parity
python3 -I -B tests/parity/run.py target/release/micloud-node target/parity-client
```

协议对照脚本使用项目 go.mod 锁定的 sing-box、sing-anytls 和 sing-vmess 作为客户端和服务端基准。脚本仅连接本机回环，使用临时证书和 4,818 个模拟用户。Go 和 OpenSSL 命令仅用于测试，发布包不包含对照程序。Linux 回环脚本使用模拟 Gateway、36 个 VMess / VLESS 监听、共享 1 万名用户和 100 条 VLESS 连接，检查监控、版本变更、撤权及计费。RSS 仅代表该测试负载，不能推算生产吞吐或相对旧版的降幅。
