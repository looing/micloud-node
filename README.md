# miCloud Node

原 Xboard-Node，支持 miCloud Gateway 的节点服务和独立监控 Agent。新装使用 `micloud-node.service`、`/etc/micloud-node` 和 `/usr/local/bin/micloud-node`。旧服务沿用原名称与目录，避免生成第二套实例。管理命令仍为 `xbctl`。发布同时提供新旧二进制文件名，下载与升级使用 [looing/micloud-node](https://github.com/looing/micloud-node)。

先发布包含两种文件名的版本，再启用新版安装脚本和 Panel 快捷部署。旧版 xbctl 内置旧仓库地址。若原地址不可用，使用新仓库的安装脚本执行 `sudo bash install.sh upgrade`，保留原配置。新装可显式指定同一版本的本地二进制文件。

Node backend for [Xboard](https://github.com/cedar2025/Xboard). Supports `sing-box` / `xray-core` dual kernels.

> **Disclaimer**: This project is for educational and learning purposes only.

## 从源码构建

需要 Go 1.27、Git 和 Python 3。首次检出或更新依赖、补丁后先执行 `python3 tools/prepare.py`，Windows 可用 `python tools/prepare.py`。`make build-linux`、`make build-linux-arm64`、`make test integration` 和 `verify-local.ps1` 已包含准备步骤。运行发布的二进制不需要 Python。详见[内核维护、验证和出口设置](KERNEL-UPGRADE.md)。

## Features

- Protocols: V2Ray family, Trojan, Shadowsocks, Hysteria2, TUIC, AnyTLS
- Sync: WebSocket push + REST polling dual channel
- User controls: speed limit, device limit, alive-IP tracking, hot update
- Deploy modes: machine mode for Gateway, standalone mode for local use
- Multi-instance: single process binding multiple machine bindings

## Install

### Installer (Linux systemd)

```bash
curl -fsSL https://raw.githubusercontent.com/looing/micloud-node/main/install.sh -o install.sh
# Review the script before running it. Use the Gateway URL and the token of the assigned server.
sudo -v
read -rs -p 'Machine token: ' token
printf '%s\n' "$token" | sudo -n bash install.sh --mode machine --panel https://panel.example.com --token-stdin --machine-id 1
unset token
```

## xbctl

Run `xbctl` after installation for help. Common commands:

```bash
xbctl list                          # list all instances
xbctl status                        # running status
printf '%s\n' "$machine_token" | xbctl bind add-machine --panel-url URL --token-stdin --machine-id 1
xbctl bind remove-machine --panel URL --machine-id 1
xbctl service restart
```

## Configuration

Gateway accepts machine bindings only. Before upgrading, assign existing nodes to a server in Panel, back up the configuration and remove legacy bindings with `xbctl bind remove-node --panel URL --node-id ID`. Bind the server by machine ID and token. See `config.yml.example`.

Machine configuration and users are pushed via WSS with HTTPS fallback. Accounting reports use HTTPS. The machine agent sends server metrics over its own WSS connection. Forward WebSocket upgrades on both `/api/v2/server/machine/ws` and `/api/v2/server/machine/agent`.

## Extensions

- Custom routes: [docs-custom-routes.md](docs-custom-routes.md)
- Custom outbounds: [docs-custom-outbounds.md](docs-custom-outbounds.md)
- DNS providers (ACME DNS-01): [docs-dns-providers.md](docs-dns-providers.md)

## License

MPL-2.0.
