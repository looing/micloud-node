# Custom Outbounds

## Quick Example

A single settings format works on both Xray and sing-box kernels — Xboard-Node
translates it into each kernel's native structure at config generation time.

```json
{
  "custom_outbounds": [
    {
      "tag": "local-socks",
      "protocol": "socks",
      "settings": {"server": "127.0.0.1", "server_port": 1080}
    },
    {
      "tag": "warp",
      "protocol": "wireguard",
      "settings": {
        "server": "162.159.195.1",
        "server_port": 2408,
        "private_key": "aMzA...",
        "peer_public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
        "local_address": ["172.16.0.2/32"],
        "reserved": [0, 0, 0]
      }
    }
  ]
}
```

## Unified Settings Format

| Protocol | Unified fields (`settings`) |
|----------|------------------------------|
| socks / http | `server`, `server_port`, `username`, `password` |
| vmess | `server`, `server_port`, `uuid`, `alter_id`, `security` |
| vless | `server`, `server_port`, `uuid`, `flow` |
| trojan | `server`, `server_port`, `password` |
| shadowsocks | `server`, `server_port`, `method`, `password` |
| wireguard | `private_key`, `peer_public_key`, `server`, `server_port`, `local_address`, `allowed_ips`, `reserved`, `mtu`, `persistent_keepalive_interval` |
| direct | `bind_interface` (egress-only direct outbound; sing-box `type: direct`, Xray `protocol: freedom`). Xray-only freedom options (`domainStrategy`, `redirect`, `fragment`) are rejected for sing-box |
| all protocols | `bind_interface` (egress network interface, e.g. `eth0`) |

`bind_interface` pins the outbound's dialer to a network interface: sing-box uses
its native top-level `bind_interface` dialer option (endpoints included); Xray
maps it to `streamSettings.sockopt.interface` (Linux `SO_BINDTODEVICE`). An
explicit `streamSettings.sockopt.interface` wins over `bind_interface`; when a
static entry already has a top-level `streamSettings`, a missing
`sockopt.interface` is filled in from `bind_interface`.

TLS / transport use a unified `tls` / `transport` object (sing-box field names);
the Xray kernel maps them onto `streamSettings` / `tlsSettings` / `wsSettings` /
`grpcSettings` automatically. A `tls` object without `enabled` is treated as
enabled on both kernels (sing-box would otherwise silently downgrade to
plaintext).

## Kernel Translation

| Input | Xray kernel | Sing-box kernel |
|-------|-------------|-----------------|
| Unified flat settings | Translated to `settings.servers` / `vnext` + `streamSettings` | Used as-is (flat top-level fields) |
| Unified `direct` | `protocol: "freedom"`; `bind_interface` → `streamSettings.sockopt.interface` | `type: "direct"`; `bind_interface` stays flat |
| WireGuard | Translated to `settings.secretKey` + `peers[].publicKey/endpoint` | Emitted as a top-level **endpoint** (sing-box 1.13 removed the WireGuard outbound) |
| Xray-native `{"servers": [...]}` / `{"vnext": [...]}` | Kept unchanged | Flattened to `server` / `server_port` / ... |
| Xray `streamSettings` | Kept unchanged | Converted to `tls` / `transport` |

sing-box-only protocols (tuic / hysteria2 / anytls / naive / mieru) are always
written with native sing-box fields; no translation is applied.

An outbound tagged `direct` replaces the built-in direct fallback on both
kernels (sing-box `route.final`, Xray first outbound — moved to index 0).

WireGuard entries written through `kernel.custom_outbound` or
`kernel.custom_config.outbounds` are also migrated to `endpoints` when the
kernel is sing-box, with a warning in the log.

WireGuard on the sing-box kernel requires both the `with_wireguard` build tag
(endpoint registration) and the `with_gvisor` build tag (gVisor userspace
network stack). `make build-linux` and the Dockerfile already pass them; a
binary built with a bare `go build` rejects WireGuard endpoints at startup with
"WireGuard is not included in this build" or "gVisor is not included in this
build". Node startup now pre-checks this and fails early with rebuild
instructions instead.

Xray keeps WireGuard `reserved` at the device level; when the kernel is xray,
validation rejects configurations whose peers declare different `reserved`
values. Transports without a mapping (`quic`, `kcp`, `tcp` with http header
obfuscation) log a warning and fall back to plain TCP.

## Core Fields

| Field | Required | Description |
|-------|----------|-------------|
| `tag` | ✅ | Outbound tag, referenced in routes |
| `protocol` | ✅ | Protocol type |
| `settings` | ✅ | Unified or kernel-native settings |
| `proxy_tag` | ❌ | Chain to another outbound (Xray `proxySettings`, sing-box `detour`; unsupported on sing-box `direct` and on the sing-box WireGuard endpoint together with `listen_port`) |

## Application Order

1. Structured `custom_route_rules` (highest priority)
2. Raw `custom_routes`
3. Built-in blocklist rules
4. Panel routes

## Best Practices

- **Prefer** `custom_outbounds`: panel-managed, cross-kernel compatible
- `kernel.custom_outbound` (config.yml) accepts the same unified `settings`
  object and goes through the same translation, including the unified
  `proxy_tag` mapping; `protocol: direct` entries work even without `settings`
  (top-level `bind_interface` / `proxy_tag` accepted). Native entries written
  with kernel fields (e.g. sing-box `type:` without `protocol:`) pass through
  unchanged
- **Use** `kernel.custom_config` only: when native fields are needed
  (e.g. load balancing, rule_sets, or endpoints for exotic setups)

`custom_outbound` / `custom_route` are `kernel` fields of config.yml and only
work there. The file referenced by `kernel.custom_config` is kernel-native:
write `outbounds` / `endpoints` / `route.rules` (sing-box) or `outbounds` /
`routing.rules` (xray) inside it — unified keys or `settings`-wrapped
outbounds placed in that file are ignored or rejected by the kernel.
