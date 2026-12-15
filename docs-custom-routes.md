# Custom Routes

## Quick Example

```json
{
  "custom_route_rules": [
    {
      "name": "direct-example",
      "match": {"domain_suffixes": ["example.com"]},
      "action": {"type": "direct"}
    },
    {
      "name": "block-ads",
      "match": {"domains": ["ads.example.com"]},
      "action": {"type": "block"}
    },
    {
      "name": "route-warp",
      "match": {"ip_cidrs": ["1.1.1.0/24"], "ports": ["80", "443"]},
      "action": {"type": "route", "target": "warp-out"}
    }
  ]
}
```

## Match Conditions

| Condition | Description | Example |
|-----------|-------------|---------|
| `domains` | Exact domain match | `["api.example.com"]` |
| `domain_suffixes` | Suffix match | `["example.com"]` |
| `ip_cidrs` | IP CIDR ranges | `["10.0.0.0/8"]` |
| `ports` | Port (single or range) | `["443", "8000-9000"]` |
| `networks` | Protocol | `["tcp"]` or `["udp"]` |
| `source_cidrs` | Source IP CIDR | `["192.168.1.0/24"]` |
| `source_ports` | Source port | `["1024-65535"]` |

## Action Types

| Action | Description |
|--------|-------------|
| `{"type": "direct"}` | Direct connection, bypass proxy |
| `{"type": "block"}` | Block connection |
| `{"type": "route", "target": "tag"}` | Route to specified outbound (by tag) |

## config.yml (kernel.custom_route)

`kernel.custom_route` accepts the same unified `match`/`action` shape as
`custom_route_rules` and is compiled per kernel at generation time:

```yaml
kernel:
  custom_route:
    - name: "cloudflare-via-warp"
      match:
        domain_suffixes: ["cloudflare.com"]
      action:
        type: "route"
        target: "warp"
```

Entries without both a `match` and an `action` object are treated as native
kernel rules and pass through untouched, so existing raw rules keep working.

Malformed unified entries are dropped with a warning in the log (unknown
`match` keys, no supported match conditions, missing/unsupported `action.type`,
or `route` without `target`). Semantic problems — invalid ports, networks or an
`action.target` that references an unknown outbound — fail config validation.

`geoip:` / `geosite:` prefixes are not translated per kernel: on sing-box use
native `rule_set` rules via `kernel.custom_config` instead.

## Application Order

1. Structured `custom_route_rules` (panel, highest priority)
2. Unified `kernel.custom_route` entries (config.yml, `match`/`action` form)
3. Raw `custom_routes` and native `kernel.custom_route` entries
4. Built-in blocklist rules
5. Panel routes

Rules from the custom config file (`route.rules` / `routing.rules`) are
prepended at merge time and therefore match before all of the above.

## Kernel Compatibility

| Feature | Xray | Sing-box |
|---------|------|----------|
| All match conditions | ✅ | ✅ |
| direct / block / route | ✅ | ✅ |

## Best Practices

- **Prefer** `custom_route_rules` / unified `kernel.custom_route`: cross-kernel compatible
- **Use** `custom_routes` / native `kernel.custom_route` only: when native features are needed (e.g., load balancing)
