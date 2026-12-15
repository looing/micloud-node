//go:build with_wireguard

package singbox

// WireGuardBuilt reports whether this binary was compiled with the
// with_wireguard build tag. The sing-box fork only registers the WireGuard
// endpoint under that tag; binaries built without it reject any WireGuard
// endpoint at startup with "WireGuard is not included in this build".
func WireGuardBuilt() bool { return true }
