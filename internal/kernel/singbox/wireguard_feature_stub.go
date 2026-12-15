//go:build !with_wireguard

package singbox

// WireGuardBuilt reports whether this binary was compiled with the
// with_wireguard build tag. See wireguard_feature.go for details.
func WireGuardBuilt() bool { return false }
