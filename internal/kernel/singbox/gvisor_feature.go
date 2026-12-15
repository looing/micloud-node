//go:build with_gvisor

package singbox

// GvisorBuilt reports whether this binary was compiled with the with_gvisor
// build tag. The sing-box WireGuard endpoint runs on the gVisor userspace
// network stack (sing-tun); without the tag, creating a WireGuard device fails
// at runtime with "gVisor is not included in this build".
func GvisorBuilt() bool { return true }
