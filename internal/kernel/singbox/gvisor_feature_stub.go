//go:build !with_gvisor

package singbox

// GvisorBuilt reports whether this binary was compiled with the with_gvisor
// build tag. See gvisor_feature.go for details.
func GvisorBuilt() bool { return false }
