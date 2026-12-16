package kernel

// MergeAliveIPs combines caller-owned snapshots from overlapping instances.
// Each user/IP pair is reported once even when several TCP streams share it.
func MergeAliveIPs(dst, src map[int]map[string]bool) map[int]map[string]bool {
	if dst == nil {
		return src
	}
	for id, ips := range src {
		if dst[id] == nil {
			dst[id] = ips
			continue
		}
		for ip := range ips {
			dst[id][ip] = true
		}
	}
	return dst
}
