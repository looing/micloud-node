package main

import "testing"

func TestReleaseRepository(t *testing.T) {
	const base = "https://github.com/looing/micloud-node/releases/"
	for _, tc := range []struct{ asset, version, path string }{
		{"micloud-node-linux-amd64", "latest", "latest/download/micloud-node-linux-amd64"},
		{"xbctl-linux-arm64", "v1.2.3", "download/v1.2.3/xbctl-linux-arm64"},
	} {
		if got := resolveDownloadURL(tc.asset, tc.version); got != base+tc.path {
			t.Errorf("unexpected download URL %s", got)
		}
	}
}
