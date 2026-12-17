package installation

import "testing"

func TestDetect(t *testing.T) {
	for _, tc := range []struct {
		files []string
		want  string
	}{
		{nil, "micloud-node"},
		{[]string{"/etc/xboard-node/config.yml"}, "xboard-node"},
		{[]string{"/etc/systemd/system/xboard-node.service", "/etc/micloud-node/config.yml"}, "xboard-node"},
		{[]string{"/etc/systemd/system/micloud-node.service", "/etc/xboard-node/config.yml"}, "micloud-node"},
	} {
		got := detect(func(path string) bool {
			for _, file := range tc.files {
				if file == path {
					return true
				}
			}
			return false
		})
		if got != tc.want {
			t.Errorf("files %v: got %q, want %q", tc.files, got, tc.want)
		}
	}
}
