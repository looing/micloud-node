// Package installation identifies the service layout without migrating live nodes.
package installation

import "os"

func Name() string {
	return detect(func(path string) bool {
		_, err := os.Stat(path)
		return err == nil
	})
}

func detect(exists func(string) bool) string {
	// A registered service takes precedence over a leftover configuration.
	for _, pattern := range []string{"/etc/systemd/system/", "/etc/"} {
		for _, name := range []string{"micloud-node", "xboard-node"} {
			suffix := ".service"
			if pattern == "/etc/" {
				suffix = "/config.yml"
			}
			if exists(pattern + name + suffix) {
				return name
			}
		}
	}
	return "micloud-node"
}
