package main

import (
	"strings"
	"testing"
)

func TestRejectNodeBindings(t *testing.T) {
	for _, args := range [][]string{{"--mode", "node"}, {"--mode", "machine", "--node-id", "5"}, {"--mode", "machine", "--node-type", "vless"}} {
		if err := runConfigInit(args); err == nil || !strings.Contains(err.Error(), "machine") {
			t.Fatalf("did not reject legacy config %v: %v", args, err)
		}
	}
	if err := runBind([]string{"add-node"}); err == nil || !strings.Contains(err.Error(), "add-machine") {
		t.Fatalf("add-node accepted: %v", err)
	}
}
