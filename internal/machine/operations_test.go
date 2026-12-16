package machine

import (
	"context"
	"strings"
	"testing"
)

func TestOperations(t *testing.T) {
	o := new(Orchestrator)
	if _, ok := o.executeJob(context.Background(), "restart; echo invalid", ""); ok {
		t.Fatal("arbitrary action")
	}
	if _, ok := o.executeJob(context.Background(), "status", ""); !ok {
		t.Fatal("empty machine status")
	}
	got := safeLog("startup\nAuthorization: secret\nabc123\napi https://example.com\nok", "abc123")
	if strings.Contains(got, "abc123") || strings.Contains(got, "example.com") || strings.Contains(got, "secret") || !strings.Contains(got, "startup") {
		t.Fatal("unsafe log")
	}
}
