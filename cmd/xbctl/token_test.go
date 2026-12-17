package main

import (
	"strings"
	"testing"
)

func TestStdinToken(t *testing.T) {
	for _, bad := range []string{"", "\n", "a\nb", "a\x00", strings.Repeat("a", 4097)} {
		if _, err := readToken(strings.NewReader(bad)); err == nil {
			t.Fatal("accepted invalid input")
		}
	}
	if v, err := readToken(strings.NewReader("demo-token\r\n")); err != nil || v != "demo-token" {
		t.Fatal("bad token")
	}
}
