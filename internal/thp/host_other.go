//go:build !linux

package thp

import (
	"context"
	"time"
)

func sample(context.Context) *Status {
	return &Status{State: "unsupported", CheckedAt: time.Now().UnixMilli()}
}
func modify(context.Context, bool, *Status) (string, bool) { return "仅支持 Linux 宿主机", false }
