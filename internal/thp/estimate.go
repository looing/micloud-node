package thp

import (
	"context"
	"encoding/binary"
	"io"
	"strconv"
	"strings"
)

// Only count private anonymous pages backed by verified 2 MiB compound
// THPs charged to this single-process cgroup. Never publish page numbers.
// Larger/special layouts, masked PFNs or truncated reads return unknown.
const (
	pageSize    = 4096
	pagesPerTHP = 512
	thpSize     = pageSize * pagesPerTHP
)

func readWord(f io.ReaderAt, index uint64) (uint64, bool) {
	var b [8]byte
	if _, err := f.ReadAt(b[:], int64(index)*8); err != nil {
		return 0, false
	}
	return binary.NativeEndian.Uint64(b[:]), true
}

func estimate(ctx context.Context, maps string, pm, flags, owners io.ReaderAt, owner uint64) *Usage {
	const present = uint64(1) << 63
	const fileOrShared = uint64(1) << 61
	const thp = 1 << 22
	const head = 1 << 15
	const tail = 1 << 16
	const anon = 1 << 12
	groups := make(map[uint64]int)
	budget := uint64(2<<30) / pageSize
	buf := make([]byte, 64<<10)
	for _, line := range strings.Split(maps, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 5 {
			return nil
		}
		if f[1] != "rw-p" {
			continue
		}
		a, b, _ := strings.Cut(f[0], "-")
		start, e1 := strconv.ParseUint(a, 16, 64)
		end, e2 := strconv.ParseUint(b, 16, 64)
		if e1 != nil || e2 != nil || start >= end || start%pageSize != 0 || end%pageSize != 0 {
			return nil
		}
		pages := (end - start) / pageSize
		if pages > budget {
			return nil
		}
		budget -= pages
		for pos := start / pageSize; pos < end/pageSize; {
			if ctx.Err() != nil {
				return nil
			}
			n := min(uint64(len(buf)/8), end/pageSize-pos)
			if _, err := pm.ReadAt(buf[:8*n], int64(pos)*8); err != nil {
				return nil
			}
			for i := uint64(0); i < n; i++ {
				v := binary.NativeEndian.Uint64(buf[8*i:])
				if v&(present|fileOrShared) != present {
					continue
				}
				pfn := v & ((1 << 55) - 1)
				if pfn == 0 {
					return nil
				}
				groups[pfn/pagesPerTHP]++
			}
			if len(groups) > 16384 {
				return nil
			}
			pos += n
		}
	}
	if len(groups) == 0 {
		return nil
	}
	out := new(Usage)
	for group, count := range groups {
		if ctx.Err() != nil {
			return nil
		}
		first := group * pagesPerTHP
		bits, ok := readWord(flags, first)
		if !ok {
			return nil
		}
		if bits&(thp|anon|head) != (thp | anon | head) {
			continue
		}
		last, ok := readWord(flags, first+pagesPerTHP-1)
		if !ok || last&(thp|tail) != (thp|tail) {
			return nil
		}
		id, ok := readWord(owners, first)
		if !ok || id != owner || count > pagesPerTHP {
			return nil
		}
		out.Bytes += thpSize
		out.GapBytes += int64(pagesPerTHP-count) * pageSize
	}
	return out
}
