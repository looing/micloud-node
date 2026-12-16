# Node performance checks

Baseline cc9c274, Windows amd64, Go 1.27.0, i5-12500H. Run before and after each change.

```sh
go test -count=1 ./...
go test ./internal/tracker ./internal/limiter -bench 'Benchmark(Process|UpdateBuckets)$' -benchtime=300ms -count=3
go test -race -count=1 ./internal/...
```

Medians for 10,000 users. Process alternates increments and resets with one IP per user. UpdateBuckets refreshes 1,000 existing buckets among 10,000 limited users.

| Operation | ns/op before | ns/op after | B/op before | B/op after | allocations before / after |
|---|---:|---:|---:|---:|---:|
| Process | 1260282 | 928558 | 732578 | 295648 | 69 / 35 |
| UpdateBuckets | 1393278 | 1064641 | 2567219 | 1133894 | 80 / 68 |

The changes remove an unread pending traffic copy and preallocate the user list under the existing read lock. Timing is indicative only. These tests do not measure network throughput or total resident memory.

Full default tests passed before and after. Race checks passed for tracker, limiter and ./internal/... with CGO_ENABLED=1 and GCC 16.2.0.

## User sync

Run `go test ./internal/service -run 'TestUserHashCompatibility|TestApplyUserUpdate' -bench BenchmarkUserHash -benchtime=300ms -count=3`.

For 10,000 synthetic users, allocations per hash fell from 10,008 to 3 for ascending IDs and 7 for descending IDs. The full update path also reuses the hash from change detection. The test verifies encoding, order independence for unique IDs, input preservation and empty lists. Full default tests and internal race checks passed. See the loopback validation below.

## VLESS TCP loopback continuity

Run `go test -tags integration -race -count=3 -timeout 180s -v ./internal/service -run '^TestLocalContinuity$'` with cgo and a supported compiler.

Each run keeps a single TCP connection per kernel, checks numbered echoes every 10 ms and runs five cycles of delta add, limit change, delta remove, full add and full remove. Probes check new access after additions, denial after removal and successful new access for the retained user. Test routes allow only the local echo destination through the private IP block. No panel is involved.

| Kernel | Updates | Verified echoes | Highest observed RTT | Main stream disconnects |
|---|---:|---:|---:|---:|
| Xray | 75 | 1232 | 1.1423 ms | 0 |
| sing-box | 75 | 1232 | 1.2743 ms | 0 |

The results cover short local user updates only. They do not cover configuration reloads, UDP, TLS, WAN conditions or throughput. Default tests and internal race tests also passed.
