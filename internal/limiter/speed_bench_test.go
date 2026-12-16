package limiter

import (
	"strconv"
	"testing"

	"github.com/cedar2025/xboard-node/internal/model"
)

func BenchmarkUpdateBuckets(b *testing.B) {
	l := New()
	st := NewSpeedTracker(l)
	users := make([]model.UserSpec, 10000)
	for i := range users {
		users[i] = model.UserSpec{ID: i + 1, UUID: strconv.Itoa(i + 1), SpeedLimit: 10}
	}
	l.UpdateUsers(users)
	st.UpdateBuckets()
	for _, u := range users[:1000] {
		if st.GetLimiter(u.UUID) == nil {
			b.Fatal("missing limiter")
		}
	}
	b.ReportAllocs()
	for b.Loop() {
		st.UpdateBuckets()
	}
}
