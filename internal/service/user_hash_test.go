package service

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/cedar2025/xboard-node/internal/model"
)

func TestUserHashCompatibility(t *testing.T) {
	a := model.UserSpec{ID: 1, UUID: "a", SpeedLimit: 3, DeviceLimit: 2}
	b := model.UserSpec{ID: 2, UUID: "b"}
	h := sha256.New()
	for _, u := range []model.UserSpec{a, b} {
		binary.Write(h, binary.LittleEndian, int64(u.ID))
		h.Write([]byte(u.UUID))
		binary.Write(h, binary.LittleEndian, int64(u.SpeedLimit))
		binary.Write(h, binary.LittleEndian, int64(u.DeviceLimit))
	}
	want := fmt.Sprintf("%x", h.Sum(nil))
	for _, users := range [][]model.UserSpec{{a, b}, {b, a}} {
		before := slices.Clone(users)
		if computeUserHash(users) != want || !reflect.DeepEqual(users, before) {
			t.Fatal("hash changed or input mutated")
		}
	}
	if computeUserHash(nil) != computeUserHash([]model.UserSpec{}) {
		t.Fatal("empty snapshot mismatch")
	}
}

func BenchmarkUserHash(b *testing.B) {
	users := make([]model.UserSpec, 10000)
	for i := range users {
		users[i] = model.UserSpec{ID: i + 1, UUID: strconv.Itoa(i + 1)}
	}
	for _, name := range []string{"sorted", "reverse"} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				computeUserHash(users)
			}
		})
		slices.Reverse(users)
	}
}

func TestRouteGroupChange(t *testing.T) {
	a := model.UserSpec{ID: 1, UUID: "a", GroupIDs: []int{0}}
	b := a
	b.GroupIDs = []int{0, 10}
	old, next := []model.UserSpec{a}, []model.UserSpec{b}
	n := &model.NodeSpec{GroupRoutes: []model.GroupRoute{{GroupIDs: []int{10}}}}
	if computeUserHash(old) == computeUserHash(next) || !n.GroupRoutesChanged(old, next) || !n.GroupRoutesChanged(next, old) {
		t.Fatal("group-only change must refresh rules")
	}
	n.GroupRoutes = nil
	if n.GroupRoutesChanged(old, next) {
		t.Fatal("disabled policy must keep hot user update")
	}
}
