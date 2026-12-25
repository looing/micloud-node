package singbox

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/looing/micloud-node/internal/kernel/singbox/mieru"
	"reflect"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/service"

	"github.com/looing/micloud-node/internal/kernel"
	"github.com/looing/micloud-node/internal/model"
)

// captureInbound is a minimal UpdatableInbound[T] fake that records the last
// user list passed to UpdateUsers.
type captureInbound[T any] struct {
	adapter.Inbound
	got []T
}

func (c *captureInbound[T]) UpdateUsers(users []T) error {
	c.got = users
	return nil
}

type captureShadowsocksInbound struct {
	adapter.Inbound
	got []option.ShadowsocksUser
}

func (c *captureShadowsocksInbound) UpdateUsers(names, keys []string) error {
	for i, name := range names {
		c.got = append(c.got, option.ShadowsocksUser{Name: name, Password: keys[i]})
	}
	return nil
}

type failingVMessInbound struct{ adapter.Inbound }

func (f *failingVMessInbound) UpdateUsers([]option.VMessUser) error {
	return errors.New("update rejected")
}

type fakeInboundManager struct {
	adapter.InboundManager
	tag     string
	inbound adapter.Inbound
}

func (m *fakeInboundManager) Get(tag string) (adapter.Inbound, bool) {
	if m.inbound != nil && tag == m.tag {
		return m.inbound, true
	}
	return nil, false
}

func contextWithInboundManager(im adapter.InboundManager) context.Context {
	return service.ContextWith[adapter.InboundManager](context.Background(), im)
}

// assertUsersMatchConfig verifies that the direct typed users equal what
// sing-box would parse from the generated config's "users" array.
func assertUsersMatchConfig[T any](t *testing.T, nc *model.NodeSpec, users []model.UserSpec, direct []T) {
	t.Helper()
	inbound := buildInbound(nc, users, kernel.TLSCert{})
	if inbound == nil {
		t.Fatalf("buildInbound(%s) returned nil", nc.Protocol)
	}
	raw, err := json.Marshal(inbound["users"])
	if err != nil {
		t.Fatalf("marshal config users: %v", err)
	}
	var fromConfig []T
	if err := json.Unmarshal(raw, &fromConfig); err != nil {
		t.Fatalf("unmarshal config users into %T: %v", fromConfig, err)
	}
	if !reflect.DeepEqual(fromConfig, direct) {
		t.Fatalf("users mismatch for %s:\nfrom config: %s\ndirect:     %#v", nc.Protocol, raw, direct)
	}
}

func TestInboundUserBuildersMatchConfig(t *testing.T) {
	users := []model.UserSpec{
		{ID: 1, UUID: "uuid-1"},
		{ID: 2, UUID: "uuid-2"},
		{ID: 3, UUID: "uuid-3"},
	}

	t.Run("vmess", func(t *testing.T) {
		nc := &model.NodeSpec{Protocol: "vmess", ServerPort: 10001}
		assertUsersMatchConfig[option.VMessUser](t, nc, users, vmessUsers(users))
	})
	t.Run("vless", func(t *testing.T) {
		nc := &model.NodeSpec{Protocol: "vless", ServerPort: 10002}
		assertUsersMatchConfig[option.VLESSUser](t, nc, users, vlessUsers(users, ""))
	})
	t.Run("vless-flow", func(t *testing.T) {
		nc := &model.NodeSpec{Protocol: "vless", ServerPort: 10002, Flow: "xtls-rprx-vision"}
		assertUsersMatchConfig[option.VLESSUser](t, nc, users, vlessUsers(users, "xtls-rprx-vision"))
	})
	t.Run("trojan", func(t *testing.T) {
		nc := &model.NodeSpec{Protocol: "trojan", ServerPort: 10003}
		assertUsersMatchConfig[option.TrojanUser](t, nc, users, trojanUsers(users))
	})
	t.Run("hysteria2", func(t *testing.T) {
		nc := &model.NodeSpec{Protocol: "hysteria", Version: 2, ServerPort: 10004}
		assertUsersMatchConfig[option.Hysteria2User](t, nc, users, hysteria2Users(users))
	})
	t.Run("tuic", func(t *testing.T) {
		nc := &model.NodeSpec{Protocol: "tuic", ServerPort: 10005}
		assertUsersMatchConfig[option.TUICUser](t, nc, users, tuicUsers(users))
	})
	t.Run("anytls", func(t *testing.T) {
		nc := &model.NodeSpec{Protocol: "anytls", ServerPort: 10006}
		assertUsersMatchConfig[option.AnyTLSUser](t, nc, users, anyTLSUsers(users))
	})
	t.Run("shadowsocks", func(t *testing.T) {
		nc := &model.NodeSpec{Protocol: "shadowsocks", Cipher: "aes-256-gcm", ServerPort: 10007}
		assertUsersMatchConfig[option.ShadowsocksUser](t, nc, users, shadowsocksUsers(nc.Cipher, users))
	})
	t.Run("shadowsocks-2022-128", func(t *testing.T) {
		nc := &model.NodeSpec{Protocol: "shadowsocks", Cipher: "2022-blake3-aes-128-gcm", ServerPort: 10008}
		assertUsersMatchConfig[option.ShadowsocksUser](t, nc, users, shadowsocksUsers(nc.Cipher, users))
	})
	t.Run("shadowsocks-2022-256", func(t *testing.T) {
		nc := &model.NodeSpec{Protocol: "shadowsocks", Cipher: "2022-blake3-aes-256-gcm", ServerPort: 10009}
		assertUsersMatchConfig[option.ShadowsocksUser](t, nc, users, shadowsocksUsers(nc.Cipher, users))
	})
	t.Run("naive", func(t *testing.T) {
		nc := &model.NodeSpec{Protocol: "naive", ServerPort: 10010}
		assertUsersMatchConfig[auth.User](t, nc, users, naiveUsers(users))
	})
	t.Run("socks", func(t *testing.T) {
		nc := &model.NodeSpec{Protocol: "socks", ServerPort: 10011}
		assertUsersMatchConfig[auth.User](t, nc, users, uuidAuthUsers(users))
	})
	t.Run("http", func(t *testing.T) {
		nc := &model.NodeSpec{Protocol: "http", ServerPort: 10012}
		assertUsersMatchConfig[auth.User](t, nc, users, uuidAuthUsers(users))
	})
}

func TestApplyInboundUsersLockedDispatchesPerProtocol(t *testing.T) {
	users := []model.UserSpec{{ID: 7, UUID: "uuid-7"}}

	vmess := &captureInbound[option.VMessUser]{}
	vless := &captureInbound[option.VLESSUser]{}
	trojan := &captureInbound[option.TrojanUser]{}
	hysteria2 := &captureInbound[option.Hysteria2User]{}
	tuic := &captureInbound[option.TUICUser]{}
	anytls := &captureInbound[option.AnyTLSUser]{}
	ss := &captureShadowsocksInbound{}
	naive := &captureInbound[auth.User]{}
	socks := &captureInbound[auth.User]{}
	httpInbound := &captureInbound[auth.User]{}

	tests := []struct {
		name    string
		nc      *model.NodeSpec
		inbound adapter.Inbound
		want    any
	}{
		{"vmess", &model.NodeSpec{Protocol: "vmess"}, vmess, vmessUsers(users)},
		{"vless", &model.NodeSpec{Protocol: "vless", Flow: "xtls-rprx-vision"}, vless, vlessUsers(users, "xtls-rprx-vision")},
		{"trojan", &model.NodeSpec{Protocol: "trojan"}, trojan, trojanUsers(users)},
		{"hysteria2", &model.NodeSpec{Protocol: "hysteria", Version: 2}, hysteria2, hysteria2Users(users)},
		{"tuic", &model.NodeSpec{Protocol: "tuic"}, tuic, tuicUsers(users)},
		{"anytls", &model.NodeSpec{Protocol: "anytls"}, anytls, anyTLSUsers(users)},
		{"shadowsocks", &model.NodeSpec{Protocol: "shadowsocks", Cipher: "2022-blake3-aes-128-gcm"}, ss, shadowsocksUsers("2022-blake3-aes-128-gcm", users)},
		{"naive", &model.NodeSpec{Protocol: "naive"}, naive, naiveUsers(users)},
		{"socks", &model.NodeSpec{Protocol: "socks"}, socks, uuidAuthUsers(users)},
		{"http", &model.NodeSpec{Protocol: "http"}, httpInbound, uuidAuthUsers(users)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			im := &fakeInboundManager{tag: tc.nc.Protocol + "-in", inbound: tc.inbound}
			s := &SingBox{ctx: contextWithInboundManager(im), nodeConfig: tc.nc}
			if !s.applyInboundUsersLocked(users) {
				t.Fatal("applyInboundUsersLocked() = false, want true")
			}

			var got any
			switch v := tc.inbound.(type) {
			case *captureInbound[option.VMessUser]:
				got = v.got
			case *captureInbound[option.VLESSUser]:
				got = v.got
			case *captureInbound[option.TrojanUser]:
				got = v.got
			case *captureInbound[option.Hysteria2User]:
				got = v.got
			case *captureInbound[option.TUICUser]:
				got = v.got
			case *captureInbound[option.AnyTLSUser]:
				got = v.got
			case *captureInbound[auth.User]:
				got = v.got
			case *captureShadowsocksInbound:
				got = v.got
			default:
				t.Fatalf("unexpected inbound fake type %T", tc.inbound)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("users mismatch:\ngot:  %#v\nwant: %#v", got, tc.want)
			}
		})
	}
}

func TestApplyInboundUsersLockedFallsBack(t *testing.T) {
	users := []model.UserSpec{{ID: 1, UUID: "uuid-1"}}

	t.Run("unsupported protocol", func(t *testing.T) {
		im := &fakeInboundManager{tag: "mieru-in", inbound: &captureInbound[mieru.MieruUser]{}}
		s := &SingBox{ctx: contextWithInboundManager(im), nodeConfig: &model.NodeSpec{Protocol: "mieru"}}
		if s.applyInboundUsersLocked(users) {
			t.Fatal("mieru should fall back to the full rebuild path")
		}
	})

	t.Run("hysteria v1", func(t *testing.T) {
		im := &fakeInboundManager{tag: "hysteria-in", inbound: &captureInbound[option.Hysteria2User]{}}
		s := &SingBox{ctx: contextWithInboundManager(im), nodeConfig: &model.NodeSpec{Protocol: "hysteria", Version: 1}}
		if s.applyInboundUsersLocked(users) {
			t.Fatal("hysteria v1 has no UpdatableInbound support and should fall back")
		}
	})

	t.Run("missing inbound", func(t *testing.T) {
		im := &fakeInboundManager{}
		s := &SingBox{ctx: contextWithInboundManager(im), nodeConfig: &model.NodeSpec{Protocol: "vmess"}}
		if s.applyInboundUsersLocked(users) {
			t.Fatal("missing inbound should fall back")
		}
	})

	t.Run("update error", func(t *testing.T) {
		im := &fakeInboundManager{tag: "vmess-in", inbound: &failingVMessInbound{}}
		s := &SingBox{ctx: contextWithInboundManager(im), nodeConfig: &model.NodeSpec{Protocol: "vmess"}}
		if s.applyInboundUsersLocked(users) {
			t.Fatal("failed UpdateUsers should fall back")
		}
	})

	t.Run("nil node config", func(t *testing.T) {
		s := &SingBox{}
		if s.applyInboundUsersLocked(users) {
			t.Fatal("nil nodeConfig should fall back")
		}
	})
}

func TestReloadInboundsLockedUsesDirectUserUpdate(t *testing.T) {
	fake := &captureInbound[option.VMessUser]{}
	im := &fakeInboundManager{tag: "vmess-in", inbound: fake}
	tracker := NewConnTracker(0)
	s := &SingBox{
		ctx:         contextWithInboundManager(im),
		nodeConfig:  &model.NodeSpec{Protocol: "vmess"},
		connTracker: tracker,
	}
	users := []model.UserSpec{
		{ID: 1, UUID: "uuid-1"},
		{ID: 2, UUID: "uuid-2"},
	}

	// The fake context has no router/other services, so the full rebuild
	// fallback would fail; returning nil proves the direct path was used.
	if err := s.reloadInboundsLocked(users); err != nil {
		t.Fatalf("reloadInboundsLocked() error = %v", err)
	}
	want := vmessUsers(users)
	if !reflect.DeepEqual(fake.got, want) {
		t.Fatalf("inbound users = %#v, want %#v", fake.got, want)
	}

	tracker.usersMu.RLock()
	uid1, ok1 := tracker.uuidMap["uuid-1"]
	uid2, ok2 := tracker.uuidMap["uuid-2"]
	tracker.usersMu.RUnlock()
	if !ok1 || uid1 != 1 || !ok2 || uid2 != 2 {
		t.Fatalf("tracker uuidMap not refreshed: ok1=%v uid1=%d ok2=%v uid2=%d", ok1, uid1, ok2, uid2)
	}
}
