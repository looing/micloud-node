package singbox

import (
	"strconv"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/auth"

	"github.com/cedar2025/xboard-node/internal/model"
)

// The helpers below build sing-box's typed inbound user options directly from
// panel users. They mirror the "users" arrays produced by buildInbound; see
// inbound_users_test.go, which compares them against what sing-box would
// parse from the generated config JSON so the two cannot drift apart.

func vmessUsers(users []model.UserSpec) []option.VMessUser {
	out := make([]option.VMessUser, 0, len(users))
	for _, u := range users {
		out = append(out, option.VMessUser{
			Name: u.UUID,
			UUID: u.UUID,
		})
	}
	return out
}

func vlessUsers(users []model.UserSpec, flow string) []option.VLESSUser {
	out := make([]option.VLESSUser, 0, len(users))
	for _, u := range users {
		user := option.VLESSUser{Name: u.UUID, UUID: u.UUID}
		if flow != "" {
			user.Flow = flow
		}
		out = append(out, user)
	}
	return out
}

func trojanUsers(users []model.UserSpec) []option.TrojanUser {
	out := make([]option.TrojanUser, 0, len(users))
	for _, u := range users {
		out = append(out, option.TrojanUser{Name: u.UUID, Password: u.UUID})
	}
	return out
}

func hysteria2Users(users []model.UserSpec) []option.Hysteria2User {
	out := make([]option.Hysteria2User, 0, len(users))
	for _, u := range users {
		out = append(out, option.Hysteria2User{Name: u.UUID, Password: u.UUID})
	}
	return out
}

func tuicUsers(users []model.UserSpec) []option.TUICUser {
	out := make([]option.TUICUser, 0, len(users))
	for _, u := range users {
		out = append(out, option.TUICUser{Name: u.UUID, UUID: u.UUID, Password: u.UUID})
	}
	return out
}

func anyTLSUsers(users []model.UserSpec) []option.AnyTLSUser {
	out := make([]option.AnyTLSUser, 0, len(users))
	for _, u := range users {
		out = append(out, option.AnyTLSUser{Name: u.UUID, Password: u.UUID})
	}
	return out
}

// naiveUsers uses the numeric panel user ID as username.
func naiveUsers(users []model.UserSpec) []auth.User {
	out := make([]auth.User, 0, len(users))
	for _, u := range users {
		out = append(out, auth.User{Username: strconv.Itoa(u.ID), Password: u.UUID})
	}
	return out
}

// uuidAuthUsers is shared by the socks and http inbounds.
func uuidAuthUsers(users []model.UserSpec) []auth.User {
	out := make([]auth.User, 0, len(users))
	for _, u := range users {
		out = append(out, auth.User{Username: u.UUID, Password: u.UUID})
	}
	return out
}

func shadowsocksUsers(method string, users []model.UserSpec) []option.ShadowsocksUser {
	cfg, isSS2022 := ss2022Methods[method]
	out := make([]option.ShadowsocksUser, 0, len(users))
	var rawBuf []byte
	if isSS2022 {
		rawBuf = make([]byte, cfg.size)
	}
	for _, u := range users {
		password := u.UUID
		if isSS2022 {
			password = encodeSS2022Password(rawBuf, u.UUID)
		}
		out = append(out, option.ShadowsocksUser{Name: u.UUID, Password: password})
	}
	return out
}
