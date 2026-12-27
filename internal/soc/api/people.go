package api

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/store"
)

type userIn struct {
	Name string `json:"name"`
	Role string `json:"role"`
}

type userChange struct {
	Role     *string `json:"role,omitempty"`
	Disabled *bool   `json:"disabled,omitempty"`
	Revoke   bool    `json:"revoke_keys,omitempty"` // of the user, when the user is locked out
}

// keysOut names the API keys that somebody has made and that still work. They
// belong to programs, so they do not end with the account.
type keysOut struct {
	Keys []string `json:"keys_left"`
}

func (c *call) keysOf(name string, revoke bool) (any, error) {
	out := keysOut{Keys: []string{}}
	l, err := c.a.Store.KeysOf(c.ctx, name)
	if err != nil {
		return nil, err
	}
	for _, k := range l {
		if !revoke {
			out.Keys = append(out.Keys, k.Name)
		} else if err := errors.Join(c.a.Store.RevokeKey(c.ctx, k.ID), c.audit("key.revoked", k.Name, "together with the account "+name)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

type userOut struct {
	ID       int64  `json:"id"`
	Password string `json:"password"` // has to be changed at the first login
}

func (c *call) users() (any, error) { return all(c.a.Store.Users(c.ctx)) }

func checkRole(r string) error {
	if roleNames[r]&viewers == 0 {
		return invalid("the role is viewer, analyst, responder or admin")
	}
	return nil
}

func firstPassword() (plain, hash string, err error) {
	plain = store.Token("")[:20]
	hash, err = HashPassword(plain)
	return
}

func (c *call) addUser() (any, error) {
	in, err := read[userIn](c)
	if err != nil {
		return nil, err
	}
	if !reName.MatchString(in.Name) {
		return nil, invalid("a user name has 2 to 64 letters, digits, dots, dashes or underscores")
	}
	if err := checkRole(in.Role); err != nil {
		return nil, err
	}
	p, h, err := firstPassword()
	if err != nil {
		return nil, err
	}
	id, err := c.a.Store.AddUser(c.ctx, in.Name, in.Role, h, true)
	if err != nil {
		return nil, err
	}
	return userOut{id, p}, c.audit("user.created", in.Name, in.Role)
}

func (c *call) someone() (store.User, error) {
	id, err := c.id()
	if err != nil {
		return store.User{}, err
	}
	return c.a.Store.User(c.ctx, id)
}

func (c *call) setUser() (any, error) {
	in, err := read[userChange](c)
	if err != nil {
		return nil, err
	}
	u, err := c.someone()
	if err != nil {
		return nil, err
	}
	var what []string
	if in.Role != nil {
		if err := checkRole(*in.Role); err != nil {
			return nil, err
		}
		what = append(what, "role "+*in.Role)
	}
	if in.Disabled != nil {
		what = append(what, "disabled "+strconv.FormatBool(*in.Disabled))
	}
	if len(what) == 0 {
		return nil, invalid("say what is to be changed: role or disabled")
	}
	if err := c.a.Store.SetUser(c.ctx, u.ID, in.Role, in.Disabled); err != nil {
		return nil, err
	}
	if err := c.audit("user.changed", u.Name, strings.Join(what, ", ")); err != nil {
		return nil, err
	}
	return c.keysOf(u.Name, in.Revoke && in.Disabled != nil && *in.Disabled)
}

func (c *call) resetPassword() (any, error) {
	u, err := c.someone()
	if err != nil {
		return nil, err
	}
	p, h, err := firstPassword()
	if err != nil {
		return nil, err
	}
	if err := c.a.Store.SetPassword(c.ctx, u.ID, h, true); err != nil {
		return nil, err
	}
	return userOut{u.ID, p}, c.audit("password.reset", u.Name, "")
}

func (c *call) resetTOTP() (any, error) {
	u, err := c.someone()
	if err != nil {
		return nil, err
	}
	if !u.HasTOTP {
		return nil, fail(409, "conflict", "%s has no second factor", u.Name)
	}
	if err := c.a.Store.SetTOTP(c.ctx, u.ID, nil); err != nil {
		return nil, err
	}
	return nil, c.audit("second_factor.reset", u.Name, "")
}

func (c *call) dropUser() (any, error) {
	u, err := c.someone()
	if err != nil {
		return nil, err
	}
	if err := c.a.Store.DropUser(c.ctx, u.ID); err != nil {
		return nil, err
	}
	if err := c.audit("user.removed", u.Name, ""); err != nil {
		return nil, err
	}
	return c.keysOf(u.Name, c.q("revoke_keys") == "1")
}

type keyIn struct {
	Name string `json:"name"`
	Role string `json:"role"`
	Days int    `json:"days"` // 0 = until it is revoked
}

type tokenOut struct {
	ID    int64  `json:"id,omitempty"`
	Token string `json:"token"`
}

func (c *call) keys() (any, error) { return all(c.a.Store.Keys(c.ctx)) }

func (c *call) addKey() (any, error) {
	in, err := read[keyIn](c)
	if err != nil {
		return nil, err
	}
	if in.Name = strings.TrimSpace(in.Name); in.Name == "" || len(in.Name) > 80 || strings.Contains(in.Name, "/") {
		return nil, invalid("give the key a name of up to 80 characters, without a slash")
	}
	if r := roleNames[in.Role]; r == 0 || r == Agent {
		return nil, invalid("the role is viewer, analyst, responder, admin, ingest, enforcer or gateway")
	}
	if in.Days < 0 || in.Days > 3650 {
		return nil, invalid("a key is valid for ten years at most")
	}
	var until time.Time
	if in.Days > 0 {
		until = time.Now().AddDate(0, 0, in.Days)
	}
	t := store.Token("tmk_")
	id, err := c.a.Store.AddKey(c.ctx, in.Name, in.Role, store.Hash(t), c.who.Name, until)
	if err != nil {
		return nil, err
	}
	return tokenOut{id, t}, c.audit("key.created", in.Name, in.Role)
}

func (c *call) dropKey() (any, error) {
	id, err := c.id()
	if err != nil {
		return nil, err
	}
	if err := c.a.Store.RevokeKey(c.ctx, id); err != nil {
		return nil, err
	}
	return nil, c.audit("key.revoked", strconv.FormatInt(id, 10), "")
}
