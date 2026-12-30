package config

import (
	"regexp"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// WaitingRoom lets only so many visitors onto the site at once. The others see a
// page with their place in the queue, and enter by themselves when it is their
// turn. It protects an application that breaks down before it slows down.
type WaitingRoom struct {
	Active  int      `json:"active"`       // visitors at once, 0 for no waiting room
	Minutes int      `json:"idle_minutes"` // a place is free again after this time without a request
	Paths   []string `json:"paths"`        // and everything below them
	Message string   `json:"message"`      // shown above the place in the queue
}

// SignIn asks for a name and a password before a part of the site, whatever the
// application behind it checks itself.
type SignIn struct {
	Paths []string     `json:"paths"` // and everything below them
	Users []SignInUser `json:"users"`
	Hours int          `json:"hours"` // until somebody has to sign in again
}

// SignInUser is somebody who may pass.
type SignInUser struct {
	Name     string `json:"name"`
	Password string `json:"password"` // what tameng hash-password prints
}

var reUserName = regexp.MustCompile(`^[\w.@+-]{1,60}$`)

func (c *Config) checkDoors(bad func(string, ...any)) {
	paths := func(name string, list []string) {
		for _, p := range list {
			if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "?#*;%\\") {
				bad("%s %q: write a path such as /admin", name, p)
			}
		}
	}
	w := c.WaitingRoom
	if w.Active < 0 || w.Active > 1_000_000 || w.Minutes < 1 || w.Minutes > 240 || len(w.Message) > 500 {
		bad("waiting_room: active is 0 to 1000000, idle_minutes 1 to 240, message at most 500 characters")
	}
	paths("waiting_room.paths", w.Paths)
	paths("app.strict_paths", c.App.StrictPaths)
	s := c.SignIn
	paths("sign_in.paths", s.Paths)
	if len(s.Paths) == 0 {
		return
	}
	if c.Listen == Off {
		bad("sign_in needs the gateway in front of the application: a web server that only asks cannot show the page")
	}
	if len(s.Users) == 0 || s.Hours < 1 || s.Hours > 24*30 {
		bad("sign_in needs users, and hours between 1 and 720")
	}
	seen := map[string]bool{}
	for _, u := range s.Users {
		if !reUserName.MatchString(u.Name) || seen[strings.ToLower(u.Name)] {
			bad("sign_in: the name %q is used twice or has other characters than letters, digits and . _ @ + -", u.Name)
		}
		seen[strings.ToLower(u.Name)] = true
		if !core.IsPasswordHash(u.Password) {
			bad("sign_in: the password of %s must be what tameng hash-password prints, never the password itself", u.Name)
		}
	}
}
