package firewall

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// kernel stands in for nft and notes what it was asked to do.
type kernel struct {
	scripts []string
	looks   int
	refuse  func(script string) bool
}

func (k *kernel) run(_ context.Context, script string, args ...string) error {
	if args[0] == "list" {
		k.looks++
		script = "list"
	} else {
		k.scripts = append(k.scripts, script)
	}
	if k.refuse != nil && k.refuse(script) {
		return errors.New("refused")
	}
	return nil
}

func (k *kernel) last() string { return k.scripts[len(k.scripts)-1] }

func setup(own ...string) (*Firewall, *kernel, *time.Time) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	k, f := &kernel{}, New(netip.Addr{})
	f.run, f.now = k.run, func() time.Time { return now }
	f.own = func() (out []netip.Addr) {
		for _, a := range own {
			out = append(out, netip.MustParseAddr(a))
		}
		return out
	}
	return f, k, &now
}

func entries(until time.Time, networks ...string) (out []Entry) {
	for _, n := range networks {
		out = append(out, Entry{netip.MustParsePrefix(n), until})
	}
	return out
}

func TestOnlyWhatChangedIsWritten(t *testing.T) {
	f, k, now := setup()
	ctx, until := context.Background(), now.Add(2*time.Hour)
	update := func(l []Entry) {
		t.Helper()
		if err := f.Update(ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	update(entries(until, "192.0.2.1/32"))
	if s := k.last(); !strings.Contains(s, "delete table "+Table) || !strings.Contains(s, "192.0.2.1 timeout 7200s") {
		t.Fatalf("the first time everything is written, not:\n%s", s)
	}
	update(entries(until, "192.0.2.1/32"))
	if len(k.scripts) != 1 {
		t.Fatal("without a change, nothing is written")
	}
	update(entries(until, "192.0.2.1/32", "192.0.2.2/32", "2001:db8:1:2::/64"))
	if s := k.last(); s != "add element "+Table+" blocked4 { 192.0.2.2 timeout 7200s }\nadd element "+Table+" blocked6 { 2001:db8:1:2:: timeout 7200s }\n" {
		t.Fatalf("only the new ones are added, not:\n%s", s)
	}
	update(entries(until, "192.0.2.2/32", "2001:db8:1:2::/64"))
	if s := k.last(); !strings.Contains(s, "delete table") || strings.Contains(s, "192.0.2.1 ") {
		t.Fatalf("whoever is let in again must be gone from the kernel:\n%s", s)
	}
	n := len(k.scripts)
	*now = until.Add(time.Second)
	update(nil)
	if len(k.scripts) != n {
		t.Fatal("what is over ends in the kernel by itself")
	}
}

func TestATableThatWasRemovedComesBack(t *testing.T) {
	f, k, now := setup()
	list := entries(now.Add(time.Hour), "192.0.2.1/32")
	_ = f.Update(context.Background(), list)
	k.refuse = func(s string) bool { return s == "list" }
	*now = now.Add(recheck)
	if err := f.Update(context.Background(), list); err != nil || len(k.scripts) != 2 || !strings.Contains(k.last(), "192.0.2.1 timeout 3540s") {
		t.Fatalf("%v after %d scripts:\n%s", err, len(k.scripts), k.last())
	}
	// When something else has removed it a moment ago, adding fails at first.
	k.refuse = func(s string) bool { return strings.HasPrefix(s, "add element") }
	list = append(list, entries(now.Add(time.Hour), "192.0.2.9/32")...)
	if err := f.Update(context.Background(), list); err != nil || !strings.Contains(k.last(), "delete table") || !strings.Contains(k.last(), "192.0.2.9") {
		t.Fatalf("%v:\n%s", err, k.last())
	}
}

func TestAFailureIsTriedAgain(t *testing.T) {
	f, k, now := setup()
	list := entries(now.Add(time.Hour), "192.0.2.1/32")
	k.refuse = func(string) bool { return true }
	if f.Update(context.Background(), list) == nil {
		t.Fatal("a failure must be reported")
	}
	k.refuse = nil
	if err := f.Update(context.Background(), list); err != nil || len(k.scripts) != 2 {
		t.Fatalf("%v after %d scripts", err, len(k.scripts))
	}
}

func TestWhoIsNeverDropped(t *testing.T) {
	f, k, now := setup("198.51.100.7", "2001:db8:5:5::1", "203.0.113.200")
	until := now.Add(time.Hour)
	list := entries(until, "198.51.100.7/32", "2001:db8:5:5::/64", "203.0.113.200/32", "127.0.0.1/32", "169.254.1.1/32", "224.0.0.1/32", "192.0.2.0/24", "192.0.2.77/32")
	list = append(list, entries(*now, "192.0.2.78/32")...)
	if err := f.Update(context.Background(), list); err != nil {
		t.Fatal(err)
	}
	if s := k.last(); strings.Count(s, " timeout ") != 1 || !strings.Contains(s, "192.0.2.77 timeout") {
		t.Fatalf("only 192.0.2.77 may be dropped:\n%s", s)
	}
}

func TestOperatorOverSSH(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "192.0.2.44 50022 198.51.100.7 22")
	if a := Operator(); a != netip.MustParseAddr("192.0.2.44") {
		t.Fatal(a)
	}
	for _, s := range []string{"", "x", "192.0.2.44", "a b c d"} {
		if a := peer(s); a.IsValid() {
			t.Errorf("%q gave %s", s, a)
		}
	}
}
