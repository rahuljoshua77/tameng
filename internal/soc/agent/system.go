package agent

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
)

// machine describes the operating system.
type machine struct {
	OS     string `json:"os"` // for example Debian GNU/Linux 12
	Kernel string `json:"kernel,omitempty"`
	Arch   string `json:"arch"`
}

var system = sync.OnceValue(func() machine {
	m := machine{OS: runtime.GOOS, Arch: runtime.GOARCH}
	switch runtime.GOOS {
	case "linux":
		if v := release("/etc/os-release"); v != "" {
			m.OS = v
		}
		b, _ := os.ReadFile("/proc/sys/kernel/osrelease")
		m.Kernel = strings.TrimSpace(string(b))
	case "darwin":
		m.OS = "macOS " + output("sw_vers", "-productVersion")
	case "windows":
		m.OS = output("cmd", "/c", "ver")
	}
	m.OS = event.Clip(m.OS, 60) // the server refuses every greeting with a longer one
	return m
})

func release(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}

func output(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

type listener struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"`
}

type account struct {
	Name  string `json:"name"`
	UID   string `json:"uid"`
	Shell string `json:"shell"`
}

type pack struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Inventory is what the server shows about a machine.
type Inventory struct {
	machine
	Processors int        `json:"processors"`
	MemoryKB   int64      `json:"memory_kb,omitempty"`
	Listening  []listener `json:"listening"`
	Accounts   []account  `json:"accounts"` // that can log in
	Packages   []pack     `json:"packages"`
	Cut        bool       `json:"packages_cut,omitempty"`
}

const maxPackages = 4000

func inventory(ctx context.Context, a *Agent) Inventory {
	i := Inventory{machine: system(), Processors: runtime.NumCPU(), Listening: []listener{}, Accounts: []account{}, Packages: []pack{}}
	p := &procfs{root: a.proc}
	if b, err := os.ReadFile(p.file("meminfo")); err == nil {
		if f := strings.Fields(string(b)); len(f) > 1 {
			i.MemoryKB, _ = strconv.ParseInt(f[1], 10, 64)
		}
	}
	if s, err := p.sockets(); err == nil {
		want := map[string]bool{}
		for _, x := range s {
			if x.state == listening {
				want[x.inode] = true
			}
		}
		who := p.owners(want)
		for _, x := range s {
			if x.state == listening && len(i.Listening) < 500 {
				i.Listening = append(i.Listening, listener{x.local.Addr().String(), int(x.local.Port()), who[x.inode].name})
			}
		}
	}
	root := a.conf.Integrity.Root // in a container, the files of the machine itself
	if runtime.GOOS != "windows" {
		b, _ := os.ReadFile(filepath.Join(root, "/etc/passwd"))
		i.Accounts = accounts(string(b))
	}
	if i.Packages = packages(ctx, root); len(i.Packages) > maxPackages {
		i.Packages, i.Cut = i.Packages[:maxPackages], true
	}
	return i
}

func accounts(passwd string) []account {
	out := []account{}
	for _, l := range strings.Split(passwd, "\n") {
		f := strings.Split(l, ":")
		if len(f) < 7 || strings.HasPrefix(l, "#") || strings.HasSuffix(f[6], "nologin") || strings.HasSuffix(f[6], "/false") || f[6] == "/bin/sync" || len(out) >= 500 {
			continue
		}
		out = append(out, account{f[0], f[2], f[6]})
	}
	return out
}

// packages lists the installed software.
func packages(ctx context.Context, root string) []pack {
	out := []pack{}
	if f, err := os.Open(filepath.Join(root, "/var/lib/dpkg/status")); err == nil {
		defer f.Close()
		out = paragraphs(bufio.NewScanner(f), "Package: ", "Version: ", "Status: ")
	} else if f, err := os.Open(filepath.Join(root, "/lib/apk/db/installed")); err == nil {
		defer f.Close()
		out = paragraphs(bufio.NewScanner(f), "P:", "V:", "")
	} else if _, err := exec.LookPath("rpm"); err == nil {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		args := []string{"-qa", "--qf", `%{NAME} %{VERSION}-%{RELEASE}\n`}
		if root != "" {
			args = append(args, "--root", root)
		}
		b, err := exec.CommandContext(ctx, "rpm", args...).Output()
		if err == nil {
			for _, l := range strings.Split(string(b), "\n") {
				if n, v, ok := strings.Cut(l, " "); ok {
					out = append(out, pack{n, v})
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b pack) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func paragraphs(s *bufio.Scanner, name, version, status string) []pack {
	s.Buffer(nil, 4<<20)
	out, cur, ok := []pack{}, pack{}, true
	end := func() {
		if cur.Name != "" && ok {
			out = append(out, cur)
		}
		cur, ok = pack{}, true
	}
	for s.Scan() {
		l := s.Text()
		if l == "" {
			end()
			continue
		}
		if v, is := strings.CutPrefix(l, name); is {
			cur.Name = v
		} else if v, is := strings.CutPrefix(l, version); is {
			cur.Version = v
		} else if v, is := strings.CutPrefix(l, status); is && status != "" {
			ok = strings.HasSuffix(v, " installed")
		}
	}
	end()
	return out
}
