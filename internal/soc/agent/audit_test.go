package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for p, s := range files {
		f := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestAudit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	good := map[string]string{
		"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nwww:x:33:33::/var/www:/bin/false\n", "/etc/shadow": "root:!:1::::::\nwww:*:1::::::\n", "/etc/sudoers": "root ALL=(ALL) NOPASSWD: ALL\n%admin ALL=(ALL) ALL\ndeploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart shop\n",
		"/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nPermitRootLogin no\nMatch User backup\n PermitRootLogin yes\n", "/etc/ssh/sshd_config.d/10.conf": "PasswordAuthentication no\n",
		"/etc/docker/daemon.json": `{"hosts":["unix:///var/run/docker.sock","tcp://127.0.0.1:2375"]}`, "/proc/sys/kernel/randomize_va_space": "2\n", "/proc/sys/kernel/osrelease": "6.1", "/sys/module/apparmor/parameters/enabled": "Y\n",
		"/proc/1/comm": "init\n", "/proc/net/tcp": "  sl  local_address rem_address   st\n   0: 0100007F:18EB 00000000:0000 0A 0\n   1: 00000000:0016 00000000:0000 0A 0\n", "/etc/os-release": "ID=debian\nVERSION_ID=\"12\"\n",
	}
	for _, c := range Audit(tree(t, good)) {
		if c.Result != "passed" {
			t.Errorf("nothing is wrong: %+v", c)
		}
	}
	bad := map[string]string{
		"/etc/passwd": "root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/root:/bin/sh\n", "/etc/shadow": "root:!:1::::::\nguest::1::::::\n", "/etc/sudoers": "bob ALL=(ALL:ALL) NOPASSWD: ALL\n",
		"/etc/ssh/sshd_config": "PermitRootLogin yes\nPermitRootLogin no\nPermitEmptyPasswords yes\nMaxAuthTries 50\n", "/etc/docker/daemon.json": `{"hosts":["tcp://0.0.0.0:2375"]}`, "/etc/ld.so.preload": "/lib/x.so\n",
		"/proc/sys/kernel/randomize_va_space": "0\n", "/proc/sys/kernel/osrelease": "6.1", "/proc/1/comm": "systemd\n", "/proc/net/tcp": "  sl\n   0: 00000000:18EB 00000000:0000 0A 0\n", "/etc/os-release": "ID=debian\n", "/var/run/reboot-required": "",
	}
	root := tree(t, bad)
	_ = os.Chmod(filepath.Join(root, "/etc/shadow"), 0o644)
	_ = os.Chmod(filepath.Join(root, "/etc/passwd"), 0o666)
	got := map[string]string{}
	for _, c := range Audit(root) {
		got[c.ID] = c.Result
		if c.Result == "failed" && (c.Detail == "" || c.Fix == "") {
			t.Errorf("%s says neither what nor how", c.ID)
		}
	}
	for _, id := range []string{"account-second-root", "account-no-password", "sudo-no-password", "ssh-root", "ssh-passwords", "ssh-empty-passwords", "ssh-tries", "file-shadow", "file-passwd", "file-writable", "file-preload", "docker-open", "kernel-randomize_va_space", "kernel-confinement", "service-audit", "service-time", "updates-automatic", "updates-restart", "service-open"} {
		if got[id] != "failed" {
			t.Errorf("%s: %q", id, got[id])
		}
	}
}

func TestPackages(t *testing.T) {
	root := tree(t, map[string]string{"/etc/os-release": "ID=debian\nVERSION_ID=\"12\"\n", "/var/lib/dpkg/status": "Package: libssl3\nStatus: install ok installed\nSource: openssl (3.0.9-1)\nVersion: 3.0.9-1+b1\n\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 1\n\nPackage: bash\nStatus: install ok installed\nVersion: 5.2\n"})
	list, eco, err := Installed(context.Background(), root)
	if err != nil || eco != "Debian:12" || len(list) != 2 || list[0] != (Package{"libssl3", "3.0.9-1+b1", "openssl", "3.0.9-1"}) {
		t.Fatalf("%v %s %v", list, eco, err)
	}
	apkRoot := tree(t, map[string]string{"/etc/os-release": "ID=alpine\nVERSION_ID=3.18.2\n", "/lib/apk/db/installed": "P:libcrypto3\nV:3.1.1-r1\no:openssl\n\nP:musl\nV:1.2.4-r0\n"})
	if l, eco, _ := Installed(context.Background(), apkRoot); eco != "Alpine:v3.18" || len(l) != 2 || l[0].Source != "openssl" {
		t.Errorf("%v %s", l, eco)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			var in struct {
				Queries []struct{ Package struct{ Name string } }
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			out := []any{}
			for _, q := range in.Queries {
				if q.Package.Name == "openssl" {
					out = append(out, map[string]any{"vulns": []any{map[string]string{"id": "DSA-0"}}})
				} else {
					out = append(out, map[string]any{})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": out})
			return
		}
		_, _ = w.Write([]byte(`{"vulns":[
		 {"id":"DEBIAN-CVE-2099-1","upstream":["CVE-2099-1"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"affected":[{"package":{"name":"openssl","ecosystem":"Debian:12"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"3.0.11-1"}]}]}]},
		 {"id":"DEBIAN-CVE-2099-2","upstream":["CVE-2099-2"],"affected":[{"package":{"name":"openssl","ecosystem":"Debian:12"},"ranges":[{"events":[{"introduced":"0"}]}]},{"package":{"name":"openssl","ecosystem":"Debian:13"},"ranges":[{"events":[{"fixed":"9"}]}]}]}]}`))
	}))
	defer srv.Close()
	weak, err := Vulnerable(context.Background(), srv.URL, eco, list)
	if err != nil || len(weak) != 1 || len(weak[0].IDs) != 1 || weak[0].IDs[0] != "CVE-2099-1" || weak[0].Severity() != "critical" || weak[0].Fixed != "3.0.11-1" {
		t.Errorf("a hole without an update is left out: %+v %v", weak, err)
	}
	for _, x := range [][2]string{{"3.0.11-1", "3.0.9-1"}, {"3.0.11-1~deb12u2", "3.0.11-1~deb12u1"}, {"1.0", "1.0~rc1"}, {"1:1.0", "2.0"}, {"1.36.1-r15", "1.36.1-r6"}, {"2.36-9+deb12u10", "2.36-9+deb12u9"}, {"1.0a", "1.0"}} {
		if !later(x[0], x[1]) || later(x[1], x[0]) || later(x[0], x[0]) {
			t.Errorf("%s comes after %s", x[0], x[1])
		}
	}
	for v, want := range map[string]float64{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10, "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H": 7.5, "CVSS:4.0/AV:N": 0} {
		if got := cvss3(v); got != want {
			t.Errorf("%s: %v, want %v", v, got, want)
		}
	}
}
