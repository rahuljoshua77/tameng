package logs

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	for _, x := range []struct{ name, line, want string }{
		{"nginx", `192.0.2.7 - - [27/Dec/2026:06:30:00 +0700] "GET /search?q=books HTTP/1.1" 200 512 "https://shop.example/" "Mozilla/5.0 (X11)"`,
			`request 192.0.2.7 GET /search?q=books 200 agent=Mozilla/5.0 (X11) ref=https://shop.example/ host=`},
		{"Apache with the site in front", `shop.example:443 2001:db8::9 - alice [27/Dec/2026:06:30:00 +0700] "POST /login HTTP/2.0" 401 12 "-" "curl/8"`,
			`request 2001:db8::9 POST /login 401 agent=curl/8 ref= host=shop.example`},
		{"common format", `192.0.2.7 - - [27/Dec/2026:06:30:00 +0700] "HEAD / HTTP/1.0" 304 -`, `request 192.0.2.7 HEAD / 304 agent= ref= host=`},
		{"quotes in a request", `192.0.2.7 - - [27/Dec/2026:06:30:00 +0700] "GET /?q=\x22><script> HTTP/1.1" 200 5 "-" "a \"b\" c"`,
			`request 192.0.2.7 GET /?q="><script> 200 agent=a "b" c ref= host=`},
		{"not HTTP", `192.0.2.7 - - [27/Dec/2026:06:30:00 +0700] "\x16\x03\x01" 400 5 "-" "-"`, `request 192.0.2.7 GET / 400 agent= ref= host=`},
		{"nginx by syslog", `<190>Dec 27 06:30:00 web1 nginx: 192.0.2.7 - - [27/Dec/2026:06:30:00 +0700] "GET /a HTTP/1.1" 404 5 "-" "x"`, `request 192.0.2.7 GET /a 404 agent=x ref= host=`},
		{"Caddy", `{"level":"info","ts":1798327800.5,"logger":"http.log.access","request":{"remote_ip":"10.0.0.1","client_ip":"192.0.2.8","proto":"HTTP/2.0","method":"GET","host":"shop.example","uri":"/x?y=1","headers":{"User-Agent":["Firefox"]}},"status":404}`,
			`request 192.0.2.8 GET /x?y=1 404 agent=Firefox ref= host=shop.example`},
		{"Traefik", `{"ClientHost":"192.0.2.9","RequestMethod":"GET","RequestPath":"/admin","RequestHost":"shop.example","DownstreamStatus":403,"StartUTC":"2026-12-26T23:30:00Z","request_User-Agent":"zgrab"}`,
			`request 192.0.2.9 GET /admin 403 agent=zgrab ref= host=shop.example`},
		{"nginx as JSON", `{"time_iso8601":"2026-12-27T06:30:00+07:00","remote_addr":"192.0.2.5","request_method":"GET","request_uri":"/","status":"200","http_user_agent":"-"}`,
			`request 192.0.2.5 GET / 200 agent= ref= host=`},

		{"Cloudflare", `{"ClientIP":"192.0.2.7","ClientRequestHost":"shop.example","ClientRequestMethod":"GET","ClientRequestURI":"/a?b=1","ClientRequestUserAgent":"Firefox","EdgeResponseStatus":404,"EdgeStartTimestamp":"2026-12-27T06:30:00Z"}`, `request 192.0.2.7 GET /a?b=1 404 agent=Firefox ref= host=shop.example`},
		{"Cloudflare, firewall", `{"Action":"block","ClientIP":"192.0.2.7","ClientRequestHost":"shop.example","ClientRequestMethod":"GET","ClientRequestPath":"/a","ClientRequestQuery":"?b=1","ClientRequestUserAgent":"x","Datetime":"2026-12-27T06:30:00Z"}`, `request 192.0.2.7 GET /a?b=1 403 agent=x ref= host=shop.example`},
		{"Google Cloud", `{"httpRequest":{"requestMethod":"GET","requestUrl":"https://shop.example/a?b=1","status":404,"userAgent":"x","remoteIp":"192.0.2.7"},"timestamp":"2026-12-27T06:30:00Z"}`, `request 192.0.2.7 GET /a?b=1 404 agent=x ref= host=shop.example`},
		{"Azure Application Gateway", `{"time":"2026-12-27T06:30:00Z","category":"ApplicationGatewayAccessLog","properties":{"clientIP":"192.0.2.7","httpMethod":"GET","requestUri":"/a","requestQuery":"b=1","userAgent":"x","httpStatus":404,"host":"shop.example"}}`, `request 192.0.2.7 GET /a?b=1 404 agent=x ref= host=shop.example`},
		{"Azure Front Door", `{"time":"2026-12-27T06:30:00Z","properties":{"clientIp":"192.0.2.7","httpMethod":"GET","requestUri":"https://shop.example:443/a?b=1","userAgent":"x","httpStatusCode":"404"}}`, `request 192.0.2.7 GET /a?b=1 404 agent=x ref= host=shop.example`},
		{"Akamai", `{"cliIP":"192.0.2.7","reqMethod":"GET","reqPath":"a","reqHost":"shop.example","queryStr":"b=1","statusCode":"404","UA":"Mozilla%2F5.0%20(X11)","reqTimeSec":"1798353000.1"}`, `request 192.0.2.7 GET /a?b=1 404 agent=Mozilla/5.0 (X11) ref= host=shop.example`},
		{"Kong", `{"client_ip":"192.0.2.7","request":{"method":"GET","uri":"/a?b=1","headers":{"host":"shop.example","user-agent":"x"}},"response":{"status":404},"started_at":1798353000123}`, `request 192.0.2.7 GET /a?b=1 404 agent=x ref= host=shop.example`},
		{"Istio as JSON", `{"method":"GET","path":"/a?b=1","response_code":404,"downstream_remote_address":"10.0.0.9:4","x_forwarded_for":"1.1.1.1,192.0.2.7","user_agent":"x","authority":"shop.example","start_time":"2026-12-27T06:30:00Z"}`, `request 192.0.2.7 GET /a?b=1 404 agent=x ref= host=shop.example`},
		{"AWS load balancer", `https 2026-12-27T06:30:00.186641Z app/my-lb/50dc6c495c0c9188 192.0.2.7:2817 10.0.0.1:80 0.086 0.048 0.037 404 404 0 57 "GET https://shop.example:443/a?b=1 HTTP/1.1" "Mozilla/5.0 (X11)" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 arn:aws:x "Root=1-58337281-1d84f3d73c47ec4e58577259" "shop.example"`, `request 192.0.2.7 GET /a?b=1 404 agent=Mozilla/5.0 (X11) ref= host=shop.example`},
		{"CloudFront", "2026-12-27\t06:30:00\tSIN2\t392\t192.0.2.7\tGET\td111111abcdef8.cloudfront.net\t/a\t404\t-\tMozilla/5.0%20(X11)\tb=1\t-\tError\tx==\tshop.example\thttps\t23\t0.001", `request 192.0.2.7 GET /a?b=1 404 agent=Mozilla/5.0 (X11) ref= host=shop.example`},
		{"IIS", `2026-12-27 06:30:00 10.0.0.4 GET /a b=1 443 - 192.0.2.7 Mozilla/5.0+(X11) - 404 0 0 15`, `request 192.0.2.7 GET /a?b=1 404 agent=Mozilla/5.0 (X11) ref= host=`},
		{"HAProxy", `Dec 27 06:30:00 lb1 haproxy[14389]: 192.0.2.7:33317 [27/Dec/2026:06:30:00.655] http-in static/srv1 10/0/30/69/109 404 2750 - - ---- 1/1/1/1/0 0/0 {shop.example} "GET /a?b=1 HTTP/1.1"`, `request 192.0.2.7 GET /a?b=1 404 agent= ref= host=`},
		{"Envoy", `[2026-12-27T06:30:00.310Z] "GET /a?b=1 HTTP/2" 404 - 154 0 226 100 "1.1.1.1, 192.0.2.7" "x" "cc21d9b0-cf5c-432b-8c7e-98aeb7988cd2" "shop.example" "tcp://10.0.2.1:80"`, `request 192.0.2.7 GET /a?b=1 404 agent=x ref= host=shop.example`},
		{"Istio", `[2026-12-27T06:30:00.310Z] "GET /a?b=1 HTTP/1.1" 404 - via_upstream - "-" 0 135 4 4 "-" "x" "84961386-6d84-929d-98bd-c5aee93b5c88" "shop.example" "127.0.0.1:80" inbound|80|| 127.0.0.6:44787 10.44.1.23:80 192.0.2.7:45478 outbound_.8000 default`, `request 192.0.2.7 GET /a?b=1 404 agent=x ref= host=shop.example`},

		{"Dropbear", `Dec 27 06:30:00 ap1 dropbear[811]: Bad password attempt for 'root' from 203.0.113.9:4444`, `login 203.0.113.9 ssh "root" failed=true`},
		{"Exim", `Dec 27 06:30:00 mx exim[9]: login authenticator failed for (host) [203.0.113.4]: 535 Incorrect authentication data (set_id=info)`, `login 203.0.113.4 mail "info" failed=true`},
		{"Courier", `Dec 27 06:30:00 mx imapd: LOGIN FAILED, user=info, ip=[::ffff:203.0.113.4]`, `login 203.0.113.4 mail "info" failed=true`},
		{"ProFTPD", `Dec 27 06:30:00 ftp proftpd[9]: ftp.example (a.example[203.0.113.4]) - USER bob (Login failed): Incorrect password`, `login 203.0.113.4 ftp "bob" failed=true`},
		{"Pure-FTPd", `Dec 27 06:30:00 ftp pure-ftpd: (?@203.0.113.4) [WARNING] Authentication failed for user [bob]`, `login 203.0.113.4 ftp "bob" failed=true`},
		{"OpenVPN", `Dec 27 06:30:00 vpn openvpn[9]: 203.0.113.4:4444 TLS Auth Error: Auth Username/Password verification failed for peer`, `login 203.0.113.4 vpn "" failed=true`},
		{"Proxmox", `Dec 27 06:30:00 pve pvedaemon[9]: authentication failure; rhost=::ffff:203.0.113.4 user=root@pam msg=Authentication failure`, `login 203.0.113.4 proxmox "root@pam" failed=true`},
		{"WordPress", `Dec 27 06:30:00 web1 wordpress(shop.example)[9]: Authentication failure for admin from 203.0.113.4`, `login 203.0.113.4 wordpress "admin" failed=true`},
		{"a name that contains an address", `Dec 27 06:30:00 web1 wordpress(shop.example)[9]: Authentication failure for x from 192.0.2.1 from 203.0.113.4`, `login 203.0.113.4 wordpress "x from 192.0.2.1" failed=true`},
		{"pfSense", `Dec 27 06:30:00 fw filterlog[9]: 5,,,1000000103,igb0,match,block,in,4,0x0,,240,1,0,none,6,tcp,40,203.0.113.5,192.0.2.1,4444,3389,0,S,1,,1024,,`, `knock 203.0.113.5 port 3389`},
		{"Cisco ASA", `<164>Dec 27 2026 06:30:00 fw1 : %ASA-4-106023: Deny tcp src outside:203.0.113.5/4444 dst inside:192.0.2.1/3389 by access-group "outside_in" [0x0, 0x0]`, `knock 203.0.113.5 port 3389`},
		{"FortiGate", `<189>date=2026-12-27 time=06:30:00 devname="FW" logid="0000000013" type="traffic" subtype="forward" srcip=203.0.113.5 srcport=4444 dstip=192.0.2.1 dstport=3389 proto=6 action="deny" policyid=0`, `knock 203.0.113.5 port 3389`},

		{"SSH, wrong password", `Dec 27 06:30:00 web1 sshd[811]: Failed password for root from 203.0.113.9 port 51122 ssh2`, `login 203.0.113.9 ssh "root" failed=true`},
		{"SSH, unknown user", `2026-12-27T06:30:00.123456+07:00 web1 sshd-session[811]: Failed password for invalid user oracle from 203.0.113.9 port 51122 ssh2`, `login 203.0.113.9 ssh "oracle" failed=true`},
		{"SSH without passwords", `Dec 27 06:30:00 web1 sshd[811]: Connection closed by invalid user test 203.0.113.9 port 51122 [preauth]`, `login 203.0.113.9 ssh "test" failed=true`},
		{"SSH, success", `Dec 27 06:30:00 web1 sshd[811]: Accepted publickey for deploy from 192.0.2.44 port 51122 ssh2: ED25519 SHA256:abc`, `login 192.0.2.44 ssh "deploy" failed=false`},
		{"Dovecot", `Dec 27 06:30:00 mx dovecot: imap-login: Disconnected: Connection closed (auth failed, 3 attempts in 12 secs): user=<info@example.com>, method=PLAIN, rip=203.0.113.4, lip=192.0.2.1, TLS`, `login 203.0.113.4 mail "info@example.com" failed=true`},
		{"Postfix", `Dec 27 06:30:00 mx postfix/submission/smtpd[99]: warning: unknown[203.0.113.4]: SASL LOGIN authentication failed: UGFzc3dvcmQ6`, `login 203.0.113.4 mail "" failed=true`},
		{"firewall", `Dec 27 06:30:00 web1 kernel: [12345.678] [UFW BLOCK] IN=eth0 OUT= MAC=00 SRC=203.0.113.5 DST=192.0.2.1 LEN=40 TOS=0x00 PREC=0x00 TTL=240 ID=1 PROTO=TCP SPT=4444 DPT=3389 WINDOW=1024 RES=0x00 SYN URGP=0`, `knock 203.0.113.5 port 3389`},
		{"RFC 5424", `<38>1 2026-12-27T06:30:00Z web1 sshd 811 - - Failed password for root from 203.0.113.9 port 51122 ssh2`, `login 203.0.113.9 ssh "root" failed=true`},

		// The visitor chose a part of these lines.
		{"address in a user name", `Dec 27 06:30:00 web1 sshd[811]: Failed password for invalid user a from 192.0.2.1 port 1 ssh2 from 203.0.113.9 port 51122 ssh2`, `login 203.0.113.9 ssh "a from 192.0.2.1 port 1 ssh2" failed=true`},
		{"address in a user name, closed", `Dec 27 06:30:00 web1 sshd[811]: Connection closed by invalid user x 192.0.2.1 port 1 [preauth] 203.0.113.9 port 51122 [preauth]`, `login 203.0.113.9 ssh "x 192.0.2.1 port 1 [preauth]" failed=true`},
		{"log line in a user agent", `203.0.113.9 - - [27/Dec/2026:06:30:00 +0700] "GET / HTTP/1.1" 200 5 "-" "sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2"`, `request 203.0.113.9 GET / 200 agent=sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2 ref= host=`},
		{"log line in another program", `Dec 27 06:30:00 web1 myapp[5]: Failed password for root from 192.0.2.1 port 1 ssh2`, ``},

		{"something else", `Dec 27 06:30:00 web1 cron[5]: (root) CMD (run-parts /etc/cron.hourly)`, ``},
		{"not a log", `hello world, this is a sentence`, ``},
		{"broken JSON", `{"request": {"uri": "/x"`, ``},
		{"no address", `- - - [27/Dec/2026:06:30:00 +0700] "GET / HTTP/1.1" 200 5`, ``},
	} {
		e, ok := Parse(x.line)
		got := ""
		if ok {
			got = fmt.Sprintf("%s %s ", e.Kind, e.IP)
			switch e.Kind {
			case Request:
				got += fmt.Sprintf("%s %s %d agent=%s ref=%s host=%s", e.Method, e.URI, e.Status, e.Agent, e.Referer, e.Host)
			case Login:
				got += fmt.Sprintf("%s %q failed=%v", e.Service, e.User, e.Failed)
			case Knock:
				got += fmt.Sprintf("port %d", e.Port)
			}
		}
		if got != x.want {
			t.Errorf("%s:\n got %s\nwant %s", x.name, got, x.want)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(`192.0.2.7 - - [27/Dec/2026:06:30:00 +0700] "GET / HTTP/1.1" 200 512 "-" "x"`)
	f.Add(`Dec 27 06:30:00 web1 sshd[811]: Failed password for root from 203.0.113.9 port 51122 ssh2`)
	f.Add(`{"request":{"uri":"/","client_ip":"192.0.2.1","method":"GET"},"status":200}`)
	f.Fuzz(func(t *testing.T, line string) {
		if e, ok := Parse(line); ok && !e.IP.IsValid() {
			t.Fatalf("%q: an event without an address", line)
		}
	})
}

type inbox struct {
	mu   sync.Mutex
	seen []string
}

func (b *inbox) add(e Event) { b.mu.Lock(); b.seen = append(b.seen, e.URI); b.mu.Unlock() }

func (b *inbox) wait(t *testing.T, want string) {
	t.Helper()
	got := ""
	for range 100 {
		b.mu.Lock()
		got = strings.Join(b.seen, " ")
		b.mu.Unlock()
		if got == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("got %q, want %q", got, want)
}

func entry(path string) string {
	return `192.0.2.7 - - [27/Dec/2026:06:30:00 +0700] "GET ` + path + ` HTTP/1.1" 200 5 "-" "x"`
}

// A log is rotated by renaming it or by emptying it. Nothing may be lost, and
// what was written before the start must not be judged.
func TestFollow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	write := func(flag int, s string) {
		t.Helper()
		f, err := os.OpenFile(path, flag|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(s); err != nil {
			t.Fatal(err)
		}
	}
	write(0, entry("/before")+"\n")
	var in inbox
	r := NewReader(in.add)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx, Config{Files: []string{path}}) }()
	time.Sleep(100 * time.Millisecond)

	write(os.O_APPEND, entry("/1")+"\n"+entry("/2")[:40])
	in.wait(t, "/1")
	write(os.O_APPEND, entry("/2")[40:]+"\n")
	in.wait(t, "/1 /2")
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	write(0, entry("/3")+"\n")
	in.wait(t, "/1 /2 /3")
	write(os.O_TRUNC, "")
	time.Sleep(700 * time.Millisecond)
	write(os.O_APPEND, entry("/4")+"\n")
	in.wait(t, "/1 /2 /3 /4")
	if s := r.Sources(); len(s) != 1 || s[0].Events != 4 || s[0].Problem != "" {
		t.Errorf("sources: %+v", s)
	}
	cancel()
	<-done
}

func TestSyslog(t *testing.T) {
	free, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := free.LocalAddr().String()
	free.Close()
	var in inbox
	r := NewReader(in.add)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx, Config{Syslog: addr})
	time.Sleep(100 * time.Millisecond)
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, "<190>Dec 27 06:30:00 web1 nginx: "+entry("/by-syslog")+"\n")
	in.wait(t, "/by-syslog")
}

func TestConfig(t *testing.T) {
	for addr, ok := range map[string]bool{"": true, "127.0.0.1:5514": true, "10.0.0.4:514": true, "0.0.0.0:514": false, "203.0.113.1:514": false, "localhost": false} {
		if err := (Config{Syslog: addr}).Validate(); (err == nil) != ok {
			t.Errorf("%q: %v", addr, err)
		}
	}
}

// Any program may write to the system log, also what a visitor typed. Only
// a web server may say who has sent a request.
func TestOnlyWebServersReportRequests(t *testing.T) {
	for _, line := range []string{
		`Dec 27 06:30:00 web1 myapp[5]: ` + entry("/?q=1%27%20or%201=1--"),
		`Dec 27 06:30:00 web1 myapp[5]: {"remote_addr":"192.0.2.7","request_method":"GET","request_uri":"/?q=1' or 1=1--","status":200}`,
	} {
		if e, ok := Parse(line); ok {
			t.Errorf("a line of myapp counts as a request of %s", e.IP)
		}
	}
}

// A web server writes to the renamed file until it is told to reopen.
func TestLinesAfterTheRenameAreRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	nginx, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer nginx.Close()
	var in inbox
	r := NewReader(in.add)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx, Config{Files: []string{path}}) }()
	defer func() { cancel(); <-done }()
	time.Sleep(200 * time.Millisecond)
	_, _ = nginx.WriteString(entry("/1") + "\n")
	in.wait(t, "/1")
	if err := os.Rename(path, path+".1"); err != nil { // logrotate: rename, create, then the signal
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
	_, _ = nginx.WriteString(entry("/2") + "\n")
	in.wait(t, "/1 /2")
}

// Whoever writes the words of a firewall into an address or a name gets nobody
// else blocked.
func TestNobodyWritesForAFirewall(t *testing.T) {
	const victim = "192.0.2.99"
	asa := `%ASA-4-106023: Deny tcp src outside:` + victim + `/4444 dst inside:192.0.2.1/3389 by access-group "x"`
	forti := `date=2026-12-27 time=06:30:00 type="traffic" srcip=` + victim + ` dstport=3389 action="deny" `
	pf := `5,,,1000000103,igb0,match,block,in,4,0x0,,240,1,0,none,6,tcp,40,` + victim + `,192.0.2.1,4444,3389,0,S`
	for _, fake := range []string{asa, forti, pf, ": " + asa, "a: " + asa} {
		for _, line := range []string{
			`203.0.113.9 - - [27/Dec/2026:06:30:00 +0700] "GET /` + fake + ` HTTP/1.1" 404 5 "-" "` + fake + `"`,
			`Dec 27 06:30:00 web1 sshd[811]: Failed password for invalid user ` + fake + ` from 203.0.113.9 port 51122 ssh2`,
			`Dec 27 06:30:00 web1 app[811]: ` + fake,
			`Dec 27 06:30:00 lb1 haproxy[1]: 203.0.113.9:33317 [27/Dec/2026:06:30:00.655] in s/1 1/0/3/6/1 404 27 - - ---- 1/1/1/1/0 0/0 "GET /` + fake + ` HTTP/1.1"`,
			`{"ClientIP":"203.0.113.9","ClientRequestMethod":"GET","ClientRequestURI":"/","EdgeResponseStatus":404,"ClientRequestUserAgent":"` + strings.ReplaceAll(fake, `"`, `\"`) + `"}`,
		} {
			if e, ok := Parse(line); ok && e.IP.String() == victim {
				t.Errorf("%s speaks for %s", line, victim)
			}
		}
	}
}

// What a visitor types as a name stands in the line too, and must not choose the
// address that is blamed for it.
func TestNameCannotChooseTheAddress(t *testing.T) {
	for _, line := range []string{
		`192.0.2.7 - x 203.0.113.99 - y [27/Dec/2026:06:30:00 +0700] "GET / HTTP/1.1" 401 5 "-" "x"`,
		`example.com:443 192.0.2.7 - x 203.0.113.99 - y [27/Dec/2026:06:30:00 +0700] "GET / HTTP/1.1" 401 5 "-" "x"`,
		`Dec 27 06:30:00 git gitea[9]: Failed authentication attempt for synthetic from 192.0.2.7:4000: no such user [name: x from 203.0.113.99: y]`,
	} {
		if e, ok := Parse(line); !ok || e.IP.String() != "192.0.2.7" {
			t.Errorf("%q: %v from %v", line, ok, e.IP)
		}
	}
}
