package event

import (
	"strings"
	"testing"
)

func TestMask(t *testing.T) {
	for in, want := range map[string]string{
		"mysql -u root --password=hunter2abc -h db":                      "mysql -u root --password=[REDACTED] -h db",
		"GET /reset?token=abc123def&lang=en HTTP/1.1":                    "GET /reset?token=[REDACTED]&lang=en HTTP/1.1",
		`{"user":"alice","password":"p4ss w0rd","n":1}`:                  `{"user":"alice","password":"[REDACTED]","n":1}`,
		"curl -H 'Authorization: Bearer abcdefghijklmnop' https://x.com": "curl -H 'Authorization: Bearer [REDACTED]' https://x.com",
		"git clone https://bob:s3cr3tword@git.example.com/a.git":         "git clone https://bob:[REDACTED]@git.example.com/a.git",
		"export AWS=AKIA0000EXAMPLE00000":                                "export AWS=[REDACTED]",
		"Server=db;UID=sa;PWD=/abc123":                                   "Server=db;UID=sa;PWD=[REDACTED]",
		// What detection and analysts need stays.
		"sudo: www-data : TTY=pts/0 ; PWD=/var/www ; USER=root ; COMMAND=/usr/bin/id": "sudo: www-data : TTY=pts/0 ; PWD=/var/www ; USER=root ; COMMAND=/usr/bin/id",
		"Failed password for root from 203.0.113.9 port 22 ssh2":                      "Failed password for root from 203.0.113.9 port 22 ssh2",
		"Accepted publickey for bob from 203.0.113.9 port 22":                         "Accepted publickey for bob from 203.0.113.9 port 22",
		"GET /search?q=1'+OR+1=1 HTTP/1.1":                                            "GET /search?q=1'+OR+1=1 HTTP/1.1",
		"session opened for user root":                                                "session opened for user root",
	} {
		if got := Mask(in); got != want {
			t.Errorf("%s\n got  %s\n want %s", in, got, want)
		}
		if got := Mask(Mask(in)); got != want {
			t.Errorf("twice: %s", got)
		}
	}
	e := Event{Message: "x", Fields: map[string]string{"http.request.headers.cookie": "a=b; c=d", "user.name": "token", "process.command_line": "psql password=abcdef"}}
	e.Redact()
	if e.Fields["http.request.headers.cookie"] != hidden || e.Fields["user.name"] != "token" || strings.Contains(e.Fields["process.command_line"], "abcdef") {
		t.Errorf("%v", e.Fields)
	}
}

func BenchmarkMask(b *testing.B) {
	s := `203.0.113.9 - - [27/Dec/2026:08:15:01 +0000] "GET /search?q=shoes&page=2 HTTP/1.1" 200 5123 "https://shop.example.com/" "Mozilla/5.0"`
	for b.Loop() {
		Mask(s)
	}
}

// A name that calls the whole value a secret counts before the patterns do.
func TestNameBeforePattern(t *testing.T) {
	e := Event{Fields: map[string]string{"http.request.headers.cookie": "session_id=invented; other=invented"}}
	e.Redact()
	if v := e.Fields["http.request.headers.cookie"]; v != hidden {
		t.Errorf("%s", v)
	}
}
