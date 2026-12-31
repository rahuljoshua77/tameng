//go:build darwin || linux

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/config"
)

func writeCert(t *testing.T, dir string, serial int64) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := x509.MarshalPKCS8PrivateKey(key)
	for name, b := range map[string]*pem.Block{"tls.crt": {Type: "CERTIFICATE", Bytes: der}, "tls.key": {Type: "PRIVATE KEY", Bytes: k}} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func free(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// The whole life of a gateway: start with TLS, change a setting, block somebody,
// stop in the middle of a request, and start again with everything remembered.
func TestLifecycle(t *testing.T) {
	entered := make(chan struct{}, 1)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			entered <- struct{}{}
			time.Sleep(1500 * time.Millisecond)
		}
		_, _ = io.WriteString(w, r.Header.Get("X-Forwarded-Proto"))
	}))
	defer app.Close()
	dir := t.TempDir()
	writeCert(t, dir, 1)
	cfg := config.Default()
	cfg.Listen, cfg.Admin, cfg.Upstream, cfg.DataDir, cfg.ShutdownDelay = free(t), free(t), app.URL, filepath.Join(dir, "data"), 1
	cfg.TLSCert, cfg.TLSKey = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	raw, _ := json.Marshal(cfg)
	path := filepath.Join(dir, "tameng.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	const token = "lifecycle-token-lifecycle-token"
	t.Setenv("TAMENG_ADMIN_TOKEN", token)

	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // our own test certificate
	call := func(method, url, body string) (int, string) {
		req, _ := http.NewRequest(method, url, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Tameng", "1")
		resp, err := client.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Proto + " " + string(b)
	}
	front, back := "https://"+cfg.Listen, "http://"+cfg.Admin
	start := func() chan error {
		done := make(chan error, 1)
		go func() {
			c, err := config.Load(path)
			if err == nil {
				err = serve(c, path)
			}
			done <- err
		}()
		// It opens its ports once the rules are ready, which takes seconds under
		// the race detector on a slow machine; it only takes as long as it needs.
		for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if health(path) == nil {
				return done
			}
		}
		t.Fatal("did not start")
		return nil
	}

	done := start()
	if code, body := call("GET", front+"/", ""); code != 200 || body != "HTTP/2.0 https" {
		t.Errorf("%d %q", code, body)
	}
	if err := serve(cfg, path); err == nil || !strings.Contains(err.Error(), "another Tameng") {
		t.Errorf("a second process may write the same data: %v", err)
	}
	if code, body := call("POST", back+"/api/mode", `{"enforce":true}`); code != 200 || !strings.Contains(body, `"saved":true`) {
		t.Fatal(code, body)
	}
	if code, body := call("POST", back+"/api/blocks", `{"address":"192.0.2.77","minutes":30,"reason":"test"}`); code != 200 {
		t.Fatal(code, body)
	}

	slow := make(chan int, 1)
	go func() { code, _ := call("GET", front+"/slow", ""); slow <- code }()
	<-entered
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if health(path) == nil {
		t.Error("still ready while stopping")
	}
	if code, _ := call("GET", front+"/", ""); code != 200 {
		t.Error("requests during the delay were refused:", code)
	}
	if code := <-slow; code != 200 {
		t.Errorf("a running request was cut off: %d", code)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	done = start()
	if _, body := call("GET", back+"/api/overview", ""); !strings.Contains(body, `"enforce":true`) || !strings.Contains(body, `"blocks":1`) {
		t.Errorf("not remembered: %s", body)
	}
	_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRenewedCertificateIsUsed(t *testing.T) {
	dir := t.TempDir()
	writeCert(t, dir, 1)
	c := &certificate{cert: filepath.Join(dir, "tls.crt"), key: filepath.Join(dir, "tls.key")}
	serial := func() int64 {
		pair, err := c.get(nil)
		if err != nil {
			t.Fatal(err)
		}
		x, _ := x509.ParseCertificate(pair.Certificate[0])
		return x.SerialNumber.Int64()
	}
	if serial() != 1 {
		t.Fatal("wrong certificate")
	}
	later := time.Now().Add(time.Minute)
	if err := os.WriteFile(c.cert, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(c.cert, later, later)
	c.checked = time.Time{}
	if serial() != 1 {
		t.Error("a broken file replaced the working certificate")
	}
	writeCert(t, dir, 2)
	c.checked = time.Time{}
	if serial() != 2 {
		t.Error("the new certificate was not picked up")
	}
}
