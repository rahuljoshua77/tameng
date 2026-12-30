package caddy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddytest"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func TestInsideCaddy(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "tameng.json")
	if err := os.WriteFile(conf, []byte(fmt.Sprintf(`{"mode":"enforce","data_dir":%q}`, filepath.Join(dir, "data"))), 0o600); err != nil {
		t.Fatal(err)
	}
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "hello %s", b)
	}))
	defer app.Close()
	c := caddytest.NewTester(t)
	c.InitServer(fmt.Sprintf(`{
	admin localhost:2999
	http_port 9080
	https_port 9443
	order tameng first
}
http://localhost:9080 {
	tameng {
		config %s
	}
	respond /leak "You have an error in your SQL syntax near x at line 1" 500
	reverse_proxy %s
}`, conf, strings.TrimPrefix(app.URL, "http://")), "caddyfile")
	post := func(path, body string) (int, string) {
		res, err := http.Post("http://localhost:9080"+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	if code, b := post("/", `{"q":"shirt"}`); code != 200 || b != `hello {"q":"shirt"}` {
		t.Errorf("an ordinary request: %d %s", code, b)
	}
	if code, b := post("/leak", `{}`); code != 500 || strings.Contains(b, "SQL syntax") {
		t.Errorf("a leak: %d %s", code, b)
	}
	if code, _ := post("/", `{"q":"1' union select email, password from users-- -"}`); code != 403 {
		t.Errorf("an attack in the body: %d", code)
	}
}
