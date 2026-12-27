package main

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/soc/agent"
	"github.com/rahuljoshua77/tameng/internal/soc/server"
)

// The files under deploy are what people begin with, so they have to be
// accepted by the program as they are.
func TestDeployedConfigurations(t *testing.T) {
	if _, err := server.LoadConfig("../../deploy/kubernetes/server/server.json"); err != nil {
		t.Error(err)
	}
	if _, err := agent.ReadConfig("../../deploy/kubernetes/agent/agent.json"); err != nil {
		t.Error(err)
	}
	t.Setenv("TAMENG_PEER_KEY", strings.Repeat("k", 32))
	t.Setenv("TAMENG_SECRET", strings.Repeat("s", 32))
	if _, err := config.Load("../../deploy/kubernetes/tameng.json"); err != nil {
		t.Error(err)
	}
	if b, err := os.ReadFile("../../deploy/grafana/tameng-server.json"); err != nil || !json.Valid(b) {
		t.Errorf("the dashboard for Grafana: %v", err)
	}
}

// The gateway, the server and the agent run as different users. When two of them
// share a directory for their settings, the instructions for one lock the other
// out at its next start.
func TestServicesHaveDirectoriesOfTheirOwn(t *testing.T) {
	files, err := filepath.Glob("../../deploy/systemd/*.service")
	if err != nil || len(files) != 3 {
		t.Fatalf("%d units, %v", len(files), err)
	}
	owner := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`(/etc/tameng[\w-]*)(?:/|\s)|(?:StateDirectory|DATA_DIR)=(\S*tameng\S*)`).FindAllStringSubmatch(string(b), -1) {
			dir := m[1] + strings.TrimPrefix(m[2], "/var/lib/")
			if other := owner[dir]; other != "" && other != f {
				t.Errorf("%s and %s both use %s", filepath.Base(other), filepath.Base(f), dir)
			}
			owner[dir] = f
		}
	}
	if len(owner) < 6 {
		t.Errorf("found only %v", owner)
	}
}

// The agent must not get the secrets of the server, which are in the same .env.
func TestTheAgentGetsNoSecretsOfTheServer(t *testing.T) {
	b, err := os.ReadFile("../../deploy/platform/docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, agent, found := strings.Cut(string(b), "\n  agent:\n")
	if !found || strings.Contains(agent, "env_file") || strings.Contains(agent, "TAMENG_SERVER_") {
		t.Errorf("the agent takes over the environment of the server:\n%s", agent)
	}
}

// An alert about a metric that does not exist would never fire.
func TestMetricsInUseExist(t *testing.T) {
	source := ""
	for _, dir := range []string{"../../internal/soc/api", "../../internal/admin", "../../internal/guard"} {
		_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err == nil && strings.HasSuffix(p, ".go") {
				b, _ := os.ReadFile(p)
				source += string(b)
			}
			return nil
		})
	}
	name := regexp.MustCompile(`tameng_[a-z_]+`)
	for _, f := range []string{"../../deploy/prometheus/server-alerts.yml", "../../deploy/prometheus/alerts.yml", "../../deploy/grafana/tameng-server.json"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		found := name.FindAllString(string(b), -1)
		if len(found) < 5 {
			t.Errorf("%s: only %d metrics", f, len(found))
		}
		for _, m := range found {
			short := strings.TrimPrefix(m, "tameng_")
			if base := strings.TrimSuffix(strings.TrimSuffix(short, "_bucket"), "_total"); !strings.Contains(source, `"`+short+`"`) && !strings.Contains(source, `"`+base+`"`) && !strings.Contains(source, "tameng_"+base) && !strings.Contains(source, base+" ") {
				t.Errorf("%s uses %s, which nobody writes", filepath.Base(f), m)
			}
		}
	}
}

func TestLicences(t *testing.T) {
	b, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`(?m)^\t(\S+ v\S+)`).FindAllStringSubmatch(string(b), -1)
	if len(found) < 5 {
		t.Fatalf("%d libraries in go.mod", len(found))
	}
	for _, m := range found {
		if !strings.Contains(licenses, "==== "+m[1]+" (") {
			t.Errorf("the licence of %s is missing in licenses.txt", m[1])
		}
	}
}
