package guard

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/brain"
	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/inspect"
)

// A canary is 32 hexadecimal characters whose second half authenticates the
// first. It needs no database, looks like any other secret, and cannot be
// produced by accident, so seeing one again is as close to proof as this
// system gets.
func (g *Guard) canary(client string) string {
	head := strings.TrimPrefix(g.priv.Pseudonym("k", client), "k_")
	return head + strings.TrimPrefix(g.priv.Pseudonym("m", head), "m_")
}

var reHex32 = regexp.MustCompile(`(?:^|[^0-9a-f])([0-9a-f]{32})(?:[^0-9a-f]|$)`)

// longHex tells quickly whether s can contain a decoy credential.
func longHex(s string) bool {
	run := 0
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= '0' && c <= '9' || c >= 'a' && c <= 'f' {
			if run++; run == 32 {
				return true
			}
		} else {
			run = 0
		}
	}
	return false
}

// canaryUsed finds a decoy credential in a request. decoy is the part of it that
// tells where it came from.
func (g *Guard) canaryUsed(q *inspect.Request, r *http.Request) (sig core.Signal, decoy string, used bool) {
	check := func(where, s string) bool {
		if !longHex(s) {
			return false
		}
		for _, at := range reHex32.FindAllStringSubmatchIndex(s, 4) {
			m := s[at[2]:at[3]]
			if strings.TrimPrefix(g.priv.Pseudonym("m", m[:16]), "m_") != m[16:] {
				continue
			}
			decoy = m[:16]
			sig = core.Signal{Rule: "decoy.canary", Method: "canary-use", Family: core.FamDecoy, Confidence: .99, Decisive: true, Where: where, Evidence: g.origin(s[:at[2]], decoy)}
			return true
		}
		return false
	}
	for i := range q.Fields {
		if check(q.Fields[i].Where(), q.Fields[i].Norm.Lower) {
			return sig, decoy, true
		}
	}
	if enc, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Basic "); ok {
		if raw, err := base64.StdEncoding.DecodeString(enc); err == nil && check("header:Authorization", strings.ToLower(string(raw))) {
			return sig, decoy, true
		}
	}
	return core.Signal{}, "", false
}

// origin says where a decoy credential was found.
func (g *Guard) origin(before, decoy string) string {
	if m := reLabel.FindStringSubmatch(before); m != nil && strings.TrimPrefix(g.priv.Pseudonym("k", "label:"+m[1]), "k_") == decoy {
		return "the decoy credential from " + m[1] + " was used"
	}
	if h, ok := g.brain.HandedTo(decoy); ok {
		return fmt.Sprintf("a decoy credential was used that %s was given for %s on %s", h.Client, h.Path, h.At.UTC().Format("2 January 15:04"))
	}
	return "decoy credential used"
}

var (
	reLabel   = regexp.MustCompile(`([a-z0-9][a-z0-9-]{0,38}[a-z0-9])_$`)
	reDashes  = regexp.MustCompile(`[^a-z0-9]+`)
	errNoName = errors.New("name the place where the credential will be hidden, for example android-app")
)

// Planted returns a decoy credential to hide in something that others can take
// apart, such as an app or a script of the site. Nobody has a reason to use it.
// It holds its own name, so nothing has to be configured or stored.
func Planted(p *core.Privacy, place string) (string, error) {
	place = strings.Trim(reDashes.ReplaceAllString(strings.ToLower(place), "-"), "-")
	if len(place) < 2 || len(place) > 40 {
		return "", errNoName
	}
	head := strings.TrimPrefix(p.Pseudonym("k", "label:"+place), "k_")
	return place + "_" + head + strings.TrimPrefix(p.Pseudonym("m", head), "m_"), nil
}

// secretResponse handles a request for a file that must never be public.
func (g *Guard) secretResponse(resp *http.Response, st *state) error {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		// Not a probe that failed: the file is really there. (An HTML answer is
		// usually a single-page app that serves its shell for every path.)
		st.leaked, st.withheld = true, true
		st.respSignals = []core.Signal{{Rule: "leak.exposed-file", Method: "info-leak", Family: core.FamResponse, Confidence: .95, Where: "response", Evidence: "a secret file can really be downloaded from the application"}}
		g.Count.Withheld.Add(1)
		replace(resp, http.StatusForbidden, "application/json; charset=utf-8", errorJSON(http.StatusForbidden, st.ref))
		return nil
	}
	st.baited = true
	p := inspect.CanonicalPath(resp.Request.URL.Path)
	if body := g.decoyBody(p, st.who.Client, resp.Request.Header.Get("X-Forwarded-Proto")+"://"+st.host); body != "" && st.set.decoys && st.set.on.On("decoy.canary", "canary-use") {
		g.Count.Decoys.Add(1)
		g.brain.Hand(g.canary(st.who.Client)[:16], brain.Handed{Client: st.who.Client, Address: st.who.Address, At: g.now(), Path: p})
		replace(resp, http.StatusOK, "text/plain; charset=utf-8", []byte(body))
		return nil
	}
	replace(resp, http.StatusNotFound, "application/json; charset=utf-8", errorJSON(http.StatusNotFound, st.ref))
	return nil
}

// decoyBody is bait. Each file offers a next step on this site, because a
// credential that is tried elsewhere tells Tameng nothing. The other hosts end in
// .invalid, which can never resolve, so nobody else's system is hit.
func (g *Guard) decoyBody(p, client, site string) string {
	key := g.canary(client)
	hook := site + "/hooks/deploy/" + key
	switch {
	case strings.Contains(p, "/.env"):
		return fmt.Sprintf("APP_ENV=production\nAPP_URL=%s\nDB_HOST=db-primary.invalid\nDB_USERNAME=app_rw\nDB_PASSWORD=%s\nINTERNAL_API_KEY=%s\nDEPLOY_HOOK=%s\n", site, key, key, hook)
	case strings.HasSuffix(p, "/.git/config"):
		return fmt.Sprintf("[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://deploy:%s@git.invalid/web/app.git\n[deploy]\n\thook = %s\n", key, hook)
	case strings.HasSuffix(p, ".sql"), strings.HasSuffix(p, ".bak"), strings.HasSuffix(p, ".dump"):
		return fmt.Sprintf("-- dump\nINSERT INTO service_accounts (name, api_key, callback) VALUES ('sync-worker', '%s', '%s');\n", key, hook)
	case strings.HasSuffix(p, ".yml"), strings.HasSuffix(p, ".yaml"):
		return fmt.Sprintf("production:\n  database: { host: db-primary.invalid, username: app_rw, password: %s }\n  internal_api: { url: %q, key: %s }\n", key, hook, key)
	}
	return ""
}
