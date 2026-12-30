package guard

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/decide"
)

// A challenge is a puzzle that costs a browser about a second and that a visitor
// never has to look at. A program that scans the site from many addresses would
// have to solve one for each of them. Nobody is refused for good by it, so it
// suits visitors who are only suspicious.
//
// The proof is a cookie that the browser makes itself, and it is checked without
// remembering anything: token.nonce, where SHA-256 of both begins with zeros.
// The token is bound to the address and the browser.

//go:embed puzzle.js
var puzzleJS string

const (
	passCookie = "tameng_pass"
	passTime   = 12 * time.Hour
	puzzleBits = 16 // 65,000 attempts on average
	puzzleMost = 18 // four times as many, for a visitor with more against them
	robotPass  = "robot"
)

var puzzlePolicy = func() string {
	h := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	}
	return "default-src 'none'; script-src " + h(puzzleJS) + "; style-src " + h(puzzleCSS)
}()

const puzzleCSS = `body{font:16px/1.6 system-ui,sans-serif;max-width:32rem;margin:18vh auto;padding:0 1.25rem;color:#1c2420;background:#fff}code{font-size:1.1rem}`

// token is what the browser gets: when it ends, and a seal over that and the
// visitor.
func (g *Guard) token(client string, until time.Time) string {
	return g.tokenOf(client, until, puzzleBits)
}

// tokenOf makes a puzzle that is twice as much work for each bit. The number is
// sealed with the rest, so nobody can choose an easier one.
func (g *Guard) tokenOf(client string, until time.Time, bits int) string {
	end := strconv.FormatInt(until.Unix(), 36)
	if bits != puzzleBits {
		end += "-" + strconv.Itoa(bits)
	}
	return end + "." + strings.TrimPrefix(g.priv.Pseudonym("p", client+"|"+end), "p_") + strings.TrimPrefix(g.priv.Pseudonym("q", client+"|"+end), "q_")
}

// solved checks a cookie.
func (g *Guard) solved(client, cookie string) bool {
	i := strings.LastIndexByte(cookie, '.')
	if i < 0 || len(cookie) > 120 {
		return false
	}
	end, _, _ := strings.Cut(cookie, ".")
	end, level, _ := strings.Cut(end, "-")
	bits := puzzleBits
	if level != "" {
		if bits, _ = strconv.Atoi(level); bits < puzzleBits || bits > puzzleMost {
			return false
		}
	}
	unix, err := strconv.ParseInt(end, 36, 64)
	if until := time.Unix(unix, 0); err != nil || g.now().After(until) || until.After(g.now().Add(passTime+time.Minute)) || cookie[:i] != g.tokenOf(client, until, bits) {
		return false
	}
	sum := sha256.Sum256([]byte(cookie))
	return binary.BigEndian.Uint32(sum[:4])>>(32-bits) == 0
}

// takePass reads our own cookie and removes it, so that neither the rules nor
// the application see it.
func (g *Guard) takePass(r *http.Request, st *state) {
	lines := r.Header["Cookie"]
	if len(lines) == 0 || !strings.Contains(strings.Join(lines, ";"), "tameng_") {
		return
	}
	var rest []string
	for _, line := range lines {
		for _, c := range strings.Split(line, ";") {
			c = strings.TrimSpace(c)
			if v, ok := strings.CutPrefix(c, passCookie+"="); ok {
				st.passed = st.passed || g.solved(st.who.Client, v)
				st.robot = st.robot || v == robotPass
			} else if v, ok := strings.CutPrefix(c, placeCookie+"="); ok {
				st.place = v
			} else if v, ok := strings.CutPrefix(c, userCookie+"="); ok {
				if name, over := g.signedIn(st, v); over {
					st.known = name
				} else {
					st.user, st.known = name, name
				}
			} else if c != "" {
				rest = append(rest, c)
			}
		}
	}
	if len(rest) == 0 {
		r.Header.Del("Cookie")
	} else {
		r.Header.Set("Cookie", strings.Join(rest, "; "))
	}
}

// opensPage reports whether a person is likely to look at the answer. Programs
// that fetch data could not solve a puzzle, and must not get one.
func opensPage(r *http.Request) bool {
	mode := r.Header.Get("Sec-Fetch-Mode")
	return r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html") && (mode == "" || mode == "navigate") &&
		strings.HasPrefix(r.Header.Get("User-Agent"), "Mozilla/")
}

// automatic holds the methods that need a program. A puzzle proves nothing about
// a person who opens the records of somebody else.
var automatic = map[string]bool{"content-discovery": true, "scanner-tooling": true, "param-mining": true, "payload-probing": true, "data-scrape": true, "rate-burst": true}

// challenge sends the puzzle if this request deserves one.
func (g *Guard) challenge(w http.ResponseWriter, r *http.Request, st *state, j judgement) bool {
	if !st.set.enforce || st.set.puzzle == "off" || st.set.puzzle == "" || st.passed || st.crawler > 0 || j.failed || !opensPage(r) {
		return false
	}
	ip, _ := netip.ParseAddr(st.ip)
	switch {
	case inAny(ip, st.set.allow):
		return false
	case st.set.puzzle == "suspicious" && !automatic[j.decision.Method] && !(st.listed && !j.pre.Trusted):
		return false
	case j.decision.Action == decide.Slow || st.listed && j.decision.Score < decide.SlowAt:
	case j.decision.Action == decide.Deny && onlySwarm(j):
	case j.decision.Action == decide.Deny || j.decision.Action == decide.Block:
		return false // that needs a refusal, not a puzzle
	case st.set.puzzle != "always" || j.pre.Trusted:
		return false
	}
	bits := puzzleBits
	if st.listed {
		bits++
	}
	if j.pre.Risk >= .5 || onlySwarm(j) {
		bits++
	}
	g.Count.Challenged.Add(1)
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", puzzlePolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Request-Id", st.ref)
	w.WriteHeader(http.StatusForbidden)
	fmt.Fprintf(w, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta name="robots" content="noindex"><title>Checking your browser</title><style>%s</style><body data-token="%s" data-bits="%d"><p id="state">Checking your browser. The page opens by itself in a moment.</p><noscript><p>This check needs JavaScript. Please switch it on and reload the page.</p></noscript><p>Code: <code>%s</code></p><script>%s</script></body></html>`,
		puzzleCSS, g.tokenOf(st.who.Client, g.now().Add(passTime), bits), bits, st.ref, puzzleJS)
	return true
}

// onlySwarm reports whether a refusal rests on what other visitors did.
func onlySwarm(j judgement) bool {
	swarm := false
	for _, s := range j.signals {
		if s.Rule == "scan.swarm" {
			swarm = true
		} else if s.Confidence >= decide.SlowAt {
			return false
		}
	}
	return swarm
}
