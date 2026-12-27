package guard

import (
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rahuljoshua77/tameng/internal/core"
	"github.com/rahuljoshua77/tameng/internal/decide"
	"github.com/rahuljoshua77/tameng/internal/inspect"
)

// Programs that attack do not stop at a guess: they prove each hole with a
// harmless test, a tag that comes back unchanged or an answer that takes as long
// as they asked. What proves it to them proves it to the owner of the site too,
// so an incident can say whether an attempt was only made or really worked.

// reflected finds markup of an attack that the page repeats unchanged. page is
// the beginning of the answer.
func reflected(q *inspect.Request, sigs []core.Signal, page []byte) (core.Signal, bool) {
	for _, s := range sigs {
		if s.Method != "xss" || s.Confidence < decide.ObserveAt || s.Family != core.FamSignature {
			continue
		}
		where, _, _ := strings.Cut(s.Where, " (")
		for i := range q.Fields {
			f := &q.Fields[i]
			if f.Where() != where {
				continue
			}
			v := strings.TrimSpace(f.Norm.Text)
			at := strings.IndexAny(v, `<"'`)
			if at < 0 || len(v)-at < 6 {
				continue
			}
			if v = v[at:]; len(v) > 200 {
				v = v[:200]
			}
			if bytes.Contains(page, []byte(v)) {
				return core.Signal{Rule: "leak.reflected", Method: "xss", Family: core.FamResponse, Confidence: .9, Where: "response", Evidence: core.Evidence("the page repeats it unchanged: " + v)}, true
			}
		}
	}
	return core.Signal{}, false
}

// reWait reads how long an attack asked the database or the shell to wait.
var reWait = regexp.MustCompile(`(?i)\b(?:pg_sleep|sleep)\s*\(\s*['"]?(\d{1,3})(?:\.\d+)?\s*['"]?\s*\)|\bwaitfor\s+delay\s+['"]\d+:\d+:(\d{1,3})|(?:^|[;|&\x60(]\s*)sleep\s+(\d{1,3})\b`)

// delayed reports whether an answer took as long as the request asked for.
func delayed(q *inspect.Request, sigs []core.Signal, took time.Duration) (core.Signal, bool) {
	if took < 2*time.Second {
		return core.Signal{}, false
	}
	for _, s := range sigs {
		if s.Method != "sqli" && s.Method != "cmdi" || s.Confidence < decide.ObserveAt {
			continue
		}
		where, _, _ := strings.Cut(s.Where, " (")
		for i := range q.Fields {
			if f := &q.Fields[i]; f.Where() == where {
				if m := reWait.FindStringSubmatch(f.Norm.Text); m != nil {
					n, _ := strconv.Atoi(m[1] + m[2] + m[3])
					if want := time.Duration(n) * time.Second; n >= 2 && took >= want && took < want*3 {
						return core.Signal{Rule: "leak.delayed", Method: s.Method, Family: core.FamResponse, Confidence: .85, Where: "response", Evidence: fmt.Sprintf("asked to wait %d seconds, answered after %.1f", n, took.Seconds())}, true
					}
				}
			}
		}
	}
	return core.Signal{}, false
}
