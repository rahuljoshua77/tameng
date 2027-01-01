package event

import (
	"regexp"
	"strings"
)

// Logs often contain passwords and keys by accident: on command lines, in the
// addresses of web requests, in headers. Rules have to see them, but a database
// that many people search must not collect them.

var (
	reSecret = regexp.MustCompile(`(?i)((?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|session[_-]?id|credentials?)["']?(?:\s*[=:]\s*|%3d))("[^"]*"|'[^']*'|[^\s&;,"'<>|)}\]]+)`)
	reBearer = regexp.MustCompile(`(?i)\b((?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{8,}`)
	reInURL  = regexp.MustCompile(`(://[^/\s:@]{1,100}:)[^/\s@]{1,200}@`)
	reKnown  = regexp.MustCompile(`\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})`)
	// The patterns are expensive. Each runs only on a text that contains one of
	// these.
	secretWords = []string{"pass", "pwd", "secret", "token", "key", "session", "credential"}
	knownWords  = []string{"AKIA", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "sk-", "xox", "eyJ"}
)

const hidden = "[REDACTED]"

// Mask replaces secrets in a text.
func Mask(s string) string {
	if len(s) < 6 {
		return s
	}
	if hasAny(s, knownWords) {
		s = reKnown.ReplaceAllString(s, hidden)
	}
	if i := strings.Index(s, "://"); i >= 0 && strings.IndexByte(s[i:], '@') > 0 {
		s = reInURL.ReplaceAllString(s, "${1}"+hidden+"@")
	}
	low := strings.ToLower(s)
	if strings.Contains(low, "bearer") || strings.Contains(low, "basic") {
		s = reBearer.ReplaceAllString(s, "${1}"+hidden)
	}
	if !hasAny(low, secretWords) || !strings.ContainsAny(low, "=:") && !strings.Contains(low, "%3d") {
		return s
	}
	return reSecret.ReplaceAllStringFunc(s, func(m string) string {
		x := reSecret.FindStringSubmatch(m)
		if strings.HasPrefix(x[2], "[REDACTED") {
			return m
		}
		// In the lines of sudo, PWD is the directory in which somebody was.
		if strings.HasPrefix(m, "PWD=/") && strings.Contains(s, "; "+m+" ; USER=") {
			return m
		}
		if q := x[2][0]; q == '"' || q == '\'' {
			return x[1] + string(q) + hidden + string(q)
		}
		return x[1] + hidden
	})
}

func hasAny(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// Redact masks secrets in the original record and in all fields.
func (e *Event) Redact() {
	e.Message = Mask(e.Message)
	for k, v := range e.Fields {
		// A field can say by its name that the whole value is a secret. That
		// comes first: the patterns would leave the rest of a cookie readable.
		if i := strings.LastIndexByte(k, '.'); len(v) > 3 {
			switch strings.ToLower(k[i+1:]) {
			case "password", "passwd", "secret", "token", "api_key", "apikey", "access_key", "authorization", "cookie":
				e.Fields[k] = hidden
				continue
			}
		}
		if m := Mask(v); m != v {
			e.Fields[k] = m
		}
	}
}
