package inspect

import (
	"encoding/base64"
	"math"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// Credentials without a shape of their own: somebody wrote a name and a value
// into a script. What gives them away is where they stand.
var (
	reBasicWritten = rx(`\bBasic\s+([A-Za-z0-9+/]{10,300}={0,2})`)
	reBtoa         = rx("\\bbtoa\\(\\s*[\"'`]([^\"'`:\\s]{1,80}:[^\"'`\\s]{4,120})[\"'`]\\s*\\)")
	reURLPassword  = rx("\\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\\+srv)?|rediss?|amqps?|https?|ftps?|sftp|smtps?|ldaps?)://([^\\s:/@\"'`<>]{1,80}):([^\\s/@\"'`<>]{4,120})@[\\w.-]+")
	reNamedSecret  = rx("(?i)[\"']?\\b([\\w-]{0,40}(?:secret|passw(?:or)?d|private[_-]?key|sign(?:ing|ature)?[_-]?key|hmac[_-]?key|encryption[_-]?key)[\\w-]{0,20})[\"']?\\s*[:=]\\s*[\"'`]([^\"'`\\s]{8,200})[\"'`]")
	// Names of what surrounds a secret: a caption, a rule for the form, an address.
	reAboutSecret = rx(`(?i)label|placeholder|pattern|regex|rule|error|message|hint|title|text|url|uri|path|route|field|input|name$|id$|type|confirm|public|policy|strength|reset|forgot|change|internals`)
	reFillIn      = rx(`(?i)[${}<>%[\]]|\.\.\.|\*{3}|change.?me|your[_-]|process\.env|import\.meta|^(?:password|passwd|secret|username)\W?\d*$`)
)

const maxWritten = 20 // of each kind in one script

// written finds them. The evidence is the value itself, so that the same secret in
// two versions of a script is reported once; it is turned into a pseudonym before
// it is stored and is never shown.
func written(s string) (out []core.Signal) {
	add := func(rule string, conf float64, value string) {
		if !reNoSecret.MatchString(value) {
			out = append(out, core.Signal{Rule: rule, Method: "info-leak", Family: core.FamResponse, Confidence: conf, Where: "response", Evidence: value})
		}
	}
	login := func(pair string) {
		user, pass, ok := strings.Cut(pair, ":")
		if ok && user != "" && len(pass) >= 4 && printable(pair) && !reFillIn.MatchString(pass) {
			add("leak.basic-login", .9, pair)
		}
	}
	if strings.Contains(s, "Basic ") {
		for _, m := range reBasicWritten.FindAllStringSubmatch(s, maxWritten) {
			if raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(m[1], "=")); err == nil {
				login(string(raw))
			}
		}
	}
	if strings.Contains(s, "btoa(") {
		for _, m := range reBtoa.FindAllStringSubmatch(s, maxWritten) {
			login(m[1])
		}
	}
	around(s, s, []string{"://"}, 16, 240, func(part string) bool {
		if m := reURLPassword.FindStringSubmatch(part); m != nil && !reFillIn.MatchString(m[2]) && !strings.EqualFold(m[2], "pass") {
			add("leak.address-with-password", .9, m[0])
		}
		return len(out) < 3*maxWritten
	})
	around(s, asciiLower(s), []string{"secret", "passw", "private", "sign", "hmac", "encryption"}, 48, 290, func(part string) bool {
		if m := reNamedSecret.FindStringSubmatch(part); m != nil && !reAboutSecret.MatchString(m[1]) && !reFillIn.MatchString(m[2]) && random(m[2]) {
			add("leak.written-secret", .8, m[2])
		}
		return len(out) < 4*maxWritten
	})
	return out
}

// around calls look with the surroundings of every place where one of the words
// stands. An expression that runs over a script of several megabytes takes a
// second; the words are found at once. text is s, or s in lower case.
func around(s, text string, words []string, before, after int, look func(part string) bool) {
	for _, w := range words {
		for at := 0; ; {
			i := strings.Index(text[at:], w)
			if i < 0 {
				break
			}
			i += at
			if !look(s[max(0, i-before):min(len(s), i+after)]) {
				return
			}
			at = i + len(w)
		}
	}
}

// asciiLower keeps every position, which strings.ToLower does not.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func printable(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' })
}

// random tells a secret from a word, a key for a translation or the name of a
// class: it mixes letters with digits, and its characters hardly repeat.
func random(s string) bool {
	if !printable(s) || !strings.ContainsAny(s, "0123456789") || !strings.ContainsFunc(s, func(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }) {
		return false
	}
	var n [128]int
	for i := range len(s) {
		n[s[i]]++
	}
	bits := 0.0
	for _, c := range n {
		if c > 0 {
			p := float64(c) / float64(len(s))
			bits -= p * math.Log2(p)
		}
	}
	return bits >= 2.75 // eight different characters out of ten have about three
}
