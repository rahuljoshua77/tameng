// Package inspect turns one HTTP request into decoded fields and looks for
// attack evidence in them. It keeps no state between requests.
package inspect

import (
	"encoding/base64"
	"html"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxDecodeRounds = 5
	maxFieldBytes   = 16 << 10
)

// Normalized is a value after every encoding an attacker may have stacked on it
// has been removed.
type Normalized struct {
	Text   string   // fully decoded, original case
	Lower  string   // decoded, lower case, SQL comments and repeated blanks collapsed
	Other  []string // further readings of Lower, where comments are read in another way
	Layers int      // extra encoding layers beyond the one HTTP itself uses
	B64    string   // decoded base64 content when the whole value was base64 text
}

var (
	reUnicodeEsc  = regexp.MustCompile(`(?i)(?:\\u00|\\x|%u00|%uff)([0-9a-f]{2})|\\[ux]\{0*[0-9a-f]{2}\}`)
	reOctalEsc    = regexp.MustCompile(`\\0?([0-7]{2,3})`)
	reComment     = regexp.MustCompile(`/\*!?\d*(.*?)\*/`)
	reLineComment = regexp.MustCompile(`(?:#|--)[^\n]*\n`)
	reOpenComment = regexp.MustCompile(`/\*!\d*`)
	reVariable    = regexp.MustCompile(`\$[a-z_]\w{0,15}`)
	reShortTag    = regexp.MustCompile(`<[^<>]{1,12}>`)
	reLineBreak   = regexp.MustCompile(`[\r\n]+`)
)

// lenient reads bytes that are not valid UTF-8 the way careless decoders do: an
// overlong sequence stands for the ASCII character in its lowest bits, and a
// lone 0xA0 is a blank to a database that speaks Latin-1.
func lenient(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if r, size := utf8.DecodeRuneInString(s[i:]); r != utf8.RuneError || size > 1 {
			b.WriteString(s[i : i+size])
			i += size
			continue
		}
		size := 0
		switch c := s[i]; {
		case c == 0xc0 || c == 0xc1:
			size = 2
		case c == 0xe0:
			size = 3
		case c == 0xf0:
			size = 4
		case c == 0xf8:
			size = 5
		case c == 0xfc:
			size = 6
		case c == 0xa0:
			b.WriteByte(' ')
			i++
			continue
		}
		if size > 0 && i+size <= len(s) && strings.Trim(s[i+1:i+size-1], "\x80\x81") == "" {
			v := s[i+size-1] & 0x3f
			if size == 2 {
				v |= s[i] & 1 << 6
			} else {
				v |= s[i+size-2] & 1 << 6
			}
			if v == '.' || v == '/' || v == '\\' || v == '<' || v == '>' || v == '\'' || v == '"' {
				b.WriteByte(v)
				i += size
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// Normalize decodes s until it stops changing. s has already had the one layer
// of decoding its carrier (query string, JSON, form) requires.
func Normalize(s string) Normalized {
	if len(s) > maxFieldBytes {
		// Keep both ends: padding a payload to push it past a prefix limit is a
		// known bypass, and the caller reports the truncation as a signal.
		s = s[:maxFieldBytes/2] + " " + s[len(s)-maxFieldBytes/2:]
	}
	n := Normalized{}
	cur := shorten(s)
	for range maxDecodeRounds {
		next := decodePercent(cur)
		if next != cur {
			n.Layers++
		}
		next = lenient(next)
		if strings.ContainsRune(next, '&') {
			next = html.UnescapeString(next)
		}
		if strings.Contains(next, `\`) || strings.Contains(next, "%") {
			next = reUnicodeEsc.ReplaceAllStringFunc(next, func(m string) string {
				m = strings.TrimSuffix(m, "}")
				v, err := strconv.ParseUint(m[len(m)-2:], 16, 8)
				if err != nil {
					return m
				}
				if strings.HasPrefix(strings.ToLower(m), "%uff") { // fullwidth form
					v += 0x20
				}
				if v >= 0x20 && v < 0x7f {
					return string(rune(v))
				}
				return " "
			})
		}
		next = foldWidth(next)
		if next == cur {
			break
		}
		cur = next
	}
	other := func(s string) { n.Other = append(n.Other, squeeze(s)) }
	seen := charsOf(cur)
	if seen.lo&controls != 0 {
		// Databases accept a vertical tab and its neighbours as blanks, while
		// other programs drop them.
		other(strings.ToLower(strings.Map(func(r rune) rune {
			if isControl(r) {
				return -1
			}
			return r
		}, cur)))
		cur = strings.Map(func(r rune) rune {
			if r == 0 {
				return -1
			} else if isControl(r) {
				return ' '
			}
			return r
		}, cur)
	}
	n.Text = cur
	low := strings.ToLower(cur)
	if strings.Contains(low, "+") && !strings.Contains(low, " ") {
		// Decoded once more behind the gateway.
		other(strings.ReplaceAll(reComment.ReplaceAllString(low, ""), "+", " "))
	}
	if strings.Count(low, `\`) > 1 {
		if s := reOctalEsc.ReplaceAllStringFunc(low, func(m string) string {
			v, _ := strconv.ParseUint(strings.TrimPrefix(m[1:], "0"), 8, 16)
			if v < 0x20 || v > 0x7e {
				return m
			}
			return strings.ToLower(string(rune(v)))
		}); s != low {
			other(s)
		}
	}
	if seen.has("'\"\\$") && seen.has(";|&`$(\n") {
		if s := unsplit(low); s != low {
			other(s)
		}
	}
	if strings.Contains(low, "$") && strings.Contains(low, "/") {
		// To a shell an unset variable is nothing: $u/etc$u/passwd.
		if s := reVariable.ReplaceAllString(low, ""); s != low {
			other(s)
		}
	}
	if strings.Contains(low, "<") {
		// Some filters delete tags and so put a split word together again.
		if s := reShortTag.ReplaceAllString(low, ""); s != low {
			other(s)
		}
	}
	if strings.Contains(low, ":") && strings.ContainsAny(low, " \t\r\n") {
		// Browsers ignore line breaks and tabs inside the word: java\nscript:
		if splitScript(low) {
			other(collapse(low, ""))
		}
	}
	if strings.Contains(low, "/*") {
		// To HTML a comment is ordinary text, and some filters delete it without
		// leaving a blank.
		other(low)
		if gone := reComment.ReplaceAllString(low, ""); gone != low {
			other(gone)
		}
		// MySQL runs the inside of /*!...*/; a plain comment separates tokens.
		low = reComment.ReplaceAllStringFunc(low, func(m string) string {
			if strings.HasPrefix(m, "/*!") {
				return " " + reComment.FindStringSubmatch(m)[1] + " "
			}
			return " "
		})
		low = reOpenComment.ReplaceAllString(low, " ")
	}
	if lines := strings.Count(low, "\n"); lines > 0 {
		if strings.Contains(low, "#") || strings.Contains(low, "--") {
			if s := reLineComment.ReplaceAllString(low, " "); s != low {
				other(s)
			}
		}
		if lines <= 3 && len(low) < 512 { // to a shell a line break ends a command
			other(reLineBreak.ReplaceAllString(low, " ; "))
		}
	}
	n.Lower = squeeze(low)
	n.B64 = decodeBase64Text(strings.TrimSpace(s))
	return n
}

// squeeze turns every run of blanks into a single one.
func squeeze(s string) string {
	if !strings.ContainsAny(s, "\t\n\f\r") && !strings.Contains(s, "  ") {
		return s
	}
	return collapse(s, " ")
}

func isBlank(r rune) bool {
	return r == ' ' || r >= '\t' && r <= '\r' && r != '\v' || r == 0xa0 || r >= 0x2000 && r <= 0x200b || r == 0x3000
}

// collapse puts with in the place of every run of blanks.
func collapse(s, with string) string {
	var b strings.Builder
	b.Grow(len(s))
	start, blank := 0, false // s[start:] is not written yet
	for i, r := range s {
		if isBlank(r) == blank {
			continue
		}
		if blank = !blank; blank {
			b.WriteString(s[start:i])
			b.WriteString(with)
		}
		start = i
	}
	if !blank {
		b.WriteString(s[start:])
	}
	return b.String()
}

// splitScript finds "javascript:" with blanks inside.
func splitScript(low string) bool {
	const word = "javascript"
	for at := strings.IndexByte(low, ':'); at >= 0; {
		left, blanks := len(word), false
		for i := at; i > 0 && left > 0; {
			r, n := utf8.DecodeLastRuneInString(low[:i])
			i -= n
			if isBlank(r) {
				blanks = true
			} else if r == rune(word[left-1]) {
				left--
			} else {
				break
			}
		}
		if left == 0 && blanks {
			return true
		}
		next := strings.IndexByte(low[at+1:], ':')
		if next < 0 {
			break
		}
		at += 1 + next
	}
	return false
}

// controls are the characters that isControl accepts.
const controls = 1<<32 - 1 - (1<<'\t' | 1<<'\n' | 1<<'\r')

func isControl(r rune) bool { return r < ' ' && r != '\t' && r != '\n' && r != '\r' }

// shorten takes the middle out of long runs of letters, digits and base64
// characters, such as an embedded picture. No attack fits into such a run, and
// without it the rest is read much faster. Both ends stay.
func shorten(s string) string {
	const keep = 128
	if len(s) < 4*keep {
		return s
	}
	var b strings.Builder
	start, run := 0, 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) && plain[s[i]] {
			continue
		}
		if i-run > 4*keep {
			b.WriteString(s[start : run+keep])
			start = i - keep
		}
		run = i + 1
	}
	if start == 0 {
		return s
	}
	b.WriteString(s[start:])
	return b.String()
}

var plain = func() (t [256]bool) {
	for c := range t {
		t[c] = c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '_' || c == '-' || c == '='
	}
	return t
}()

func decodePercent(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, lo := unhex(s[i+1]), unhex(s[i+2])
			if hi >= 0 && lo >= 0 {
				b.WriteByte(byte(hi<<4 | lo))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func unhex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// foldWidth maps fullwidth forms and look-alike quotes to ASCII, the way a
// backend that applies Unicode normalization would.
func foldWidth(s string) string {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			ascii = false
			break
		}
	}
	if ascii {
		return s
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xFF01 && r <= 0xFF5E:
			return r - 0xFEE0
		case r == 0x560A: // some servers cut a character down to its last byte
			return '\n'
		case r == 0x560D:
			return '\r'
		case r == 0x02B9 || r == 0x02BC:
			return '\''
		case r == 0x200B || r == 0x200C || r == 0x2060 || r == 0xFEFF: // zero width; 200D stays, emoji use it
			return -1
		case r == 0x85 || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Zs, r): // blanks to browsers
			return ' '
		}
		return r
	}, s)
}

// decodeBase64Text returns the content of a value that is base64 text. Many
// decoders skip what does not belong to the alphabet, so a few such characters
// do not hide the rest.
func decodeBase64Text(s string) string {
	if len(s) < 12 || len(s) > 4096 {
		return ""
	}
	t, stray := make([]byte, 0, len(s)), 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '-', c == ' ': // a form turns "+" into a blank
			t = append(t, '+')
			if c == ' ' {
				stray++
			}
		case c == '_':
			t = append(t, '/')
		case c != '=' && plain[c]:
			t = append(t, c)
		case c != '=' && c != '\r' && c != '\n':
			stray++
		}
		if stray*12 > len(s) {
			return ""
		}
	}
	if len(t)%4 == 1 {
		t = t[:len(t)-1]
	}
	raw := make([]byte, base64.RawStdEncoding.DecodedLen(len(t)))
	n, err := base64.RawStdEncoding.Decode(raw, t)
	if raw = raw[:n]; err != nil || n < 6 || !utf8.Valid(raw) {
		return ""
	}
	for _, r := range string(raw) {
		if r < 0x20 && r != '\n' && r != '\t' && r != '\r' {
			return ""
		}
	}
	return string(raw)
}
