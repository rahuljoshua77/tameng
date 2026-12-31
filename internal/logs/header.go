package logs

import (
	"strings"
	"unicode/utf8"
)

// Header is the beginning of a system log line in the old format, RFC 3164, or
// with the date that rsyslog and systemd write.
type Header struct {
	Priority string // digits, or ""
	Date     string
	Host     string
	Rest     string // from the name of the program on
}

// ReadHeader takes the beginning of a line apart. Every line of a system log
// goes through here, and patterns that count up to 255 characters are the
// slowest that Go has, so this one is written out:
//
//	^(?:<(\d{1,3})>)?([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) (\S+) (.*)$
func ReadHeader(line string) (h Header, ok bool) {
	s := line
	if s != "" && s[0] == '<' {
		n := digits(s[1:], 3)
		if n == 0 || len(s) < n+2 || s[n+1] != '>' {
			return h, false
		}
		h.Priority, s = s[1:n+1], s[n+2:]
	}
	n := len("Jan _2 15:04:05")
	switch {
	case shaped(s, "Aaa _0 00:00:00"):
	case shaped(s, "0000-00-00T"):
		n = word(s)
		if n == len("0000-00-00T") {
			return h, false
		}
	default:
		return h, false
	}
	if h.Date, s = s[:n], s[n:]; s == "" || s[0] != ' ' {
		return h, false
	}
	s = s[1:]
	if n = word(s); n == 0 || n == len(s) || s[n] != ' ' {
		return h, false
	}
	h.Host, h.Rest = s[:n], s[n+1:]
	return h, true
}

// ReadProgram takes the name of a program and its number from the beginning of
// a text. more lists what a name may contain besides letters, digits and _.
//
//	^([\w<more>]{1,80})(?:\[(\d+)\])?
func ReadProgram(s, more string) (name, pid, rest string, ok bool) {
	n := 0
	for n < len(s) && (isWord(s[n]) || strings.IndexByte(more, s[n]) >= 0) {
		n++
	}
	if n == 0 || n > 80 {
		return "", "", "", false
	}
	name, rest = s[:n], s[n:]
	pid, rest = ReadNumber(rest)
	return name, pid, rest, true
}

// ReadNumber takes [123] from the beginning of a text, if it is there.
func ReadNumber(s string) (n, rest string) {
	if s == "" || s[0] != '[' {
		return "", s
	}
	if k := digits(s[1:], len(s)); k > 0 && len(s) > k+1 && s[k+1] == ']' {
		return s[1 : k+1], s[k+2:]
	}
	return "", s
}

func isWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

func digits(s string, most int) (n int) {
	for n < len(s) && n < most && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	return n
}

// word returns how far \S+ goes.
func word(s string) int {
	if n := strings.IndexAny(s, " \t\n\f\r"); n >= 0 {
		return n
	}
	return len(s)
}

// shaped compares the beginning of a text with a form: A and a stand for
// letters, 0 for a digit and _ for a digit or a space.
func shaped(s, form string) bool {
	if len(s) < len(form) {
		return false
	}
	for i := range len(form) {
		c, ok := s[i], false
		switch form[i] {
		case 'A':
			ok = c >= 'A' && c <= 'Z'
		case 'a':
			ok = c >= 'a' && c <= 'z'
		case '0':
			ok = c >= '0' && c <= '9'
		case '_':
			ok = c == ' ' || c >= '0' && c <= '9'
		default:
			ok = c == form[i]
		}
		if !ok {
			return false
		}
	}
	return true
}

// Short reports whether a text has at most n characters.
func Short(s string, n int) bool { return len(s) <= n || utf8.RuneCountInString(s) <= n }
