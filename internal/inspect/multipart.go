package inspect

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf16"
)

// Multipart is the format that parsers disagree about most: which bytes end a
// part, whether a part is a field or a file, and what the file is called. This
// file therefore reads a body as leniently as any known parser, and where two
// readings are possible it inspects both.

// A section is what stands between two occurrences of the boundary.
type section struct {
	head, data []byte
	stray      bool // the boundary before it does not start a line
	open       bool // the header has no end
}

// maxParts is more than any form has. Applications accept a thousand or fewer.
const maxParts = 2000

// maxNested is more than any client puts forms inside forms. Each level reads
// everything below it again.
const maxNested = 3

// sections cuts the body at every boundary, wherever it stands. The first
// result is the text before the first boundary, the last one the text after the
// closing boundary or behind too many parts.
func sections(body []byte, boundary string) (before []byte, list []section, after []byte) {
	delim := []byte("--" + boundary)
	i := bytes.Index(body, delim)
	if i < 0 {
		return body, nil, nil
	}
	before = body[:i]
	for i >= 0 {
		if len(list) == maxParts {
			return before, list, body[i:]
		}
		stray := i > 0 && body[i-1] != '\n' && body[i-1] != '\r'
		body = body[i+len(delim):]
		i = bytes.Index(body, delim)
		part := body
		if i >= 0 {
			part = body[:i]
		}
		if rest, last := bytes.CutPrefix(part, []byte("--")); last && i < 0 {
			return before, list, rest
		}
		s := section{stray: stray}
		part = bytes.TrimLeft(part, " \t")
		if p, ok := bytes.CutPrefix(part, []byte("\r\n")); ok {
			part = p
		} else if p, ok := bytes.CutPrefix(part, []byte("\n")); ok {
			part = p
		}
		s.head, s.data, s.open = cutHead(part)
		s.data = bytes.TrimSuffix(bytes.TrimSuffix(s.data, []byte("\n")), []byte("\r"))
		list = append(list, s)
	}
	return before, list, nil
}

// cutHead separates the header of a part from its content.
func cutHead(part []byte) (head, data []byte, open bool) {
	if len(part) > 0 && (part[0] == '\n' || part[0] == '\r') {
		return nil, bytes.TrimLeft(part, "\r\n"), false
	}
	end, skip := bytes.Index(part, []byte("\r\n\r\n")), 4
	if lf := bytes.Index(part, []byte("\n\n")); lf >= 0 && (end < 0 || lf < end) {
		end, skip = lf, 2
	}
	if end < 0 {
		return part, nil, true
	}
	return part[:end], part[end+skip:], false
}

// A label is what the header of a part says about it.
type label struct {
	field string
	names []string // every file name that some parser reads
	kind  string   // Content-Type
	code  string   // Content-Transfer-Encoding
	odd   bool     // parsers disagree whether this is a file, or how it is called
}

var (
	rePartName  = regexp.MustCompile(`(?i)(?:^|[;\s"'])name\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*'|[^;\s]*)`)
	reFileParam = regexp.MustCompile(`(?is)filename(\*?)(\d*)(\*?)\s*=\s*("(?:[^"\\]|\\.)*"?|'[^']*'|[^;\r\n]*)`)
	// What browsers and common libraries send. Everything else is read twice.
	rePlainDisp = regexp.MustCompile(`(?i)^content-disposition:[ \t]*(?:form-data|attachment|file)(?:[ \t]*;[ \t]*(?:name|filename)=(?:"(?:[^"\\]|\\[^"\\])*"|[^\s"'\\;={}*()]+))*[ \t]*;?[ \t]*$`)
	// A sender that repeats the name for readers of RFC 5987.
	reTwinName   = regexp.MustCompile(`(?i);[ \t]*filename\*=["']?utf-8''[^;\s]*[ \t]*$`)
	reWordCoded  = regexp.MustCompile(`=\?[\w-]+\?[bBqQ]\?[^?]*\?=`)
	reHeaderLine = regexp.MustCompile(`^[A-Za-z0-9-]+:`)
	unquote      = regexp.MustCompile(`\\(.)`)
)

// read understands the header of a part in every way at once.
func (s section) read() label {
	var l label
	disp := 0
	lines := strings.Split(strings.ReplaceAll(string(s.head), "\r\n", "\n"), "\n")
	for _, line := range lines {
		switch {
		case line == "":
			continue
		case !reHeaderLine.MatchString(line) || strings.ContainsAny(line, "\r\x00"):
			l.odd = true // folded, or two lines to one parser and one line to another
			continue
		}
		name, value, _ := strings.Cut(line, ":")
		switch strings.ToLower(name) {
		case "content-type":
			l.kind = strings.TrimSpace(value)
		case "content-transfer-encoding":
			l.code = strings.ToLower(strings.TrimSpace(value))
		case "content-disposition":
			disp++
			if !rePlainDisp.MatchString(reTwinName.ReplaceAllString(line, "")) {
				l.odd = true
			}
		}
	}
	head := string(s.head)
	if m := rePartName.FindStringSubmatch(head); m != nil {
		l.field = strings.Trim(m[1], `"'`)
	}
	plain, empty, pieces := 0, false, ""
	add := func(n string) {
		if n != "" && len(l.names) < 16 {
			l.names = append(l.names, n)
		}
	}
	for _, m := range reFileParam.FindAllStringSubmatch(head, 16) {
		v := strings.TrimSpace(m[4])
		if len(v) > 1 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		v = strings.TrimPrefix(v, `"`)
		if m[1] == "" {
			plain++
			empty = empty || v == ""
		}
		add(v)
		if strings.Contains(v, `\`) {
			add(unquote.ReplaceAllString(v, "$1"))
		}
		if m[1] != "" {
			if i := strings.LastIndex(v, "'"); i >= 0 {
				v = v[i+1:]
			}
			if d, err := url.PathUnescape(v); err == nil {
				v = d
			}
			add(v)
			if m[2] != "" {
				pieces += v
			}
		}
		if reWordCoded.MatchString(v) {
			if d, err := new(mime.WordDecoder).DecodeHeader(v); err == nil {
				add(d)
			}
			l.odd = true
		}
	}
	add(pieces)
	if disp != 1 || plain > 1 || plain == 0 && len(l.names) > 0 || empty && len(l.names) > 0 || s.open {
		l.odd = true
	}
	return l
}

func (q *Request) parseMultipart(contentType string, body []byte, boundary string) {
	before, list, after := sections(body, boundary)
	if len(bytes.TrimSpace(before)) > 0 {
		q.odd("body.multipart", .5, "text before the first part")
		q.asText(before)
	}
	if len(list) == maxParts {
		q.odd("body.multipart", .8, "more parts than any form has")
		q.asText(after)
	} else if len(bytes.TrimSpace(after)) > 0 {
		q.odd("body.multipart", .5, "text after the last part")
		q.asText(after)
	}
	form := strings.HasPrefix(strings.ToLower(contentType), "multipart/form-data")
	charset := ""
	for i, s := range list {
		l := s.read()
		last := i == len(list)-1
		if s.stray && len(boundary) > 3 {
			// The boundary is chosen so that it does not occur in the content.
			q.odd("body.boundary", .8, "a boundary in the middle of a line")
		}
		if l.odd && form && !(last && q.Truncated) {
			q.odd("body.multipart", .3, "a part that can be read in two ways")
		}
		if s.open && !(last && q.Truncated) {
			q.odd("body.multipart", .5, "a part cannot be read")
			q.asText(s.head)
		}
		data := q.content(l, s.data)
		if l.field == "_charset_" {
			charset = strings.TrimSpace(string(s.data))
			if m := reOddCharset.FindStringSubmatch("charset=" + charset); m != nil {
				q.odd("body.charset", .85, "charset "+m[1])
			}
		}
		if len(l.names) > 0 {
			head := headOf(data)
			for _, n := range l.names {
				q.Fields = append(q.Fields, Field{In: "file", Name: n, Raw: head, Kind: l.kind})
				head = head[:min(len(head), fileHead)] // the content is the same for every name
			}
		}
		if inner := innerBoundary(l.kind); inner != "" && inner != boundary {
			if q.nested < maxNested {
				q.nested++
				q.parseMultipart(l.kind, s.data, inner)
				q.nested--
				continue
			}
			q.odd("body.multipart", .8, "more forms inside forms than any client sends")
		}
		if len(l.names) == 0 || l.odd {
			if len(l.names) > 0 && !mostlyText(data) {
				data = data[:min(len(data), 4096)] // a picture under an odd name
			}
			q.add(Field{In: "body", Name: l.field, Raw: string(data), Kind: "string"})
		}
	}
	if len(list) == 0 {
		q.odd("body.multipart", .5, "no part at all")
	}
}

func innerBoundary(kind string) string {
	if !strings.HasPrefix(strings.ToLower(kind), "multipart/") {
		return ""
	}
	if _, params, err := mime.ParseMediaType(kind); err == nil {
		return params["boundary"]
	}
	return ""
}

// content undoes what the header of a part says was done to it.
func (q *Request) content(l label, data []byte) []byte {
	if m := reOddCharset.FindStringSubmatch(l.kind); m != nil {
		q.odd("body.charset", .85, "charset "+m[1])
	}
	switch l.code {
	case "base64":
		tight := bytes.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, data)
		if plain, err := base64.RawStdEncoding.DecodeString(string(bytes.TrimRight(tight, "="))); err == nil {
			data = plain
		}
	case "quoted-printable":
		if plain, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(data))); err == nil {
			data = plain
		}
	}
	if strings.Contains(strings.ToLower(l.kind), "utf-16") || len(l.names) == 0 && bytes.IndexByte(data, 0) >= 0 {
		if s, ok := wide(data); ok {
			return []byte(s)
		}
	}
	return data
}

// wide reads UTF-16 when every other byte says that it is.
func wide(b []byte) (string, bool) {
	if len(b) < 4 {
		return "", false
	}
	at := 0 // of the high byte
	switch {
	case b[0] == 0xff && b[1] == 0xfe, b[1] == 0 && b[3] == 0:
		at = 1
	case b[0] == 0xfe && b[1] == 0xff, b[0] == 0 && b[2] == 0:
	default:
		return "", false
	}
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = uint16(b[2*i+at])<<8 | uint16(b[2*i+1-at])
	}
	return strings.TrimPrefix(string(utf16.Decode(units)), "\ufeff"), true
}
