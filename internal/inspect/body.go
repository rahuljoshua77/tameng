package inspect

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/xml"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
)

// A gateway and an application that read the same request differently leave a
// gap to hide in. Two principles close it here: whatever cannot be read as its
// type is also inspected as plain text, and what only makes sense as a trick is
// a finding of its own.

// Oddity is something about the structure of a request that no ordinary client
// produces.
type Oddity struct {
	Rule, Text string
	Confidence float64
}

func (q *Request) odd(rule string, conf float64, text string) {
	for _, o := range q.Odd {
		if o.Rule == rule {
			return
		}
	}
	q.Odd = append(q.Odd, Oddity{rule, text, conf})
}

// maxPlain limits what a compressed body may unpack to.
const maxPlain = 8 << 20

// unpack undoes Content-Encoding. Common frameworks do so without being asked.
func (q *Request) unpack(encoding string, body []byte) []byte {
	name := strings.ToLower(strings.TrimSpace(encoding))
	if name == "" || name == "identity" {
		return body
	}
	var (
		r   io.Reader
		err error
	)
	switch name { // two at once end up in default
	case "gzip", "x-gzip":
		r, err = gzip.NewReader(bytes.NewReader(body))
	case "deflate":
		if r, err = zlib.NewReader(bytes.NewReader(body)); err != nil {
			r, err = flate.NewReader(bytes.NewReader(body)), nil
		}
	default:
		err = fmt.Errorf("unknown encoding")
	}
	if err != nil {
		conf := .8
		if strings.HasSuffix(name, "gzip") && (len(body) < 2 || body[0] != 0x1f || body[1] != 0x8b) {
			conf = .4 // not packed at all, so it is inspected as it is
		}
		q.odd("body.packed", conf, "Content-Encoding that cannot be read: "+encoding)
		return body
	}
	// The body may be cut off; what could be unpacked is still useful. A few
	// kilobytes can become many megabytes, so nobody unpacks that many at the same
	// time as everybody else.
	var out bytes.Buffer
	_, _ = out.ReadFrom(io.LimitReader(r, lightWork))
	if out.Len() == lightWork && q.work.hold() {
		_, _ = out.ReadFrom(io.LimitReader(r, maxPlain+1-lightWork))
	}
	plain := out.Bytes()
	if q.Truncated || len(plain) > maxPlain {
		q.odd("body.packed", .8, "compressed body too large to inspect")
		plain = plain[:min(len(plain), maxPlain)]
	}
	if len(plain) > 2 && plain[0] == 0x1f && plain[1] == 0x8b {
		q.odd("body.packed", .8, "compressed more than once")
	}
	return plain
}

var (
	reBoundary   = regexp.MustCompile(`(?i)[;\s]boundary(\*[\d*]*)?\s*=`)
	reOddCharset = regexp.MustCompile(`(?i)(?:charset|encoding)\s*=\s*["']?\s*(ibm-?\w+|cp-?(?:037|500|1026|1047|11\d\d)|ebcdic[\w-]*|utf-?7[\w-]*|utf-?32[\w-]*|unicode-1-1-utf-7|x-mac-\w+|hz-gb-2312|iso-2022-\w+|iso-?646[\w-]*|koi-?7[\w-]*)\b`)
	reCharset    = regexp.MustCompile(`(?i)charset\s*=\s*["']?\s*([\w.:+-]{2,40})`)
	reSecondType = regexp.MustCompile(`(?i);.*(?:application|text|multipart)/[\w.+-]+`)
	reTextType   = regexp.MustCompile(`(?i)json|xml|text|form|^$`)
)

// knownCharset lists what browsers and libraries send and applications read.
var knownCharset = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields(`utf-8 utf8 us-ascii ascii iso-8859-1 iso-8859-2 iso-8859-9 iso-8859-15 latin1 windows-1250 windows-1251 windows-1252
		windows-1254 windows-1256 windows-1257 windows-1258 windows-874 utf-16 utf-16le utf-16be gbk gb2312 gb18030 big5 euc-kr euc-jp shift_jis shift-jis sjis koi8-r koi8-u tis-620 unicode`) {
		m[n] = true
	}
	return m
}()

// transcode turns UTF-16 into UTF-8. Other exotic charsets are reported: they
// spell an attack in letters that no rule can read.
func (q *Request) transcode(contentType string, body []byte) []byte {
	head := contentType + " " + string(body[:min(len(body), 200)])
	low := strings.ToLower(head)
	if !strings.Contains(low, "charset") && !strings.Contains(low, "encoding") {
		// Almost always.
	} else if m := reOddCharset.FindStringSubmatch(head); m != nil {
		q.odd("body.charset", .85, "charset "+m[1])
	} else if m := reCharset.FindStringSubmatch(contentType); m != nil && !knownCharset[strings.ToLower(m[1])] {
		q.odd("body.charset", .45, "unknown charset "+m[1])
	}
	if bytes.HasPrefix(body, []byte("\x4c\x6f\xa7\x94\x93")) {
		q.odd("body.charset", .85, "XML in EBCDIC") // <?xml
	}
	if strings.HasPrefix(contentType, "multipart/") || !reTextType.MatchString(contentType) {
		return body // probably a file
	}
	if s, ok := wide(body); ok {
		return []byte(s)
	}
	return body
}

func (q *Request) parseBody(h http.Header, body []byte) {
	if len(body) == 0 {
		return
	}
	raw := strings.TrimSpace(h.Get("Content-Type"))
	if n := len(h.Values("Content-Type")); n > 1 {
		q.odd("body.content-type", .8, fmt.Sprintf("%d Content-Type headers", n))
	}
	body = q.unpack(strings.Join(h.Values("Content-Encoding"), ","), body)
	body = q.transcode(strings.ToLower(raw), body)
	q.size = len(body)
	ct, params, err := mime.ParseMediaType(raw)
	if err != nil {
		ct, _, _ = strings.Cut(strings.ToLower(raw), ";")
		ct = strings.TrimSpace(ct)
	}
	if !strings.HasPrefix(ct, "multipart/") && reSecondType.MatchString(raw) {
		q.odd("body.content-type", .8, "two media types in one Content-Type")
	}
	text := bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(body), []byte("\ufeff")))
	switch {
	case strings.HasPrefix(ct, "multipart/"):
		m := reBoundary.FindAllStringSubmatch(raw, -1)
		if len(m) == 0 {
			q.odd("body.boundary", .4, "multipart without a boundary")
			q.asText(body)
			return
		}
		if len(m) != 1 || m[0][1] != "" || params["boundary"] == "" {
			q.odd("body.boundary", .9, "ambiguous multipart boundary")
			q.asText(body)
			return
		}
		q.parseMultipart(ct, body, params["boundary"])
	case len(text) > 0 && (text[0] == '{' || text[0] == '[' || strings.Contains(ct, "json")):
		// Sniffed, not trusted from Content-Type: sending JSON under another type
		// is a way past a filter that keys on the header.
		if q.parseJSON(text) {
			q.asText(body)
			if ct == "application/x-www-form-urlencoded" {
				q.parseForm(body)
			}
		}
	case ct == "application/x-www-form-urlencoded":
		q.parseForm(body)
	case len(text) > 0 && text[0] == '<':
		q.parseXML(text)
	case !mostlyText(body):
		// A picture or an archive: a payload must stand at the start to be read.
		q.asText(body[:min(len(body), 4096)])
	default:
		q.asText(body)
		if i := bytes.IndexByte(text, '='); i > 0 && i <= 64 && reFormName.Match(text[:i]) {
			q.parseForm(body) // some frameworks read a form whatever it is called
		}
	}
}

var reFormName = regexp.MustCompile(`^[\w%.\[\]-]+$`)

func (q *Request) asText(body []byte) {
	q.add(Field{In: "body", Name: "(raw)", Raw: string(body)})
}

func (q *Request) parseForm(body []byte) {
	for all, pair := string(body), ""; all != ""; {
		pair, all, _ = strings.Cut(all, "&")
		if k, v, _ := strings.Cut(pair, "="); pair != "" {
			q.add(Field{In: "body", Name: queryDecode(k), Raw: queryDecode(v), Kind: "string"})
		}
	}
}

// parseXML inspects each text and attribute on its own, so that a long and
// harmless document does not make an attack in one element look like prose.
func (q *Request) parseXML(body []byte) {
	q.asText(body)
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = false
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	name, text := "", []byte(nil)
	flush := func() {
		if s := strings.TrimSpace(string(text)); s != "" {
			q.add(Field{In: "body", Name: name, Raw: s, Kind: "string"})
		}
		text = text[:0]
	}
	for range 100_000 { // the text as a whole is inspected in any case
		tok, err := dec.RawToken()
		if err != nil {
			flush()
			return
		}
		switch t := tok.(type) {
		case xml.EndElement:
			flush()
		case xml.StartElement:
			flush()
			// It is copied into the name of every attribute, so a huge one would
			// cost its length times their number. The whole body is read above.
			name = t.Name.Local
			if len(name) > maxName {
				name = strings.ToValidUTF8(name[:maxName], "")
			}
			for _, a := range t.Attr {
				if a.Name.Space != "xmlns" && a.Name.Local != "xmlns" {
					q.add(Field{In: "body", Name: name + "@" + a.Name.Local, Raw: a.Value, Kind: "string"})
				}
			}
		case xml.CharData:
			text = append(text, t...) // comments and CDATA do not end a text
		}
	}
}
