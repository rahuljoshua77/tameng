package inspect

import (
	"bytes"
	"mime"
	"strings"
	"unicode/utf8"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// Tail inspects the part of a large body behind the inspected prefix while it
// streams to the application. Pushing an attack behind junk is a common way
// around gateways that look at the first kilobytes only. Nothing is kept except
// the end of the previous piece and the beginning of an uploaded file, so a body
// of any size costs the same memory.
type Tail struct {
	q     *Request
	kind  string // form, json, xml, text, parts or wide
	carry []byte // end of the previous piece
	work  work

	delim []byte   // of a multipart body
	field string   // the part that is being read...
	file  []string // ...or the names of the file, whose content may be anything
	ctype string
	head  []byte // beginning of the file
	done  bool   // it was inspected
	quiet bool   // only find out where the prefix ends
	parts int    // boundaries seen so far
}

// NewTail returns nil when the rest cannot hold readable input. Damaged text at
// the beginning is no reason: a form is read to its end by the application, and
// so is every body that says it is one.
func NewTail(q *Request, prefix []byte) *Tail {
	h := q.Header
	ct, params, _ := mime.ParseMediaType(h.Get("Content-Type"))
	t := &Tail{q: &Request{Method: q.Method, opt: q.opt, GraphQL: q.GraphQL[:min(len(q.GraphQL), 1)]}, kind: "text", work: work{left: 2 * maxWork}}
	text := bytes.TrimLeft(bytes.TrimPrefix(bytes.TrimLeft(prefix, " \t\r\n"), []byte("\ufeff")), " \t\r\n")
	first := byte(' ')
	if len(text) > 0 {
		first = text[0]
	}
	switch {
	case h.Get("Content-Encoding") != "" && !strings.EqualFold(h.Get("Content-Encoding"), "identity"):
		return nil // reported as body.packed
	case strings.HasPrefix(ct, "multipart/") && params["boundary"] != "":
		t.kind, t.delim, t.quiet = "parts", []byte("--"+params["boundary"]), true
		t.split(prefix, false)
		t.quiet = false
		return t
	case first == '{' || first == '[' || strings.Contains(ct, "json"):
		t.kind = "json"
	case ct == "application/x-www-form-urlencoded":
		t.kind = "form"
	case first == '<' || strings.Contains(ct, "xml"):
		t.kind = "xml"
	case !mostlyText(prefix):
		return nil
	}
	if _, yes := wide(prefix); yes {
		if t.kind == "text" {
			return nil // a table or the like, which nobody takes apart
		}
		t.kind = "wide"
	}
	t.keep(prefix)
	return t
}

func mostlyText(b []byte) bool {
	bad, n := 0, 0
	for i := 0; i < len(b) && n < 4096; n++ {
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size == 1 || r < 9 {
			bad++
		}
		i += size
	}
	return bad*20 <= n
}

func (t *Tail) keep(b []byte) { t.carry = append(t.carry[:0:0], b[max(0, len(b)-overlap):]...) }

// Scan inspects the next piece; last says that none follows. Pieces should not
// be tiny, because each is read together with the end of the one before.
func (t *Tail) Scan(piece []byte, last bool) []core.Signal {
	defer t.work.rest() // between two pieces the visitor decides how long it takes
	b := append(t.carry, piece...)
	var out []core.Signal
	switch t.kind {
	case "parts":
		out = t.split(b, last)
	case "wide":
		// Every second byte is empty. No ordinary client sends this much of it.
		out = append(out, sig("body.charset", "evasion", core.FamProtocol, .8, late, "a large body in UTF-16"))
	default:
		t.keep(b)
		out = t.look(b)
	}
	if t.work.left < 0 {
		out = append(out, sig("inspect.costly", "evasion", core.FamProtocol, .8, late, "made to keep the inspection busy"))
	}
	return out
}

// late stands for a field whose name is not known.
const late = "body:(late)"

// split walks through the parts of a multipart body.
func (t *Tail) split(b []byte, last bool) (out []core.Signal) {
	for {
		i := bytes.Index(b, t.delim)
		if i < 0 {
			if t.file == nil {
				t.keep(b)
				return append(out, t.look(b)...)
			}
			// The boundary may be cut in two, so its length is held back.
			n := len(b)
			if !last {
				n = max(0, n-len(t.delim))
			}
			t.carry = append(t.carry[:0:0], b[n:]...)
			return append(out, t.upload(b[:n], last)...)
		}
		if t.parts++; t.parts > maxParts {
			// Each part costs a search through what follows. The rest is read as text.
			t.kind, t.file = "text", nil
			t.keep(b)
			out = append(out, sig("body.multipart", "evasion", core.FamProtocol, .8, late, "more parts than any form has"))
			return append(out, t.look(b)...)
		}
		if t.file == nil {
			out = append(out, t.look(b[:i])...)
		} else {
			out = append(out, t.upload(b[:i], true)...)
		}
		t.file, t.field = nil, ""
		part := b[i:]
		end, skip := bytes.Index(part, []byte("\r\n\r\n")), 4
		if lf := bytes.Index(part, []byte("\n\n")); lf >= 0 && (end < 0 || lf < end) {
			end, skip = lf, 2
		}
		if end < 0 && len(part) < 8<<10 && !last {
			t.carry = append(t.carry[:0:0], part...) // the part's header is not complete yet
			t.parts--                                // it is counted when it comes again
			return out
		}
		if end < 0 {
			end, skip = min(len(t.delim), len(part)), 0
		}
		l := section{head: bytes.TrimLeft(part[min(end, len(t.delim)):end], "\r\n")}.read()
		if b = part[end+skip:]; l.field != "" {
			t.field = l.field
			out = append(out, t.inspect(Field{Name: l.field, Kind: "string"})...)
		}
		if len(l.names) == 0 {
			continue
		}
		data := b
		if n := bytes.Index(b, t.delim); n >= 0 {
			data = b[:n]
		}
		t.file, t.ctype, t.head, t.done = l.names, l.kind, nil, false
		out = append(out, t.names("")...)
		if l.odd && mostlyText(data) {
			// To some applications this is a field, so all of it is inspected as one.
			out = append(out, t.names(headOf(data))...)
			t.file = nil
		}
	}
}

// names judges an uploaded file under each of its names.
func (t *Tail) names(head string) (out []core.Signal) {
	if t.quiet {
		return nil
	}
	for _, n := range t.file {
		out = append(out, fileSignals(&Field{In: "file", Name: n, Kind: t.ctype, Raw: head}, &t.work)...)
		head = head[:min(len(head), fileHead)]
	}
	return out
}

// upload collects the beginning of a file and inspects it as soon as there is
// enough.
func (t *Tail) upload(b []byte, end bool) (out []core.Signal) {
	if t.done {
		return nil
	}
	n := min(len(b), max(0, 512-len(t.head))) // enough to see what kind of file it is
	t.head, b = append(t.head, b[:n]...), b[n:]
	size, start := fileHead, t.head[:min(len(t.head), 512)]
	if _, yes := wide(start); yes {
		size = 2 * markupMax
	} else if isMarkup(string(start)) {
		size = markupMax
	}
	t.head = append(t.head, b[:min(len(b), max(0, size-len(t.head)))]...)
	if len(t.head) < size && !end {
		return nil
	}
	out = t.names(headOf(t.head))
	t.head, t.done = nil, true
	return out
}

// look applies the rules to a piece of text.
func (t *Tail) look(b []byte) (out []core.Signal) {
	put := func(f Field) { out = append(out, t.inspect(f)...) }
	text := string(b)
	switch t.kind {
	case "form":
		for all, pair := text, ""; all != ""; {
			pair, all, _ = strings.Cut(all, "&")
			k, v, both := strings.Cut(pair, "=")
			if !both {
				k, v = "", pair // the end of a long value, or a name without one
			}
			put(Field{Name: queryDecode(k), Raw: queryDecode(v), Kind: "string"})
		}
	case "json":
		quoted(text, func(s, kind string) {
			if kind != "" {
				put(Field{Name: s, Kind: kind})
			} else {
				put(Field{Raw: s, Kind: "string"})
			}
		})
	case "xml":
		// Each text and attribute on its own as well, or a long and harmless
		// document would make an attack in one of them look like prose.
		put(Field{Raw: text, Kind: "string"})
		start := 0
		for i := 0; i <= len(text); i++ {
			if i < len(text) && text[i] != '<' && text[i] != '>' && text[i] != '"' && text[i] != '\'' {
				continue
			}
			if i-start > 8 {
				put(Field{Raw: text[start:i], Kind: "string"})
			}
			start = i + 1
		}
	default:
		put(Field{Raw: text, Kind: "string"})
	}
	return out
}

func (t *Tail) inspect(f Field) (out []core.Signal) {
	if t.quiet || t.work.left < 0 {
		return nil
	}
	f.In = "body"
	if tellingName(f.Name) {
		out = append(out, keySignals(t.q, &f)...)
	}
	if len(f.Raw) > 2 || len(f.Name) > 3 {
		f = t.q.finished(f)
		out = append(out, payloads(&f, &t.work)...)
		out = append(out, tokenSignals(&f, t.q.opt)...)
		out = append(out, urlSignals(t.q, &f, t.q.opt)...)
	}
	for i := range out {
		out[i].Where = late
	}
	return out
}
