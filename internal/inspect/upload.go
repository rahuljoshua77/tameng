package inspect

import (
	"strings"

	"github.com/rahuljoshua77/tameng/internal/core"
)

const (
	fileHead  = 2 << 10   // is enough to tell what a file is
	markupMax = 256 << 10 // documents and drawings are read further
	prologMax = 64 << 10  // no document has more in front of its first element
)

// headOf returns the part of an uploaded file that is inspected. A picture says at
// its start what it is. A drawing or another XML document can hold code and
// references to other files anywhere.
func headOf(data []byte) string {
	head := string(data[:min(len(data), fileHead)])
	if s, ok := wide([]byte(head)); ok && isMarkup(s) {
		s, _ = wide(data[:min(len(data), 2*markupMax)])
		return s
	}
	if isMarkup(head) {
		return string(data[:min(len(data), markupMax)])
	}
	return head
}

func isMarkup(s string) bool {
	return strings.HasPrefix(strings.TrimLeft(strings.TrimPrefix(s, "\ufeff"), " \t\r\n"), "<")
}

// firstElement returns where the first element of a document begins, or -1.
func firstElement(s string) int {
	for i := 0; ; {
		at := strings.IndexByte(s[i:], '<')
		if at < 0 {
			return -1
		}
		i += at
		n := -1
		switch rest := s[i:]; {
		case strings.HasPrefix(rest, "<!--"):
			n = past(rest, "-->")
		case strings.HasPrefix(rest, "<?"):
			n = past(rest, "?>")
		case strings.HasPrefix(rest, "<!"):
			n = documentType(rest)
		default:
			return i
		}
		if n < 0 {
			return -1
		}
		i += n
	}
}

func past(s, end string) int {
	i := strings.Index(s[2:], end)
	if i < 0 {
		return -1
	}
	return 2 + i + len(end)
}

// documentType returns where a <!DOCTYPE> ends, or -1. What stands between
// quotes, in comments and between the brackets does not end it.
func documentType(s string) int {
	open := false
	for i := 2; i < len(s); i++ {
		n := 0
		switch s[i] {
		case '"', '\'':
			if n = strings.IndexByte(s[i+1:], s[i]); n < 0 {
				return -1
			}
			n++
		case '[':
			open = true
		case ']':
			open = false
		case '>':
			if !open {
				return i + 1
			}
		case '<':
			switch {
			case strings.HasPrefix(s[i:], "<!--"):
				n = past(s[i:], "-->") - 1
			case strings.HasPrefix(s[i:], "<?"):
				n = past(s[i:], "?>") - 1
			}
			if n < 0 {
				return -1
			}
		}
		i += n
	}
	return -1
}

var (
	reBadExt      = rx(`\.\s*(?:php\d*|phtm?l?|phar|phps|phpt|hphp|pgif|module|inc|jspx?|jspf|jspa|jsw|jsv|wss|aspx?|ashx|asmx|ascx|asax|asa|cer|cdx|soap|rem|xamlx?|cfml?|cfc|dbm|cgi|pl|py|rb|sh|bash|exe|dll|scr|msi|hta|bat|cmd|ps1|vbs|jar|war|ear|htaccess|htpasswd|user\.ini|config|s?shtml?|stm|so)(?:$|[.;:\s%/\\]|\x00)`)
	reSessionFile = rx(`(?:^|[/\\])sess_[a-z0-9,-]{16,}(?:$|\W)`) // a session of PHP, planted under a chosen id
	reImageName   = rx(`\.(?:jpe?g|png|gif|webp|pdf|bmp|heic)$`)
	reCodeHead    = rx(`(?i)<\?(?:php|=)|<%@?\s*(?:page|import|=)|#!\s*/(?:usr/)?bin/|<script[\s>]|\beval\s*\(|\bsystem\s*\(\s*\$_`)
	// Drawing programs put text into a foreignObject, so that alone is harmless.
	reSVGCode = rx(`(?i)<script[\s/>]|[\s"'/]on[a-z]{3,20}\s*=\s*["']|(?:href|src|to|values|from)\s*=\s*["']\s*(?:javascript:|data:text/html)|<(?:iframe|embed|object)[\s/>]|(?:href|src)\s*=\s*["']\s*file:/+(?:etc|proc|dev|var/run)/`)
)

// fileSignals judges the name and the beginning of an uploaded file.
func fileSignals(f *Field, left *work) []core.Signal {
	var out []core.Signal
	name := Normalize(f.Name)
	add := func(rule string, conf float64, decisive bool, ev string) {
		out = append(out, core.Signal{Rule: rule, Method: "upload", Family: core.FamSignature,
			Confidence: conf, Decisive: decisive, Where: "file:name", Evidence: core.Evidence(ev)})
	}
	badExt := reBadExt.MatchString(name.Lower) || strings.Contains(f.Name, "\x00")
	code := reCodeHead.MatchString(f.Raw[:min(len(f.Raw), fileHead)])
	switch {
	case badExt && code:
		add("upload.webshell", .98, true, name.Lower)
	case badExt:
		add("upload.extension", .85, false, name.Lower)
	case reSessionFile.MatchString(name.Lower):
		add("upload.session", .85, false, name.Lower)
	case code && (reImageName.MatchString(name.Lower) || strings.HasPrefix(f.Kind, "image/")) && !strings.HasPrefix(f.Kind, "image/svg"):
		add("upload.polyglot", .9, false, name.Lower)
	}
	if s := name.Text; strings.HasPrefix(s, `\\`) || strings.HasPrefix(s, "\uff3c\uff3c") {
		add("upload.network-path", .85, false, name.Lower)
	}
	if strings.Contains(name.Text, "../") || strings.Contains(name.Text, `..\`) {
		out = append(out, core.Signal{Rule: "upload.traversal", Method: "path-traversal", Family: core.FamSignature,
			Confidence: .92, Where: "file:name", Evidence: core.Evidence(name.Lower)})
	}
	if isMarkup(f.Raw) && left.spend(2*len(f.Raw)) {
		out = append(out, documentSignals(f, left)...)
	}
	return out
}

// documentSignals looks into an XML document. Whoever opens such a file on the
// server, to import it or to make a small picture of a drawing, also reads the
// other files that it names.
func documentSignals(f *Field, left *work) []core.Signal {
	var out []core.Signal
	add := func(rule, method string, conf float64, ev string) {
		out = append(out, core.Signal{Rule: rule, Method: method, Family: core.FamSignature, Confidence: conf, Where: "file:content", Evidence: core.Evidence(ev)})
	}
	if at := firstElement(f.Raw); (at < 0 || at > prologMax) && len(f.Raw) > prologMax {
		add("upload.padded", "xxe", .8, "64 KB in front of the first element of a document")
	}
	if at := strings.Index(strings.ToLower(f.Raw[:min(len(f.Raw), prologMax)]), "<svg"); at >= 0 {
		if m := reSVGCode.FindString(f.Raw[at:]); m != "" {
			add("upload.svg", "upload", .92, m)
		}
	}
	if m := reOddCharset.FindStringSubmatch(f.Raw[:min(len(f.Raw), 200)]); m != nil {
		add("upload.charset", "evasion", .85, "charset "+m[1])
	}
	doc := Field{In: "file", Name: "content", Raw: f.Raw, Norm: Normalize(f.Raw)}
	for _, s := range matchAll(&doc, left) {
		s.Decisive = false // whoever uploads it need not have written it
		out = append(out, s)
	}
	return out
}
