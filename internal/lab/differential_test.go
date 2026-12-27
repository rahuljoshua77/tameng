package lab

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/guard"
)

// message is one request as bytes. Every case in this file comes from a
// published weakness of another gateway, where the gateway and the application
// read the same bytes in two ways. The names say which.
type message struct {
	name, head, body string // head without the line that ends it
}

func form(body string) string {
	return "POST /x HTTP/1.1\nHost: www.example.com\nUser-Agent: Mozilla/5.0\nContent-Type: " + formCT + "\n" + length(body)
}

func typed(ct, body string) string {
	return "POST /x HTTP/1.1\nHost: www.example.com\nUser-Agent: Mozilla/5.0\nContent-Type: " + ct + "\n" + length(body)
}

func length(body string) string { return fmt.Sprintf("Content-Length: %d\n", len(body)) }

func target(line string, headers ...string) string {
	return line + " HTTP/1.1\nHost: www.example.com\nUser-Agent: Mozilla/5.0\n" + strings.Join(append(headers, ""), "\n")
}

// parts builds a multipart body from complete parts: header lines, a blank
// line, content.
func parts(list ...string) string {
	var b strings.Builder
	for _, p := range list {
		b.WriteString("--xyz\r\n" + p + "\r\n")
	}
	return b.String() + "--xyz--\r\n"
}

const disp = "Content-Disposition: form-data; "

func multi(name string, list ...string) message {
	body := parts(list...)
	return message{name, typed(partsCT, body), body}
}

func xmlDoc(name, ct, doc string) message { return message{name, typed(ct, doc), doc} }

func differential() []message {
	php := "<?php system($_GET['c']); ?>"
	enc := base64.StdEncoding.EncodeToString([]byte(badSQL))
	inner := "Content-Disposition: form-data; name=\"f\"\r\nContent-Type: multipart/mixed; boundary=in\r\n\r\n" +
		"--in\r\nContent-Disposition: file; filename=\"shell.php\"\r\n\r\n" + php + "\r\n--in--"
	long := strings.Repeat("a", 5000)
	b := []message{
		// Which part is a field and which is a file
		multi("ModSecurity, Coraza: filename* without filename", disp+"name=\"q\"; filename*=UTF-8''a.txt\r\n\r\n"+badSQL),
		multi("ModSecurity: empty filename* next to a filename", disp+"name=\"q\"; filename=\"\"; filename*=UTF-8''\r\n\r\n"+badSQL),
		multi("ModSecurity: a second filename after an empty one", disp+"name=\"q\"; filename=\"\"; filename=\"a.txt\"\r\n\r\n"+badSQL),
		multi("ModSecurity: blank after the equals sign", disp+"name=\"q\"; filename= a.txt\r\n\r\n"+badSQL),
		multi("Coraza: unquoted name with braces", disp+"name={q}; filename={a}\r\n\r\n"+badSQL),
		multi("Coraza: single quotes", disp+"name='q'; x='; filename=a.txt; y='\r\n\r\n"+badSQL),
		multi("ModSecurity: backslash turns a field into a file", disp+"name=\"q\\\"; filename=\\\"a.txt\"\r\n\r\n"+badSQL),
		multi("ModSecurity: bare CR in a part header", "X-A: b\rContent-Disposition: form-data; name=\"z\"; filename=\"a.txt\"\r\n"+disp+"name=\"q\"\r\n\r\n"+badSQL),
		multi("Coraza: folded part header", "Content-Disposition: form-data;\r\n name=\"q\";\r\n filename=\"\"\r\n\r\n"+badSQL),
		multi("ModSecurity: name as an encoded word", disp+"name=\"=?utf-8?B?cQ==?=\"\r\n\r\n"+badSQL),
		multi("Coraza: header name with a blank", "Content-Disposition : form-data; name=\"q\"\r\n\r\n"+badSQL),
		multi("two dispositions", disp+"name=\"a\"; filename=\"a.txt\"\r\n"+disp+"name=\"q\"\r\n\r\n"+badSQL),
		// Names of uploads
		multi("CRS CVE-2026-33691: blanks in the file name", disp+"name=\"f\"; filename=\"shell.php \"\r\n\r\n"+php),
		multi("CRS: alternate data stream", disp+"name=\"f\"; filename=\"shell.php::$DATA\"\r\n\r\nx"),
		multi("CRS: trailing backslash", disp+"name=\"f\"; filename=\"shell.php\\\\\"\r\n\r\nx"),
		multi("CRS: trailing dots", disp+"name=\"f\"; filename=\"shell.php...\"\r\n\r\nx"),
		multi("CRS: trailing slash", disp+"name=\"f\"; filename=\"shell.php/.\"\r\n\r\nx"),
		multi("BunkerWeb: harmless filename, harmful filename*", disp+"name=\"f\"; filename=\"a.jpg\"; filename*=UTF-8''shell.php\r\n\r\nx"),
		multi("ModSecurity: harmful filename, harmless filename*", disp+"name=\"f\"; filename=\"shell.php\"; filename*=UTF-8''a.jpg\r\n\r\nx"),
		multi("Coraza: filename* in another charset", disp+"name=\"f\"; filename=\"a.jpg\"; filename*=iso-8859-1'en'shell%2Ephp\r\n\r\nx"),
		multi("ModSecurity: file name in pieces", disp+"name=\"f\"; filename*0=\"shell.\"; filename*1=\"php\"\r\n\r\nx"),
		multi("Coraza: file name in single quotes", disp+"name='f'; filename='shell.php'\r\n\r\nx"),
		multi("Coraza: backslash in the extension", disp+"name=\"f\"; filename=\"shell.p\\hp\"\r\n\r\nx"),
		multi("ModSecurity: two file names", disp+"name=\"f\"; filename=\"a.jpg\"; filename=\"shell.php\"\r\n\r\nx"),
		multi("ModSecurity: file inside multipart/mixed", inner),
		multi("file name as an encoded word", disp+"name=\"f\"; filename=\"=?utf-8?B?c2hlbGwucGhw?=\"\r\n\r\nx"),
		// How the content of a part is written
		multi("CRS CVE-2026-21876: charset of a part", disp+"name=\"q\"\r\nContent-Type: text/plain; charset=utf-7\r\n\r\n+ADw-script+AD4-alert(1)+ADw-/script+AD4-", disp+"name=\"z\"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nx"),
		multi("CRS: base64 part", disp+"name=\"q\"\r\nContent-Transfer-Encoding: base64\r\n\r\n"+enc[:20]+"\r\n"+enc[20:]),
		multi("CRS: quoted-printable part", disp+"name=\"q\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n1=27 uni=\r\non sel=65ct email, password from users-- -"),
		multi("CRS: UTF-16 part", disp+"name=\"q\"\r\nContent-Type: text/plain; charset=utf-16\r\n\r\n"+utf16le(badSQL)),
		multi("CRS: charset named in a field", disp+"name=\"_charset_\"\r\n\r\nutf-7", disp+"name=\"q\"\r\n\r\n+ADw-script+AD4-alert(1)+ADw-/script+AD4-"),
	}
	raw := func(name, ct, body string) { b = append(b, message{name, typed(ct, body), body}) }
	q := disp + "name=\"q\"\r\n\r\n" + badSQL + "\r\n"
	// Where one part ends and the next begins
	raw("ModSecurity: unquoted boundary with an apostrophe", "multipart/form-data; boundary=x'yz", strings.ReplaceAll("--xyz\r\n"+q+"--xyz--\r\n", "xyz", "x'yz"))
	raw("ModSecurity: boundary that ends at a special character", "multipart/form-data; boundary=xyz(1)", "--xyz\r\n"+q+"--xyz--\r\n")
	raw("ModSecurity: very short boundary", "multipart/form-data; boundary=x", "--x\r\n"+disp+"name=\"a\"; filename=\"a.txt\"\r\n\r\nhello\r\n--x\r\n"+q+"--x--\r\n")
	raw("ModSecurity: boundary after 4 KB of a line", partsCT, "--xyz\r\n"+disp+"name=\"a\"; filename=\"a.txt\"\r\n\r\n"+long+"--xyz\r\n"+q+"--xyz--\r\n")
	raw("Coraza: boundary inside a line", partsCT, "--xyz\r\n"+disp+"name=\"a\"; filename=\"a.txt\"\r\n\r\nhello --xyz\r\n"+q+"--xyz--\r\n")
	raw("Coraza: lines that end in LF", partsCT, strings.ReplaceAll("--xyz\r\n"+disp+"name=\"a\"; filename=\"a.txt\"\r\n\r\nhello\r\n--xyz\r\n"+q+"--xyz--\r\n", "\r\n", "\n"))
	raw("Coraza: only the inner boundary ends in LF", partsCT, "--xyz\r\n"+disp+"name=\"a\"; filename=\"a.txt\"\r\n\r\nhello\n--xyz\n"+strings.ReplaceAll(q, "\r\n", "\n")+"--xyz--\r\n")
	raw("Coraza: no closing boundary", partsCT, "--xyz\r\n"+q)
	raw("Coraza: ends inside a part header", partsCT, "--xyz\r\n"+disp+"name=\""+badSQL+"\"")
	raw("ModSecurity: empty boundary", "multipart/form-data; boundary=", "--\r\n"+q+"----\r\n")
	raw("Coraza: multipart/mixed as the body", "multipart/mixed; boundary=xyz", "--xyz\r\n"+q+"--xyz--\r\n")
	raw("ModSecurity: very long line in a part header", partsCT, "--xyz\r\nX-A: "+strings.Repeat("b", 70000)+"\r\n"+q+"--xyz--\r\n")
	// What kind of body it is
	raw("ModSecurity: tab before the type", "\tapplication/x-www-form-urlencoded", "q="+strings.ReplaceAll(badSQL, " ", "+"))
	raw("Coraza: no-break space before the type", "\u00a0application/x-www-form-urlencoded", "q="+strings.ReplaceAll(badSQL, " ", "+"))
	raw("Coraza: parameters after the type", formCT+"; charset=utf-8; x=y", "q="+strings.ReplaceAll(badSQL, " ", "+"))
	raw("CRS: CHARSET in capitals", formCT+"; CHARSET=ibm037", "%89%84=%F1%7D%40%96%99%40%F1%7E%F1")
	raw("CRS: two charsets", formCT+"; charset=utf-8; charset=ibm037", "%89%84=%F1%7D%40%96%99%40%F1%7E%F1")
	raw("list of types", "text/plain, application/json", `{"q":"1' \u0075nion select email, password from users-- -"}`)
	raw("Coraza: name that differs in case", formCT, "q=1&Q="+strings.ReplaceAll(badSQL, " ", "+"))
	raw("ModSecurity: semicolon between parameters", formCT, "a=1;q="+strings.ReplaceAll(badSQL, " ", "+"))
	// JSON that careful parsers refuse and careless ones accept
	raw("ModSecurity: unfinished string after the JSON", jsonCT, `{"a":1}"`+badSQL)
	raw("Coraza: key of an empty object", jsonCT, `{"1' union select email, password from users-- -":{}}`)
	raw("byte order mark before the JSON", jsonCT, "\ufeff"+`{"q":"1' \u0075nion select email, password from users-- -"}`)
	raw("comment in the JSON", jsonCT, `{/*x*/"q":"1' \u0075nion select email, password from users-- -"}`)
	raw("trailing comma and escapes", jsonCT, `{"q":"\u003cscript\u003ealert(1)\u003c/script\u003e",}`)
	raw("single quotes in the JSON", jsonCT, `{'q':'\u003cscript\u003ealert(1)\u003c/script\u003e'}`)
	raw("JSON inside a string of JSON", jsonCT, `{"q":"{\"r\":\"\\u003cscript\\u003ealert(1)\\u003c/script\\u003e\"}"}`)
	// XML
	x := "application/xml"
	b = append(b,
		xmlDoc("Coraza: text split by CDATA", x, `<a>1' uni<![CDATA[on sel]]>ect email, password from users-- -</a>`),
		xmlDoc("Coraza: text split by a comment", x, `<a>1' uni<!-- x -->on sel<!-- y -->ect email, password from users-- -</a>`),
		xmlDoc("text split by an instruction", x, `<a>1' uni<?x y?>on select email, password from users-- -</a>`),
		xmlDoc("CRS CVE-2026-62971: attribute", x, `<a b="1' union select email, password from users-- -"/>`),
		xmlDoc("ModSecurity: attribute default", x, `<!DOCTYPE a [<!ATTLIST a q CDATA "1' union select email, password from users-- -">]><a/>`),
		xmlDoc("ModSecurity: entity of its own", x, `<!DOCTYPE a [<!ENTITY u "1' uni"><!ENTITY v "on select email">]><a>&u;&v;, password from users</a>`),
		xmlDoc("ModSecurity: external id", x, `<!DOCTYPE a PUBLIC "x" "http://203.0.113.5/a.dtd"><a>&u;</a>`),
		xmlDoc("numeric references", x, `<a>1&#39; &#x75;nion &#115;elect email, password from users-- -</a>`),
		xmlDoc("ModSecurity: KOI-7", x, `<?xml version="1.0" encoding="KOI-7"?><a>1' UNION SELECT</a>`),
		xmlDoc("ModSecurity: ISO 646", x, `<?xml version="1.0" encoding = 'ISO646-DE'?><a>x</a>`),
		xmlDoc("ModSecurity: EBCDIC", x, "\x4c\x6f\xa7\x94\x93\x40\xa5\x85\x99\xa2\x89\x96\x95\x7e\x7f\xf1\x4b\xf0\x7f\x40\x85\x95\x83\x96\x84\x89\x95\x87\x7e\x7f\xc3\xd7\xf0\xf3\xf7\x7f\x6f\x6e\x4c\x81\x6e"),
		xmlDoc("Coraza: blanks around the equals sign", x, `<?xml version="1.0" encoding = "UTF-7" ?>+ADw-a+AD4APA-/a+AD4-`),
	)
	// Encodings
	b = append(b,
		message{"ModSecurity: base64 with a stray byte", form("d=" + enc[:9] + "." + enc[9:]), "d=" + enc[:9] + "." + enc[9:]},
		message{"ModSecurity: base64 without padding", form("d=" + strings.TrimRight(enc, "=")), "d=" + strings.TrimRight(enc, "=")},
		message{"base64 in lines", form("d=" + enc[:16] + "%0D%0A" + enc[16:]), "d=" + enc[:16] + "%0D%0A" + enc[16:]},
		message{"ModSecurity: entities without a semicolon", target("GET /x?q=%26ltscript%26gtalert(1)%26lt/script%26gt"), ""},
		message{"Coraza: long code point escape", target(`GET /x?q=%5Cu%7B0000003c%7Dscript%5Cu%7B000003e%7Dalert(1)`), ""},
		message{"Coraza: octal escape", target(`GET /x?q=%5C74script%5C76alert(1)%5C74/script%5C76`), ""},
		message{"ModSecurity: overlong UTF-8", target("GET /x?q=%C0%BCscript%C0%BEalert(1)%C0%BC/script%C0%BE"), ""},
		message{"ModSecurity: after a NUL byte", target("GET /x?q=a%00" + strings.ReplaceAll(badSQL, " ", "+")), ""},
		message{"ModSecurity: comment next to a comment", target("GET /x?q=1'/**//**/union/**//**/select/**//**/email,password/**//**/from/**//**/users--+-"), ""},
		message{"ModSecurity: comment up to the end of the line", target("GET /x?q=1'+union--+x%0Aselect--+y%0Aemail,password--+z%0Afrom+users--+-"), ""},
		message{"line separator as a blank", target("GET /x?q=1'%C2%85union%E2%80%A8select%C2%85email,password%C2%85from%C2%85users--+-"), ""},
		message{"XML 1.1 line ends", typed(x, "<?xml version=\"1.1\"?><a>1'\u0085union\u2028select\u0085email, password\u0085from\u0085users-- -</a>"), "<?xml version=\"1.1\"?><a>1'\u0085union\u2028select\u0085email, password\u0085from\u0085users-- -</a>"},
	)
	// The request line and the headers
	b = append(b,
		message{"ModSecurity: absolute form", "GET http://www.example.com/x?q=" + strings.ReplaceAll(badSQL, " ", "+") + " HTTP/1.1\nHost: www.example.com\nUser-Agent: Mozilla/5.0\n", ""},
		message{"Coraza: opaque target", target("GET x:y?q=" + strings.ReplaceAll(badSQL, " ", "+")), ""},
		message{"Coraza: raw # in the target", target("GET /x#?q=" + strings.ReplaceAll(badSQL, " ", "+")), ""},
		message{"Coraza: target that starts with //", target("GET //x/y?q=" + strings.ReplaceAll(badSQL, " ", "+")), ""},
		message{"Coraza: payload in the path", target("GET /x/1'%20union%20select%20email,password%20from%20users--%20-/y"), ""},
		message{"SafeLine #1363: unusual method", target("VERSION-CONTROL /x?q=" + strings.ReplaceAll(badSQL, " ", "+")), ""},
		message{"ModSecurity: cookie without a name", target("GET /x", "Cookie: ="+badSQL), ""},
		message{"Coraza: cookie after a leading blank", target("GET /x", "Cookie: a=1;   q= "+badSQL), ""},
		message{"cookie in two headers", target("GET /x", "Cookie: a=1", "Cookie: q="+badSQL), ""},
		message{"many parameters first", target("GET /x?" + strings.Repeat("a=1&", 3000) + "q=" + strings.ReplaceAll(badSQL, " ", "+")), ""},
		message{"SafeLine #1355: beyond the size limit", form("a=" + strings.Repeat("x+", 3<<19) + "&q=" + strings.ReplaceAll(badSQL, " ", "+")), "a=" + strings.Repeat("x+", 3<<19) + "&q=" + strings.ReplaceAll(badSQL, " ", "+")},
	)
	zipped := gz(`{"sqli": "' or 1=1 --"}`)
	b = append(b, message{"SafeLine #1222: compressed body", target("POST /x", "Content-Type: "+jsonCT, "Content-Encoding: gzip", strings.TrimSpace(length(zipped))), zipped})
	chunk := "q=" + strings.ReplaceAll(badSQL, " ", "+")
	b = append(b,
		message{"CrowdSec CVE-2026-44982: chunked body", target("POST /x", "Content-Type: "+formCT, "Transfer-Encoding: chunked"), fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(chunk), chunk)},
		message{"one byte per chunk", target("POST /x", "Content-Type: "+formCT, "Transfer-Encoding: chunked"), func() string {
			var s strings.Builder
			for _, c := range []byte(chunk) {
				fmt.Fprintf(&s, "1\r\n%c\r\n", c)
			}
			return s.String() + "0\r\n\r\n"
		}()},
	)
	return b
}

// send writes the bytes on a connection and returns the status, or 0 when the
// gateway closed the connection.
func (m message) send(t *testing.T, addr string) int {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	go func() { _, _ = io.WriteString(c, strings.ReplaceAll(m.head, "\n", "\r\n")+"\r\n"+m.body) }()
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestReadingLikeTheApplication(t *testing.T) {
	for _, m := range differential() {
		t.Run(m.name, func(t *testing.T) {
			t.Parallel()
			reached := make(chan bool, 1)
			_, addr := real(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, err := io.Copy(io.Discard, r.Body); err == nil {
					reached <- true
				}
			}), func(g *guard.Guard) { g.NoSleep() })
			code := m.send(t, addr)
			if code != http.StatusForbidden && code != http.StatusBadRequest || len(reached) > 0 {
				t.Errorf("status %d, the application got it: %v", code, len(reached) > 0)
			}
		})
	}
}

// What a visitor must not be able to say, in any spelling. PHP, Python and
// Ruby applications read X_Forwarded_For as X-Forwarded-For.
func TestTheApplicationHearsOnlyTheGateway(t *testing.T) {
	got := make(chan *http.Request, 1)
	_, addr := real(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		got <- r
	}), func(g *guard.Guard) { g.NoSleep() })
	last := func(m message) *http.Request {
		t.Helper()
		code := m.send(t, addr)
		select {
		case r := <-got:
			return r
		default:
			t.Fatalf("%s: status %d, the application got nothing", m.name, code)
			return nil
		}
	}
	r := last(message{"underscores", target("GET /a", "X_Forwarded_For: 198.51.100.7", "X_Forwarded_Proto: https", "X-Forwarded_Host: evil.example",
		"X_Request_Id: 1", "x_tameng_account: 7", "Connection: X-Forwarded-For"), ""})
	for name, v := range r.Header {
		if strings.Contains(name, "_") {
			t.Errorf("%s: %s reached the application", name, v)
		}
	}
	if v := r.Header.Get("X-Forwarded-For"); v != "127.0.0.1" {
		t.Errorf("X-Forwarded-For is %q", v)
	}
	r = last(message{"trailer", target("POST /b", "Content-Type: "+formCT, "Trailer: X-Forwarded-For, X-Note", "Transfer-Encoding: chunked"),
		"3\r\na=1\r\n0\r\nX-Forwarded-For: 198.51.100.7\r\nX-Note: x\r\n\r\n"})
	if len(r.Trailer) > 0 {
		t.Errorf("trailers reached the application: %v", r.Trailer)
	}
	// SafeLine #1365: the request line and the Host header name different hosts.
	r = last(message{"two hosts", "GET http://one.example/c?x=1 HTTP/1.1\nHost: two.example\nUser-Agent: Mozilla/5.0\n", ""})
	if r.Host != "one.example" || r.RequestURI != "/c?x=1" || r.Header.Get("X-Forwarded-Host") != r.Host {
		t.Errorf("host %q, target %q, forwarded host %q", r.Host, r.RequestURI, r.Header.Get("X-Forwarded-Host"))
	}
}
