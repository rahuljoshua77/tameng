package inspect

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/rahuljoshua77/tameng/internal/core"
)

type leak struct {
	id     string
	conf   float64
	severe bool // the body itself is the damage and must not reach a doubtful visitor
	res    []pattern
}

// A pattern runs only on a body that contains the words it needs. Bodies
// are long and leaks are rare, so nearly every body skips every pattern.
type pattern struct {
	re   *regexp.Regexp
	need *need
}

func find(exprs ...string) (out []pattern) {
	for _, e := range exprs {
		out = append(out, pattern{rx(e), needOf(e)})
	}
	return out
}

func (p pattern) find(s *scan) string {
	if !p.need.in(s) {
		return ""
	}
	return p.re.FindString(s.text)
}

// leaking returns the patterns together with what finds the words of all of them.
var leaking = sync.OnceValues(func() ([]leak, *lexicon) {
	leaks := leakList()
	var b lexiconBuilder
	for i := range leaks {
		for _, p := range leaks[i].res {
			b.add(i, p.need)
		}
	}
	return leaks, b.build(len(leaks))
})

func leakList() []leak {
	return []leak{
		{"leak.passwd", .98, true, find(`root:[x*]?:0:0:`)},
		{"leak.private-key", .97, true, find(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----`)},
		{"leak.cloud-credentials", .96, true, find(`"(?:SecretAccessKey|aws_secret_access_key)"\s*:|\bAKIA[0-9A-Z]{16}\b|\bASIA[0-9A-Z]{16}\b`)},
		{"leak.service-token", .93, true, find(`\b(?:gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{40}|glpat-[0-9A-Za-z_-]{20}|npm_[0-9A-Za-z]{36})`,
			`\b(?:sk|rk)_live_[0-9A-Za-z]{20}|\bxnd_production_[0-9A-Za-z]{30}|\bMid-server-[0-9A-Za-z_-]{20}`,
			`\bxox[abpr]-\d{9,14}-[0-9A-Za-z-]{20}|\bhooks\.slack\.com/services/T[0-9A-Z]{8}|\bSG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{40}`,
			`\bsk-(?:ant-api\d\d|or-v1|proj)-[0-9A-Za-z_-]{30}`)},
		{"leak.command-output", .95, true, find(`\buid=\d+\([\w-]+\) gid=\d+\(`, ` Volume Serial Number is [0-9A-F]{4}-[0-9A-F]{4}`)},
		// Whoever sees one of these is not the first intruder.
		{"leak.web-shell", .97, true, find(`<title>[^<]{0,60}(?:\b(?:[rR]57|[cC]99)\s?[sS]hell|\bb374k\b|\bp0wny|[iI]ndo[xX]ploit|\bFilesMan\b|\bphpspy\b|\b[lL]ocus7[sS]|\bGel4y\b|\bWSO \d\.\d|Ru24Post|ASPYDrvsInfo|\bRHTOOLS\b|ASPXSpy|Ani-Shell|SimAttacker|AnonymousFox|ALFA TEaM|Webshell Akmal|\bSh3ll\b)`, `<title>\s*(?:[wW]eb\s?[sS]hell|[mM]ini\s?[sS]hell|PHP [sS]hell|[cC]md [sS]hell)\s*</title>`)},
		{"leak.source-code", .92, true, find(`^\s{0,20}<\?php\s`, `^\s{0,20}<%@\s?(?:[Pp]age|[Ll]anguage)\b`)},
		{"leak.sql-error", .85, true, find(`You have an error in your SQL syntax|Unclosed quotation mark after|ORA-\d{5}:|PG::SyntaxError|SQLSTATE\[\w+\]|syntax error at or near "|SQLite3?::(?:SQL)?Exception|sqlite3\.OperationalError|com\.mysql\.jdbc|org\.postgresql\.util\.PSQLException`,
			`\[(?:Microsoft|MySQL|Oracle|Actian|Ingres|FreeTDS|unixODBC|SQL Server|IBM|MariaDB)\]\s?\[|Microsoft (?:Access|JET) Database Engine|Microsoft OLE DB Provider for|\bADODB\.\w+ error|\bSystem\.Data\.(?:SqlClient|OleDb|Odbc)\.\w+Exception|Microsoft\.Data\.SqlClient\.SqlException`,
			`\bSQLCODE=-?\d+, SQLSTATE=|\bSQL0\d{3}N\b|Dynamic SQL Error|\borg\.(?:hsqldb|h2|sqlite|mariadb)\.jdbc|\bjava\.sql\.SQL\w*Exception|\bjdbc\.(?:driver|exceptions)\.\w+Exception`,
			`(?:mysqli?|mssql|sqlsrv|pg|oci|odbc|sqlite|ibase|ifx|sybase|db2)_(?:query|exec|execute|fetch\w*|num_rows|connect|prepare|result|parse)\(\): |Sybase: Server message|\[SQL Server\]|com\.sybase\.jdbc|Sybase message:`,
			`Conversion failed when converting (?:the|date)|the used select statements have different number of columns|The used SELECT statements have a different number|All queries (?:in an SQL statement|combined using a UNION)|Incorrect syntax near '|quoted string not properly terminated|SQL command not properly ended|Unexpected end of command in statement`,
			`ERROR:\s{1,3}(?:invalid input syntax for|syntax error at|relation "|column "|unterminated quoted string)|unterminated quoted string at or near|Unknown column '[^']{1,80}' in '|Table '[^']{1,80}' doesn't exist|near "[^"]{0,60}": syntax error|unrecognized token: "|Warning: SQLite3::`,
			`\b(?:sqlalchemy\.exc|psycopg2?\.errors|psycopg2|pymysql\.err|MySQLdb|django\.db\.utils|asyncpg\.exceptions)\.\w*(?:Error|Undefined\w+|Syntax\w+)|\bActiveRecord::StatementInvalid|\bSequelizeDatabaseError|\bPrismaClientKnownRequestError|\bMongoServerError|\bER_(?:PARSE_ERROR|BAD_FIELD_ERROR|NO_SUCH_TABLE)`)},
		{"leak.stack-trace", .75, false, find(`Traceback \(most recent call last\):`, `\bat [\w$.]+\([\w]+\.java:\d+\)`,
			`\bat .{1,120}\(/.{1,200}:\d+:\d+\)`, `\bat .{1,120}\([A-Z]:\\.{1,200}:\d+:\d+\)`, `goroutine \d+ \[running\]:`,
			`<b>(?:Fatal error|Warning|Notice|Parse error|Deprecated)</b>:.{1,200} on line <b>\d+`,
			`(?:Warning|Notice|Deprecated|(?:Fatal|Parse) error):\s.{1,300} in (?:/|[A-Z]:\\).{1,200} on line \d+|PHP (?:Warning|Notice|Fatal error|Parse error):\s|Uncaught (?:\w+\\){0,5}\w*(?:Exception|Error): .{1,200} in /`,
			`\((?:node:internal|internal/modules)/|(?:Reference|Type|Range|Syntax)Error: .{1,160}\n\s{2,8}at `,
			`\bAction(?:Controller|View|Dispatch)::\w+|\bActive(?:Record|Model|Support)::\w+|\b(?:NameError|NoMethodError|SyntaxError) \(|undefined (?:local variable or )?method .{1,60} for (?:#|an instance of|nil)|no implicit conversion of \w+ into|wrong number of arguments \(given|\.rb:\d+:in .`,
			`\bjava\.(?:lang|io|util|net)\.\w+(?:Exception|Error)\b|Exception in thread "|Caused by: [\w.$]+(?:Exception|Error)|Whitelabel Error Page`,
			`Server Error in '[^']{0,80}' Application|\bat System\.[\w.]+\(|\bSystem\.(?:Web|NullReference|InvalidOperation|IO)\w*\.?\w*Exception|<title>\d{3}\.\d{1,2} - |[A-Za-z]:[\\/]{1,2}[Ii]netpub\b`,
			`You're seeing this error because you have <code>DEBUG|Werkzeug (?:powered traceback|Debugger)|\bjinja2\.exceptions\.|Whoops, looks like something went wrong|\bIlluminate\\\w+\\`,
			`phpinfo\(\)</title>|runtime error: (?:index out of range|invalid memory address)|thread '[^']{1,60}' panicked at`)},
		{"leak.directory-listing", .6, false, find(`<title>Index of /|<h1>Index of /|\[To Parent Directory\]|<title>Directory (?:listing for|Listing For) /`)},
		{"leak.graphql-schema", .6, false, find(`"__schema"\s*:\s*\{`)},
	}
}

func isWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

func inEmail(c byte) bool {
	return isWord(c) || c == '.' || c == '%' || c == '+' || c == '-' || c == '@'
}

// nextEmail finds the first address in a run of characters that addresses consist
// of, and returns what follows it. It finds exactly what reEmail does, in one
// pass: a page full of @ made the pattern the slowest part of an answer.
func nextEmail(run string) (found, rest string) {
	begin := 0 // of what may stand before the @
	for {
		at := strings.IndexByte(run[begin:], '@')
		if at < 0 {
			return "", ""
		}
		if at += begin; at == begin {
			begin = at + 1
			continue
		}
		// The name of the host goes as far as letters, digits, dots and hyphens do,
		// and ends with the last dot that has two letters behind it.
		end, last := at+1, 0
		for label := end; end < len(run) && inHost(run[end]); end++ {
			switch c := run[end]; {
			case c == '.' && end == label:
				goto done // an empty label
			case c == '.':
				label = end + 1
				letters := label
				for letters < len(run) && isLetter(run[letters]) {
					letters++
				}
				if letters-label >= 2 {
					last = letters
				}
			}
		}
	done:
		if last > 0 {
			return run[begin:last], run[last:]
		}
		begin = at + 1
	}
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func inHost(c byte) bool { return isLetter(c) || c >= '0' && c <= '9' || c == '-' || c == '.' }

const maxPersonal = 5000

// personal counts different identity numbers (16 digits), Indonesian mobile
// numbers and email addresses. It reads the body once instead of running a
// pattern over it for each kind.
func personal(s string) int {
	distinct := map[string]struct{}{}
	for i := 0; i < len(s) && len(distinct) < maxPersonal; i++ {
		if !isWord(s[i]) {
			continue
		}
		from, digits := i, true
		for ; i < len(s) && isWord(s[i]); i++ {
			digits = digits && s[i] <= '9'
		}
		if w := s[from:i]; digits && (len(w) == 16 || isMobile(w)) {
			distinct[w] = struct{}{}
		}
	}
	for i := 0; i < len(s) && len(distinct) < 2*maxPersonal; {
		at := strings.IndexByte(s[i:], '@')
		if at < 0 {
			break
		}
		// An address lies within one run of the characters it may contain.
		from, to := i+at, i+at
		for from > i && inEmail(s[from-1]) {
			from--
		}
		for to < len(s) && inEmail(s[to]) {
			to++
		}
		for run := s[from:to]; ; {
			m, rest := nextEmail(run)
			if m == "" || len(distinct) >= 2*maxPersonal {
				break
			}
			distinct[m] = struct{}{}
			run = rest
		}
		i = to
	}
	return len(distinct)
}

// isMobile accepts 08 or 628 followed by 8 to 11 digits.
func isMobile(digits string) bool {
	rest, ok := strings.CutPrefix(digits, "08")
	if !ok {
		rest, ok = strings.CutPrefix(digits, "628")
	}
	return ok && len(rest) >= 8 && len(rest) <= 11
}

// Secrets finds credentials in a script. Everything else that looks like a leak
// in an answer, such as an error message, is ordinary text there.
func Secrets(script []byte) (out []core.Signal) {
	s := &scan{text: string(script)}
	leaks, _ := leaking()
	for i := range leaks {
		l := &leaks[i]
		if l.id != "leak.private-key" && l.id != "leak.cloud-credentials" && l.id != "leak.service-token" {
			continue
		}
		for _, p := range l.res {
			for _, m := range p.re.FindAllString(s.text, 20) {
				if !reNoSecret.MatchString(m) {
					out = append(out, core.Signal{Rule: l.id, Method: "info-leak", Family: core.FamResponse, Confidence: l.conf, Where: "response", Evidence: m})
					break
				}
			}
		}
	}
	return append(out, written(s.text)...)
}

// reNoSecret matches examples from the documentation of a service.
var reNoSecret = rx(`(?i)example|x{6}|0{8}|SecretAccessKey|secret_access_key`)

// SourceMap reports whether a file holds the source code from which a script was
// made.
func SourceMap(body []byte) bool {
	head := bytes.TrimSpace(body[:min(len(body), 4096)])
	return bytes.HasPrefix(head, []byte("{")) && bytes.Contains(body, []byte(`"mappings"`)) && bytes.Contains(body, []byte(`"sourcesContent"`))
}

// Severe reports whether the body behind these signals must be withheld from a
// visitor who sent something doubtful.
func Severe(sigs []core.Signal) bool {
	if len(sigs) == 0 {
		return false
	}
	leaks, _ := leaking()
	return slices.ContainsFunc(sigs, func(s core.Signal) bool {
		return slices.ContainsFunc(leaks, func(l leak) bool { return l.severe && l.id == s.Rule })
	})
}

// Broken looks for an answer that nobody should get, whoever asks: the page of a
// web shell, or a program that is sent as text instead of being run. head is
// the beginning of the body, and counts tells whether a rule is on. It returns ""
// for everything else.
func Broken(head []byte, counts func(rule string) bool) (rule string) {
	leaks, leakWords := leaking()
	s := leakWords.read(string(head[:min(len(head), 4096)]))
	for i, l := range leaks {
		if !s.may.has(i) {
			continue
		}
		if (l.id == "leak.web-shell" || l.id == "leak.source-code") && counts(l.id) {
			for _, p := range l.res {
				if p.find(&s) != "" {
					return l.id
				}
			}
		}
	}
	return ""
}

// Response inspects the first part of an upstream response. Personal data is
// only counted, never copied.
func Response(body []byte, piiLimit int) (out []core.Signal) {
	leaks, leakWords := leaking()
	s := string(body)
	read := leakWords.read(s)
	for i, l := range leaks {
		if !read.may.has(i) {
			continue
		}
		m := ""
		for i := 0; i < len(l.res) && m == ""; i++ {
			m = l.res[i].find(&read)
		}
		if m == "" {
			continue
		}
		out = append(out, core.Signal{Rule: l.id, Method: "info-leak", Family: core.FamResponse, Confidence: l.conf, Where: "response", Evidence: core.Evidence(m)})
	}
	if piiLimit > 0 {
		if n := personal(s); n > piiLimit {
			conf := min(.9, .5+.4*float64(n-piiLimit)/float64(piiLimit*4))
			out = append(out, core.Signal{Rule: "leak.mass-pii", Method: "mass-pii", Family: core.FamResponse, Confidence: conf, Where: "response", Evidence: fmt.Sprintf("different personal data items in one response: %d", n)})
		}
	}
	return out
}
