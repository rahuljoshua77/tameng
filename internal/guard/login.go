package guard

import (
	"encoding/json"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/behaviour"
	"github.com/rahuljoshua77/tameng/internal/inspect"
)

// A login is what a request tells about an attempt to get in.
type login struct {
	name     string
	secret   string // the password
	nameless bool   // there is a password, but no name that Tameng can read
	aside    bool   // it came with a request that has another purpose
	form     bool
}

// Fields that name an account, best first, without separators and in lower case,
// in English and Indonesian.
var accountNames = rank(
	`email mail emailaddress useremail loginemail surel`,
	`username userid loginid login userlogin loginname uname user usr log identifier identity principal jusername account accountname accountid accountnumber member memberid customerid
	 namapengguna pengguna idpengguna phone phonenumber userphone mobile mobilephone mobilenumber msisdn handphone hp nohp nomorhp nohandphone telp notelp notelepon telepon nomortelepon whatsapp nowa`,
	`nik nip nis nim nrp`)

func rank(lists ...string) map[string]int {
	m := map[string]int{}
	for i, l := range lists {
		for _, n := range strings.Fields(l) {
			m[n] = i + 1
		}
	}
	return m
}

// passwords are secrets that only a login or a new account needs. codes are
// asked for on many occasions, so they count only on the page of a login.
var (
	passwords = rank(`password passwd pwd pass passphrase userpassword loginpassword jpassword userpass katasandi sandi pin passcode`)
	codes     = rank(`otp otpcode kodeotp totp mfacode code kode verificationcode kodeverifikasi secret`)
)

// Where people choose a password instead of proving that they know it.
var reNewPassword = regexp.MustCompile(`regist|sign[-_]?up|daftar|password|sandi|profile?|account|akun|users?$|members?$|customers?$|create|setup|invite|activate|aktivasi`)

// lastName is the innermost part of a field name: email in user[email] and in
// data.attributes.email.
func lastName(s string) string {
	s = strings.TrimRight(strings.ToLower(s), "[]")
	if i := strings.LastIndexAny(s, ".["); i >= 0 {
		s = s[i+1:]
	}
	return strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || r == ' ' || r == ']' {
			return -1
		}
		return r
	}, s)
}

// readLogin finds the account that a request tries to get into. door says that
// the request is sent to a login page.
func readLogin(q *inspect.Request, r *http.Request, door bool, size int) (l login, found bool) {
	if user, secret, ok := r.BasicAuth(); ok && user != "" {
		return login{name: user, secret: secret, aside: true}, true
	}
	if l, ok := readXMLRPC(q); ok {
		return l, true
	}
	if !door && q.Method != http.MethodPost && q.Method != http.MethodPut {
		return l, false
	}
	l.form = strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/x-www-form-urlencoded") || strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data")
	best, password, code, unread := 0, false, false, q.Truncated || q.Overflow || size > 64<<10
	for i := range q.Fields {
		f := &q.Fields[i]
		if f.In != "body" {
			continue
		}
		if f.Name == "(raw)" || f.Name == "(deep)" {
			unread = true
			continue
		}
		if len(f.Name) > 80 || strings.TrimSpace(f.Raw) == "" {
			continue
		}
		name := lastName(f.Name)
		password, code = password || passwords[name] > 0, code || codes[name] > 0
		if l.secret == "" && passwords[name] > 0 && name != "passcode" { // which may be new every time
			l.secret = f.Raw
		}
		if n := accountNames[name]; n > 0 && (best == 0 || n < best) && len(f.Raw) <= 320 {
			best, l.name = n, f.Raw
		}
	}
	switch {
	case door && l.name != "":
	case door && (password || code || unread):
		l.nameless, l.name = true, "(unknown)"
	case !door && l.name != "" && password && !reNewPassword.MatchString(q.Path):
		l.aside = true
	default:
		return login{}, false
	}
	return l, true
}

// readXMLRPC finds the account in a call to the interface that every WordPress
// site has for apps: the name and the password come with each call.
func readXMLRPC(q *inspect.Request) (l login, found bool) {
	if q.Method != http.MethodPost || !strings.HasSuffix(q.Path, "/xmlrpc.php") {
		return l, false
	}
	method, args := "", []string{}
	for i := range q.Fields {
		switch f := &q.Fields[i]; {
		case f.In != "body":
		case f.Name == "methodName" && method == "":
			method = strings.ToLower(f.Raw)
		case method != "" && len(args) < 3 && (f.Name == "string" || f.Name == "value" || f.Name == "int" || f.Name == "i4"):
			args = append(args, f.Raw)
		}
	}
	if method != "wp.getusersblogs" && len(args) > 0 {
		args = args[1:] // the number of the site
	}
	if !strings.HasPrefix(method, "wp.") && !strings.HasPrefix(method, "metaweblog.") || len(args) < 2 {
		return l, false
	}
	return login{name: args[0], secret: args[1]}, true
}

// noteLogin adds a login to a visit.
func (g *Guard) noteLogin(v *behaviour.Visit, l login) {
	v.User = g.priv.Pseudonym("u", strings.ToLower(strings.TrimSpace(l.name)))
	v.Nameless, v.Basic, v.Form = l.nameless, l.aside, l.form
	if l.secret != "" {
		// Only to notice that somebody tries one password after the other. It
		// cannot be compared across addresses and never leaves the memory.
		v.Secret, _ = strconv.ParseUint(strings.TrimPrefix(g.priv.Pseudonym("w", v.Address+"\x00"+l.secret), "w_"), 16, 64)
	}
}

// refusal reads from an answer with status 200 whether a login failed: a program
// says so in its own words, and a page asks for the password again.
func refusal(body []byte, html bool) bool {
	if html {
		return rePasswordField.Match(body)
	}
	if reFault.Match(body) {
		return true
	}
	var m map[string]any
	return len(body) <= smallAnswer && json.Unmarshal(body, &m) == nil && refuses(m, 1)
}

var (
	rePasswordField = regexp.MustCompile(`(?i)<input\b[^>]*\btype\s*=\s*["']?password\b`)
	reFault         = regexp.MustCompile(`<methodResponse>\s*<fault>`)
	reNo            = regexp.MustCompile(`(?i)^\s*(?:false|no|ko|err(?:or)?|fail(?:ed|ure)?|invalid\w*|unauthori[sz]ed|unauthenticated|denied|forbidden|rejected|gagal|salah|ditolak)\b`)
)

func refuses(m map[string]any, deeper int) bool {
	for k, v := range m {
		no, filled, code := false, true, 0.0
		switch x := v.(type) {
		case nil:
			filled = false
		case bool:
			no, filled = !x, x
		case string:
			no, filled = reNo.MatchString(x), strings.Trim(x, " 0") != ""
			if n, err := strconv.ParseFloat(x, 64); err == nil {
				code = n
			}
		case float64:
			code, filled = x, x != 0
		case []any:
			filled = len(x) > 0
		case map[string]any:
			filled = len(x) > 0
		}
		code = math.Trunc(code)
		switch lastName(k) {
		case "success", "succeeded", "successful", "issuccess", "ok", "valid", "isvalid", "authenticated", "loggedin", "sukses", "berhasil":
			if no {
				return true
			}
		case "status", "result", "code", "statuscode", "responsecode", "httpcode", "state", "outcome":
			if no || code >= 400 && code < 500 {
				return true
			}
		case "error", "errors", "iserror", "errorcode", "errcode", "errormessage", "errormsg":
			if filled {
				return true
			}
		}
		if sub, ok := v.(map[string]any); ok && deeper > 0 && refuses(sub, deeper-1) {
			return true
		}
	}
	return false
}
