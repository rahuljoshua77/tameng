package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"hash"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"
)

// Privacy turns identifiers into keyed pseudonyms and encrypts evidence at
// rest. Raw IP addresses, session tokens and usernames never leave memory.
type Privacy struct {
	macs sync.Pool // of *keyed, which are costly to set up
	aead cipher.AEAD
}

type keyed struct {
	hash.Hash
	text []byte
}

// NewPrivacy derives independent keys for pseudonyms and encryption.
func NewPrivacy(secret []byte) (*Privacy, error) {
	if len(secret) < 32 {
		return nil, errors.New("secret must be at least 32 bytes")
	}
	derive := func(label string) []byte {
		h := hmac.New(sha256.New, secret)
		h.Write([]byte("tameng/v1/" + label))
		return h.Sum(nil)
	}
	block, err := aes.NewCipher(derive("evidence"))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	key := derive("pseudonym")
	return &Privacy{macs: sync.Pool{New: func() any { return &keyed{Hash: hmac.New(sha256.New, key)} }}, aead: aead}, nil
}

// Pseudonym is stable for one deployment and useless without its secret.
func (p *Privacy) Pseudonym(kind, value string) string {
	if value == "" {
		return ""
	}
	k := p.macs.Get().(*keyed)
	k.Reset()
	k.text = append(append(append(k.text[:0], kind...), 0), value...)
	k.Write(k.text)
	n := len(k.text)
	k.text = k.Sum(k.text)
	out := kind + "_" + hex.EncodeToString(k.text[n:n+8])
	clear(k.text)
	if cap(k.text) <= 4096 {
		p.macs.Put(k)
	}
	return out
}

// Seal encrypts evidence for the journal.
func (p *Privacy) Seal(plain string) string {
	if plain == "" {
		return ""
	}
	nonce := make([]byte, p.aead.NonceSize())
	_, _ = rand.Read(nonce)
	return base64.RawStdEncoding.EncodeToString(p.aead.Seal(nonce, nonce, []byte(plain), nil))
}

// Open decrypts what Seal produced.
func (p *Privacy) Open(sealed string) (string, error) {
	raw, err := base64.RawStdEncoding.DecodeString(sealed)
	if err != nil {
		return "", err
	}
	if len(raw) < p.aead.NonceSize() {
		return "", errors.New("sealed value too short")
	}
	out, err := p.aead.Open(nil, raw[:p.aead.NonceSize()], raw[p.aead.NonceSize():], nil)
	return string(out), err
}

// Encrypt is Seal for a file: raw bytes, and use names what they are for, so that
// one kind of file cannot take the place of another.
func (p *Privacy) Encrypt(use string, plain []byte) []byte {
	nonce := make([]byte, p.aead.NonceSize(), p.aead.NonceSize()+len(plain)+p.aead.Overhead())
	_, _ = rand.Read(nonce)
	return p.aead.Seal(nonce, nonce, plain, []byte(use))
}

// Decrypt undoes Encrypt.
func (p *Privacy) Decrypt(use string, sealed []byte) ([]byte, error) {
	n := p.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("too short")
	}
	return p.aead.Open(nil, sealed[:n], sealed[n:], []byte(use))
}

type redaction struct {
	re   *regexp.Regexp
	with string
	may  func(*facts) bool // false: the pattern cannot match a text like this
}

// Order matters: structured secrets first, bare digit runs last.
//
// Each check says what every match contains. A replacement never adds what the
// checks count, so they stay true for the patterns that come later.
var redactions = []redaction{
	{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*\.?[A-Za-z0-9_-]*`), "[TOKEN]", func(f *facts) bool { return f.jwt }},
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`), "$1 [TOKEN]", func(f *facts) bool { return f.space && f.run >= 8 }},
	// Also new_password, access_token and clientSecret, but not sudo's NOPASSWD.
	{regexp.MustCompile(`(?i)((?:\b|_)(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|otp|pin|cvv)|(?-i:[a-z](?:Password|Passwd|Secret|Token|ApiKey|APIKey)))(["']?\s*[:=]\s*["']?)[^\s"'&,;}]{3,}`), "$1$2[SECRET]", func(f *facts) bool { return f.sets }},
	{regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`), "[EMAIL]", func(f *facts) bool { return f.at && f.dots > 0 }},
	{regexp.MustCompile(`\b\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}\b`), "[NPWP]", func(f *facts) bool { return f.digits >= 15 && f.dots >= 4 }},
	{regexp.MustCompile(`(?:\+?62|\b0)[\s.-]?8\d{1,3}(?:[\s.-]?\d{3,4}){2,3}\b`), "[PHONE]", func(f *facts) bool { return f.digits >= 9 }},
	{regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`), "[NUMBER]", func(f *facts) bool { return f.digits >= 13 }},
	{regexp.MustCompile(`\b\d{8,}\b`), "[NUMBER]", func(f *facts) bool { return f.digits >= 8 && f.run >= 8 }},
	{regexp.MustCompile(`\b[A-Fa-f0-9]{32,}\b`), "[HASH]", func(f *facts) bool { return f.run >= 32 }},
	{regexp.MustCompile(`\b[A-Za-z0-9+/_-]{40,}={0,2}`), "[TOKEN]", func(f *facts) bool { return f.run >= 40 }},
}

// facts is what one look at a text tells about it.
type facts struct {
	digits, dots         int
	run                  int // longest run of characters that a token is made of
	at, sets, space, jwt bool
}

func look(s string) (f facts) {
	run := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			f.digits++
			run++
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '+', c == '/', c == '_', c == '-', c == '~':
			run++
		case c == '.':
			f.dots++
			run++
		case c == '=':
			f.sets = true
			run++
		case c == '@':
			f.at, run = true, 0
		case c == ':':
			f.sets, run = true, 0
		case c <= ' ':
			f.space, run = true, 0
		default:
			run = 0
		}
		f.run = max(f.run, run)
	}
	f.jwt = f.dots > 0 && f.run >= 9 && strings.Contains(s, "eyJ")
	return f
}

// Redact masks secrets, tokens, e-mail addresses and the numbers of people. It
// does not mask network addresses, IPv4 or IPv6, public or not: in a request they
// are most often the evidence, such as the server that a payload calls back or the
// target of an SSRF, and whoever follows up an attack has to see them. What leaves
// the machine goes through MaskAddresses as well.
func Redact(s string) string {
	f := look(s)
	for i := range redactions {
		if r := &redactions[i]; r.may(&f) {
			s = r.re.ReplaceAllString(s, r.with)
		}
	}
	return s
}

var ipv4RE = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

// ipv6RE finds the runs of characters that an IPv6 address is made of and that
// hold two colons or more. Whether a run is an address is left to netip, so that
// a time such as 12:30:45 or a hardware address stays as it is.
var ipv6RE = regexp.MustCompile(`[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*`)

// metadata is the metadata service of Alibaba Cloud, the only one outside the
// ranges for private and link-local addresses.
var metadata = netip.MustParseAddr("100.100.100.200")

// visible says whether an address stays readable where addresses are masked.
// Private, loopback, link-local and metadata addresses are what an SSRF aims at,
// not the address of somebody.
func visible(a netip.Addr) bool {
	a = a.Unmap()
	if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() || a == metadata {
		return true
	}
	return a.Is4() && a.As4()[0] == 0
}

// word says whether a byte can be part of a name.
func word(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// maskIPv6 replaces every public IPv6 address. Text that only looks like one is
// left alone: an address has no letter or digit right before or after it, so
// "Cache::get" and "std::string" stay, and so does an address that stays visible.
func maskIPv6(s string) string {
	var out strings.Builder
	last := 0
	for _, m := range ipv6RE.FindAllStringIndex(s, -1) {
		lo, hi := m[0], m[1]
		for lo < hi && s[lo] == '.' {
			lo++
		}
		for lo < hi && s[hi-1] == '.' {
			hi--
		}
		// A colon that stands alone at either end belongs to a label such as
		// "ip:" or to a sentence, not to the address. A "::" does.
		if hi-lo > 1 && s[lo] == ':' && s[lo+1] != ':' {
			lo++
		}
		if hi-lo > 1 && s[hi-1] == ':' && s[hi-2] != ':' {
			hi--
		}
		if lo > 0 && word(s[lo-1]) || hi < len(s) && word(s[hi]) {
			continue
		}
		if a, err := netip.ParseAddr(s[lo:hi]); err != nil || visible(a) {
			continue
		}
		out.WriteString(s[last:lo])
		out.WriteString("[IP]")
		last = hi
	}
	if last == 0 {
		return s
	}
	out.WriteString(s[last:])
	return out.String()
}

// MaskAddresses replaces every public IPv4 and IPv6 address with [IP]. Private,
// loopback, link-local and metadata addresses stay, because they are what an SSRF
// aims at. It is for text that leaves the machine, such as what a model of the AI
// panel reads. The evidence on the dashboard keeps the addresses, see Redact.
func MaskAddresses(s string) string {
	if strings.Count(s, ":") >= 2 {
		s = maskIPv6(s)
	}
	if strings.Count(s, ".") < 3 {
		return s
	}
	return ipv4RE.ReplaceAllStringFunc(s, func(ip string) string {
		if a, err := netip.ParseAddr(ip); err == nil && visible(a) {
			return ip
		}
		return "[IP]"
	})
}

// Evidence is the only way text from a request may enter a Signal: control
// characters removed, redacted, and cut short.
func Evidence(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || (r < 0x20 && r != '\t') || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = Redact(strings.TrimSpace(s))
	if utf8.RuneCountInString(s) > 120 {
		s = string([]rune(s)[:120]) + "…"
	}
	return s
}
