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
}

// Order matters: structured secrets first, bare digit runs last.
var redactions = []redaction{
	{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*\.?[A-Za-z0-9_-]*`), "[TOKEN]"},
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`), "$1 [TOKEN]"},
	{regexp.MustCompile(`(?i)\b(pass(?:word|wd)?|pwd|secret|token|api[_-]?key|otp|pin|cvv)(["']?\s*[:=]\s*["']?)[^\s"'&,;}]{3,}`), "$1$2[SECRET]"},
	{regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`), "[EMAIL]"},
	{regexp.MustCompile(`\b\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}\b`), "[NPWP]"},
	{regexp.MustCompile(`(?:\+?62|\b0)[\s.-]?8\d{1,3}(?:[\s.-]?\d{3,4}){2,3}\b`), "[PHONE]"},
	{regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`), "[NUMBER]"},
	{regexp.MustCompile(`\b\d{8,}\b`), "[NUMBER]"},
	{regexp.MustCompile(`\b[A-Fa-f0-9]{32,}\b`), "[HASH]"},
	{regexp.MustCompile(`\b[A-Za-z0-9+/_-]{40,}={0,2}`), "[TOKEN]"},
}

var ipv4RE = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

// harmless tells at a glance that no pattern below can match, which is so for
// almost every word: each of them needs four digits, one of these characters, or
// 32 letters and digits in a row.
func harmless(s string) bool {
	digits, run := 0, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			digits++
			run++
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '+', c == '/', c == '_', c == '-':
			run++
		case c == '@', c == '=', c == ':', c <= ' ', c == 0x7f:
			return false
		default:
			run = 0
		}
		if digits >= 4 || run >= 32 {
			return false
		}
	}
	return !strings.Contains(s, "eyJ")
}

// Redact masks personal data and secrets. Internal and metadata addresses stay
// visible because they are the evidence of an SSRF, not a person's address.
func Redact(s string) string {
	if harmless(s) {
		return s
	}
	for _, r := range redactions {
		s = r.re.ReplaceAllString(s, r.with)
	}
	return ipv4RE.ReplaceAllStringFunc(s, func(ip string) string {
		for _, keep := range []string{"10.", "127.", "169.254.", "192.168.", "0.", "100.100.100.200"} {
			if strings.HasPrefix(ip, keep) {
				return ip
			}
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
