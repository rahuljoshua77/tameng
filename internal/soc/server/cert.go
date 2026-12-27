package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/soc/api"
)

func randomText(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("no randomness: " + err.Error()) // nothing secret can be made without it
	}
	return base64.RawURLEncoding.EncodeToString(b)[:n]
}

// certificate returns the configured certificate, or one that the server makes
// itself. Agents recognise it by its fingerprint.
type certificate struct {
	cert, key string
	mu        sync.Mutex
	have      *tls.Certificate
	changed   time.Time
	looked    time.Time
}

func loadCertificate(c *Config) (*certificate, error) {
	x := &certificate{cert: c.TLS.Cert, key: c.TLS.Key}
	if x.cert == "" {
		x.cert, x.key = filepath.Join(c.DataDir, "tls.crt"), filepath.Join(c.DataDir, "tls.key")
		if _, err := os.Stat(x.cert); errors.Is(err, fs.ErrNotExist) {
			if err := selfSigned(x.cert, x.key, c.hosts()); err != nil {
				return nil, err
			}
		}
	}
	return x, x.load()
}

func (x *certificate) load() error {
	c, err := tls.LoadX509KeyPair(x.cert, x.key)
	if err != nil {
		return err
	}
	if st, err := os.Stat(x.cert); err == nil {
		x.changed = st.ModTime()
	}
	x.have, x.looked = &c, time.Now()
	return nil
}

// get notices a renewed certificate without a restart.
func (x *certificate) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if time.Since(x.looked) > time.Minute {
		x.looked = time.Now()
		if st, err := os.Stat(x.cert); err == nil && !st.ModTime().Equal(x.changed) {
			if err := x.load(); err != nil {
				slog.Error("the new certificate cannot be used, the old one stays", "error", err)
			}
		}
	}
	return x.have, nil
}

func (x *certificate) config() *tls.Config {
	c := api.TLSConfig(tls.Certificate{})
	c.Certificates, c.GetCertificate = nil, x.get
	return c
}

// fingerprint is the SHA-256 of the certificate.
func (x *certificate) fingerprint() string {
	x.mu.Lock()
	defer x.mu.Unlock()
	h := sha256.Sum256(x.have.Certificate[0])
	return hex.EncodeToString(h[:])
}

func (x *certificate) expires() time.Time {
	x.mu.Lock()
	defer x.mu.Unlock()
	c, err := x509.ParseCertificate(x.have.Certificate[0])
	if err != nil {
		return time.Time{}
	}
	return c.NotAfter
}

func selfSigned(certFile, keyFile string, names []string) error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return err
	}
	t := x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Tameng server"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(3, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, DNSNames: append([]string{"localhost"}, names...)}
	if h, err := os.Hostname(); err == nil {
		t.DNSNames = append(t.DNSNames, h)
	}
	for _, a := range append(api.Addresses(), netip.MustParseAddr("127.0.0.1")) {
		t.IPAddresses = append(t.IPAddresses, net.IP(a.AsSlice()))
	}
	der, err := x509.CreateCertificate(rand.Reader, &t, &t, &k.PublicKey, k)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}
