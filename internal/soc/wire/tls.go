package wire

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// CleanFingerprint brings the fingerprint of a certificate into one form.
func CleanFingerprint(v string) (string, error) {
	v = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "sha256:")
	v = strings.ReplaceAll(v, ":", "")
	if b, err := hex.DecodeString(v); err != nil || len(b) != sha256.Size {
		return "", errors.New("the fingerprint has 64 hexadecimal digits")
	}
	return v, nil
}

// TLS returns the settings for a connection to the server. With a fingerprint
// the certificate itself is compared, instead of the names in it and who has
// signed it. Without one the usual authorities count.
func TLS(fingerprint string) *tls.Config {
	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	if fingerprint == "" {
		return conf
	}
	conf.InsecureSkipVerify = true // replaced by the check below
	conf.VerifyConnection = func(s tls.ConnectionState) error {
		sum := sha256.Sum256(s.PeerCertificates[0].Raw)
		if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(fingerprint)) != 1 {
			return fmt.Errorf("the certificate of the server has the fingerprint %x, which is not the expected one", sum)
		}
		return nil
	}
	return conf
}
