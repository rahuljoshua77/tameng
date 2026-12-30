package inspect

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// A Channel is a set of rules that somebody publishes between two versions of
// Tameng. Whoever can change it decides what the gateway refuses, so it is
// signed, and the operator names the key that is believed.
type Channel struct {
	Version int64     `json:"version"` // grows with every issue; an older one is not accepted
	Issued  time.Time `json:"issued"`
	Rules   []Known   `json:"rules"`
}

type envelope struct {
	Format    string `json:"format"`
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

const channelFormat = "tameng-rules/1"

// SignChannel checks a rule file and wraps it up for publishing.
func SignChannel(key ed25519.PrivateKey, version int64, issued time.Time, rules []byte) ([]byte, error) {
	if version < 1 {
		return nil, errors.New("the version must be 1 or more")
	}
	if _, err := channelRules(rules); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(struct {
		Version int64           `json:"version"`
		Issued  time.Time       `json:"issued"`
		Rules   json.RawMessage `json:"rules"`
	}{version, issued.UTC().Truncate(time.Second), rules})
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(envelope{channelFormat, payload, ed25519.Sign(key, signedText(payload))}, "", " ")
}

func signedText(payload []byte) []byte { return append([]byte(channelFormat+"\n"), payload...) }

// OpenChannel checks the signature first and reads the rules only then.
func OpenChannel(key ed25519.PublicKey, raw []byte) (Channel, error) {
	var e envelope
	if err := json.Unmarshal(raw, &e); err != nil || e.Format != channelFormat {
		return Channel{}, errors.New("this is no signed set of rules")
	}
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, signedText(e.Payload), e.Signature) {
		return Channel{}, errors.New("the signature does not fit the key in the configuration")
	}
	var x struct {
		Version int64           `json:"version"`
		Issued  time.Time       `json:"issued"`
		Rules   json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(e.Payload, &x); err != nil {
		return Channel{}, err
	}
	rules, err := channelRules(x.Rules)
	return Channel{x.Version, x.Issued, rules}, err
}

func channelRules(raw []byte) ([]Known, error) {
	list, err := ParseKnown(raw)
	if err != nil {
		return nil, err
	}
	for _, k := range list {
		if k.Off {
			return nil, fmt.Errorf("%s: only the operator can switch a rule off", k.ID)
		}
	}
	return list, nil
}

// ChannelKey reads a key as the configuration holds it.
func ChannelKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("the key must be 32 bytes in Base64, as tameng channel-key prints it")
	}
	return b, nil
}
