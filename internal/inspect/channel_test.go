package inspect

import (
	"bytes"
	"crypto/ed25519"
	"testing"
	"time"
)

func TestChannelIsBelievedOnlyWithItsSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	other, _, _ := ed25519.GenerateKey(nil)
	rules := []byte(`[{"id":"CVE-2099-0001","title":"invented","when":[{"in":"path","match":"^/reports/render"}]}]`)
	raw, err := SignChannel(priv, 7, time.Now(), rules)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := OpenChannel(pub, raw); err != nil || c.Version != 7 || len(c.Rules) != 1 || c.Rules[0].Confidence != .85 {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := OpenChannel(other, raw); err == nil {
		t.Error("another key is accepted")
	}
	for i := range raw {
		bent := bytes.Clone(raw)
		bent[i] ^= 1
		if c, err := OpenChannel(pub, bent); err == nil && (c.Version != 7 || c.Rules[0].ID != "CVE-2099-0001") {
			t.Fatalf("a change of byte %d is accepted", i)
		}
	}
	for name, bad := range map[string]string{"switches a rule off": `[{"id":"CVE-2017-9841","off":true}]`, "no rule": `{}`, "too general": `[{"id":"abc","title":"x","when":[{"in":"path","match":"a"}]}]`} {
		if _, err := SignChannel(priv, 1, time.Now(), []byte(bad)); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}
