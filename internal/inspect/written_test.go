package inspect

import (
	"encoding/base64"
	"testing"
)

// Every value here is invented.
func TestSecretsWrittenIntoAScript(t *testing.T) {
	login := base64.StdEncoding.EncodeToString([]byte("fake-app:not-A-real-pass-000"))
	for rule, list := range map[string][]string{
		"leak.basic-login":           {`h={Authorization:"Basic ` + login + `"}`, `h.set("Authorization","Basic "+btoa("fake-app:not-A-real-pass-000"))`},
		"leak.written-secret":        {`{client_id:"web",client_secret:"fake0secret1fake2secret3"}`, `const HMAC_SECRET='fake9f8e7d6c5b4a';`, `{"dbPassword":"Fake!pass0rd-7731"}`, `e.signingKey="fake-7c6b5a4f3e2d1c0b"`},
		"leak.address-with-password": {`db="postgres://fakeapp:Fake81kkQ9w@db.invalid:5432/app"`},
	} {
		for _, s := range list {
			got := Secrets([]byte("!function(){var a=1;" + s + "}();"))
			if len(got) == 0 || got[0].Rule != rule {
				t.Errorf("%s: %+v", s, got)
			}
		}
	}
	for _, s := range []string{
		`{password:"Kata sandi baru"}`, `t("auth.password.reset2")`, `{passwordPlaceholder:"Min8karakter1"}`, `{type:"password",name:"password1"}`,
		`{client_secret:process.env.SECRET_1}`, "{client_secret:`${cfg.secret1}`}", `{client_secret:"YOUR_SECRET_1234"}`, `{secret:"changeme123"}`,
		`var s="SECRET_DO_NOT_PASS_THIS_OR_YOU_WILL_BE_FIRED"`, `fetch("https://user:password@example.com")`, `u="https://cdn.example.com:8443/a@2.1.0/x.js"`,
		`"Basic authentication is required"`, `Authorization:"Basic "+btoa(user+":"+pass)`, `{passwordPattern:"^[A-Za-z0-9]{8,}$"}`, `{secretName:"tls-cert-2024a"}`,
	} {
		if got := Secrets([]byte(s)); len(got) != 0 {
			t.Errorf("%s is taken for a secret: %+v", s, got)
		}
	}
}
