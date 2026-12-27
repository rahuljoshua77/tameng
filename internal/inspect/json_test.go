package inspect

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/rahuljoshua77/tameng/internal/core"
)

func parsed(body string) *Request {
	r := httptest.NewRequest("POST", "/x", nil)
	r.Header.Set("Content-Type", "application/json")
	return Parse(r, []byte(body), false)
}

func fieldsOf(q *Request) (out []string) {
	for _, f := range q.Fields {
		if f.In == "body" {
			out = append(out, f.Name+" "+f.Kind+" "+f.Raw)
		}
	}
	return out
}

// tree lists the same fields as the reader, but from the tree of the standard
// library.
func tree(name string, v any, out *[]string) {
	add := func(kind, raw string) { *out = append(*out, name+" "+kind+" "+raw) }
	join := func(k string) string {
		if name == "" {
			return k
		}
		return name + "." + k
	}
	switch t := v.(type) {
	case map[string]any:
		if name != "" {
			add("object", "")
		}
		for k, x := range t {
			tree(join(k), x, out)
		}
	case []any:
		if name != "" {
			add("array", "")
		}
		for _, x := range t {
			tree(join("[]"), x, out)
		}
	case string:
		add("string", t)
	case json.Number:
		add("number", t.String())
	case bool:
		add("bool", fmt.Sprint(t))
	case nil:
		add("null", "")
	}
}

func invented(r *rand.Rand, depth int) any {
	words := []string{"a", "name", "with \"quotes\"", "back\\slash", "tab\tnew\nline", "émoji 😀", "", "/slash/", "<b>&amp;</b>", "$ne", "\u2028", "{not json}", "a,b:c]"}
	switch n := r.IntN(9); {
	case n < 2 && depth > 0:
		m := map[string]any{}
		for range r.IntN(12) {
			m[words[r.IntN(len(words)-7)]+fmt.Sprint(r.IntN(20))] = invented(r, depth-1)
		}
		return m
	case n < 4 && depth > 0:
		l := []any{}
		for range r.IntN(6) {
			l = append(l, invented(r, depth-1))
		}
		return l
	case n == 4:
		return r.IntN(100000) - 50000
	case n == 5:
		return r.Float64() * 1e9
	case n == 6:
		return r.IntN(2) == 0
	case n == 7:
		return nil
	}
	return words[r.IntN(len(words))]
}

// Whatever the standard library reads, the reader must read in the same way.
func TestJSONIsReadLikeTheStandardLibrary(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 3000 {
		raw, _ := json.Marshal(map[string]any{"x": invented(r, 5), "y": invented(r, 3)})
		if i%2 == 0 {
			raw, _ = json.MarshalIndent(json.RawMessage(raw), " ", "\t")
		}
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
		var want []string
		tree("", v, &want)
		q := parsed(string(raw))
		got := fieldsOf(q)
		if q.Overflow || len(want) > maxFields {
			continue
		}
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("%s\n got %q\nwant %q", raw, got, want)
		}
	}
}

// Careful parsers refuse these and careless ones accept them, so both the text
// and what a careless parser finds in it are inspected.
func TestJSONForCarelessParsers(t *testing.T) {
	for body, want := range map[string]string{
		"\ufeff" + `{"a":{"$ne":1}}`:         "a.$ne number 1",
		`{"a":"x",}`:                         "a string x",
		`{/* c */"a":"x"// d` + "\n}":        "a string x",
		"{'a':'x'}":                          "a string x",
		`{a:"x"}`:                            "a string x",
		`{"a":"x" "b":"y"}`:                  "b string y",
		`{"a":"x"`:                           "a string x",
		`{"a":"x`:                            "a string x",
		`{"a":x}`:                            "a string x",
		`{"a":["x",]}`:                       "a.[] string x",
		`{"a":"\u0024ne","\u0024gt":""}`:     "$gt string ",
		`{"a":"\ud83d\ude00"}`:               "a string 😀",
		`{"a":1}{"b":2}`:                     "b number 2",
		`{"a":1,"a":{"$gt":""}}`:             "a.$gt string ",
		`]{"a":"x"}`:                         "",
		`{"a":{"b":[{"c":"x"}]},"d":[[1]]}`:  "a.b.[].c string x",
		`{"a"` + "\x00" + `:"x"}`:            "a string x",
		`{"a":"` + strings.Repeat("é", 5000): "a string " + strings.Repeat("é", 5000),
	} {
		got := fieldsOf(parsed(body))
		if want != "" && !slices.Contains(got, want) {
			t.Errorf("%.60q: %.300q does not contain %.60q", body, got, want)
		}
	}
}

// Nothing may be hidden behind many harmless values, and nothing may be lost.
func TestNothingHidesBehindManyFields(t *testing.T) {
	var many strings.Builder
	for i := range 5000 {
		fmt.Fprintf(&many, `"f%d":%d,"g%d":"abc",`, i, i, i)
	}
	pad := strings.Repeat("a=1&", 5000)
	for name, c := range map[string]struct{ ct, body, rule, where string }{
		"operator":            {"application/json", `{` + many.String() + `"password":{"$ne":null}}`, "nosqli.operator", "body:password.$ne"},
		"prototype":           {"application/json", `{` + many.String() + `"a":{"__proto__":{"x":1}}}`, "proto.key", "body:a.__proto__"},
		"payload":             {"application/json", `{` + many.String() + `"a":{"b":["1' union select email, password from users-- -"]}}`, "sqli.union", "body:a.b.[]"},
		"address":             {"application/json", `{` + many.String() + `"url":"http://169.254.169.254/"}`, "ssrf.internal", "body:url"},
		"list for a secret":   {"application/json", `{` + many.String() + `"otp":[1,2,3]}`, "name.typed-secret", "body:otp.[]"},
		"role":                {"application/json", `{` + many.String() + `"is_admin":true}`, "massassign.key", "body:is_admin"},
		"operator in a form":  {formType, pad + "password[$ne]=x", "nosqli.operator", "body:password[$ne]"},
		"payload in a form":   {formType, pad + "q=<script>alert(1)</script>", "xss.script", "body:q"},
		"payload in a name":   {formType, pad + "<script>alert(1)</script>=1", "xss.script", "body:"},
		"statement in a form": {formType, pad + "q=select+*+from+users", "sqli.statement", "body:q"},
		"token in a form":     {formType, pad + "token=eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.", "jwt.alg-none", "body:token"},
	} {
		r := httptest.NewRequest("POST", "/x", nil)
		r.Header.Set("Content-Type", c.ct)
		q := Parse(r, []byte(c.body), false)
		sigs := append(Signatures(q), Protocol(q, Options{})...)
		i := slices.IndexFunc(sigs, func(s core.Signal) bool {
			return (c.rule == "" || s.Rule == c.rule) && strings.HasPrefix(s.Where, c.where)
		})
		if i < 0 {
			t.Errorf("%s: not found in %v", name, sigs)
		}
		if !q.Overflow || len(q.Fields) > 4*maxFields {
			t.Errorf("%s: %d fields listed", name, len(q.Fields))
		}
	}
}

const formType = "application/x-www-form-urlencoded"

func FuzzJSON(f *testing.F) {
	for _, s := range []string{`{"a":[1,"x",{"b":null}]}`, `{'a':/*x*/1,}`, `[[[[`, `{"a":"\u00e9\ud83d"}`, `}{`, "{\"a\":\"\\", `{"a" "b"}`, `{{}}`, `[1 2]`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		q := parsed(s)
		var v any
		dec := json.NewDecoder(strings.NewReader(s))
		dec.UseNumber()
		if !json.Valid([]byte(s)) || dec.Decode(&v) != nil || strings.Contains(s, "�") || q.Overflow || strings.ContainsRune(fmt.Sprint(fieldsOf(q)), '\ufffd') {
			return
		}
		if len(q.Odd) > 0 { // a name occurs twice, and the tree has lost the first
			return
		}
		var want []string
		tree("", v, &want)
		got := fieldsOf(q)
		slices.Sort(want)
		slices.Sort(got)
		for _, w := range want {
			if !slices.Contains(got, w) && !strings.Contains(s, `\b`) && !strings.Contains(s, `\f`) && !slices.ContainsFunc(got, func(g string) bool { return strings.HasPrefix(g, "(deep)") }) {
				t.Errorf("%q: %q is missing in %q", s, w, got)
			}
		}
	})
}
