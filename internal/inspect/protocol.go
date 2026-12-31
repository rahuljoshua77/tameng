package inspect

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// Options describes the protected application to the protocol checks.
type Options struct {
	OwnHosts        []string    `json:"own_hosts"`         // hosts a redirect or WebSocket Origin may name
	WebhookHosts    []string    `json:"webhook_hosts"`     // when set, outbound URLs must name one of these
	JWTAlgorithms   []string    `json:"jwt_algorithms"`    // when set, any other alg is rejected
	GraphQLMaxDepth int         `json:"graphql_max_depth"` // 0 = default
	GraphQLMaxAlias int         `json:"graphql_max_alias"`
	GraphQLMaxBatch int         `json:"graphql_max_batch"`
	Exceptions      []Exception `json:"exceptions"`
	ProxyHeaders    []string    `json:"proxy_headers"`   // headers such as X-Original-URL that the proxy in front really sets
	AnonymousPaths  []string    `json:"anonymous_paths"` // addresses that answer without a login on purpose, and everything below them
	StrictPaths     []string    `json:"strict_paths"`    // here even a fragment of an attack is refused, and more harmless texts with it
	TrustedPeer     bool        `json:"-"`               // the TCP peer is one of our own proxies
}

// An Exception keeps some methods quiet in one place, for example "xss" in the
// field of an editor that is meant to receive HTML.
type Exception struct {
	Path    string   `json:"path"`  // and everything below it
	Field   string   `json:"field"` // "" means every field
	Methods []string `json:"methods"`
	Reason  string   `json:"reason"`
}

// Except removes the signals that an exception covers. It applies to what a
// request contains, never to how a visitor behaves.
func (o Options) Except(path string, sigs []core.Signal) []core.Signal {
	for _, x := range o.Exceptions {
		if !strings.HasPrefix(path+"/", strings.TrimSuffix(strings.ToLower(x.Path), "/")+"/") {
			continue
		}
		// In a copy: the caller may keep the list for the next request.
		sigs = slices.DeleteFunc(slices.Clone(sigs), func(s core.Signal) bool {
			return (s.Family == core.FamSignature || s.Family == core.FamProtocol || s.Family == core.FamResponse) && slices.Contains(x.Methods, s.Method) && x.covers(s.Where)
		})
	}
	return sigs
}

func (x Exception) covers(where string) bool {
	_, name, _ := strings.Cut(where, ":")
	name, _, _ = strings.Cut(name, " (")
	// "(late)" stands for the part of a large body in which names are not known.
	// Unlike the list of fields, it is not a place that a visitor can choose for a
	// small request.
	return x.Field == "" || name == x.Field || strings.HasPrefix(name, x.Field+".") || name == "(late)"
}

func sig(rule, method string, fam core.Family, conf float64, where, ev string) core.Signal {
	return core.Signal{Rule: rule, Method: method, Family: fam, Confidence: conf, Where: where, Evidence: core.Evidence(ev)}
}

// Protocol checks everything that is about structure rather than payload text.
func Protocol(q *Request, opt Options) []core.Signal {
	var out []core.Signal
	out = append(out, headerSignals(q, opt)...)
	out = append(out, pathSignals(q)...)
	out = append(out, graphQLSignals(q, opt)...)
	out = append(out, structure(q)...)
	if m := q.Method; m == http.MethodTrace || m == http.MethodConnect || m == "TRACK" || m == "DEBUG" {
		out = append(out, sig("method.diagnostic", "bfla", core.FamProtocol, .8, "method", m))
	}
	for _, o := range q.Odd {
		out = append(out, sig(o.Rule, "evasion", core.FamProtocol, o.Confidence, "body", o.Text))
	}
	seen := map[string]string{}
	layered := false
	for i := range q.Fields {
		f := &q.Fields[i]
		out = append(out, tokenSignals(f, opt)...)
		out = append(out, urlSignals(q, f, opt)...)
		out = append(out, keySignals(q, f)...)
		// The path and headers have no carrier decoding, so one layer is normal.
		allowed := 0
		if f.In == "path" || f.In == "header" {
			allowed = 1
		}
		if !layered && !f.Noise && f.Norm.Layers > allowed && f.In != "file" && !strings.HasPrefix(strings.ToLower(f.Norm.Text), "http") {
			layered = true
			conf := .2                                         // an address inside an address
			if f.Norm.Layers > allowed+1 && f.In != "cookie" { // analytics cookies are packed again and again
				conf = .4
			}
			out = append(out, sig("evasion.layers", "evasion", core.FamProtocol, conf, f.Where(), fmt.Sprintf("layers of encoding: %d", f.Norm.Layers)))
		}
		if f.In == "query" && f.Name != "" && !strings.HasSuffix(f.Name, "[]") {
			if prev, ok := seen[f.Name]; ok && prev != f.Raw {
				conf := .1 // repeated filters such as ?tag=a&tag=b are ordinary
				if reSensitiveParam.MatchString(f.Name) {
					conf = .62
				} else if reRangeParam.MatchString(f.Name) {
					conf = .4 // also how some shops send a range
				}
				out = append(out, sig("hpp.duplicate", "hpp", core.FamProtocol, conf, f.Where(), f.Name+" sent twice"))
			}
			seen[f.Name] = f.Raw
		}
	}
	return out
}

var reSensitiveParam = rx(`(?i)^(?:role|roles|is_?admin|admin|user_?id|uid|account(?:_id)?|amount|discount|redirect_uri|permission|balance)$`)
var reRangeParam = rx(`(?i)^(?:price|total|status|scope)$`)

// --- keys

var (
	reSessionName = rx(`(?i)^(?:jsessionid|phpsessid|asp\.net_sessionid|aspsessionid\w*|php_session_upload_progress)$`)
	reTypedSecret = rx(`(?i)(?:^|\.)(?:password|passwd|api_?token|api_?key|access_?token|reset_?token|auth_?token|token|otp|secret)(?:\.?\[\d*\])+$`)
	reProtoKey    = rx(`(?i)(?:^|[.\[])(?:__proto__|constructor[.\[]+prototype)\b`)
	reMongoKey    = sieveOf(`(?:^|[.\[])\$(?:ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists|or|and|not|nor|expr|elemmatch|options)\b`)
	// Written by somebody who types, an address in the middle of a sentence. It
	// matters only in a field that asks for one.
	reAddressName = rx(`(?i)(?:ur[il]|link|href|src|source|host|domain|callback|hook|endpoint|redirect|return|next|dest|target|site|feed|proxy|image|img|avatar|logo|icon|photo|picture|file|fetch|remote|server|origin|import)`)
	reMassAssign  = sieveOf(`(?:^|[.\[])(?:is_?(?:admin|staff|superuser|verified|root|owner)|role(?:s|_id)?|admin|permissions?|privileges?|access_?level|user_?type|account_?type|balance|saldo|credits?|email_?verified|kyc_?status|approved|is_?approved|owner_?id|group_?id|tenant_?id|status_?verifikasi)\]?$`)
)

// tellingName tells quickly that keySignals has something to say about a name.
// It is asked about names in long lists, where most are harmless.
func tellingName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; c == '$' || c == '%' || c == '\\' || c == '&' || c >= utf8.RuneSelf || c < ' ' {
			return true
		}
	}
	if len(name) > 200 || strings.Contains(name, "__") || strings.Contains(strings.ToLower(name), "prototype") {
		return true
	}
	if strings.HasSuffix(name, "]") && (strings.Count(name, "][") > 10 || reTypedSecret.MatchString(name)) {
		return true
	}
	return reMassAssign.MatchString(strings.ToLower(name[strings.LastIndexAny(name, ".[")+1:])) || reSessionName.MatchString(name)
}

func keySignals(q *Request, f *Field) []core.Signal {
	if f.In != "query" && f.In != "body" || f.Name == "" {
		return nil
	}
	name := Normalize(f.Name).Text
	low := strings.ToLower(name)
	switch {
	case strings.Count(name, "][") > 10 && f.Kind == "string": // JSON is written .[].[]
		return []core.Signal{sig("name.nested", "evasion", core.FamProtocol, .8, f.Where(), fmt.Sprintf("a name nested %d times", strings.Count(name, "[")))}
	case reSessionName.MatchString(name):
		conf := .4 // some old shops put the session into every address
		if strings.EqualFold(name, "PHP_SESSION_UPLOAD_PROGRESS") {
			conf = .85
		}
		return []core.Signal{sig("name.session", "credential-attack", core.FamProtocol, conf, f.Where(), name)}
	case q.Method != "GET" && reTypedSecret.MatchString(name) && f.Kind != "string":
		return []core.Signal{sig("name.typed-secret", "nosqli", core.FamProtocol, .8, f.Where(), "a list in the place of a secret")}
	case reProtoKey.MatchString(name):
		s := sig("proto.key", "prototype-pollution", core.FamProtocol, .95, f.Where(), name)
		s.Decisive = true
		return []core.Signal{s}
	case reMongoKey.MatchString(low):
		s := sig("nosqli.operator", "nosqli", core.FamProtocol, .95, f.Where(), name)
		s.Decisive = true
		return []core.Signal{s}
	case q.Method != "GET" && q.Method != "HEAD" && len(q.GraphQL) == 0 && reMassAssign.MatchString(low):
		// Weak alone: some endpoints legitimately accept "role". The learned
		// profile raises it when no normal user ever sent the field here.
		return []core.Signal{sig("massassign.key", "mass-assignment", core.FamProtocol, .4, f.Where(), name)}
	}
	return nil
}

// --- headers

var (
	reScannerUA = rx(`\b(?:sqlmap|nuclei|nikto|ffuf|gobuster|dirbuster|feroxbuster|wfuzz|kiterunner|dalfox|xsstrike|katana|httpx|subfinder|bbot|masscan|nmap|zgrab|wpscan|acunetix|nessus|openvas|netsparker|qualys|burp(?:suite)?|owasp[ _]?zap|zaproxy|arachni|w3af|jaeles|commix|hydra|jwt_tool|openvasvt|gotestwaf|hexstrike(?:[-_ ]?ai)?|cyberstrike(?:ai)?|decepticon|neurosploit|blitzstrike|pentest[-_]?(?:ai|gpt|agent)|clearwing|agentic-bug-hunter|aria-x|strix-agent|xbow|villager)\b|\b(?:security|vulnerability|pentest|penetration|red-?team)[-_ ]?(?:assessment|scan(?:ner)?|test(?:er|ing)?)\b|\bengagement=|fuzz faster u fool|\.nasl\b`)
	// Headers that let a client pretend to be a proxy.
	proxyOnly = []string{"X-Original-Url", "X-Rewrite-Url", "X-Forwarded-Host", "X-Host", "X-Forwarded-Server",
		"X-Http-Host-Override", "Forwarded", "X-Real-Ip", "X-Client-Ip", "X-Originating-Ip", "True-Client-Ip",
		"Cf-Connecting-Ip", "X-Custom-Ip-Authorization", "X-Remote-Ip", "X-Remote-Addr", "X-Cluster-Client-Ip", "X-Forwarded-Prefix"}
)

// identityHeaders say who the visitor is, or that a proxy has checked it. A login
// proxy, a service mesh or an API gateway sets them and the application believes
// them, so whoever can send one is whoever they like. The names belong to such
// products; a header that apps of their own send, such as X-User-Id, is not here.
var identityHeaders = []string{
	"Remote-User", "Remote-Email", "Remote-Groups", "Remote-Name", "X-Remote-User", "X-Remote-Group", "X-Webauth-User",
	"X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Groups", "X-Forwarded-Preferred-Username", "X-Forwarded-Access-Token",
	"X-Auth-Request-User", "X-Auth-Request-Email", "X-Auth-Request-Groups", "X-Auth-Request-Preferred-Username", "X-Auth-Request-Access-Token",
	"X-Goog-Authenticated-User-Email", "X-Goog-Authenticated-User-Id", "Cf-Access-Authenticated-User-Email",
	"X-Amzn-Oidc-Identity", "X-Amzn-Oidc-Data", "X-Amzn-Oidc-Accesstoken", "X-Ms-Client-Principal", "X-Ms-Client-Principal-Name", "X-Ms-Client-Principal-Id",
	"X-Authentik-Username", "X-Authentik-Email", "X-Authentik-Groups",
	"X-Consumer-Id", "X-Consumer-Username", "X-Consumer-Custom-Id", "X-Credential-Identifier", "X-Authenticated-Userid",
	"X-Ssl-Client-Verify", "X-Ssl-Client-Dn", "X-Ssl-Client-S-Dn", "X-Ssl-Client-Cert", "Ssl-Client-Verify", "Ssl-Client-Subject-Dn", "Ssl-Client-Cert",
	"X-Client-Verify", "X-Client-Dn", "X-Client-Cert", "X-Forwarded-Client-Cert",
}

// meshHeaders do the same for the place that a request comes from.
var meshHeaders = []string{"X-Envoy-External-Address", "X-Envoy-Internal", "X-Envoy-Original-Path"}

// First is Header.Get for a name in the spelling of http.Header, which Get would
// check letter by letter. Every request is asked for dozens of names.
func First(h http.Header, name string) string {
	if v := h[name]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// Identity returns the first header that names an identity, or "".
func Identity(h http.Header) string {
	for _, name := range identityHeaders {
		if First(h, name) != "" {
			return name
		}
	}
	return ""
}

// StripFromUntrusted lists headers the gateway removes unless a trusted proxy
// sent them, spelt as in an http.Header. Do not change the list.
func StripFromUntrusted() []string { return stripped }

var stripped = func() []string {
	// Next.js believes the last one to come from itself (CVE-2025-29927).
	l := append([]string{"X-Forwarded-For", "X-Forwarded-Proto", "X-Middleware-Subrequest"}, slices.Concat(proxyOnly, identityHeaders, meshHeaders)...)
	for i := range l {
		l[i] = http.CanonicalHeaderKey(l[i])
	}
	return l
}()

var (
	// No usual proxy sets these, so even behind a trusted one they come from the
	// visitor. An operator whose proxy does lists them in app.proxy_headers.
	neverForwarded = []string{"X-Original-Url", "X-Rewrite-Url", "X-Middleware-Subrequest", "X-Custom-Ip-Authorization",
		"X-Host", "X-Http-Host-Override", "X-Originating-Ip", "X-Remote-Ip", "X-Remote-Addr"}
	// Some proxies set one of these to the address of the visitor, others pass on
	// what the visitor sent. Tameng knows the address, so it writes it down.
	addressHeaders = []string{"X-Real-Ip", "X-Client-Ip", "True-Client-Ip", "Cf-Connecting-Ip", "X-Cluster-Client-Ip"}
)

// NeverForwarded lists headers that the application never gets from a visitor.
func NeverForwarded() []string { return neverForwarded }

// AddressHeaders lists headers that hold the address of the visitor.
func AddressHeaders() []string { return addressHeaders }

var scannerNeed = needOf(reScannerUA.String())

// Few different programs make most of the requests, so what was found out about
// their names is kept. A visitor who sends a new name each time gains nothing
// but that the others are looked at again.
var programs struct {
	sync.RWMutex
	found map[string]string
}

func scannerIn(ua string) string {
	programs.RLock()
	m, known := programs.found[ua]
	programs.RUnlock()
	if known {
		return m
	}
	if scannerNeed.met(ua) {
		m = reScannerUA.FindString(ua)
	}
	if len(ua) <= 512 {
		programs.Lock()
		if programs.found == nil || len(programs.found) >= 1024 {
			programs.found = make(map[string]string, 64)
		}
		programs.found[strings.Clone(ua)] = m
		programs.Unlock()
	}
	return m
}

func basicLogin(v string) (user, pass string, ok bool) {
	r := http.Request{Header: http.Header{"Authorization": {v}}}
	return r.BasicAuth()
}

func headerSignals(q *Request, opt Options) []core.Signal {
	var out []core.Signal
	ua := strings.ToLower(q.Header.Get("User-Agent"))
	if m := scannerIn(ua); m != "" {
		out = append(out, sig("tool.useragent", "scanner-tooling", core.FamProtocol, .8, "header:User-Agent", m))
	} else if ua == "" {
		out = append(out, sig("tool.no-useragent", "scanner-tooling", core.FamProtocol, .12, "header:User-Agent", "no User-Agent"))
	}
	if !opt.TrustedPeer {
		if h := Identity(q.Header); h != "" {
			// Not enough to refuse: it may be a login proxy of the operator that is
			// missing in trusted_proxies. The application does not get it.
			out = append(out, sig("header.identity", "xff-spoof", core.FamProtocol, .55, "header:"+h, "says who the visitor is, as only a login proxy may"))
		}
		for _, h := range proxyOnly {
			v := First(q.Header, h)
			if v == "" {
				continue
			}
			method, conf := "xff-spoof", .3
			switch h {
			case "X-Original-Url", "X-Rewrite-Url":
				method, conf = "path-variant", .8
			case "X-Forwarded-Host", "X-Host", "X-Forwarded-Server", "X-Http-Host-Override":
				method, conf = "cache-poison", .55
			default:
				if isLoopbackish(v) {
					conf = .78 // "X-Real-IP: 127.0.0.1" exists only to pass an IP check
				}
			}
			out = append(out, sig("header.proxy-only", method, core.FamProtocol, conf, "header:"+h, h))
		}
		if v := q.Header.Get("X-Forwarded-For"); isLoopbackish(v) {
			out = append(out, sig("header.xff-loopback", "xff-spoof", core.FamProtocol, .78, "header:X-Forwarded-For", "claims to be an internal address"))
		}
		for _, h := range overrideHeaders {
			if v := strings.ToUpper(q.Header.Get(h)); v != "" && v != "GET" && v != "HEAD" {
				conf := .4 // clients behind old proxies do this for PUT and DELETE
				if v == "POST" {
					conf = .1
				}
				out = append(out, sig("header.method-override", "bfla", core.FamProtocol, conf, "header:"+h, "changed to "+v))
			}
		}
	}
	if opt.TrustedPeer {
		for _, h := range neverForwarded {
			if v := q.Header.Get(h); v != "" && !containsFold(opt.ProxyHeaders, h) {
				method, conf := "xff-spoof", .4
				if strings.HasSuffix(h, "-Url") || h == "X-Middleware-Subrequest" {
					method, conf = "path-variant", .8
				}
				out = append(out, sig("header.proxy-only", method, core.FamProtocol, conf, "header:"+h, h))
			}
		}
	}
	if n := strings.Count(q.Header.Get("Range"), "-"); n > 5 {
		conf := .4 // readers of large documents ask for a handful of pieces
		if n > 40 {
			conf = .85
		}
		out = append(out, sig("header.ranges", "rate-burst", core.FamProtocol, conf, "header:Range", fmt.Sprintf("%d ranges in one request", n)))
	}
	for _, line := range q.Header.Values("Cookie") {
		// Old syntax in which quotes swallow the cookies that follow, so that a
		// page that shows one of them shows them all.
		if strings.Contains(strings.ToLower(line), "$version") {
			out = append(out, sig("header.cookie-version", "xss", core.FamProtocol, .62, "header:Cookie", "$Version"))
			break
		}
	}
	if user, pass, ok := basicLogin(q.Header.Get("Authorization")); ok && strings.ContainsAny(user+pass, "\r\n\x00") {
		out = append(out, sig("header.login-lines", "crlf", core.FamProtocol, .92, "header:Authorization", "line breaks in a user name or password"))
	}
	if q.Upgrade {
		if origin := q.Header.Get("Origin"); origin != "" && len(opt.OwnHosts) > 0 {
			if _, host, ok := urlHost(origin); ok && !hostAllowed(host, opt.OwnHosts) {
				s := sig("ws.origin", "cswh", core.FamProtocol, .9, "header:Origin", host)
				s.Decisive = true
				out = append(out, s)
			}
		}
	}
	return out
}

func isLoopbackish(v string) bool {
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		if strings.EqualFold(p, "localhost") {
			return true
		}
		if a, err := netip.ParseAddr(p); err == nil && a.IsLoopback() {
			return true
		}
	}
	return false
}

func hostAllowed(host string, allow []string) bool {
	for _, a := range allow {
		a = strings.ToLower(a)
		if host == a || strings.HasPrefix(a, "*.") && strings.HasSuffix(host, a[1:]) {
			return true
		}
	}
	return false
}

// --- path

var (
	reSecretPath = sieveOf(`(?:^|/)(?:\.(?:[\w-]+\.)?env(?:\.[\w-]+)?$|\.env(?:\.[\w-]+)?|\.git(?:/|$)|\.svn(?:/|$)|\.hg(?:/|$)|\.aws(?:/|$)|\.ssh(?:/|$)|\.ds_store|\.htpasswd|\.htaccess|\.npmrc|\.dockerenv|\.vscode/|\.idea/|id_rsa|wp-config\.php|phpinfo(?:\.php)?|phpmyadmin|adminer(?:\.php)?|server-status|server-info|web\.config|docker-compose\.ya?ml|dockerfile|credentials\.\w+$|config\.(?:php|ya?ml|bak|old)|actuator/(?:env|heapdump|threaddump|configprops|mappings|gateway|jolokia)|heapdump|\.(?:claude|cursor|codex|gemini|windsurf|aider|cline|roo|kiro|continue|codeium|junie|opencode|plandex|a0proj|rovodev|zed|n8n|fabric|copilot|amazonq|qwen|crush|goose|augment|tabnine)(?:/|$)|claude/settings(?:\.local)?\.json|_profiler/(?:open|phpinfo)|\.mcp(?:\.json$|/)|\.aider\.\w+|\.config/(?:claude|gcloud|gh|github-copilot|opencode|goose)/|mcp_config\.json|solr/admin|manager/html|telescope/requests|_ignition/|debug/pprof|elmah\.axd|trace\.axd)|\.(?:sql|sqlite3?|dump|bak|old|orig|save|swp|swo|pem|key|p12|pfx|kdbx|rdb|mdb|jks|keystore|ppk)(?:\.gz|\.zip)?$|(?:^|/)[\w-]+\.db$|(?:^|/)(?:backup|dump|db|database|www|site)\.(?:zip|tar|tar\.gz|tgz|rar|7z)$`)
	// Every WordPress site has these two. Scanners ask everybody for them.
	reWordPress = sieveOf(`/(?:wp-login|xmlrpc)\.php$`)
	reSpecPath  = sieveOf(`(?:^|/)(?:swagger(?:-ui)?(?:\.json|\.ya?ml|/.*)?|openapi\.(?:json|ya?ml)|api-docs(?:/.*)?|v\d/api-docs|graphiql|playground|altair|voyager|redoc)$`)
)

// rePathTrick finds spellings that a filter and an application read
// differently: dot segments, which browsers resolve before sending, an empty
// matrix parameter as in /admin;/users, and a NUL. The parameters in
// /activity;src=1;url=https:/... are data.
var rePathTrick = sieveOf(`(?:^|[/\\]|%(?:25)*(?:2f|5c))(?:\.|%(?:25)*2e){1,2}(?:[/\\;]|%(?:25)*(?:2f|5c|3b)|$)|/[^/;=]*;/|%(?:25)*00|/\((?:[a-z]\(|a\()[^/]*\)/|%(?:25)*(?:c2%85|e2%80%a[89])`)

var reUploadedScript = sieveOf(`/wp-content/uploads/.*\.(?:php\d*|phtml?|pht|phar|hphp|s?shtml|module|inc)(?:$|/)|/uploads?/(?:.*/)?[^/]+\.(?:phtml?|pht|phar|php\d)(?:$|/)|/uploads?/\d{4}/.*\.php(?:$|/)`)

// IsTrick reports whether a raw path is spelled to be misread.
func IsTrick(raw string) bool { return rePathTrick.MatchString(strings.ToLower(raw)) }

// IsSecretPath reports whether a canonical path names a file that should never
// be public. The gateway uses it to decide where a decoy may answer.
func IsSecretPath(p string) bool { return reSecretPath.MatchString(p) }

func pathSignals(q *Request) []core.Signal {
	var out []core.Signal
	if reSecretPath.MatchString(q.Path) {
		out = append(out, sig("path.secret-file", "secret-file-probe", core.FamProtocol, .8, "path:", q.Path))
	}
	if reWordPress.MatchString(q.Path) {
		out = append(out, sig("path.wordpress", "content-discovery", core.FamProtocol, .3, "path:", q.Path))
		if n := multicall(q); n >= 5 {
			out = append(out, sig("login.multicall", "credential-attack", core.FamProtocol, .85, "body", fmt.Sprintf("one request with %d logins", n)))
		}
		if pingback(q) {
			out = append(out, sig("xmlrpc.pingback", "ssrf", core.FamProtocol, .85, "body", "pingback.ping, which makes the server fetch a page of the caller's choice"))
		}
	}
	if reSpecPath.MatchString(q.Path) {
		out = append(out, sig("path.spec", "spec-probe", core.FamProtocol, .3, "path:", q.Path))
	}
	if m := reUploadedScript.FindString(q.Path); m != "" {
		// Nothing in a folder that visitors fill is ever a program.
		out = append(out, sig("path.uploaded-script", "upload", core.FamProtocol, .85, "path:", m))
	}
	if rePathTrick.MatchString(strings.ToLower(q.RawPath)) {
		out = append(out, sig("path.trick", "path-variant", core.FamProtocol, .6, "path:", q.RawPath))
	}
	return out
}

// multicall counts the logins in a call that holds many others, which lets a
// single request try hundreds of passwords. An app sends the same one each time.
func multicall(q *Request) int {
	many, calls, texts := false, 0, map[string]bool{}
	for i := range q.Fields {
		switch f := &q.Fields[i]; {
		case f.In != "body":
		case strings.EqualFold(f.Raw, "system.multicall"):
			many = true
		case strings.HasPrefix(f.Norm.Lower, "wp.") || strings.HasPrefix(f.Norm.Lower, "metaweblog."):
			calls++
		case f.Name == "string" || f.Name == "value":
			texts[f.Raw] = true
		}
	}
	if !many {
		return 0
	}
	return min(calls, len(texts))
}

// pingback reports a call to the interface that turns an old WordPress site
// into a relay: it fetches a page that the caller names and reports back what
// it found, with the server's own address, for a request against somebody else.
func pingback(q *Request) bool {
	for i := range q.Fields {
		if f := &q.Fields[i]; f.In == "body" && strings.EqualFold(f.Raw, "pingback.ping") {
			return true
		}
	}
	return false
}

// --- JWT

var reJWT = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{2,}\.?[A-Za-z0-9_-]*`)

var reTokenName = rx(`(?i)auth|token|jwt|sess|sid$|assertion|credential|sso|login|account|user|identity|jws|bearer`)

func tokenSignals(f *Field, opt Options) []core.Signal {
	if !strings.Contains(f.Raw, "eyJ") {
		return nil
	}
	tok := reJWT.FindString(f.Raw)
	if tok == "" {
		return nil
	}
	headPart, _, _ := strings.Cut(tok, ".")
	raw, err := base64.RawURLEncoding.DecodeString(headPart)
	if err != nil {
		return nil
	}
	var h map[string]any
	if json.Unmarshal(raw, &h) != nil {
		return nil
	}
	alg, isJWT := h["alg"].(string)
	if !isJWT {
		return nil
	}
	var out []core.Signal
	add := func(rule string, conf float64, decisive bool, ev string) {
		s := sig(rule, "jwt-forgery", core.FamProtocol, conf, f.Where(), ev)
		s.Decisive = decisive
		out = append(out, s)
	}
	parts := strings.Split(tok, ".")
	switch {
	case containsFold(opt.JWTAlgorithms, "none"): // the application says that it uses such tokens
	case strings.EqualFold(strings.TrimSpace(alg), "none") || alg == "":
		if f.Name == "" || reTokenName.MatchString(f.Name) {
			add("jwt.alg-none", .99, true, "alg="+alg)
		} else {
			add("jwt.alg-none", .5, false, "alg="+alg) // some libraries pack plain data this way
		}
	case len(parts) == 2:
		// No library accepts a token of two parts. Some sites keep the signature in
		// a second cookie that scripts cannot read.
		add("jwt.no-signature", .3, false, "no signature part")
	case parts[2] == "":
		add("jwt.no-signature", .9, true, "empty signature")
	case len(opt.JWTAlgorithms) > 0 && !containsFold(opt.JWTAlgorithms, alg):
		add("jwt.alg-unexpected", .9, true, "alg="+alg)
	}
	if kid, ok := h["kid"].(string); ok && (strings.Contains(kid, "..") || strings.HasPrefix(kid, "/") || strings.ContainsAny(kid, `'"|;$()<> `)) {
		add("jwt.kid-injection", .97, true, "kid="+kid)
	}
	for _, k := range []string{"jku", "x5u"} {
		if v, ok := h[k].(string); ok {
			if _, host, ok := urlHost(v); ok && !hostAllowed(host, opt.OwnHosts) {
				add("jwt.key-url", .96, true, k+"="+host)
			}
		}
	}
	if _, ok := h["jwk"]; ok {
		add("jwt.embedded-key", .9, true, "jwk in the token header")
	}
	return out
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// --- URLs: SSRF and open redirect

var (
	reRedirectParam = rx(`(?i)^(?:next|redirect|redirect_?ur[il]|return|return_?(?:to|url)|continue|dest|destination|goto|go|callback|callback_?url|forward|target|to|out|view|image_?url|rurl|checkout_?url)$`)
	dangerSchemes   = map[string]bool{"gopher": true, "dict": true, "file": true, "ftp": true, "tftp": true, "ldap": true, "ldaps": true, "jar": true, "netdoc": true, "sftp": true,
		"acap": true, "local_file": true, "url": true, "expect": true, "phar": true, "rmi": true, "xri": true, "imap": true, "pop3": true, "smtp": true, "telnet": true, "smb": true, "ssh2": true}
	// Two parsers find two hosts in http://a.example#@b.example/.
	reTwoHosts = rx(`(?i)^https?:/*[^/?\s]*[\\#][^/\s]*@[\w.\[]|^https?:/*[^/\s@]+@[^/\s@]*@|^https?:/*\S+\s&?@\S+#\s?@`)
)

func urlSignals(q *Request, f *Field, opt Options) []core.Signal {
	if f.In == "header" || f.In == "file" || f.In == "path" {
		return nil
	}
	v := strings.TrimSpace(f.Norm.Text)
	if len(v) < 5 {
		return nil
	}
	if v[0]|0x20 == 'h' && reTwoHosts.MatchString(v[:min(len(v), 2048)]) {
		return []core.Signal{sig("ssrf.two-hosts", "ssrf", core.FamSignature, .84, f.Where(), v)}
	}
	// An address ends at the first blank. What follows is no reason to overlook it
	// where the application expects one. Everywhere else people write sentences
	// that begin with an address.
	last := f.Name[strings.LastIndex(f.Name, ".")+1:]
	sentence := false
	if i := strings.IndexAny(v, " \t\r\n<"); i >= 0 {
		v, sentence = v[:i], true
	}
	if !(strings.Contains(v, ":") || strings.HasPrefix(v, "//") || strings.HasPrefix(v, `/\`) || strings.HasPrefix(v, `\`)) {
		// Some programs add the scheme themselves. Only the address that hands out
		// the keys of a cloud server is telling enough without one.
		host, _, _ := strings.Cut(v, "/")
		if len(host) < 40 && strings.Contains(host, ".") && metadataHosts[strings.ToLower(host)] && (!sentence || reAddressName.MatchString(f.Name)) {
			return []core.Signal{sig("ssrf.internal", "ssrf", core.FamSignature, .85, f.Where(), strings.ToLower(host)+" (metadata)")}
		}
		return nil
	}
	scheme, host, ok := urlHost(v)
	if !ok {
		return nil
	}
	expected := !sentence || reAddressName.MatchString(f.Name)
	if rest := v[min(len(v), len(scheme)+1):]; expected && dangerSchemes[scheme] && !strings.HasPrefix(rest, ":") && (scheme != "url" || strings.Contains(rest, ":")) {
		return []core.Signal{sig("ssrf.scheme", "ssrf", core.FamSignature, .93, f.Where(), scheme+"://"+host)}
	}
	if scheme != "http" && scheme != "https" {
		return nil
	}
	if kind := internalHost(host); kind != "" && (expected || kind == "metadata") {
		s := sig("ssrf.internal", "ssrf", core.FamSignature, .92, f.Where(), host+" ("+kind+")")
		s.Decisive = kind == "metadata" && expected
		return []core.Signal{s}
	}
	external := !hostAllowed(host, opt.OwnHosts)
	if !external || len(opt.OwnHosts) == 0 || !expected {
		return nil
	}
	if reRedirectParam.MatchString(last) && (q.Method == "GET" || strings.Contains(strings.ToLower(last), "redirect")) {
		method, conf := "open-redirect", .78
		if strings.EqualFold(last, "redirect_uri") {
			method, conf = "oauth-redirect", .85
			if q.has("client_id") {
				conf = .6 // a login service sends its visitors elsewhere; it checks the address itself
			}
		}
		return []core.Signal{sig("redirect.external", method, core.FamSignature, conf, f.Where(), host)}
	}
	if len(opt.WebhookHosts) > 0 && q.Method != "GET" && !hostAllowed(host, opt.WebhookHosts) && strings.Contains(strings.ToLower(last), "url") {
		return []core.Signal{sig("ssrf.not-allowlisted", "ssrf", core.FamSignature, .76, f.Where(), host)}
	}
	return nil
}

func (q *Request) has(name string) bool {
	return slices.ContainsFunc(q.Fields, func(f Field) bool { return strings.EqualFold(f.Name, name) })
}

var metadataHosts = map[string]bool{"169.254.169.254": true, "metadata.google.internal": true, "metadata": true,
	"100.100.100.200": true, "fd00:ec2::254": true, "169.254.170.2": true, "instance-data": true}

// internalHost classifies a URL host. It understands the numeric spellings that
// inet_aton accepts and that string filters miss.
func internalHost(host string) string {
	if metadataHosts[host] {
		return "metadata"
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") {
		return "internal"
	}
	for _, s := range []string{".nip.io", ".sslip.io", ".xip.io", ".localtest.me", ".lvh.me"} {
		if strings.HasSuffix(host, s) || host == s[1:] {
			return "dns-wildcard"
		}
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		a, err = parseLooseIPv4(host)
	}
	if err != nil {
		return ""
	}
	a = a.Unmap()
	switch {
	case metadataHosts[a.String()]:
		return "metadata"
	case a.IsLoopback(), a.IsPrivate(), a.IsLinkLocalUnicast(), a.IsUnspecified(), a.IsMulticast():
		return "internal"
	}
	return ""
}

func parseLooseIPv4(s string) (netip.Addr, error) {
	bad := fmt.Errorf("not an IPv4 address")
	parts := strings.Split(s, ".")
	if len(parts) > 4 || s == "" {
		return netip.Addr{}, bad
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 0, 32) // 0x7f, 0177 and 127 all parse
		if err != nil {
			return netip.Addr{}, bad
		}
		vals[i] = v
	}
	var n uint64
	for i, v := range vals {
		if i == len(vals)-1 {
			if v >= 1<<(8*(5-uint(len(vals)))) {
				return netip.Addr{}, bad
			}
			n |= v
			break
		}
		if v > 255 {
			return netip.Addr{}, bad
		}
		n |= v << (8 * (3 - uint(i)))
	}
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}), nil
}

// --- GraphQL

type gqlOp struct{ query string }

// maxQueries in one request are looked at. Far fewer are refused.
const maxQueries = 200

var (
	reIntrospect = rx(`__schema\b|__type\s*\(`)
	reAlias      = rx(`(?:^|[\s{,(])([A-Za-z_]\w*)\s*:\s*([A-Za-z_]\w*)\b`)
	reGQLString  = rx(`"(?:[^"\\]|\\.)*"`)
	reGQLArgs    = rx(`\([^()]*\)`)
	reGQLByID    = rx(`\b([a-z_]\w*)\s*\(\s*(?:id|\w+_?id)\s*:\s*"?(\d{1,18})\b`)
)

func graphQLSignals(q *Request, opt Options) []core.Signal {
	ops := q.GraphQL
	if len(ops) == 0 && strings.Contains(q.Path, "graphql") {
		for _, f := range q.Fields {
			if f.In == "query" && f.Name == "query" {
				ops = append(ops, gqlOp{f.Norm.Text})
				if strings.HasPrefix(strings.TrimSpace(f.Norm.Lower), "mutation") {
					s := sig("graphql.get-mutation", "graphql-abuse", core.FamProtocol, .85, "query:query", "mutation sent with GET")
					return []core.Signal{s}
				}
			}
		}
	}
	if len(ops) == 0 {
		return nil
	}
	limit := func(v, def int) int {
		if v > 0 {
			return v
		}
		return def
	}
	maxDepth, maxAlias, maxBatch := limit(opt.GraphQLMaxDepth, 20), limit(opt.GraphQLMaxAlias, 30), limit(opt.GraphQLMaxBatch, 20)
	var out []core.Signal
	aliases, depth, perQuery := 0, 0, 5 // reading one field many times is common, writing it is not
	for _, op := range ops {
		if !q.work.spend(4 * len(op.query)) {
			break
		}
		s := reGQLString.ReplaceAllString(op.query, `""`)
		if reIntrospect.MatchString(s) {
			out = append(out, sig("graphql.introspection", "graphql-introspection", core.FamProtocol, .78, "body:query", reIntrospect.FindString(s)))
		}
		d := 0
		for _, c := range s {
			switch c {
			case '{':
				d++
				depth = max(depth, d)
			case '}':
				d--
			}
		}
		if n := counted(op.query); n >= maxAlias {
			out = append(out, sig("graphql.counting", "graphql-abuse", core.FamProtocol, .8, "body:query", fmt.Sprintf("%d records with consecutive numbers in one query", n)))
		}
		// Thirty names for thirty fields are an ordinary large query. The abuse is
		// one field, such as login, asked for under thirty names.
		names := map[string]map[string]bool{}
		for _, m := range reAlias.FindAllStringSubmatch(reGQLArgs.ReplaceAllString(s, " "), -1) {
			if names[m[2]] == nil {
				names[m[2]] = map[string]bool{}
			}
			names[m[2]][m[1]] = true
			aliases = max(aliases, len(names[m[2]]))
		}
		if strings.HasPrefix(strings.TrimSpace(s), "mutation") {
			perQuery = 1
		}
	}
	over := func(rule string, n, limit int, what string) {
		if n > limit {
			conf := min(.95, .6+.35*float64(n-limit)/float64(limit*2))
			out = append(out, sig(rule, "graphql-abuse", core.FamProtocol, conf, "body:query", fmt.Sprintf("%s %d, limit %d", what, n, limit)))
		}
	}
	over("graphql.depth", depth, maxDepth, "depth")
	over("graphql.alias", aliases, maxAlias*perQuery, "alias")
	over("graphql.batch", len(ops), maxBatch, "batch")
	return out
}

// counted returns how many records of one kind a query asks for by numbers that
// follow each other. A page asks for the records it shows, whose numbers have
// gaps; somebody who copies the database counts.
func counted(query string) (most int) {
	seen := map[string]map[int]bool{}
	for _, m := range reGQLByID.FindAllStringSubmatch(strings.ToLower(query), 5000) {
		if seen[m[1]] == nil {
			seen[m[1]] = map[int]bool{}
		}
		n, _ := strconv.Atoi(m[2])
		seen[m[1]][n] = true
	}
	for _, numbers := range seen {
		follow := 0
		for n := range numbers {
			if numbers[n+1] {
				follow++
			}
		}
		if follow*10 >= len(numbers)*9 {
			most = max(most, len(numbers))
		}
	}
	return most
}

// IsPrivilegedKey reports whether a field name usually controls privileges or
// money.
func IsPrivilegedKey(name string) bool { return reMassAssign.MatchString(name) }
