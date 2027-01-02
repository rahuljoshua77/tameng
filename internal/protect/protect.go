// Package protect says which parts of the protection are on. Everything is, until
// the operator switches it off: only what is off is written down, so that a part
// or a rule that a later version adds is on by itself.
package protect

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// The modules whose rules are told by their names, whatever they detect.
const (
	Known   = "known"
	Patches = "patches"
)

// maxRules is how many rules can be off at once: all built-in ones, and a file of
// an operator's own.
const maxRules = 4096

// Module is a part of the protection that has a switch of its own.
type Module struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	About   string   `json:"about"`   // what it does while it is on
	Risk    string   `json:"risk"`    // what nobody notices while it is off
	Methods []string `json:"methods"` // what it detects, from the catalogue of attack methods
}

var modules = []Module{
	{ID: "sql-injection", Name: "SQL and NoSQL injection", Methods: []string{"sqli", "nosqli"}, About: "Stops input that is meant to change a query of the database.", Risk: "Input that changes a query of your database reaches the application."},
	{ID: "xss", Name: "Cross-site scripting", Methods: []string{"xss"}, About: "Stops scripts that are meant to run in the browser of somebody else.", Risk: "Scripts that are meant for the browsers of your users reach the application."},
	{ID: "code-injection", Name: "Code and command injection", Methods: []string{"cmdi", "ssti", "jndi", "deserialization", "prototype-pollution", "xxe"}, About: "Stops commands, templates, serialized objects and XML that the server would run or resolve.", Risk: "Commands and code that are meant to run on your server reach the application."},
	{ID: "files", Name: "Files and uploads", Methods: []string{"path-traversal", "upload"}, About: "Stops paths out of the directory and uploads that are programs.", Risk: "Requests for system files and uploads of web shells reach the application."},
	{ID: "server-requests", Name: "Server-side requests and redirects", Methods: []string{"ssrf", "open-redirect", "oauth-redirect"}, About: "Stops addresses that make the server fetch something internal, and redirects to other sites.", Risk: "Addresses of your internal network and redirects to foreign sites reach the application."},
	{ID: "manipulated-requests", Name: "Manipulated requests", Methods: []string{"crlf", "smuggling", "cache-poison", "path-variant", "evasion", "hpp", "xff-spoof", "cswh"}, About: "Stops headers, encodings and spellings that are meant to get around a check.", Risk: "Forged headers and disguised requests are no longer evidence, which weakens the other modules too."},
	{ID: "logins", Name: "Logins and sessions", Methods: []string{"credential-attack", "session-theft", "jwt-forgery"}, About: "Stops password guessing and forged tokens, and notes stolen sessions.", Risk: "Passwords can be guessed without a limit, and forged tokens reach the application."},
	{ID: "access", Name: "Records and rights of others", Methods: []string{"bola", "bfla", "mass-assignment"}, About: "Stops visitors who open the records of others, call functions of administrators or set fields that are not theirs.", Risk: "Whoever opens the records of others is no longer noticed."},
	{ID: "transactions", Name: "Amounts and races", Methods: []string{"price-tamper", "race"}, About: "Stops negative and tiny amounts, and the same order many times at once.", Risk: "Changed amounts and identical orders at the same moment reach the application."},
	{ID: "scanners", Name: "Scanners and probing", Methods: []string{"content-discovery", "scanner-tooling", "param-mining", "payload-probing", "secret-file-probe", "spec-probe", "frontend-harvest", "port-scan"}, About: "Stops programs that guess paths and parameters, look for secret files or try one payload after the other.", Risk: "Programs can search your site for holes undisturbed, and hardly anybody is led into the maze."},
	{ID: "scraping", Name: "Scraping and bursts", Methods: []string{"data-scrape", "rate-burst"}, About: "Slows down visitors who ask too fast, and stops oversized pages of a list.", Risk: "Nobody is slowed down, and lists can be copied in one piece."},
	{ID: "graphql", Name: "GraphQL", Methods: []string{"graphql-introspection", "graphql-abuse"}, About: "Stops questions for the schema, and queries that are too deep or too many at once.", Risk: "The schema can be read, and expensive queries reach the application."},
	{ID: "prompts", Name: "Prompts for language models", Methods: []string{"prompt-variation", "prompt-injection"}, About: "Stops a refused prompt that comes back in other words, and notes texts that give orders to a model.", Risk: "A refused prompt can be tried in as many variations as somebody likes."},
	{ID: "leaks", Name: "Leaks in answers", Methods: []string{"info-leak", "mass-pii"}, About: "Withholds answers with keys, error details or a web shell, and reports personal data in bulk.", Risk: "Keys, error details and personal data leave the application unnoticed."},
	{ID: "decoys", Name: "Decoys", Methods: []string{"canary-use"}, About: "Stops whoever uses an invented credential or opens an address that exists only to be found.", Risk: "Decoys give nobody away any more, neither to the blocks nor to the maze."},
	{ID: Known, Name: "Published vulnerabilities and your own rules", Methods: []string{"nday"}, About: "Stops requests that fit a published vulnerability, a rule of your own or the rate limit of an endpoint.", Risk: "Exploits of published vulnerabilities reach the application, and your own rules and limits rest."},
	{ID: Patches, Name: "Virtual patches", Methods: []string{}, About: "Applies the patches that were made after an attack on a field.", Risk: "No virtual patch is applied, whatever state it is in."},
}

// builtIn holds the name of every rule that is part of the program, by what it
// mostly detects. Rules for published vulnerabilities are data and not listed.
var builtIn = []struct{ method, ids string }{
	{"sqli", "sqli.breakout sqli.call sqli.closed-quote sqli.code sqli.comment sqli.ddl sqli.json sqli.orderby sqli.quote-logic sqli.schema sqli.server sqli.split sqli.stacked sqli.statement sqli.subquery sqli.tautology sqli.terminator sqli.time sqli.union profile.type-break profile.closed-list strict.query leak.delayed"},
	{"nosqli", "nosqli.js nosqli.operator ldap.filter orm.filter name.typed-secret profile.type-confusion strict.lookup"},
	{"xss", "xss.attribute xss.call xss.dom xss.handler xss.page xss.script xss.sink xss.spaced xss.symbols xss.tag xss.uri markup.utf7 cookie.markup header.cookie-version hint.xss strict.script leak.reflected"},
	{"cmdi", "cmdi.alone cmdi.artifact cmdi.chain cmdi.command cmdi.file cmdi.shell-syntax cmdi.substitution cmdi.tool cmdi.windows code.classloader code.groovy code.java code.node code.php code.php-call code.php-config code.php-dynamic code.python code.ruby-perl code.server exec.object hint.code hint.java strict.command"},
	{"ssti", "ssti.block ssti.expression ssti.velocity strict.call"},
	{"jndi", "jndi.lookup"},
	{"deserialization", "deser.gadget deser.object"},
	{"prototype-pollution", "proto.key proto.value"},
	{"xxe", "xxe.entity xxe.expansion xxe.external xxe.subset upload.padded"},
	{"path-traversal", "traversal.broken traversal.deep traversal.file traversal.target traversal.wrapper lfi.sensitive upload.traversal strict.path"},
	{"upload", "upload.extension upload.in-json upload.network-path upload.polyglot upload.session upload.svg upload.webshell path.uploaded-script"},
	{"ssrf", "ssrf.internal ssrf.not-allowlisted ssrf.scheme ssrf.two-hosts rfi.include xmlrpc.pingback strict.address"},
	{"open-redirect", "redirect.external"},
	{"crlf", "crlf.header crlf.line crlf.mail crlf.mail-header header.login-lines strict.lines"},
	{"path-variant", "path.trick path.variants header.disputed"},
	{"evasion", "evasion.layers inspect.costly name.nested body.boundary body.charset body.content-type body.json-key body.multipart body.packed upload.charset profile.content-type"},
	{"hpp", "hpp.duplicate"},
	{"xff-spoof", "xff.rotation header.identity header.proxy-only header.xff-loopback"},
	{"cswh", "ws.origin"},
	{"credential-attack", "login.bruteforce login.distributed login.multicall login.spray name.session"},
	{"session-theft", "session.moved"},
	{"jwt-forgery", "jwt.alg-none jwt.alg-unexpected jwt.embedded-key jwt.key-url jwt.kid-injection jwt.no-signature"},
	{"bola", "bola.enumeration bola.foreign bola.revealed"},
	{"bfla", "scan.privilege header.method-override method.diagnostic profile.method-swap"},
	{"mass-assignment", "massassign.key profile.privileged-field"},
	{"price-tamper", "profile.negative profile.tiny-amount"},
	{"race", "race.duplicate"},
	{"content-discovery", "scan.discovery scan.swarm path.wordpress"},
	{"scanner-tooling", "tool.callback tool.false-crawler tool.no-useragent tool.steered tool.useragent intel.listed"},
	{"param-mining", "profile.param-mining"},
	{"payload-probing", "probe.retry probe.variety"},
	{"secret-file-probe", "path.secret-file"},
	{"spec-probe", "path.spec"},
	{"frontend-harvest", "harvest.scripts harvest.source-maps"},
	{"port-scan", "scan.ports"},
	{"data-scrape", "profile.page-size"},
	{"rate-burst", "rate.burst header.ranges"},
	{"graphql-introspection", "graphql.introspection"},
	{"graphql-abuse", "graphql.alias graphql.batch graphql.counting graphql.depth graphql.get-mutation"},
	{"prompt-variation", "text.declined text.respelt"},
	{"prompt-injection", "prompt.instruction"},
	{"info-leak", "leak.cloud-credentials leak.command-output leak.directory-listing leak.graphql-schema leak.passwd leak.private-key leak.service-token leak.source-code leak.sql-error leak.stack-trace leak.web-shell"},
	{"mass-pii", "leak.mass-pii"},
	{"canary-use", "decoy.canary decoy.path"},
}

// Rule is a rule that is part of the program.
type Rule struct {
	ID     string
	Method string // what it mostly detects
}

var rules = func() (out []Rule) {
	for _, b := range builtIn {
		for _, id := range strings.Fields(b.ids) {
			out = append(out, Rule{id, b.method})
		}
	}
	return out
}()

var methodOf = func() map[string]string {
	m := map[string]string{}
	for _, r := range rules {
		m[r.ID] = r.Method
	}
	return m
}()

var moduleOf = func() map[string]string {
	m := map[string]string{}
	for _, x := range modules {
		for _, method := range x.Methods {
			m[method] = x.ID
		}
	}
	return m
}()

// Modules returns every module, in the order in which the dashboard shows them.
func Modules() []Module { return slices.Clone(modules) }

// Rules returns every rule that is part of the program.
func Rules() []Rule { return slices.Clone(rules) }

// ModuleExists tells whether there is a module with this id.
func ModuleExists(id string) bool {
	return slices.ContainsFunc(modules, func(m Module) bool { return m.ID == id })
}

// reKnown matches the name of a rule for a published vulnerability, or of one of
// the operator's own. They come and go with their files, so only the form counts.
var reKnown = regexp.MustCompile(`^known\.[A-Za-z0-9][\w.-]{2,59}$`)

// RuleExists tells whether a rule can have this name.
func RuleExists(id string) bool { return methodOf[id] != "" || reKnown.MatchString(id) }

// ModuleOf names the module that a rule belongs to when it reports this method,
// or "" for a rule that has no switch here, such as the opinion of the AI panel
// about something that no gateway can see.
func ModuleOf(rule, method string) string {
	switch {
	case strings.HasPrefix(rule, "known."):
		return Known
	case strings.HasPrefix(rule, "patch."):
		return Patches
	}
	return moduleOf[method]
}

// Settings is what the operator has switched off.
type Settings struct {
	DisabledModules []string `json:"disabled_modules"`
	DisabledRules   []string `json:"disabled_rules"`
}

// Validate refuses names that do not exist: a misspelled one would leave a part
// on that the operator believes to be off.
func (s Settings) Validate() error {
	var errs []error
	for _, id := range s.DisabledModules {
		if !ModuleExists(id) {
			errs = append(errs, fmt.Errorf("protection.disabled_modules: there is no module %q", id))
		}
	}
	if len(s.DisabledRules) > maxRules {
		errs = append(errs, fmt.Errorf("protection.disabled_rules: at most %d rules; switch off the module instead", maxRules))
	}
	for _, id := range s.DisabledRules {
		if !RuleExists(id) {
			errs = append(errs, fmt.Errorf("protection.disabled_rules: there is no rule %q", id))
		}
	}
	return errors.Join(errs...)
}

// SwitchModule returns the settings with one module on or off.
func (s Settings) SwitchModule(id string, on bool) Settings {
	s.DisabledModules = with(s.DisabledModules, id, !on)
	return s
}

// SwitchRule returns the settings with one rule on or off.
func (s Settings) SwitchRule(id string, on bool) Settings {
	s.DisabledRules = with(s.DisabledRules, id, !on)
	return s
}

// with returns a sorted copy of a list that holds the name, or does not. The list
// that it was given stays as it is: requests may be reading it.
func with(list []string, name string, in bool) []string {
	out := []string{}
	for _, x := range list {
		if x != name {
			out = append(out, x)
		}
	}
	if in {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// Switches tells quickly whether a rule counts. nil means that all of them do.
type Switches struct {
	modules, rules map[string]bool // what is off
}

// Compile prepares the settings for being asked with every request.
func (s Settings) Compile() *Switches {
	if len(s.DisabledModules)+len(s.DisabledRules) == 0 {
		return nil
	}
	w := &Switches{modules: map[string]bool{}, rules: map[string]bool{}}
	for _, id := range s.DisabledModules {
		w.modules[id] = true
	}
	for _, id := range s.DisabledRules {
		w.rules[id] = true
	}
	return w
}

// Module tells whether a module is on.
func (w *Switches) Module(id string) bool { return w == nil || !w.modules[id] }

// On tells whether a finding counts: neither the rule nor its module is off.
func (w *Switches) On(rule, method string) bool {
	return w == nil || !w.rules[rule] && !w.modules[ModuleOf(rule, method)]
}

// Keep returns the findings that count. The list that it was given is not
// changed, because the caller may keep it for the next request.
func (w *Switches) Keep(sigs []core.Signal) []core.Signal {
	off := func(s core.Signal) bool { return !w.On(s.Rule, s.Method) }
	if w == nil || !slices.ContainsFunc(sigs, off) {
		return sigs
	}
	return slices.DeleteFunc(slices.Clone(sigs), off)
}
