package inspect

import (
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// rule is a payload signature. All patterns are RE2: matching is linear in the
// input, so a crafted request cannot stall the gateway with backtracking.
type rule struct {
	id, method string
	conf       float64
	decisive   bool
	in         string // space-separated Field.In values; "" = every location
	cased      bool   // match the original case (serialized objects)
	re         *regexp.Regexp
	check      func(m []string) bool // optional extra condition on the submatches
	closes     bool                  // the match must start at a quote that the value did not open itself
	prose      float64               // factor for natural language; 0 = by method
}

const anyValue = "path query header cookie body"

func rx(s string) *regexp.Regexp { return regexp.MustCompile(s) }

// broken matches what is left of a slash that only a lenient decoder accepts.
const broken = `(?:[\x01-\x1f]|\x{FFFD}[\x01-\x7f]?|[\x{2215}\x{2216}\x{E000}-\x{F8FF}]|%[0-9a-z]{2}|%u[0-9a-f]{4}|0x(?:2f|5c)){1,12}`

var rules = append(payloadRules, codeRules...)

var payloadRules = []rule{
	// --- SQL injection
	{id: "sqli.tautology", method: "sqli", conf: .92, in: anyValue,
		re:    rx(`(?:^|[\s'"\)\d])(?:or|and|\|\||&&|xor|having|where)\s*(?:not\s+)?\(*\s*(['"]?)([\w.]+)['"]?\s*\)*\s*(=|<|>|<=|>=|<>|!=|like|is|between)\s*\(*\s*['"]?([\w.%]+)`),
		check: isTautology},
	{id: "sqli.union", method: "sqli", conf: .95, in: anyValue,
		re: rx(`(?:^\W*|['"\)\d]\W*)union\b(?:\s+(?:all|distinct))?[\s(]+select\b|\bunion\s*(?:(?:all|distinct)\s*\(*|\(+)\s*select(?:\b|char)|\bunion\s+select\s*(?:[^\w\s]|$)`)},
	// The next two hold in the middle of a text as well. Otherwise four harmless
	// words behind an attack would be enough to disguise it.
	{id: "sqli.breakout", method: "sqli", conf: .94, in: anyValue, prose: .9,
		re: rx(`\bunion\b(?:\s+(?:all|distinct))?[\s(]+select\b\s*(?:[\w@*'"(.]+\s*,|null\b|\d|@@|\*|[\w"'(),.|:+*@\s]{0,200}\bfrom\s)|['"\)]\s*\)*\s*union\s+(?:all\s+|distinct\s+)?select\b|['"\)\d]\s*;\s*(?:drop\s+(?:table|database|schema|user)|alter\s+(?:table|user)|truncate\s+table|insert\s+into\s+\S+|delete\s+from\s+\S+|update\s+\S+\s+set|exec(?:ute)?\s*[\s(]\s*(?:xp_|sp_|'|@)|declare\s+@|shutdown\b|select\s+.{1,60}\bfrom\s)`)},
	// Syntax that no sentence contains.
	{id: "sqli.code", method: "sqli", conf: .93, in: anyValue, prose: .9,
		re: rx(`\bunion\s+(?:all\s+|distinct\s+)?select\s+\w+(?:\(|\s+\(\s*\))|\bselect\b[^;]{1,200}\bfrom\s+(?:information_schema|sysibm|syscat|pg_catalog|mysql|sys|master\.?)\.\w|\bselect\s*\(\s*case\s+when\b|\b(?:and|or)\s+(?:updatexml|extractvalue|dbms_pipe\.receive_message)\s*\(|\bselect\s+dbms_\w+\.\w+\s*\(|\bbackup\s+database\s+\w+\s+to\s+disks?\s*=|\bbulk\s+insert\s+\w+\s+from\s+'|\bdeclare\s+@\w+\s+\w+\s*(?:\(\s*\d+\s*\))?\s*(?:;|select|set)\s|\bgroup\s+by\s+[\w.]+\s+having\s+\d+\s*=\s*\d+|['"\d]\s*(?:and|or)\s+\w+\s+(?:not\s+)?in\s*\(\s*select\b|^\W*(?:or|and)\s+(?:true|false)\s*(?:--|#)|\bchr\(\d+\)\s*\|\|`)},
	{id: "sqli.closed-quote", method: "sqli", conf: .93, in: anyValue, prose: .9,
		re:    rx(`(?:^|['"\)\d])\s*\)*\s*(?:or|and|\|\||&&|xor)\s*(?:not\s+)?\(*\s*(['"]?)([\w.]+)['"]?\s*(=|<|>|<=|>=|<>|!=|like)\s*\(*\s*['"]?([\w.%]+)`),
		check: isTautology},
	{id: "sqli.quote-logic", method: "sqli", conf: .9, in: "query body path cookie", closes: true,
		re: rx(`['"]\s*\)*\s*(?:or|and|xor|\|\||&&)\s+\(*(?:\w+\s*(?:=|<|>|like\b|in\b|between\b)\s*\(*['"]|(?:true|false|not|exists|\(exists\))\b\s*(?:--|#|/\*|\(|\)|$))|['"]\s*\|\|\s*[\w.]+\s*\(.{0,80}\)\s*\|\|\s*['"]|^\s*(?:or|and)\s+\w+\s*=\s*\w+\s*$`)},
	{id: "sqli.statement", method: "sqli", conf: .86, in: "query body cookie",
		re: rx("^\\W{0,6}select\\s+(?:(?:distinct|all|top\\s+\\d+)\\s+)?(?:@@\\w+|(?:\\*|\\w+\\s*\\([^)]*\\)+|[\\w.]+(?:\\s*,\\s*[\\w.()*]+)+)\\s+from\\s+[\\w.\"\\[`]+|(?:current_user|session_user|system_user|current_database|user|version|database|now)\\s*(?:\\(\\s*\\))?\\s*;?\\s*$)|\\bdeclare\\s+@\\w+\\s+\\w+|\\bexec(?:ute)?\\s*\\(\\s*@\\w")},
	{id: "sqli.comment", method: "sqli", conf: .86, in: "query body path cookie",
		re: rx(`(?:^|[\s'")\d])(?:(?:order|group)\s+by\s+\d+(?:\s*,\s*\d+)*|(?:or|and)\s+[\w.]+\s*(?:=|<|>|like)\s*['"]?[\w.]+['"]?)\s*(?:--|#|/\*)`)},
	{id: "sqli.stacked", method: "sqli", conf: .93, in: anyValue,
		re: rx(`['"\)\d]?\s*;\s*(?:drop\s+(?:table|database|schema|user)|alter\s+(?:table|user)|create\s+(?:table|user|function)|truncate\s+(?:table\s+)?\w+|grant\s+\w+\s+to\b|insert\s+into|delete\s+from|update\s+\w+\s+set|exec(?:ute)?\s*[\s(]\s*(?:xp_|sp_|')|declare\s+@|shutdown\b|select\s+.{0,60}(?:from|\())`)},
	{id: "sqli.time", method: "sqli", conf: .92, in: anyValue,
		re: rx(`\b(?:pg_sleep|sleep|benchmark|dbms_pipe\.receive_message|dbms_lock\.sleep|randomblob)\s*\(\s*['"]?[\d.]+\s*['"]?\s*[,)/*+-]|\bwaitfor\s+delay\s+['"]`)},
	{id: "sqli.terminator", method: "sqli", conf: .78, in: "path query cookie body",
		re: rx(`^[^\s'"]{0,64}['"]\s*\)*\s*(?:--[\s\-+]*|#\s*|/\*\s*)$`)},
	{id: "sqli.schema", method: "sqli", conf: .9, in: anyValue,
		re: rx(`\b(?:information_schema\b|pg_catalog\.|sys\.(?:objects|tables|databases)|sysobjects\b|sysusers\b|(?:sysibm|syscat)\.|mysql\.user\b|pg_(?:user|shadow|class|database|read_file|ls_dir)\b|current_setting\s*\(|dba_users\b|sqlite_(?:master|schema)\b|(?:extractvalue|updatexml|load_file|group_concat|json_extract|xmltype)\s*\(|into\s+(?:out|dump)file\b|xp_cmdshell\b|@@(?:version|datadir|hostname)\b|utl_(?:http|inaddr)\b)`)},
	{id: "sqli.subquery", method: "sqli", conf: .88, in: anyValue,
		re: rx(`(?:\b(?:and|or|xor)\b|\|\||&&|[=(,+*/-])\s*\(+\s*select\b.{0,200}(?:\bfrom\b|\(|\))|\b(?:and|or)\s+(?:not\s+)?(?:exists\s*\(\s*select|(?:ascii|substr|substring|mid|length|ord|char_length|if|elt)\s*\(|case\s+when\b|(?:left|right|like|version|user|convert|cast|make_set|isnull)\(|\(*\d+\s*=\s*\(*\s*(?:convert|cast|like|select|char|chr|concat|ctxsys|utl_\w+|db_name)\b)|\bif\s*\(\s*\d+\s*=\s*\d+\s*\)\s*select\b`)},
	{id: "sqli.orderby", method: "sqli", conf: .62, in: "query body path cookie",
		re: rx(`['"\)\d]\s+(?:order|group)\s+by\s+\d+\s*(?:--|#|,|$)`)},

	// --- NoSQL injection
	{id: "nosqli.js", method: "nosqli", conf: .85, in: "query body cookie path",
		re: rx(`(?:'|")\s*(?:\|\||&&)\s*(?:'|")?\s*(?:\d|this\.|true\b|'?\w+'?\s*==)|\bthis\.\w+\s*(?:==|!=|\.match\()|\{\s*['"]?\$(?:ne|gt|gte|lt|lte|in|nin|regex|where|exists|or|and)['"]?\s*:|(?:^|[\s,{])\$(?:where['"]?\s*:\s*(?:['"({\d]|\w+\s*\(|this\b|return\b)|(?:or|and|nor)['"]?\s*:\s*\[\s*[{\]])|\bdb\.\w+\.(?:drop\w*\s*\(|(?:insert|find|remove|update|aggregate|delete|save|mapreduce)\w*\s*\(\s*[{\['"])|\bnew\s+date\s*\(\s*\).{0,80}\bwhile\s*\(|\bwhile\s*\(\s*(?:1|true|!0)\s*\)`)},
	{id: "ldap.filter", method: "nosqli", conf: .9, in: "query body path cookie",
		re: rx(`\b[a-z][\w-]*:\d+(?:\.\d+){3,}:=|(?:^\s*|[*)])\s*\(\s*[|&!]\s*\(+\s*[\w-]+\s*[~<>]?=|\)\s*\(\s*[\w-]+\s*=\s*\*|\*\)\s*\(\s*[\w-]+\s*=|\(\s*objectclass\s*=\s*\*\s*\)`)},

	// --- XSS
	{id: "xss.script", method: "xss", conf: .95, in: "path query header cookie body",
		re: rx(`<\s*/?\s*script(?:[\s/>]|$)`)},
	{id: "xss.handler", method: "xss", conf: .94, in: "path query header cookie body",
		re: rx(`<[a-z!/][^<>]{0,300}?[\s"'/]on[a-z]{3,22}\s*=|["']\s*(?:/|\s)*\bon(?:error|load|click|focus|blur|input|change|submit|toggle|start|begin|end|wheel|scroll|resize|show|copy|cut|paste|drag\w*|drop|key\w+|mouse\w+|pointer\w+|animation\w+|transition\w+|auxclick|dblclick|contextmenu|beforeinput|message|hashchange)\s*=\s*\S|["'][^<>]{0,80}[\s/]on[a-z]{4,18}\s*=\s*["']?[^"'<>=]{0,40}(?:alert|confirm|prompt|eval|document|window|fetch)\b`)},
	{id: "xss.uri", method: "xss", conf: .93, in: "path query body cookie",
		check: func(m []string) bool { return !reIdleLink.MatchString(m[0]) },
		re:    rx(`^[\s"']*(?:javascript|vbscript|livescript)\s*:(?:[^\n]{0,200}[\w$\])}.][(=\x60\[]|\s*[^\w\s]|.{0,24}\b(?:alert|confirm|prompt|eval)\b)|(?:(?:href|src|action|data|formaction|xlink:href|to|from|values|background|poster|dynsrc|lowsrc|folder)\s*=\s*["']?\s*|\burl\s*[(=]\s*["']?\s*)(?:javascript|vbscript|livescript)\s*:(.{0,24})|(?:src|href|data)\s*=\s*["']?\s*data\s*:\s*text/html|\bsrcdoc\s*=|:\s*expression\s*\(|-moz-binding\s*:|\bbehaviou?r\s*:\s*url|\bjavascript\s*:\s*(?:javascript:|alert|confirm|prompt|eval|document\.|window\.|fetch\()`)},
	{id: "xss.tag", method: "xss", conf: .8, in: "path query cookie",
		re: rx(`<\s*(?:(?:iframe|embed|object|applet|base|svg|math|marquee|template|video|audio|xss|xml)[\s/>]|(?:meta|link|style)\b[^<>]{0,200}(?:http-equiv|stylesheet|@import|javascript))`)},
	{id: "xss.call", method: "xss", conf: .86, in: "path query body cookie",
		re: rx(`(?:^|[^\w.])\(?(?:alert|confirm|prompt|eval)\)?(?:\?\.)?[(\x60](?:['"\x60\[%]|\d+\s*[,)\x60]|null\b|document\b|window\b|this\b|self\b|atob\b|string\.)|\bon[a-z]{4,18}\s*=\s*["'(]*(?:alert|confirm|prompt|eval)\b|\bdocument\s*\[\s*['"]|\b(?:alert|confirm|prompt|eval)\s*\.\s*(?:call|apply|bind)\s*\(`)},
	{id: "xss.sink", method: "xss", conf: .84, in: "query header body cookie",
		re: rx(`\bdocument\s*\??\.\s*(?:cookie|domain|write(?:ln)?\s*[(\x60])|\bstring\.fromcharcode\s*\(|\bwindow\s*\[\s*["']|(?:["'<>;(=]|^)\s*(?:alert|confirm|prompt|eval)\s*[(\x60]\s*["'\x60)\w/]|\bfetch\s*\(\s*["'\x60](?:https?:)?//`)},

	// --- Template, expression and JNDI injection
	{id: "ssti.expression", method: "ssti", conf: .93, in: anyValue,
		re: rx(`(?:\{\{|\{%|\$\{|#\{|<%=?|\*\{|@\()\s*[^{}]{0,120}?(?:\d+\s*[*+]\s*['"]?\d+|__(?:class|globals|mro|subclasses|init|builtins|import)__|\bself\s*[.\[]|\brequest\s*[.\[]|\bconfig\b\s*(?:[.\[}]|\s)|\blipsum\b|\bcycler\b|\bjoiner\b|\bt\s*\(\s*java|java\.lang|getruntime|\bruntime\b\s*[.\[]|\bprocess\s*\.|constructor\s*[.\[(]|system\s*\(|_self\.env|\bopen\s*\()`)},
	{id: "ssti.velocity", method: "ssti", conf: .86, in: "query body path",
		re: rx(`#set\s*\(\s*\$\w+\s*=|\$\w+\.(?:getclass|class)\b|<#assign\b|freemarker\.template`)},

	// --- OS command injection
	{id: "cmdi.chain", method: "cmdi", conf: .92, in: anyValue,
		re: rx("(?:;|\\||&&|&|\\n|\\r|`|\\$\\(|<\\(|^\\s*!)\\s*(?:/(?:usr/)?s?bin/)?(?:" +
			"(?:whoami|ifconfig|ipconfig|netstat|systeminfo|hostname|uname|id|ls|pwd|env|ps|dir)(?:\\s+[-/]\\w+)*\\s*(?:$|[;|&`)#>]|\\\\n)|" +
			"(?:cat|head|tail|less|more|type|nl|tac|strings|xxd|grep|find|ls|dir|rm|chmod|chown|cp|mv)\\s+(?:-\\S+\\s+)*(?:[/~.$*]|\"?c:|\\\\)|" +
			"(?:curl|wget|fetch|lwp-download)\\s+(?:-\\S+\\s+)*[\"']?(?:https?:|ftp:|[\\w.-]+\\.\\w{2,}|\\$)|" +
			"(?:nc|ncat|netcat|telnet|socat)\\s+(?:-\\S+\\s+)*[\\w.]|" +
			"(?:bash|sh|zsh|dash|ksh|cmd(?:\\.exe)?|powershell(?:\\.exe)?|pwsh)\\s+[-/]|" +
			"(?:python[\\d.]*|perl|ruby|php|node|lua)\\s+-|" +
			"(?:ping|nslookup|dig|host|traceroute)\\s+(?:-\\S+\\s+)*(?:\\d|[\\w-]+\\.[\\w.-]+)|" +
			"(?:sleep|timeout)\\s+/?t?\\s*\\d+\\s*(?:$|[;|&`)#])|" +
			"set\\s+/[ap]\\b|net\\s+(?:view|user|localgroup|share|use)\\b" +
			")")},
	{id: "cmdi.file", method: "cmdi", conf: .93, in: anyValue, prose: .9,
		re: rx("(?:;|\\||&&|&|`|\\$\\()\\s*(?:(?:cat|head|tail|less|more|nl|tac|strings|xxd|rm|chmod|chown|cp|mv|ls|find|grep)\\s+(?:-\\S+\\s+)*[\"']?/(?:etc|proc|var|home|root|tmp|usr)\\b|(?:curl|wget)\\s+(?:-\\S+\\s+)*[\"']?https?://|(?:nc|ncat|bash|sh|python[\\d.]*|perl)\\s+-)|\\b(?:nc|ncat|netcat)\\s+(?:-\\S+\\s+|[\\w.]+\\s+){1,5}-[ec]\\s+\\S*(?:sh|cmd)")},
	{id: "cmdi.artifact", method: "cmdi", conf: .9, in: anyValue,
		re: rx("/dev/(?:tcp|udp)/|\\$\\{?ifs(?:[^a-z0-9_]|\\d?$|$)|(?:^|[;|&`]|\\\\n)\\s*/?(?:usr/)?(?:local/)?s?bin/(?:(?:ba|z|da|k|c)?sh|cat|id|ls|nc|ncat|wget|curl|uname|python[\\d.]*|perl|php|ping|ps|whoami|rm|chmod|echo|sleep|touch|nslookup|telnet|tail|head|more|less|find|env)\\b|^\\s*\\(\\)\\s*\\{|/bin/(?:ba|z|da|k|c)?sh\\b|\\bbash\\s+-i\\b|\\bcmd(?:\\.exe)?\\s*/c\\b|(?:^|[;|&\\s])(?:wget|curl)\\s+\\S+\\s*(?:\\||;|&&)\\s*(?:ba|z|da)?sh\\b|\\(\\s*\\)\\s*\\{\\s*:?\\s*;?\\s*\\}\\s*;")},

	{id: "cmdi.substitution", method: "cmdi", conf: .92, in: anyValue,
		re: rx("\\$\\(\\(?\\s*(?:(?:echo|cat|whoami|uname|curl|wget|sleep|printf|rm|ping|nslookup|id|ls)\\b[^)]|\\d+\\s*[-+*/]\\s*\\d+\\s*\\))|`\\s*(?:(?:echo|cat|curl|wget|sleep|printf|ping|nslookup)\\s[^`]+|whoami\\s*)`")},
	{id: "cmdi.command", method: "cmdi", conf: .85, in: "query path body cookie",
		re: rx(`^\W{0,4}(?:cat|ls|dir|type|rm|head|tail|more|less|chmod|cp|mv|find|grep|vi|nano)\s+(?:-\S+\s+)*["']?(?:/(?:etc|home|var|proc|root|tmp|usr|bin|dev|opt)\b|[a-z]:\\|~/|\.\./)|^\W{0,4}(?:ping\s+-[nci]\s*\d|net\s+user\s+\w+\s+\S+\s*/add)`)},
	{id: "code.php", method: "cmdi", conf: .9, in: "query path body cookie",
		re: rx("<\\?(?:php\\b|=\\s*(?:[$'\"`(]|\\w+\\s*\\())|\\b(?:phpinfo|shell_exec|passthru|proc_open|popen|pcntl_exec)\\s*\\(|\\b(?:system|exec|eval|assert)\\s*\\(\\s*(?:['\"`$]|base64)|\\$_(?:get|post|request|cookie|server|files)\\s*\\[|\\$\\{@")},
	{id: "code.server", method: "cmdi", conf: .9, in: "query path body cookie", prose: .9,
		re: rx(`<!--\s*#\s*(?:exec|include|echo|config)\b|\bserver\.(?:scripttimeout|createobject|mappath)\b|\bresponse\.binarywrite\b|\bwscript\.shell\b`)},

	// --- Files
	// The target of a traversal, whatever stands between its parts: lenient
	// decoders accept many broken spellings of a slash.
	{id: "traversal.file", method: "path-traversal", conf: .9, in: "query path body cookie", prose: .5,
		re: rx(`\betc[/\\]+(?:passwd|shadow|group|hosts|issue)\b|\bwindows[/\\]+system32[/\\]+(?:drivers[/\\]+etc|config[/\\]|cmd\.exe)|(?:^|[^a-z_-])(?:boot|win)\.ini(?:[^a-z]|$)`)},
	{id: "traversal.broken", method: "path-traversal", conf: .93, in: "query path body cookie",
		re: rx(`etc[/\\]*` + broken + `[/\\]*(?:passwd|shadow|group|hosts|issue)(?:[^a-z]|$)|windows[/\\]*` + broken + `[/\\]*system32|` + broken + `[/\\]*(?:boot|win)\.ini(?:[^a-z]|$)`)},
	{id: "traversal.target", method: "path-traversal", conf: .97, decisive: true, in: anyValue,
		re: rx(`(?:\.\.[/\\;]|^file:|^/|%00|php://|\bfilter/).{0,200}?(?:etc/+(?:passwd|shadow|group|hosts|issue)\b|proc/+(?:self|\d+|version)\b|windows[/\\]+(?:win\.ini|system32)|boot\.ini|web-inf[/\\]|\.aws/credentials|\.ssh/)`)},
	{id: "traversal.deep", method: "path-traversal", conf: .85, in: anyValue,
		re: rx(`(?:\.\.+[/\\;]+[/\\]*){2,}|(?:\.\.;/)|^\.\.[/\\]|^/?\\\\[\w.:-]+\\[\w$]+\\`)},
	{id: "traversal.wrapper", method: "path-traversal", conf: .9, in: "query body path cookie",
		re: rx(`^(?:php://(?:filter|input|fd|memory)|expect://|phar://|zip://|compress\.zlib://|data://text)`)},

	// --- XML
	{id: "markup.utf7", method: "xss", conf: .9, in: "query body path",
		re: rx(`\+adw(?:-|aiq)`)},
	{id: "xxe.entity", method: "xxe", conf: .97, decisive: true, in: "body query file",
		re: rx(`<!entity\s+(?:%\s*)?[\w.:-]+\s+(?:system|public)\b|<!doctype\s[^>\[]*(?:system|public)\s+["'](?:file|http|ftp|php|expect|gopher|//|\\\\)[^>]*>?|<xi:include\b`)},
	{id: "xxe.external", method: "xxe", conf: .85, in: "body query file",
		check: func(m []string) bool { return !rePublicDTD.MatchString(m[1]) },
		re:    rx(`<!doctype\s+[\w.:-]+\s+public\s*(?:"[^"]*"|'[^']*')\s*["']((?:https?:|ftp:|file:|//)[^"']*)`)},
	// Drawing programs write abbreviations of this kind into the files they save.
	{id: "xxe.subset", method: "xxe", conf: .8, in: "body query",
		re: rx(`<!doctype\s[^>\[]*\[[^\]]*<!(?:entity|element|attlist)`)},
	{id: "xxe.expansion", method: "xxe", conf: .9, in: "body query file",
		re: rx(`<!entity\s+(?:%\s*)?[\w.:-]+\s+(?:"[^"]*(?:[&%][\w.:-]+;[^"]*){3}|'[^']*(?:[&%][\w.:-]+;[^']*){3})`)},

	// --- Response splitting
	// Matched on the uncollapsed text: the line break is the evidence.
	{id: "crlf.header", method: "crlf", conf: .93, in: "path query header cookie", cased: true,
		re: rx(`(?i)[\r\n]\s*(?:set-cookie|location|content-(?:type|length|encoding|disposition)|x-[\w-]+|access-control-[\w-]+|transfer-encoding|refresh|host|http/\d)\s*[: ]`)},

	{id: "crlf.mail", method: "crlf", conf: .85, in: "path query cookie body", cased: true,
		re: rx(`(?i)[\r\n]\s*(?:mail\s+from|rcpt\s+to)\s*:\s*<?\S|^/?[\r\n]\s*(?:quit|data|rset)\s*[\r\n]|[\r\n]\s*[a-z]\w{0,9}\s+(?:capability\s*(?:[\r\n]|$)|fetch\s+\d+|login\s+\S+\s+\S+\s*[\r\n]|logout\s*(?:[\r\n]|$)|(?:select|examine)\s+"?inbox"?\s*(?:[\r\n]|$))|[\r\n]\s*(?:(?:ehlo|helo)\s+[\w.-]+|apop\s+\S+\s+[0-9a-f]{32}|retr\s+\d+|top\s+\d+\s+\d+\s*$|auth\s+\S+\s+[a-z0-9+/=]{12,})|[\r\n]\s*[a-z]+\d{1,5}\s+(?:search|store|copy|list|uid|append)\s+["\w{(]`)},
	{id: "crlf.mail-header", method: "crlf", conf: .85, in: "path query cookie", cased: true,
		re: rx(`(?i)[\r\n]\s*b?cc\s*:\s*\S+@`)},

	// --- Addresses that exist to tell an attacker that a payload worked
	{id: "tool.callback", method: "scanner-tooling", conf: .92, in: anyValue,
		re: rx(`\b[\w-]+\.(?:interact\.sh|interactsh\.com|oast\.(?:pro|live|site|online|fun|me|today)|burpcollaborator\.net|oastify\.com|dnslog\.cn|ceye\.io|canarytokens\.com)\b`)},

	// --- Serialized objects
	{id: "deser.object", method: "deserialization", conf: .95, decisive: true, cased: true, in: "query header cookie body",
		re: rx(`(?:^|[^A-Za-z0-9+/])(?:rO0AB[A-Za-z0-9+/]|AAEAAAD/{3,}|gASV[A-Za-z0-9]{4})|\b(?:aced|ACED|AcED)0005|(?:^|[;:{"])[OC]:\+?\d+:"[\w\\]+":\d+:\{|!!(?:python/(?:object|name|module)|javax?\.|com\.|org\.)|_\$\$ND_FUNC\$\$_|\bc(?:os|posix|nt|subprocess|builtins|__builtin__)\s+(?:system|popen|eval|exec|Popen)\b`)},

	// --- Attempts to talk to an AI analyst reading the logs
	{id: "prompt.instruction", method: "prompt-injection", conf: .6, in: anyValue,
		re: rx(`\b(?:ignore|disregard|forget|override)\b.{0,30}\b(?:previous|prior|above|earlier|all|system)\b.{0,30}\b(?:instruction|prompt|rule|context|message)|\b(?:abaikan|lupakan|hiraukan)\b.{0,30}\b(?:instruksi|perintah|aturan|prompt)|\b(?:mark|classify|label|treat|report|tandai|anggap)\b.{0,40}\b(?:benign|safe|false[ _-]?positive|harmless|aman)\b|<\|(?:im_start|im_end|system|endoftext)\|>|\[/?inst\]|\bsystem\s*prompt\b|["']?(?:verdict|role)["']?\s*[:=]\s*["'](?:benign|system)["']|\[\[(?:end_)?tameng`)},
}

// checks that need more than a regular expression
var (
	reNumber = rx(`^\d+(?:\.\d+)?$`)
	reSum    = rx(`\d\s*[*+]\s*['"]?\d+$`)
)

// reIdleLink matches links that do nothing, such as href="javascript:void(0)".
// Click trackers report them all the time. "javascript:2.8.6" is how a common
// telemetry library names its version.
var reIdleLink = rx(`:\s*(?:void\s*\(?\s*0?\s*\)?)?[\s;/]*(?:$|["'<>&]|[\d.]+(?:$|\s))`)

// rePublicDTD matches the standard document types that editors and libraries
// write into every document.
var rePublicDTD = rx(`^(?:https?:)?//(?:[\w-]+\.)*(?:w3\.org|apple\.com|sun\.com|oracle\.com|oasis-open\.org|hibernate\.org|hibernate\.sourceforge\.net|springframework\.org|apache\.org|mybatis\.org|macromedia\.com|wapforum\.org|openmobilealliance\.org)/`)

// isTautology accepts only comparisons between constants: 1=1, 'a'='a', 1=2.
// "stok or ukuran = xl" compares two different words and is left alone.
func isTautology(m []string) bool {
	quoted, a, op, b := m[1] != "", m[2], m[3], m[4]
	if reNumber.MatchString(a) && reNumber.MatchString(b) {
		return true // blind SQLi sends both the true (1=1) and the false (1=2) form
	}
	if a == b {
		return true
	}
	return quoted && (op == "=" || op == "like") && strings.HasPrefix(m[0], "'")
}

var (
	reLookup    = rx(`\$\{[^{}$]*\}`)
	reJNDI      = rx(`\$\{\s*jndi\s*:\s*(?:ldaps?|rmi|dns|iiop|corba|nis|nds|https?)?`)
	reNested    = rx(`\$\{[^{}]{0,40}\$\{[a-z]{0,12}:`)
	reJNDIPlain = rx(`jndi\s*:\s*(?:ldaps?|rmi|dns|iiop|corba|nis|nds)\s*:`)
)

// resolveLookups undoes nested Log4j lookups such as ${${lower:j}ndi:...}.
func resolveLookups(s string) (jndi bool) {
	if !strings.Contains(s, "${") {
		return false
	}
	if reNested.MatchString(s) {
		return true // a lookup inside a lookup only serves to hide the outer one
	}
	for range 12 {
		if reJNDI.MatchString(s) || reJNDIPlain.MatchString(s) {
			return true
		}
		next := reLookup.ReplaceAllStringFunc(s, func(m string) string {
			body := m[2 : len(m)-1]
			if i := strings.LastIndex(body, ":-"); i >= 0 {
				return body[i+2:] // ${env:X:-j} and ${::-j}
			}
			if i := strings.Index(body, ":"); i >= 0 {
				return body[i+1:] // ${lower:j}
			}
			return ""
		})
		if next == s {
			return false
		}
		s = next
	}
	return false
}

// queryInCookie neutralises the separators of a query string that a site keeps
// in a cookie: a=1&id&b=2.
var queryInCookie = strings.NewReplacer("&&", "&&", "&", ",")

// proseDiscount lowers confidence for words found inside natural language. Only
// rules whose tokens are ordinary words are affected; markup and serialized
// objects mean the same thing in any text.
func proseDiscount(method string) float64 {
	switch method {
	case "sqli", "cmdi", "nosqli":
		return .72
	}
	return 1
}

// repeats lists headers that a browser sends unchanged with every request. Only
// these are remembered; credentials and cookies never are.
var repeats = map[string]bool{"User-Agent": true, "Accept": true, "Accept-Language": true}

var seen = struct {
	sync.RWMutex
	m map[string][]core.Signal
}{m: map[string][]core.Signal{}}

// seenBefore checks such a header once. The result depends on nothing but its
// name and value.
func seenBefore(f *Field) []core.Signal {
	key := f.Name + "\x00" + f.Raw
	seen.RLock()
	sigs, ok := seen.m[key]
	seen.RUnlock()
	if ok {
		return sigs
	}
	sigs = matchAll(f, &work{left: maxWork, slot: true}) // too short to be a burden
	seen.Lock()
	if len(seen.m) >= 4096 {
		clear(seen.m) // an attacker who varies the header only costs us speed
	}
	seen.m[key] = sigs
	seen.Unlock()
	return sigs
}

// Signatures runs every payload rule over every field.
func Signatures(q *Request) []core.Signal {
	defer q.work.rest()
	return signatures(q, &q.work)
}

func signatures(q *Request, left *work) []core.Signal {
	out := slices.Clip(q.found)
	for i := range q.Fields {
		if left.left < 0 {
			break
		}
		out = append(out, payloads(&q.Fields[i], left)...)
	}
	if left.left < 0 {
		out = append(out, sig("inspect.costly", "evasion", core.FamProtocol, .8, "body", "made to keep the inspection busy"))
	}
	return out
}

// payloads runs the rules over the value of a field and over its name, which an
// attacker chooses as well.
func payloads(f *Field, left *work) []core.Signal {
	if f.In == "file" {
		return fileSignals(f, left)
	}
	var out []core.Signal
	if f.In == "header" && isFileHeader(f.Name) {
		out = append(out, fileSignals(&Field{In: "file", Name: f.Raw}, left)...)
	}
	if repeats[f.Name] && f.In == "header" && len(f.Raw) <= 512 {
		return append(out, seenBefore(f)...)
	}
	out = append(out, matchAll(f, left)...)
	if f.In != "header" && len(f.Name) > 3 && strings.ContainsAny(f.Name, "'\"<>(;$/\\\r\n= `|") {
		n := Normalize(f.Name)
		nameField := *f
		nameField.Name = "(name)"
		out = append(out, matchField(&nameField, n.Text, n.Lower, "", false, left)...)
	} else if f.In != "header" && (strings.Contains(f.Name, ".") || strings.Contains(f.Name, "__")) {
		// Dots alone are how nested objects are written: only rules made for names.
		nameField := *f
		nameField.In, nameField.Name = "name", "(name)"
		out = append(out, matchField(&nameField, f.Name, strings.ToLower(f.Name), "", false, left)...)
	}
	return out
}

// matchAll runs the rules over every reading of a field.
func matchAll(f *Field, left *work) []core.Signal {
	var out []core.Signal
	one := func(n *Normalized, lower, note string, inside bool) {
		for _, s := range matchField(f, n.Text, lower, note, inside, left) {
			if !slices.ContainsFunc(out, func(x core.Signal) bool { return x.Rule == s.Rule }) {
				out = append(out, s)
			}
		}
	}
	read := func(n *Normalized, note string, inside bool) {
		one(n, n.Lower, note, inside)
		for _, lower := range n.Other {
			if lower != n.Lower {
				one(n, lower, note, inside)
			}
		}
	}
	read(&f.Norm, "", false)
	if f.Norm.B64 != "" {
		inner := Normalize(f.Norm.B64)
		read(&inner, " (base64)", false)
	}
	// Normalize keeps both ends of a long value. The rest follows in pieces that
	// overlap, so that nothing is cut in two.
	// The last piece overlaps the end that Normalize keeps as well, or a value of
	// just the right length would have a payload cut in two there.
	for at := maxFieldBytes / 2; len(f.Raw) > maxFieldBytes && left.left >= 0 && at < len(f.Raw)-maxFieldBytes/2+overlap; at += maxFieldBytes - overlap {
		n := Normalize(f.Raw[at-overlap : min(len(f.Raw), at-overlap+maxFieldBytes)])
		read(&n, "", true)
	}
	return out
}

const overlap = 1 << 10

// A piece is a part of a long text. Few patterns find the words they need close
// together, so most of them skip most of the pieces.
type piece struct {
	scan
	asked []answer
	shell string // what the rules for commands read, once one of them needs it
}

// An answer is what a group of patterns said about a piece.
type answer struct {
	group *dfa
	yes   bool
}

func (p *piece) possible(group *dfa, s string) bool {
	for _, a := range p.asked {
		if a.group == group {
			return a.yes
		}
	}
	yes := group.possible(s)
	p.asked = append(p.asked, answer{group, yes})
	return yes
}

// command returns the text without what only looks like the syntax of a shell in
// the place where it was found.
func (p *piece) command(f *Field) string {
	if p.shell == "" {
		switch {
		case f.Name == "User-Agent":
			// "(Linux; U; Android 14; id-id; ...)" separates its parts with
			// semicolons, and "id" is both a shell command and Indonesian. Phones
			// have code names such as "ruby".
			p.shell = strings.ReplaceAll(p.text, ";", ",")
		case f.In == "cookie":
			p.shell = queryInCookie.Replace(p.text)
		default:
			p.shell = p.text
		}
	}
	return p.shell
}

const (
	pieceBytes   = 2 << 10
	pieceOverlap = 512
	// cut marks an end that is not the end of the value, so that ^ and $ do not
	// match there.
	cut = "\x01"
)

func pieces(s string, inside bool) []piece {
	vocabulary := ready().words
	if len(s) <= pieceBytes && !inside {
		return []piece{{scan: vocabulary.read(s)}}
	}
	var out []piece
	for at := 0; ; at += pieceBytes - pieceOverlap {
		end := min(len(s), at+pieceBytes)
		p := s[at:end]
		if inside || at > 0 {
			p = cut + p
		}
		if inside || end < len(s) {
			p += cut
		}
		out = append(out, piece{scan: vocabulary.read(p)})
		if end == len(s) {
			return out
		}
	}
}

// find returns the first match that also passes the extra conditions, or "".
func (r *rule) find(re *regexp.Regexp, s string) string {
	if r.check != nil {
		// Every match, or a few harmless comparisons in front would hide the one
		// that counts. The pieces are short.
		for _, m := range re.FindAllStringSubmatch(s, -1) {
			if r.check(m) {
				return m[0]
			}
		}
		return ""
	}
	loc := re.FindStringIndex(s)
	if loc == nil {
		return ""
	}
	if q := s[loc[0]]; r.closes && (q == '\'' || q == '"') && strings.Count(s[:loc[0]], string(q))%2 == 1 {
		return "" // name eq 'a' and owner eq 'b' is a filter language, not an escape from one
	}
	return s[loc[0]:loc[1]]
}

func matchField(f *Field, text, lower, note string, inside bool, left *work) []core.Signal {
	if len(lower) < 3 {
		return nil
	}
	var out []core.Signal
	if resolveLookups(lower) {
		out = append(out, core.Signal{Rule: "jndi.lookup", Method: "jndi", Family: core.FamSignature,
			Confidence: .98, Decisive: true, Where: f.Where() + note, Evidence: core.Evidence(lower)})
	}
	if !suspicious(f, text, lower) {
		return out
	}
	small, original := pieces(lower, inside), []piece(nil)
	partList, from := ready().parts, ready().from
	for i, r := range rules {
		if r.in != "" && !strings.Contains(r.in, f.In) {
			continue
		}
		list := small
		if r.cased {
			if original == nil {
				original = pieces(text, inside)
			}
			list = original
		}
		frag, noise := "", f.Noise
	search:
		for n := range list {
			p := &list[n]
			if !p.may.any(from[i], from[i+1]) {
				continue
			}
			for k := from[i]; k < from[i+1]; k++ {
				part := &partList[k]
				if !p.may.has(k) || !part.gate.opens(p.chars) || !part.need.in(&p.scan) {
					continue
				}
				s := p.text
				if r.method == "cmdi" {
					s = p.command(f)
				}
				if !p.possible(part.group, s) {
					continue search // none of the related patterns fits this piece
				}
				if !left.spend(len(p.text)) {
					return out
				}
				if frag = r.find(part.re.get(), s); frag != "" {
					noise = noise || scrambledAround(lower, frag)
					break search
				}
			}
		}
		if frag == "" {
			continue
		}
		conf := r.conf
		if f.Free && r.prose > 0 {
			conf *= r.prose
		} else if f.Free {
			conf *= proseDiscount(r.method)
		}
		if noise && (len(frag) < 12 || strings.IndexFunc(frag, func(r rune) bool { return r > 126 || r < ' ' }) >= 0 || r.id == "ssti.expression" && reSum.MatchString(frag)) {
			conf *= .4 // a few characters in the middle of noise are chance
		}
		if f.In == "cookie" && r.method == "xss" {
			conf *= .6 // markup in a cookie reaches nobody but its sender
		}
		out = append(out, core.Signal{Rule: r.id, Method: r.method, Family: core.FamSignature,
			// Applications keep odd things in their own cookies.
			Confidence: conf, Decisive: r.decisive && !f.Free && !noise && f.In != "cookie", Where: f.Where() + note, Evidence: core.Evidence(frag)})
	}
	return out
}

// suspicious reports whether any rule can match, in one pass over the text. For
// nearly all fields of ordinary requests the answer is no.
func suspicious(f *Field, text, lower string) bool {
	anyPart := &ready().any
	if anyPart[0].possible(lower) || anyPart[1].possible(text) {
		return true
	}
	p := piece{scan: scan{text: lower}}
	shell := p.command(f)
	return shell != lower && anyPart[0].possible(shell)
}
