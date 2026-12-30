package inspect

import (
	"strings"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// Fragments are beginnings and pieces of attacks that ordinary text contains as
// well: the name of a command, a comparison, a call without arguments. Elsewhere
// they are not even worth a note. In app.strict_paths, such as the pages of
// administrators, they are refused.
var fragments = []struct {
	id, method string
	in         string
	re         string
}{
	// Commands that are no English words, at the start of a value...
	{"strict.command", "cmdi", "", `^\s*(?:sudo\s+)?(?:/(?:usr/)?s?bin/)?(?:ansible\S*|apt-get|awk|base64|bash|busybox|chgrp|chmod|chown|chroot|cpulimit|crontab|csh|curl|dash|dmesg|dpkg|du|egrep|env|fgrep|gawk|gcc|gdb|groupadd|gzip|hexdump|hostnamectl|hping3|iconv|ifconfig|insmod|ip6?tables|journalctl|jq|ksh|ldd|lsof|ltrace|lwp-\w+|mkfifo|mknod|nc|ncat|netcat|netstat|nmap|nohup|nsenter|nslookup|openssl|passwd|perl\w*|php\w*|pidstat|pkexec|pkill|printenv|ps|python\w*|rbash|readelf|rlogin|rsync|ruby\w*|runcon|rvim|scp|sed|setarch|shutdown|socat|ssh|strace|sudoedit|sysctl|systemctl|tcpdump|tcsh|telnet|tftp|tmux|traceroute|uname|unshare|useradd|usermod|vim|wget|whoami|xargs|xxd|zsh)(?:\s+[-/.'"$\w]|\s*$|\s*[;&|<>])`},
	// ...and those that are, behind a sign that joins commands.
	{"strict.command", "cmdi", "", "(?:[;|&\n`]|\\$\\(|\\{,?)\\s*[\"'$\\\\]*(?:\\.\\s*|\\w{2,8}\\s+)?(?:at|bash|busybox|cat|chmod|chown|cp|curl|cut|date|dig|du|echo|env|find|grep|head|host|hostname|id|kill|last|less|ln|ls|mail|more|mount|mv|nc|nice|node|perl|php|pic|ping|ps|pwd|python\\d?|rm|ruby|runcon|sed|sh|sleep|sort|ssh|su|sudo|tail|tar|tee|time|top|touch|uname|uniq|vi|w|watch|wc|wget|who|whoami|xargs|zsh)\\b(?:\\s|$|[;|&\"'`)}<>,])"},
	{"strict.command", "cmdi", "", `\bfor\s+(?:/[dfrl]\s+(?:"[^"]*"\s+)?)*%{1,2}\w\s+in\s*\(|\bif\s+(?:/i\s+)?(?:not\s+)?(?:exist\s|defined\s|errorlevel\s|\S+\s*(?:==|equ|neq|lss|leq|gtr|geq)\s*\S*\s+)|[&|<>]\s*~[+-]?\d*|^~[+-]?\d*$|[\d$]?[<>]\(\w|\{\w*,[^}]*\}\s*$`},
	{"strict.call", "ssti", "", `\b(?:array_\w+|assert|base64_\w+|bin2hex|call_user_func\w*|chdir|checkdate|chr|copy|create_function|curl_\w+|dir|error_log|eval|exec|extract|file(?:_\w+)?|fopen|fputs|fread|fsockopen|fwrite|get(?:_\w+|cwd|env|my\w+)|glob|gz\w+|highlight_file|include(?:_once)?|ini_\w+|is_\w+|mb_\w+|md5|move_uploaded_file|opendir|ord|parse_str|passthru|pcntl_\w+|pfsockopen|php\w+|popen|posix_\w+|preg_\w+|print_r|proc_\w+|putenv|readdir|readfile|register_\w+|require(?:_once)?|rmdir|scandir|session_\w+|shell_exec|show_source|simplexml_\w+|sprintf|stream_\w+|str_\w+|strrev|substr|symlink|system|tempnam|tmpfile|touch|unlink|unserialize|urldecode|usort|var_dump|virtual)\s*(?:/\*.*?\*/)?\s*\(`},
	{"strict.call", "ssti", "", `\bmodule\.exports|\bprocess\.\w+|\brequire\s*\(|\b(?:global|window|self|this|document|top|parent)\s*\[|\$\w+\s*\(\s*\$?\w*|\$\w+\s*\.?=\s*['"]|\bconstructor\b\s*[\[.(]|\b__\w+__\b|\bjava\.\w+\.|\bruntime\b\s*\.|\bprocessbuilder\b`},
	{"strict.script", "xss", "", `\[\]\s*[\[+]|\(!\[\]|&(?:tab|newline|colon|lpar|rpar);|<\s*(?:script|img|image|svg|iframe|frame|object|embed|applet|link|meta|base|form|input|button|body|html|style|video|audio|source|details|math|template|marquee|isindex|xml|xss|x\b|!|\?|%)|\bon[a-z]{3,20}\s*=|\bstyle\s*=|\b(?:src|href|action|formaction|data)\s*=\s*['"]?\s*\S|\bexpression\s*\(|@import|\bjavas?cript\b|\bvbscript\b|\bdata:\w+/`},
	// A quote that ends a value and goes on, a comparison of two constants, a list
	// of columns, the words of a query in their order.
	{"strict.query", "sqli", "", `['"` + "`" + `]\s*(?:[;)]|--|#|/\*|\|\||&&|(?:and|or|xor|not|union|having|like|between|in|is|div|mod|rlike|regexp|sounds|order|group|limit|procedure|into)\b)|^\s*['"` + "`" + `]{1,3}\s*(?:[!=<>+*/|&^%-]|$)|['"][!=<>|&^~*/+-]+['"\d]|\b\d+\s*(?:!=|<>|<=>|>=|<=|<<|>>)\s*\d+|^\s*(?:and|or|xor|not|having|union|select|insert|delete|update|drop|exec|declare|waitfor|procedure)\b\s*[\d('"@!/~-]|\b(?:xor|div|mod|rlike|regexp)\s+['"(\d-]`},
	{"strict.query", "sqli", "", `\b(?:select|union|insert|update|delete|drop|alter|create|truncate|declare|exec(?:ute)?|having|merge|handler|load)\b[^.]{0,60}\b(?:from|into|table|set|select|where|database|schema|values|procedure|function|view|char|cast|open|read|data)\b|;\s*(?:select|insert|update|delete|drop|alter|create|declare|exec|shutdown|begin|set|call)\b|\b(?:ascii|benchmark|bin|cast|char(?:_length)?|coalesce|concat(?:_ws)?|conv|convert|count|current_\w+|database|dbms_\w+|elt|extractvalue|floor|group_concat|hex|if(?:null)?|instr|json_\w+|length|load_file|lower|make_set|mid|nullif|ord|pg_\w+|quote|rand|row_count|schema|session_user|sleep|soundex|substr(?:ing)?|system_user|to_\w+|unhex|updatexml|user|utl_\w+|version|xp_\w+)\s*(?:/\*.*?\*/)?\s*\(|@@\w+|\b0x[0-9a-f]{4,}`},
	{"strict.query", "nosqli", "", `\$(?:eq|ne|gte?|lte?|n?in|n?or|and|not|exists|type|mod|regex|where|all|size|expr|text|elemmatch)\b`},
	{"strict.path", "path-traversal", "", `(?:^|[/\\])\.{1,3}[/\\]|^(?:file|php|phar|zip|glob|data|expect|ogg|rar|ssh2|gopher|dict|ldaps?|jar|netdoc|tftp)\s*:|^/(?:etc|proc|root|var|home|usr|tmp|dev|boot|opt)/|^[a-z]:\\(?:windows|winnt|inetpub|boot|program|users\\(?:admin|all|default))|\\\\[\w.-]+\\|%(?:systemroot|windir|temp|appdata)%|\.(?:htaccess|htpasswd|env|git|svn|ssh|aws|bash_history|bashrc)\b`},
	{"strict.address", "ssrf", "", `^\s*\w+://(?:\[|\d+(?:\.\d+)*(?:[:/]|$)|0x|[^/]*@|localhost|[^/]*\.(?:local|internal|nip\.io|xip\.io|sslip\.io)\b)`},
	{"strict.lines", "crlf", "", `[\r\n]\s*[\w-]{2,30}\s*:|[\r\n]\s*(?:[a-z]\d{1,4}\s+)?(?:helo|ehlo|mail from|rcpt to|data|quit|fetch|store|select|examine|capability|user|pass|retr|dele|list|stat)\b`},
}

var fragmentRules = func() (out []rule) {
	for _, f := range fragments {
		out = append(out, rule{id: f.id, method: f.method, conf: .8, in: f.in, re: rx(f.re)})
	}
	return out
}()

// reLookupName matches the operators that some frameworks read from the end of a name.
var reLookupName = rx(`(?i)__(?:i?(?:exact|contains|startswith|endswith|regex)|gte?|lte?|in|range|isnull|year|date)$`)

var rePlain = rx(`\b(?:the|your|our|please|will|are|untuk|yang|dari|dan|dengan|jam|acara)\b`)

// sentence tells prose from a query: words that no query has, and none of the
// signs that every attack needs to leave the value it stands in.
func sentence(s string) bool {
	return strings.Count(s, " ") >= 3 && !strings.ContainsAny(s, "'\"`()=<>#*|&@") && !strings.Contains(s, "--") && rePlain.MatchString(s)
}

// Fragments looks for them in everything a visitor has typed: the parts of the
// path, the query, the body and the names of fields. Headers and cookies are left
// out, because browsers write those.
func Fragments(q *Request) (out []core.Signal) {
	seen, left := map[string]bool{}, 128<<10
	add := func(id, method, where, ev string) {
		if !seen[id] {
			seen[id] = true
			out = append(out, core.Signal{Rule: id, Method: method, Family: core.FamSignature, Confidence: .8, Where: where, Evidence: core.Evidence(ev)})
		}
	}
	for i := range q.Fields {
		f := &q.Fields[i]
		if f.In == "header" || f.In == "cookie" || f.In == "file" || len(f.Norm.Lower) > left {
			continue
		}
		left -= len(f.Norm.Lower)
		if reLookupName.MatchString(f.Name) {
			add("strict.lookup", "nosqli", f.Where(), f.Name)
		}
		for j := range fragmentRules {
			r := &fragmentRules[j]
			text := f.Norm.Lower
			if r.id == "strict.lines" {
				text = strings.ToLower(f.Raw) // elsewhere a line break is only a blank
			}
			if r.id == "strict.query" && sentence(text) {
				continue
			}
			if m := r.re.FindString(text); m != "" && !(f.In == "path" && (r.id == "strict.path" || r.id == "strict.command" && f.Norm.Lower[0] != '/')) {
				add(r.id, r.method, f.Where(), m)
			}
		}
	}
	return out
}
