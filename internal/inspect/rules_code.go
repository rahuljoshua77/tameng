package inspect

import (
	"strings"

	"github.com/rahuljoshua77/tameng/internal/core"
)

// codeRules recognise code of languages in which web applications are written.
// A gateway with a rule for every dangerous word blocks the people who write
// about them. Two steps avoid that: syntax that has no place in ordinary input
// is refused, and a mere word is a hint. A hint is recorded, and only a visitor
// who gives many different ones is stopped (see behaviour, "probe.variety").
var codeRules = []rule{
	// --- Java
	{id: "code.java", method: "cmdi", conf: .93, in: "query path body cookie header name", prose: .9,
		re: rx(`\bgetruntime\s*\(|\bruntime\.exec\s*\(|\bprocessbuilder\s*[(<]|\bclass\.forname\s*\(|\bgetdeclared(?:method|field|constructor)s?\s*\(|\bscriptenginemanager\b.{0,80}(?:eval|getenginebyname|\()|\bt\(\s*java\.|\bnew\s+java\.(?:lang|io|util|net)\.\w+|#_?memberaccess|#(?:context|application|session|request)\s*\[\s*['"]|@java\.(?:lang|util|io)\.|\bognl\.ognl|%\{\s*(?:\(\s*[#@'"]|[#@]\w[\w.]{2,}\s*[=.@\[(])|\bcom\.opensymphony\.xwork2|\borg\.apache\.struts2?\.`)},
	{id: "deser.gadget", method: "deserialization", conf: .95, decisive: true, in: "query path body cookie header name",
		re: rx(`\b(?:invoker|instantiate|chained|constant|instantiatefactory)transformer\b|\btemplatesimpl\b|\bannotationinvocationhandler\b|\bbadattributevalueexpexception\b|\bcom\.sun\.(?:rowset\.jdbcrowsetimpl|org\.apache\.xalan|syndication)|\borg\.apache\.commons\.(?:collections4?\.(?:functors|keyvalue|map\.lazymap)|beanutils\.beancomparator)|\bjdk\.nashorn\.internal|\bysoserial\b|\borg\.codehaus\.groovy\.runtime\.(?:methodclosure|convertedclosure)|\bobjectdataprovider\b|\bsystem\.windows\.data\.object|\bsystem\.configuration\.install\.assemblyinstaller|\blosformatter\b|\b(?:filesystem|classpath)xmlapplicationcontext\b`)},
	{id: "code.classloader", method: "cmdi", conf: .95, decisive: true, in: "query body cookie name",
		re: rx(`(?:^|[.\["'])class\s*[.\[]['"\]]*\s*(?:module|classloader|protectiondomain)\b|\bclassloader\s*\.\s*(?:resources|parent|urls)\b`)},
	{id: "hint.java", method: "cmdi", conf: .45, in: "query path body cookie header name",
		re: rx(`\bjavax?\.(?:lang|io|util|net|nio|beans|rmi|script|naming|sql|security)\.[a-z]\w+|\bruntime\.(?:\w+transformer|\w+closure|\w*clonefactory|\w*factory)\b|\borg\.(?:apache\.commons|omg\.corba)\b|\bcom\.sun\.\w+|\bjava\.(?:runtime|processbuilder)\b`)},

	// --- PHP
	{id: "code.php-call", method: "cmdi", conf: .9, in: "query path body cookie header", prose: .85,
		re: rx(`\b(?:call_user_func(?:_array)?|create_function|file_(?:get|put)_contents|move_uploaded_file|(?:show|php_strip)_(?:source|whitespace)|highlight_(?:file|string)|parse_ini_file|proc_(?:open|nice|terminate)|pfsockopen|fsockopen|curl_exec|gz(?:uncompress|inflate|decode)|str_rot13|convert_uudecode|get_defined_(?:vars|functions|constants)|get_loaded_extensions|register_shutdown_function|unserialize|posix_(?:getpwuid|kill|mkfifo|setuid|ttyname)|ini_(?:set|restore|get_all)|apache_(?:child_terminate|setenv|get_modules)|assert_options|php_uname|sys_get_temp_dir|opcache_\w+|ftp_(?:connect|exec|put)|ssh2_(?:connect|exec)|mb_send_mail|base64_decode|array_(?:map|filter|walk|diff_uassoc)|preg_replace(?:_callback)?|iterator_apply|spl_autoload_register)\s*(?:/\*.{0,40}?\*/)?\(|\b(?:extract|dl|serialize)\s*\(\s*(?:\$_?[a-z]|["'][\w.]+\.so)`)},
	{id: "code.php-dynamic", method: "cmdi", conf: .92, in: "query path body cookie", prose: .9,
		re: rx(`['"\]\s(]\(?\s*(?:system|exec|passthru|shell_exec|phpinfo|assert|popen|eval)\s*['"\]]*\s*(?:\[\s*\d+\s*\]|\{[^}]{0,40}\})?\s*\)\s*\(|^\(\s*(?:system|exec|passthru|shell_exec|phpinfo|assert|popen|eval)\s*\)\s*\(|['"]\s*\.\s*['"]\w+['"]\s*(?:\.\s*['"]\w+['"]\s*)*\)\s*(?:\[\w+\]\s*)*\(|\$\w+\s*=\s*['"]\w+['"]\s*;\s*\$\w+\s*\(|\bdefine\s*\([^)]*\)\s*;\s*\(|\$\{\s*['"\x60]?_(?:get|post|request|cookie|server)|['"\[](?:\s*)(?:system|exec|passthru|shell_exec|assert)(?:\s*)['"\]]\s*(?:\[\s*\d+\s*\]\s*)?\(|\$globals\s*\[|\bphp_session_upload_progress\b`)},
	{id: "code.php-config", method: "cmdi", conf: .93, in: "query path body name",
		re: rx(`(?:^|[\s"'?&;-])(?:allow_url_(?:include|fopen)|auto_(?:pre|ap)pend_file|disable_functions|open_basedir|suhosin\.simulation|cgi\.(?:force_redirect|redirect_status_env))\s*=`)},

	// --- Python, Ruby, Perl, Groovy, JavaScript on a server
	{id: "code.python", method: "cmdi", conf: .93, in: "query path body cookie header", prose: .9,
		re: rx(`\b__import__\s*\(|\bsubprocess\s*\.\s*(?:popen|call|run|check_\w+|getoutput)\s*\(|\bos\s*\.\s*(?:system|popen|exec[lv]\w*|spawn\w*)\s*\(|\bimport\s+(?:os|subprocess|socket|pty|sys)\s*[;,\n]|\bpty\.spawn\s*\(|\b(?:exec|eval)\s*\(\s*(?:compile|__|bytes|codecs|open|input|base64)|\bbuiltins\b\s*[.\[]|\bcodecs\.decode\s*\(`)},
	{id: "code.groovy", method: "cmdi", conf: .93, in: "query path body cookie", prose: .9,
		re: rx(`['"\]]\s*\.\s*execute\s*\(\s*\)|\bthrow\s+new\s+[\w.]*exception\s*\(|\bnew\s+groovy(?:shell|classloader)\b|@grab(?:config|resolver)?\s*\(|@asttest\b|\bdef\s+\w+\s*=\s*[^;]{0,80}\.execute\s*\(`)},
	{id: "code.node", method: "cmdi", conf: .93, in: "query path body cookie", prose: .9,
		re: rx(`\brequire\s*\(\s*['"\x60](?:node:)?(?:child_process|fs|vm|net|os|http|https|cluster|module|worker_threads)\b|\b(?:process|require)\s*\[\s*(?:['"]|req\.)|^\s*while\s*\([^()]{0,20}(?:\(\))?\s*\)\s*;?\s*$|\bprocess\s*\.\s*(?:mainmodule|binding|dlopen|env\b|exit|kill|getbuiltinmodule)|\bchild_process\b|\bconstructor\s*[.\[]\s*['"]?constructor\b|\bnew\s+function\s*\(|\bfunction\s*\(\s*['"\x60]return\b|\b(?:exec|spawn|fork)sync\s*\(|\bwhile\s*\(\s*(?:true|1|!{1,2}\s*(?:\w+|['"]{2})?|this|\{\s*\}|\[\s*\])\s*\)|\bjs_function\b|\bglobal(?:this)?\s*[.\[]\s*['"]?process\b|\bimport\s*\(\s*['"](?:node:)?(?:child_process|fs|os)`)},
	{id: "code.ruby-perl", method: "cmdi", conf: .9, in: "query path body cookie", prose: .9,
		re: rx(`\b(?:io|kernel|open3|process)\s*\.\s*(?:popen\w*|exec|spawn|system|capture\w*)\s*\(|@\{\s*\[|\bqx\s*[{(/|]\s*(?:/|id\b|ls\b|cat\b|uname\b|whoami\b|echo\b|wget\b|curl\b|sh\b|bash\b|nc\b|ping\b)|\berb\.new\s*\(|\binstance_eval\b|\b(?:open|system|exec)\s+\w+\s*,\s*['"][|<>]`)},
	{id: "proto.value", method: "prototype-pollution", conf: .9, in: "query body cookie",
		re: rx(`(?:^|[:.\[\]"'$])__proto__(?:[:.\[\]"']|$)|\$\d+:constructor:constructor|"_response"\s*:\s*\{.{0,400}"_prefix"`)},

	// --- Shells
	{id: "cmdi.shell-syntax", method: "cmdi", conf: .88, in: "query path body cookie header", prose: .9,
		re: rx("<<<\\s*(?:['\"$(]|[a-z]{4})|(?:^|[\\s)])[012]?>&\\s*(?:[0-2](?:$|[\\s;|&)])|/dev/)|\\bexec\\s+\\d+<>|\\{,?(?:cat|ls|id|echo|wget|curl|nc|ncat|bash|sh|ping|/(?:usr|bin|etc|tmp|var|opt|dev|\\?+|\\*+)/[\\w?*/]+|[a-z]?\\?[a-z?/]+)(?:,[\\w./?*:#-]+)+,?\\}|(?:^|[\\s;|&`(])/(?:[a-z]?\\?{1,3}[a-z?]{0,3})/[a-z?]*\\?[a-z?]*|\\$\\{?(?:shell|bash|0)\\}?\\s+-c\\b|\\b(?:ba|z|da|k|c|a|tc)?sh\\s+-(?:i\\b|[a-z]*c\\s)|-wrapper\\s+\\w*sh,|\\b(?:vim?|view|ex|ed)\\s+-\\w\\s*['\"]?:?(?:!|py3?\\b|lua\\b)|^\\s*alias\\s+(?:[-+]\\w+\\s+)?['\"]?[\\w-]+['\"]?=|/(?:usr/)?s?bin/\\w*[?*\\[][\\w?*\\]]*(?:$|[\\s;|&])|/etc/\\w*[?*\\[][\\w?*\\]]*(?:$|[\\s;|&])|/[a-z?*]*[?*][a-z?*]*/pass\\w|\\$'\\\\(?:x[0-9a-f]{2}|[0-7]{3})|\\$\\{(?:path|home|pwd|shell|ifs)[:%#]|\\b(?:path|home|shell)\\s*=\\s*/[\\w/]+\\s*:?~")},
	// Many tools have the name of an ordinary word. Such a one needs more than the
	// "|" that also separates the parts of a page title: "Photos | Make a book".
	{id: "cmdi.tool", method: "cmdi", conf: .88, in: "query path body cookie header", prose: .8,
		re: rx("(?:;|\\||&&|`|\\$\\(|\\n)\\s*(?:sudo\\s+)?(?:/(?:usr/)?(?:local/)?s?bin/)?(?:" +
			"(?:dmesg|lsof|printenv|lsblk|lscpu|lsmod|iptables|ifdown|ifup|mkfifo|mknod|busybox|crontab|useradd|usermod|adduser|chpasswd|visudo|systemctl|journalctl|tcpdump|strace|nohup|xargs|gawk|tftp|base32|gunzip|bzcat|xzcat|chroot|killall|pkill|poweroff)(?:\\s|$|[;|&`)<>])|" +
			"(?:docker|podman|kubectl)\\s+(?:run|exec|ps|images|inspect|cp|pull|login|get|apply|version)\\b|" +
			"(?:openssl|rsync|scp|sftp|ssh|base64|gdb|dpkg|apt-get|aptitude|dnf|yum|rpm|pacman|zypper|apk|awk|sed|make|gcc[\\d.]*|g\\+\\+|cc|perl[\\d.]*|ruby[\\d.]*|python[\\d.]*|php[\\d.]*|node|lua|irb|7z[arx]?|unzip|zcat|tar|arp|ss|passwd|shutdown|reboot|halt)\\s+(?:-{1,2}\\w|['\"{]|/\\w|[\\w./-]+\\.(?:php|js|rb|py|pl|lua|sh|c|gz|tar|zip)\\b)|" +
			"ip\\s+(?:a|addr|route)\\s*(?:$|[;|&`)])|" +
			"(?:dsadd|dsget|dsquery|dsmod|dsrm|dsacls|bcdboot|bcdedit|ldifde|csvde|i?cacls|takeown|vssadmin|diskpart|fsutil|nltest|qwinsta|tasklist|taskkill|gpresult|findstr|robocopy|xcopy|wevtutil|reg\\s+(?:add|query|save|delete)\\s|sc\\s+(?:create|query|config|start)\\s)(?:\\.exe)?(?:\\s|$|/)|" +
			"(?:echo|printf)\\s+(?:-[ne]\\s|[\"'$\\\\]))|" +
			"(?:;|&&|\\$\\()\\s*(?:echo|printf)\\s+\\w+\\s*(?:$|[;|&>`)])|" +
			"(?:&&|\\$\\()\\s*(?:who|set|last|top|mount|history|export|alias|jobs|date|df|du|groups|users|uptime|finger|tty|arch|logname|htop|lastlog|lastb)\\s*(?:$|[;|&`)#])")},
	{id: "cmdi.alone", method: "cmdi", conf: .82, in: "query body cookie",
		re: rx(`^\s*(?:(?:sudo|strace|nohup|time|exec|command|env)\s+)*(?:whoami|ifconfig(?:\s+-a)?|ipconfig(?:\s*/all)?|netstat(?:\s+-\w+)*|systeminfo|uname\s+-\w+|cat\s+/\S+|ls\s+-\w+(?:\s+\S+)?|/(?:usr/)?(?:local/)?s?bin/[a-z][\w.+-]*(?:\s.*)?)\s*;?\s*$`)},
	{id: "cmdi.windows", method: "cmdi", conf: .9, in: "query path body cookie", prose: .9,
		re: rx(`(?:^|[\s&|;(])for\s+(?:/[dflr]\s+(?:"[^"]*"\s+|[a-z]:\S*\s+)?)?%{1,2}[^\s%]\w*\s+in\s*\(|(?:^|[\s&|;(])if\s+(?:/i\s+)?(?:not\s+)?(?:exist\s+(?:[a-z]:|\\|"|%|\S+\.\w)|defined\s+\w+\s*\(?|errorlevel\s+\d|cmdextversion\s+\d|["(]?%[~\w]+%?["')]?\s*(?:==|equ|neq|lss|gtr))|\b(?:invoke-(?:webrequest|expression|restmethod|command|item|wmimethod|mimikatz|shellcode)|set-executionpolicy|get-(?:wmiobject|ciminstance|process|childitem|content|itemproperty)|start-(?:process|bitstransfer)|new-object\s+(?:system\.)?(?:net|io|management)\.|convertto-securestring|out-file)\b|\bdownload(?:string|file)\s*\(|\biex\s*[(\s]\s*\(?\s*(?:new-object|\$|iwr|invoke)|\bpowershell(?:\.exe)?\s+[-/](?:e|enc|encodedcommand|nop|noprofile|w|windowstyle|c|command|ep|exec\w*)\b|\bcertutil(?:\.exe)?\s+[-/]|\b(?:regsvr32|rundll32|mshta|wmic|bitsadmin|schtasks|cscript|wscript)(?:\.exe)?\s+(?:[-/]|\S+[,:.])`)},

	// --- SQL as it looks behind the first quote
	{id: "sqli.call", method: "sqli", conf: .85, in: "query path cookie header body",
		re: rx(`['"\)]\s*(?:and|or|xor|\|\||&&)\s*(?:not\s+)?[a-z_]\w{2,30}\(\s*(?:[\w.*'"@]|\))|['"]\s*(?:and|or|xor)\s*['"]\s*\d*\s*(?:$|--|#|=|like\b)|\w['"]\s*(?:or|and|xor)\s*['"]\w{0,20}$|\w['"]\s*(?:and|or)\s+\w+\s+is\s+(?:not\b|null\b)|['"]\s*(?:or|and|xor)\s+['"]{2}\s*(?:=|<|>)|\w?['"]\s*(?:or|and|xor)\s+['"]?\w+['"]?\s*[<>=!]{1,3}\s*$|^\W{0,3}select\s+[\w,'\s]{1,80},\s*\w+\s*\(\s*\)`)},
	{id: "sqli.split", method: "sqli", conf: .88, in: "query path cookie body", prose: .8,
		re: rx(`\b(?:drop|select|union|delete|insert|update|alter|exec|or|and|dr|sel|un)\s*/\*.{0,80}?\*/\s*[\w(]`)},
	{id: "sqli.json", method: "sqli", conf: .87, in: "query path cookie body",
		re: rx(`['"\])}]\s*::\s*(?:jsonb?|text|int(?:eger)?|varchar|regclass|bytea|xml)\b|(?:^|\W)(?:or|and|xor|where|select|having)\W.{0,60}['"]\s*(?:(?:->>?|#>>?|@>|<@)\s*['"\d]|\?[|&]?\s*(?:'\w+'|array\s*\[))|\bjson_(?:search|array|extract|value|keys|contains|depth|valid|length)\s*\(|\bjsonb?_(?:each|object_keys|array_elements|typeof|path_query)\w*\s*\(`)},
	{id: "sqli.ddl", method: "sqli", conf: .84, in: "query path cookie header body", prose: .7,
		re: rx(`^\W{0,3}(?:(?:drop|alter|truncate|create)\s+(?:(?:temporary|or\s+replace|unique|global)\s+)*(?:table|database|schema|index|view|procedure|function|trigger|user|role|login)\s+(?:if\s+(?:not\s+)?exists\s+)?[\w.\x60"\[]+(?:\s*[;(\x60"]|\s+(?:add|drop|modify|change|rename|as|on|identified|with|cascade|set)\b|\s*$)|delete\s+from\s+[\w.\x60"\[]+\s*(?:;|--|#|$|where\b)|insert\s+into\s+[\w.\x60"\[]+\s*(?:\(|values\b|select\b)|update\s+[\w.\x60"\[]+\s+set\s+\w+\s*=)`)},
	{id: "sqli.server", method: "sqli", conf: .92, in: anyValue, prose: .9,
		re: rx(`\bxp_(?:cmdshell|dirtree|regread|fileexist|servicecontrol)\b|\bsp_(?:oacreate|configure|executesql|makewebtask|password)\b|\bmaster\.\.\w+|\bwaitfor\s+delay\s*['"(]|\butl_(?:http|inaddr|file|smtp)\.\w|\bdbms_(?:java|ldap|xmlgen|scheduler|output|lob)\.\w|\blo_(?:get|import|export|from_bytea|create|unlink)\s*\(|\boverlay\s*\(\s*\w+\s+placing\b|\bmsdasql\b|\bsleep\s*\(\s*\d+\.to_i|\bopenrowset\s*\(|\bopendatasource\s*\(|\bcopy\s+\w+\s+(?:from|to)\s+program\b|\bload\s+data\s+(?:local\s+)?infile\b|\bselect\s*\(+\s*(?:sleep|benchmark|load_file|version|user|database|schema|current_\w+|char|chr|concat\w*|group_concat|ascii|ord|hex|unhex|substr\w*|mid|left|right|length|count|if|case|cast|convert|extractvalue|updatexml|md5|sha1|pg_\w+)\s*\(|\bselect\s+(?:current_user|session_user|system_user|user|version|database|schema)\s*\(|\bfrom\s+\x60?information_schema\b|\binto\s+(?:out|dump)file\s*['"]|\bunion\s+(?:all\s+)?select\s*[\d'"(@*]|\bselect\s+(?:pg_\w+|lo_import|lo_export|current_setting|set_config)\s*\(`)},

	// --- Markup
	{id: "xss.spaced", method: "xss", conf: .88, in: "path query header cookie body name",
		re: rx(`<[^\w<>]{0,12}(?:s\s+c\s*r\s*i\s*p\s*t|s\s*c\s+r\s*i\s*p\s*t|s\s*c\s*r\s+i\s*p\s*t|f\s+o\s*r\s*m|f\s*o\s+r\s*m|i\s+f\s*r\s*a\s*m\s*e|o\s+b\s*j\s*e\s*c\s*t|e\s+m\s*b\s*e\s*d)\b|<\s*\w{1,12}:\s*script\b|<\s*x\s*:\s*script`)},
	{id: "xss.symbols", method: "xss", conf: .93, in: "path query cookie body",
		re: rx(`\(!\[\]\+\[\]\)|\[\]\[\(?!\[\]|!\+\[\]\+|\+!\+\[\]|\(\[\]\[\[\]\]\+|\[\]\s*\[\s*['"](?:filter|constructor|map|sort|at|flat)['"]\s*\]\s*\[|\bﾟωﾟ`)},
	{id: "xss.attribute", method: "xss", conf: .84, in: "path query cookie name",
		re: rx(`["'][\s/]*(?:on[a-z]{4,22}|formaction|srcdoc|xlink:href|autofocus\s+on\w+)\s*=|^\s*on(?:error|load|click|focus|mouse\w+|toggle|begin|animation\w+)\s*=|\bstyle\s*=\s*["']?[^"'>]{0,80}(?:expression\s*\(|url\s*\(\s*["']?\s*javascript|behaviou?r\s*:|-moz-binding)`)},
	{id: "xss.page", method: "xss", conf: .82, in: "path query cookie body",
		re: rx(`<\s*(?:applet|base|bgsound|frameset|isindex|layer|ilayer|portal|fencedframe)[\s/>]|<\s*meta\b[^<>]{0,120}http-equiv\s*=\s*["']?\s*(?:refresh|set-cookie|content-security-policy)|<\s*link\b[^<>]{0,120}\bhref\s*/?\s*=\s*["']?\s*(?:javascript|data):|<\s*(?:style|link)\b[^<>]{0,200}@import`)},
	{id: "xss.dom", method: "xss", conf: .82, in: "path query cookie",
		re: rx(`\bdocument\s*\.\s*(?:queryselector(?:all)?|getelementsby\w+|createelement|location|referrer|body)\s*(?:\(|\.\s*(?:innerhtml|href|appendchild)|=[^=])|\b(?:window|self|top|parent|document)\s*(?:\.\s*location|\[\s*['"]location['"]\s*\])\s*(?:\.\s*(?:href|assign|replace))?\s*(?:=[^=]|\()|\binnerhtml\s*=[^=]`)},
	{id: "hint.xss", method: "xss", conf: .4, in: "path query body",
		re: rx(`\bdocument\s*\.\s*(?:location|body)\s*(?:\.\s*(?:innerhtml|href|appendchild)|=[^=])|\bwindow\.(?:location|name|open)\b|<\s*(?:embed|object|iframe)\b|\blocalstorage\.\w+\(`)},

	// --- Templates
	{id: "ssti.block", method: "ssti", conf: .85, in: "query path body cookie", prose: .9,
		re: rx(`\{%-?\s*(?:if|for|set|import|include|extends|macro|with|raw|debug|load|filter|block|print)\b[^%]{0,120}%\}|\{php\}|\{/?literal\}.{0,60}\{|<#(?:list|if|include|import|function|macro)\b|<@\w+\.\w+[\s/>(]|\$\{\s*\w+(?:\.\w+)*\?(?:new|api|eval|interpret)\b|\{\{\s*[\w.]+\s*\|\s*(?:attr|filter|map|sort|system|passthru|exec|join|format|safe|e)\b|\?new\s*\(\s*\)|\[\[\s*\$\{|\{\{=\s*[\w.'"(][^{}]{0,120}\}\}|<%[=-]?\s*(?:file|io|kernel|dir|system|exec|eval|require|import|java|runtime|process|env|open|\x60)\b`)},

	// --- Files that a request parameter should never name
	{id: "lfi.sensitive", method: "path-traversal", conf: .86, in: "query cookie header", prose: .8,
		re: rx(`(?:^|[/\\=:>\s"'])(?:\.(?:ssh|aws|docker|kube|azure|gnupg|gcloud|git|svn|hg|subversion)[/\\][\w.-]+|\.(?:env|npmrc|pypirc|pgpass|netrc|my\.cnf|bash_history|zsh_history|mysql_history|psql_history|python_history|bashrc|htpasswd|htaccess|git-credentials|dockercfg|s3cfg|boto|vault-token)(?:$|[^\w]))|(?:^|[/\\])(?:id_(?:rsa|dsa|ecdsa|ed25519)|authorized_keys|known_hosts|wp-config\.php|configuration\.php|localsettings\.php|web-inf[/\\]\w+|tomcat-users\.xml|applicationhost\.config|global\.asax|machine\.config|sam\.hive|ntuser\.dat|unattend\.xml|sysprep\.inf|laravel\.log)(?:$|[^\w])|(?:^|[^\w./-])/(?:etc|proc|sys|root|dev)/(?:\w[\w.-]*/?)|(?:^|[\s"'>])/(?:var/(?:log|run|mail|spool|lib|www)|opt/\w+/(?:conf|etc)|usr/local/(?:etc|apache\d?)|home/\w+/\.)[/\w.-]*`)},
	{id: "rfi.include", method: "ssrf", conf: .86, in: "query body", // the parameters that old PHP programs turn into an include
		re: rx(`^(?:https?|ftps?)://[^\s]+\.(?:txt|inc|phtml)\?+$|^(?:https?|ftps?)://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?/[^\s]*\.(?:txt|php\d?|inc|sh|pl|py)(?:\?|$)`)},

	// An ORM that takes filters from the visitor answers questions about any field.
	{id: "orm.filter", method: "nosqli", conf: .82, in: "name",
		re: rx(`(?:password|passwd|secret|token|api_?key|otp|session)\w*__(?:i?startswith|i?endswith|i?contains|i?regex|i?exact|[gl]te?|isnull|in|range)$`)},
	{id: "hint.code", method: "cmdi", conf: .4, in: "query body path",
		re: rx(`\bconsole\.(?:log|info|error|dir)\s*\(|\bfunction\s*\w*\s*\([^)]{0,60}\)\s*\{|^\s*(?:sudo|nohup|time|strace|watch|env)\s+-{0,2}\w`)},

	// --- Lines that a value should not add to a header
	{id: "crlf.line", method: "crlf", conf: .82, in: "query path cookie name", cased: true,
		re: rx(`^[^\r\n]{0,80}\r?\n\s*[A-Za-z][\w]*-[\w-]+\s*:\s*\S|[\r\n]\s*HTTP/\d(?:\.\d)?\s+\d{3}\b|[\x{2028}\x{2029}\x{85}]\s*(?:#|%|dim\b|end\b|if\b|sub\b)`)},
	{id: "cookie.markup", method: "xss", conf: .84, in: "query path",
		re: rx(`\.cookie\s*(?:=[^=]|;?\W{1,3}(?:expires|domain|path)\b)|\bhttp-equiv\W+set-cookie\b`)},
}

// fileHeaders carry the name of an upload next to a raw body.
var fileHeaders = map[string]bool{"xfilename": true, "xfile": true, "filename": true, "xuploadfilename": true}

var plainName = strings.NewReplacer("-", "", "_", "", ".", "")

func isFileHeader(name string) bool {
	return fileHeaders[plainName.Replace(strings.ToLower(name))]
}

// unsplit removes the quotes, backslashes and empty variables with which a shell
// command is spelled so that no word stands out: w'h'oami, c\at, wh""oami.
func unsplit(low string) string {
	var b strings.Builder
	start := 0 // low[start:] is not written yet
	for i := 0; i < len(low); i++ {
		if !shellLetter(low[i]) {
			continue
		}
		for {
			skip, letter := splitAt(low[i+1:])
			if skip == 0 {
				break
			}
			b.WriteString(low[start : i+1])
			i += skip
			start = i + 1
			if letter != 0 {
				b.WriteByte(letter)
			}
		}
	}
	if start == 0 {
		return low
	}
	b.WriteString(low[start:])
	return b.String()
}

func shellLetter(c byte) bool { return c >= 'a' && c <= 'z' || c == '/' }

// splitAt returns how many bytes at the start of s mean nothing to a shell in
// the middle of a word, and the letter that they enclose, if any.
func splitAt(s string) (skip int, letter byte) {
	if s == "" {
		return 0, 0
	}
	switch s[0] {
	case '\\':
		return 1, 0
	case '\'', '"':
		if len(s) > 1 && s[1] == s[0] {
			return 2, 0
		}
		if len(s) > 2 && s[2] == s[0] && shellLetter(s[1]) {
			return 3, s[1]
		}
	case '$':
		switch {
		case strings.HasPrefix(s, "$@"), strings.HasPrefix(s, "$*"):
			return 2, 0
		case strings.HasPrefix(s, "${}"):
			return 3, 0
		case len(s) > 3 && s[1] == '{' && s[3] == '}' && isWord(s[2]):
			return 4, 0
		}
	}
	return 0, 0
}

// structure reports a body that describes a program to start. Tools that run
// other tools accept such objects, and an open one is a shell for everybody.
func structure(q *Request) []core.Signal {
	keys := map[string]int{}
	for i := range q.Fields {
		f := &q.Fields[i]
		if f.In != "body" {
			continue
		}
		at := strings.LastIndexByte(f.Name, '.')
		prefix, name := f.Name[:max(at, 0)], strings.ToLower(f.Name[at+1:])
		switch {
		case (name == "command" || name == "cmd") && f.Kind == "string" && f.Raw != "":
			keys[prefix] |= 1
		case name == "args" && f.Kind == "array":
			keys[prefix] |= 2
		case (name == "transport" || name == "type") && strings.EqualFold(f.Raw, "stdio"):
			keys[prefix] |= 4
		case (name == "name" || name == "filename" || name == "file_name") && len(f.Raw) < 200 && reBadExt.MatchString(strings.ToLower(f.Raw)):
			keys[prefix] |= 8
		case strings.Contains(name, "base64") || (name == "data" || name == "content" || name == "contents" || name == "file") && f.Norm.B64 != "":
			keys[prefix] |= 16
		}
	}
	// The order of a map is random: the same request gets the same verdict.
	command, conf := "", 0.0
	for prefix, k := range keys {
		if k&24 == 24 {
			return []core.Signal{sig("upload.in-json", "upload", core.FamProtocol, .85, "body:"+prefix, "a program as an uploaded file")}
		}
		if k&3 == 3 {
			c := .6
			if k&4 != 0 {
				c = .7
			}
			if c > conf || c == conf && prefix < command {
				command, conf = prefix, c
			}
		}
	}
	if conf == 0 {
		return nil
	}
	return []core.Signal{sig("exec.object", "cmdi", core.FamProtocol, conf, "body:"+command, "a command with arguments")}
}
