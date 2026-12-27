# Turns the regression tests of the OWASP Core Rule Set and the exploit requests
# of the CrowdSec hub into files for "go run ./cmd/benchmark tests FILE".
#
#   git clone --depth 1 https://github.com/coreruleset/coreruleset FOLDER/crs
#   git clone --depth 1 https://github.com/crowdsecurity/hub FOLDER/cshub
#   ruby scripts/convert-tests.rb FOLDER OUTPUT
#
# It needs nothing but Ruby 3 or newer, reads the folder and writes crs.jsonl and
# cve.jsonl. It does not run or send anything.
require "date"
require "yaml"; require "json"; require "base64"
Encoding.default_external = Encoding::UTF_8
def load(f) = YAML.safe_load(File.read(f), permitted_classes: [Date, Time], aliases: true)
def emit(o, h) = o.puts(JSON.generate(h))
crs, out = ARGV
pl = {}
Dir["#{crs}/crs/rules/*.conf"].each { |f| id = nil
  File.foreach(f) { |l| id = $1.to_i if l =~ /\bid:(\d{6})/; pl[id] ||= $1.to_i if id && l =~ %r{paranoia-level/(\d)} } }
bad = Hash.new(0); n = Hash.new(0)
File.open("#{out}/crs.jsonl", "w") do |o|
  Dir["#{crs}/crs/tests/regression/tests/**/*.yaml"].sort.each do |f|
    y = load(f) or (bad[:empty] += 1; next)
    rule = (y["rule_id"] || File.basename(f, ".yaml")).to_i
    (y["tests"] || []).each do |t|
      st = (t["stages"] || []).map { |s| s["stage"] || s }
      (bad[:stages] += 1; next) if st.size != 1
      i, w = st[0]["input"] || {}, st[0]["output"] || {}
      log = w["log"] || {}
      want = [*log["expect_ids"]].any? || log["match_regex"].to_s =~ /id "/ 
      none = [*log["no_expect_ids"]].any? || log["no_match_regex"].to_s =~ /id "/
      (bad[:unclear] += 1; next) if want == none || (!want && !none)
      grp = File.basename(File.dirname(f)).sub(/^(REQUEST|RESPONSE)-/, "")
      row = { id: "#{rule}-#{t["test_id"]}", group: grp, level: pl[rule] || 1, desc: t["desc"].to_s[0, 160] }
      if f.include?("RESPONSE-95")
        d = i["data"].to_s
        r = JSON.parse(d) rescue (bad[:resp] += 1; next)
        (bad[:respuri] += 1; next) unless i["uri"].to_s.start_with?("/reflect")
        b = r["body"] || (r["encodedBody"] ? Base64.decode64(r["encodedBody"]) : "")
        row.merge!(kind: want ? "leak" : "harmless-response", status: r["status"] || 200, rheaders: r["headers"] || {}, body: Base64.strict_encode64(b), raw: Base64.strict_encode64("GET /page HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n"))
      else
        if i["encoded_request"]
          raw = Base64.decode64(i["encoded_request"])
        else
          data = i["data"].to_s.b
          if data.empty? && i["encoded_data"] then data = Base64.decode64(i["encoded_data"]) end
          h = (i["headers"] || {}).to_a
          h << ["Host", "localhost"] unless h.any? { |k, _| k.downcase == "host" } || i["autocomplete_headers"] == false
          if !data.empty? && i["autocomplete_headers"] != false
            h << ["Content-Type", "application/x-www-form-urlencoded"] unless h.any? { |k, _| k.downcase == "content-type" }
          end
          h << ["Content-Length", data.bytesize] if !data.empty? && h.none? { |k, _| %w[content-length transfer-encoding].include?(k.downcase) }
          raw = "#{i["method"] || "GET"} #{i["uri"] || "/"} #{i["version"] || "HTTP/1.1"}\r\n".b + h.map { |k, v| "#{k}: #{v}\r\n".b }.join + "\r\n".b + data
        end
        row.merge!(kind: want ? "attack" : "harmless", raw: Base64.strict_encode64(raw))
      end
      n[row[:kind]] += 1; emit(o, row)
    end
  end
end
p crs: n, skipped: bad
bad = Hash.new(0); n = 0
File.open("#{out}/cve.jsonl", "w") do |o|
  Dir["#{crs}/cshub/.appsec-tests/*/config.yaml"].sort.each do |c|
    cfg = load(c); dir = File.dirname(c); name = File.basename(dir)
    y = load("#{dir}/#{cfg["nuclei_template"]}") rescue (bad[:template] += 1; next)
    vars = { "BaseURL" => "", "RootURL" => "", "Hostname" => "www.example.com", "Host" => "www.example.com", "randstr" => "2abcxyz", "interactsh-url" => "c23b2la0kl1krjcrdj10cndmnioyyyyyn.oast.pro", "Port" => "80", "Scheme" => "http", "Path" => "" }
    (y["variables"] || {}).each { |k, v| vars[k] = v.to_s }
    k = 0
    (y["http"] || y["requests"] || []).each do |r|
      pay = (r["payloads"] || {}).transform_values { |v| [*v].first.to_s }
      sub = ->(s) { s = s.to_s; 4.times { s = s.gsub(/\{\{([^{}]+)\}\}/) { v = $1.strip; (vars.merge(pay))[v] || (v =~ /base64\(['"](.*)['"]\)/m ? Base64.strict_encode64($1) : v =~ /rand/ ? "a8Zk3" : v =~ /to_lower|url_encode\(['"]?(.*?)['"]?\)/ ? $1.to_s : v) } }; s }
      raws = (r["raw"] || []).map { |x| x = sub[x].b.gsub(/\r\n/, "\n"); hd, bd = x.split("\n\n", 2); bd = (bd || "").sub(/\n\z/, "")
        hd = hd.strip.split("\n").reject { |l| l =~ /^(content-length|@)/i }.map(&:strip); hd << "Content-Length: #{bd.bytesize}" unless bd.empty?
        hd << "Host: www.example.com" unless hd.any? { |l| l =~ /^host:/i }
        hd.join("\r\n") + "\r\n\r\n" + bd }
      [*r["path"]].each { |pa| bd = sub[r["body"]].b; h = (r["headers"] || {}).map { |a, b| "#{a}: #{sub[b]}" }; h << "Host: www.example.com" unless h.any? { |l| l =~ /^host:/i }; h << "Content-Length: #{bd.bytesize}" unless bd.empty?
        u = sub[pa]; u = "/" + u unless u.start_with?("/")
        raws << "#{r["method"] || "GET"} #{u} HTTP/1.1\r\n".b + h.join("\r\n").b + "\r\n\r\n".b + bd }
      raws.each { |x| k += 1; n += 1; emit(o, { id: "#{name}##{k}", group: name, kind: "attack", level: 1, raw: Base64.strict_encode64(x) }) }
    end
    bad[:norequest] += 1 if k == 0
  end
end
p cve: n, skipped: bad
