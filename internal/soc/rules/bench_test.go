package rules

import (
	"fmt"
	"testing"
	"time"

	"github.com/rahuljoshua77/tameng/internal/inspect"
	"github.com/rahuljoshua77/tameng/internal/soc/detect"
	"github.com/rahuljoshua77/tameng/internal/soc/enrich"
	"github.com/rahuljoshua77/tameng/internal/soc/event"
	"github.com/rahuljoshua77/tameng/internal/soc/parse"
	"github.com/rahuljoshua77/tameng/internal/soc/sigma"
)

// The whole way of one line of a log through all rules, without disk.
func BenchmarkPipeline(b *testing.B) {
	inspect.Warm()
	list, err := Builtin()
	if err != nil {
		b.Fatal(err)
	}
	set, err := detect.NewSet(list)
	if err != nil {
		b.Fatal(err)
	}
	p, x, en := parse.NewSet(nil), enrich.New(), detect.NewEngine(set)
	lines := []string{
		`203.0.113.%d - - [01/Dec/2026:08:00:00 +0000] "GET /products?id=42&page=3 HTTP/1.1" 200 512 "https://shop.example.com/" "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"`,
		`Dec  1 08:00:00 web-1 sshd[%d]: Accepted publickey for deploy from 198.51.100.7 port 499 ssh2: ED25519 SHA256:abc`,
		`{"timestamp":"2026-12-01T08:00:00.000000+0000","flow_id":%d,"event_type":"flow","src_ip":"10.0.0.7","src_port":40000,"dest_ip":"203.0.113.80","dest_port":443,"proto":"TCP","flow":{"bytes_toserver":4096,"bytes_toclient":40960}}`,
	}
	at := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		e, err := p.Decode(parse.Input{Data: fmt.Sprintf(lines[i%3], i%250), Received: at, Zone: time.UTC})
		if err != nil {
			b.Fatal(err)
		}
		at = at.Add(time.Millisecond)
		e.Time = at
		if err := e.Finish(at); err != nil {
			b.Fatal(err)
		}
		e.ID = event.Key(at, fmt.Sprint(i))
		x.Do(e)
		en.Advance(e, set.Match(sigma.Look(e)))
	}
}
