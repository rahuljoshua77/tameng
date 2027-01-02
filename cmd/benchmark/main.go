// Benchmark measures Tameng with the public data sets of the WAF Comparison
// Project (https://github.com/openappsec/waf-comparison-project). The data is
// not part of this repository; docs/benchmark.md says where to get it.
//
//	go run ./cmd/benchmark attacks  malicious.zip
//	go run ./cmd/benchmark ordinary legitimate.zip
//
// Requests are parsed from bytes and handed to the gateway in process. Nothing
// is sent over the network, and no value of a request is printed.
package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"flag"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rahuljoshua77/tameng/internal/config"
	"github.com/rahuljoshua77/tameng/internal/lab"
)

var (
	half  = flag.String("half", "all", "a: the half that the rules were tuned on, b: the other one, all: both")
	limit = flag.Int("limit", 0, "requests per site, 0 for all")
	split = flag.Bool("new-visitor", false, "after a refusal the next request comes from somebody else, so that only causes count and not their consequences")
	rules = flag.Bool("rules", false, "list the rules behind the refusals")
	level = flag.Int("level", 4, "for tests: the highest paranoia level of the rules whose tests are used")
	hard  = flag.Bool("strict", false, "for tests: with app.strict_paths for the whole site")
	show  = flag.Bool("show", false, "for tests: list every test with the wrong outcome")
)

func main() {
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "usage: benchmark [flags] attacks|ordinary FILE.zip, or benchmark [flags] tests FILE.jsonl")
		flag.PrintDefaults()
	}
	flag.Parse()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if flag.Arg(0) == "tests" && flag.NArg() == 2 {
		published(flag.Arg(1))
		return
	}
	run := map[string]func([]*zip.File){"attacks": attacks, "ordinary": ordinary}[flag.Arg(0)]
	if run == nil || flag.NArg() != 2 {
		flag.Usage()
		os.Exit(2)
	}
	z, err := zip.OpenReader(flag.Arg(1))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer z.Close()
	var files []*zip.File
	for _, f := range z.File {
		if strings.HasSuffix(f.Name, ".json") && !strings.Contains(f.Name, "__MACOSX") {
			files = append(files, f)
		}
	}
	// The largest first, so that no worker is left alone with one at the end.
	slices.SortFunc(files, func(a, b *zip.File) int { return cmp.Compare(b.UncompressedSize64, a.UncompressedSize64) })
	run(files)
}

func chosen(name string) bool {
	h := fnv.New32a()
	h.Write([]byte(name))
	return *half == "all" || *half == map[bool]string{true: "a", false: "b"}[h.Sum32()%2 == 0]
}

// attacks sends every request to a new gateway, so that a refusal never comes
// from what the same visitor did before.
func attacks(files []*zip.File) {
	total, stopped := 0, 0
	for _, f := range files {
		var list []record
		read(f, 0, func(r record) { list = append(list, r) })
		n, hit := 0, 0
		var mu sync.Mutex
		each(len(list), func(i int) {
			// The files hold every payload twice, with GET and with POST.
			if !chosen(fmt.Sprint(i % max(1, len(list)/2))) {
				return
			}
			g := gateway([]string{"www.example.com"})
			code := ask(g, list[i], "www.example.com", "203.0.113.9")
			mu.Lock()
			defer mu.Unlock()
			n++
			if code == http.StatusForbidden {
				hit++
			}
		})
		fmt.Printf("%-18s %6d of %6d stopped  %6.2f%%\n", strings.TrimSuffix(path.Base(f.Name), ".json"), hit, n, share(hit, n))
		total, stopped = total+n, stopped+hit
	}
	fmt.Printf("%-18s %6d of %6d stopped  %6.2f%%\n", "all", stopped, total, share(stopped, total))
}

// ordinary gives every recorded site a gateway of its own that knows the hosts
// of the site, as its owner would configure it.
func ordinary(files []*zip.File) {
	var mu sync.Mutex
	total, refused := 0, 0
	var perSite []int
	causes := map[string]int{}
	each(len(files), func(k int) {
		f := files[k]
		if !chosen(path.Base(f.Name)) {
			return
		}
		hosts := map[string]bool{}
		read(f, *limit, func(r record) { hosts[r.host()] = true })
		var own []string
		for h := range hosts {
			own = append(own, h)
			if p := strings.Split(strings.Split(h, ":")[0], "."); len(p) > 1 {
				d := strings.Join(p[len(p)-2:], ".")
				own = append(own, d, "*."+d)
			}
		}
		g, n, bad, visitor := gateway(own), 0, 0, 1
		read(f, *limit, func(r record) {
			n++
			if ask(g, r, r.host(), fmt.Sprintf("203.%d.%d.%d", visitor>>16&255, visitor>>8&255, visitor&255)) != http.StatusOK {
				if bad++; *split {
					visitor++
				}
			}
			g.Clock.Advance(700 * time.Millisecond)
		})
		mu.Lock()
		defer mu.Unlock()
		total, refused, perSite = total+n, refused+bad, append(perSite, bad)
		for _, in := range g.Brain.List("", 0) {
			for _, x := range in.Findings {
				if in.Refused > 0 && x.Confidence >= .5 {
					causes[x.Rule]++
				}
			}
		}
	})
	slices.Sort(perSite)
	slices.Reverse(perSite)
	clean, few, sum := 0, 0, 0
	for _, bad := range perSite {
		if bad == 0 {
			clean++
		}
		if 10*sum < 9*refused {
			few, sum = few+1, sum+bad
		}
	}
	fmt.Printf("%d of %d requests refused  %.3f%%\n", refused, total, share(refused, total))
	fmt.Printf("%d sites, %d of them without a refusal; %d sites account for 90%% of the refusals\n", len(perSite), clean, few)
	if *rules {
		for r, n := range causes {
			fmt.Printf("  %-26s %d\n", r, n)
		}
	}
}

func share(n, of int) float64 { return 100 * float64(n) / float64(max(1, of)) }

func each(n int, f func(int)) {
	var wg sync.WaitGroup
	next := make(chan int)
	for range runtime.GOMAXPROCS(0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				f(i)
			}
		}()
	}
	for i := range n {
		next <- i
	}
	close(next)
	wg.Wait()
}

func gateway(own []string) *lab.Lab {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok")
	})
	l, err := lab.New("enforce", app, nil)
	if err != nil {
		panic(err)
	}
	cfg := config.Default()
	cfg.Maze.Enabled = false // this is about refusals
	cfg.Upstream, cfg.Mode, cfg.App.OwnHosts = "http://site.invalid", "enforce", own
	if err := l.Guard.Apply(cfg); err != nil {
		panic(err)
	}
	return l
}

type record struct {
	Method, URL string
	Headers     map[string]any
	Data        any
}

// read decodes one record after the other; some files unpack to 700 MB.
func read(f *zip.File, limit int, use func(record)) {
	rc, err := f.Open()
	if err != nil {
		panic(err)
	}
	defer rc.Close()
	d := json.NewDecoder(bufio.NewReaderSize(rc, 1<<20))
	if _, err := d.Token(); err != nil {
		fmt.Fprintln(os.Stderr, "skipped", f.Name, err)
		return
	}
	for n := 0; d.More() && (limit == 0 || n < limit); n++ {
		var r record
		if err := d.Decode(&r); err != nil {
			fmt.Fprintln(os.Stderr, "stopped reading", f.Name, err)
			return
		}
		use(r)
	}
}

func (r record) host() string {
	for k, v := range r.Headers {
		if strings.EqualFold(k, "host") {
			return fmt.Sprint(v)
		}
	}
	return "www.example.com"
}

// wire writes the request as it would arrive on a connection.
func (r record) wire(host string) []byte {
	body := ""
	switch d := r.Data.(type) {
	case nil:
	case string:
		body = d
	default:
		b, _ := json.Marshal(d)
		body = string(b)
	}
	target := r.URL
	if _, rest, ok := strings.Cut(target, "://"); ok {
		_, p, _ := strings.Cut(rest, "/")
		target = "/" + p
	}
	target = strings.NewReplacer(" ", "%20", "\n", "%0A", "\r", "%0D", "\t", "%09").Replace(target)
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\n", r.Method, target, host)
	for k, v := range r.Headers {
		switch strings.ToLower(k) {
		case "host", "content-length", "connection", "transfer-encoding", "expect":
			continue
		}
		if !strings.HasPrefix(k, ":") {
			fmt.Fprintf(&b, "%s: %s\r\n", k, strings.NewReplacer("\r", " ", "\n", " ").Replace(fmt.Sprint(v)))
		}
	}
	if body != "" {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	b.WriteString("\r\n" + body)
	return b.Bytes()
}

func ask(g *lab.Lab, r record, host, ip string) int {
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(r.wire(host))))
	if err != nil {
		return http.StatusBadRequest // the web server in front of the gateway refuses it
	}
	req.RemoteAddr = ip + ":4000"
	w := httptest.NewRecorder()
	g.Guard.ServeHTTP(w, req)
	return w.Code
}
