// Command load measures the platform: it starts a server of its own in an
// empty directory, delivers invented logs over HTTP, and prints what the server
// did with them. The addresses and names in the logs belong to nobody.
//
//	go build -o bin/tameng ./cmd/tameng && go run ./tools/load
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var atOnce *int

const password = "a long passphrase for the test"

func main() {
	program := flag.String("server", "bin/tameng", "the program to measure")
	rates := flag.String("rates", "1000,5000,10000", "events in a second, one after the other")
	each := flag.Duration("each", 15*time.Second, "time for each step")
	atOnce = flag.Int("flood", 200_000, "events that are delivered at once")
	people := flag.Int("people", 20, "people who use the dashboard at the same time")
	flag.Parse()
	if err := run(*program, *rates, *each, *people); err != nil {
		fmt.Fprintln(os.Stderr, "load:", err)
		os.Exit(1)
	}
}

type site struct {
	url, key string
	admin    *http.Client
	pid      int
	sent     atomic.Int64
	fail     atomic.Int64
}

func run(program, rates string, each time.Duration, people int) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	dir, err := os.MkdirTemp("", "tameng-load-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	s, end, err := start(ctx, program, dir)
	if err != nil {
		return err
	}
	defer end()
	fmt.Printf("%s/%s, %d processors, %s\n\n", runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), time.Now().Format("2006-01-02"))

	fmt.Println("| Events a second | Processed a second | Delay p50 | p95 | p99 | Waiting at the end | Processors | Memory |")
	fmt.Println("| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
	for _, r := range strings.Split(rates, ",") {
		n, err := strconv.Atoi(r)
		if err != nil {
			return err
		}
		if err := s.step(ctx, r, n, each); err != nil {
			return err
		}
		if err := s.settle(ctx); err != nil {
			return err
		}
	}
	if err := s.flood(ctx, *atOnce); err != nil {
		return err
	}
	if s.fail.Load() > 0 {
		fmt.Printf("\n%d deliveries were refused and sent again.\n", s.fail.Load())
	}
	if err := s.dashboard(ctx, people, each); err != nil {
		return err
	}
	if err := s.attack(ctx); err != nil {
		return err
	}
	m, err := s.metrics(ctx)
	if err != nil {
		return err
	}
	// The server writes events of its own when something is wrong with it.
	var own struct {
		Items []struct{ Action, Message string }
		Total int64
	}
	if err := s.do(ctx, s.admin, "GET", "/events?dataset=tameng.health&limit=500", nil, &own); err != nil {
		return err
	}
	for _, e := range own.Items {
		fmt.Printf("\nThe server reports: %s: %s\n", e.Action, e.Message)
	}
	got := int64(m["tameng_events_processed_total"]) - int64(len(own.Items))
	fmt.Printf("\nSent %d records, processed %d, not understood %.0f, lost %d. The data directory has %.0f MB.\n", s.sent.Load(), got, m["tameng_events_failed_total"], s.sent.Load()-got, float64(size(dir))/1e6)
	if got != s.sent.Load() {
		return errors.New("some records are missing")
	}
	return nil
}

func start(ctx context.Context, program, dir string) (*site, func(), error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	addr := l.Addr().String()
	l.Close()
	conf := filepath.Join(dir, "server.json")
	b, _ := json.Marshal(map[string]any{"listen": addr, "data_dir": filepath.Join(dir, "data"), "tls": map[string]any{"off": true}})
	if err := os.WriteFile(conf, b, 0o600); err != nil {
		return nil, nil, err
	}
	c := exec.Command(program, "server", "run", "-config", conf)
	c.Env = append(os.Environ(), "TAMENG_SERVER_ADMIN_PASSWORD="+password)
	log, err := os.Create(filepath.Join(dir, "log"))
	if err != nil {
		return nil, nil, err
	}
	c.Stdout, c.Stderr = log, log
	if err := c.Start(); err != nil {
		return nil, nil, err
	}
	end := func() {
		_ = c.Process.Signal(syscall.SIGTERM)
		_ = c.Wait()
		log.Close()
	}
	s := &site{url: "http://" + addr + "/api/v1", pid: c.Process.Pid}
	for i := 0; ; i++ {
		if r, err := http.Get(s.url + "/health/ready"); err == nil {
			r.Body.Close()
			break
		}
		if i > 100 {
			end()
			b, _ := os.ReadFile(log.Name())
			return nil, nil, fmt.Errorf("the server did not start: %s", b)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if s.admin, err = s.login(ctx, password); err == nil {
		if err = s.do(ctx, s.admin, "POST", "/me/password", map[string]string{"old": password, "new": password + " 2"}, nil); err == nil {
			s.admin, err = s.login(ctx, password+" 2")
		}
	}
	var key struct{ Token string }
	if err == nil {
		err = s.do(ctx, s.admin, "POST", "/keys", map[string]string{"name": "load", "role": "ingest"}, &key)
	}
	if err != nil {
		end()
		return nil, nil, err
	}
	s.key = key.Token
	return s, end, nil
}

func (s *site) login(ctx context.Context, pass string) (*http.Client, error) {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: time.Minute, Transport: &http.Transport{MaxIdleConnsPerHost: 4}}
	return c, s.do(ctx, c, "POST", "/login", map[string]string{"name": "admin", "password": pass}, nil)
}

func (s *site) do(ctx context.Context, c *http.Client, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, s.url+path, body)
	if err != nil {
		return err
	}
	r.Header.Set("X-Tameng", "1")
	r.Header.Set("Content-Type", "application/json")
	res, err := c.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("%s %s: %s %s", method, path, res.Status, b)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

// record invents one line of an ordinary day: most are web requests, the rest
// logins, firewall messages and records of an application.
func record(b *bytes.Buffer, r *rand.Rand, now time.Time) {
	ip := fmt.Sprintf("198.%d.%d.%d", 18+r.IntN(2), r.IntN(200), 1+r.IntN(250))
	switch n := r.IntN(100); {
	case n < 70:
		fmt.Fprintf(b, "%s - - [%s] \"GET /product/%d?ref=%d HTTP/1.1\" 200 %d \"-\" \"Mozilla/5.0 (X11; Linux x86_64) Chrome/126.0\"\n", ip, now.Format("02/Jan/2006:15:04:05 -0700"), r.IntN(20000), r.IntN(1e6), 500+r.IntN(40000))
	case n < 80:
		fmt.Fprintf(b, "%s app-%d sshd[%d]: Accepted publickey for user%d from 10.0.%d.%d port %d ssh2: ED25519 SHA256:0000000000000000000000000000000000000000000\n", now.Format("Jan _2 15:04:05"), r.IntN(40), r.IntN(30000), r.IntN(300), r.IntN(20), 1+r.IntN(250), 30000+r.IntN(30000))
	case n < 90:
		fmt.Fprintf(b, "%s fw-1 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=%s DST=192.0.2.10 LEN=44 TTL=50 ID=%d PROTO=TCP SPT=%d DPT=%d WINDOW=1024 SYN URGP=0\n", now.Format("Jan _2 15:04:05"), ip, r.IntN(60000), 30000+r.IntN(30000), []int{22, 23, 443, 445, 3389}[r.IntN(5)])
	default:
		fmt.Fprintf(b, `{"@timestamp":"%s","event":{"category":"authentication","action":"login","outcome":"success"},"service":{"name":"shop"},"user":{"name":"customer%d"},"source":{"ip":"%s"}}`+"\n", now.UTC().Format(time.RFC3339Nano), r.IntN(50000), ip)
	}
}

// deliver sends n records in one request, and again until they are accepted.
func (s *site) deliver(ctx context.Context, c *http.Client, r *rand.Rand, n int) error {
	var plain, z bytes.Buffer
	now := time.Now()
	for range n {
		record(&plain, r, now)
	}
	w := gzip.NewWriter(&z)
	_, _ = w.Write(plain.Bytes())
	_ = w.Close()
	id := fmt.Sprintf("load-%016x", r.Uint64())
	for {
		q, err := http.NewRequestWithContext(ctx, "POST", s.url+"/ingest", bytes.NewReader(z.Bytes()))
		if err != nil {
			return err
		}
		q.Header.Set("Authorization", "Bearer "+s.key)
		q.Header.Set("Content-Encoding", "gzip")
		q.Header.Set("Idempotency-Key", id)
		res, err := c.Do(q)
		if err != nil {
			return err
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode/100 == 2 {
			s.sent.Add(int64(n))
			return nil
		}
		if res.StatusCode != 429 && res.StatusCode != 503 {
			return fmt.Errorf("ingest: %s %s", res.Status, b)
		}
		s.fail.Add(1)
		time.Sleep(200 * time.Millisecond)
	}
}

// send delivers rate events in a second from four senders until ctx ends.
func (s *site) send(ctx context.Context, rate int) error {
	const senders = 4
	errs := make(chan error, senders)
	for i := range senders {
		go func() {
			r := rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), uint64(i)))
			c := &http.Client{Timeout: time.Minute, Transport: &http.Transport{}}
			n, pause := max(1, rate/senders/10), time.Second/10
			next := time.Now()
			for ctx.Err() == nil {
				if err := s.deliver(context.WithoutCancel(ctx), c, r, n); err != nil {
					errs <- err
					return
				}
				next = next.Add(pause)
				if d := time.Until(next); d > 0 {
					time.Sleep(d)
				}
			}
			errs <- nil
		}()
	}
	var err error
	for range senders {
		err = errors.Join(err, <-errs)
	}
	return err
}

func (s *site) step(ctx context.Context, name string, rate int, d time.Duration) error {
	before, err := s.metrics(ctx)
	if err != nil {
		return err
	}
	cpu, _ := s.usage()
	begin := time.Now()
	c, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	if err := s.send(c, rate); err != nil {
		return err
	}
	after, err := s.metrics(ctx)
	if err != nil {
		return err
	}
	took := time.Since(begin).Seconds()
	cpu2, mem := s.usage()
	delay := diff(after, before, "tameng_event_delay_seconds_bucket")
	fmt.Printf("| %s | %.0f | %s | %s | %s | %.1f MB | %.1f | %.0f MB |\n", name, (after["tameng_events_processed_total"]-before["tameng_events_processed_total"])/took,
		delay.at(.5), delay.at(.95), delay.at(.99), after["tameng_queue_bytes"]/1e6, (cpu2-cpu)/took, mem/1e6)
	return ctx.Err()
}

// flood delivers many events as fast as the server takes them, and waits until
// all are processed.
func (s *site) flood(ctx context.Context, n int) error {
	const senders, each = 4, 2000
	cpu, _ := s.usage()
	begin := time.Now()
	var left atomic.Int64
	left.Store(int64(n))
	errs := make(chan error, senders)
	for i := range senders {
		go func() {
			r, c := rand.New(rand.NewPCG(uint64(n), uint64(i))), &http.Client{Timeout: time.Minute, Transport: &http.Transport{}}
			for left.Add(-each) >= 0 {
				if err := s.deliver(ctx, c, r, each); err != nil {
					errs <- err
					return
				}
			}
			errs <- nil
		}()
	}
	var err error
	for range senders {
		err = errors.Join(err, <-errs)
	}
	if err != nil {
		return err
	}
	taken := time.Since(begin)
	if err := s.settle(ctx); err != nil {
		return err
	}
	all := time.Since(begin)
	cpu2, mem := s.usage()
	fmt.Printf("\n%d events at once: accepted and safe on the disk after %.1f s, all processed after %.1f s, which is %.0f a second (%.1f processors, %.0f MB of memory).\n", n, taken.Seconds(), all.Seconds(), float64(n)/all.Seconds(), (cpu2-cpu)/all.Seconds(), mem/1e6)
	return nil
}

// settle waits until nothing is left in the queue.
func (s *site) settle(ctx context.Context) error {
	begin := time.Now()
	for ctx.Err() == nil {
		m, err := s.metrics(ctx)
		if err != nil {
			return err
		}
		if int64(m["tameng_events_processed_total"]+m["tameng_events_repeated_total"]+m["tameng_events_failed_total"]) >= s.sent.Load() {
			return nil
		}
		if time.Since(begin) > 2*time.Minute {
			return errors.New("the queue does not become empty")
		}
		time.Sleep(50 * time.Millisecond)
	}
	return ctx.Err()
}

// dashboard lets people open pages while 1,000 events arrive in a second.
func (s *site) dashboard(ctx context.Context, people int, d time.Duration) error {
	c, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	from := time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339)
	pages := []struct{ name, path string }{
		{"Overview", "/overview"},
		{"Incidents", "/incidents?limit=50"},
		{"Alerts", "/alerts?limit=50"},
		{"Latest events", "/events?limit=100"},
		{"Events of an address", "/events?limit=100&src=198.18.7.7"},
		{"Events with a text", "/events?limit=100&q=customer77&from=" + from},
		{"Rules", "/rules"},
		{"Health", "/system"},
	}
	times := make([][]time.Duration, len(pages))
	var mu sync.Mutex
	var wg sync.WaitGroup
	var first atomic.Pointer[error]
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := s.send(c, 1000); err != nil {
			first.CompareAndSwap(nil, &err)
		}
	}()
	for i := range people {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := i; c.Err() == nil; k++ {
				p := k % len(pages)
				t := time.Now()
				if err := s.do(ctx, s.admin, "GET", pages[p].path, nil, nil); err != nil {
					first.CompareAndSwap(nil, &err)
					return
				}
				mu.Lock()
				times[p] = append(times[p], time.Since(t))
				mu.Unlock()
				time.Sleep(200 * time.Millisecond)
			}
		}()
	}
	wg.Wait()
	if e := first.Load(); e != nil {
		return *e
	}
	m, err := s.metrics(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("\n%d people open pages without a break of more than 0.2 s, while 1,000 events arrive in a second and %.0f are stored:\n\n| Page | Requests | p50 | p95 | p99 |\n| --- | ---: | ---: | ---: | ---: |\n", people, m["tameng_events_processed_total"])
	for i, p := range pages {
		l := times[i]
		slices.Sort(l)
		if len(l) == 0 {
			continue
		}
		q := func(x float64) string { return ms(l[min(len(l)-1, int(x*float64(len(l))))]) }
		fmt.Printf("| %s | %d | %s | %s | %s |\n", p.name, len(l), q(.5), q(.95), q(.99))
	}
	return nil
}

// attack measures the time from the last line of an attack to the alert, while
// 1,000 events arrive in a second.
func (s *site) attack(ctx context.Context) error {
	c, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- s.send(c, 1000) }()
	var all []time.Duration
	for i := range 20 {
		ip := fmt.Sprintf("203.0.113.%d", 10+i)
		var b strings.Builder
		for k := range 12 {
			fmt.Fprintf(&b, "%s web-1 sshd[%d]: Failed password for root from %s port %d ssh2\n", time.Now().Add(time.Duration(k-12)*time.Second).Format("Jan _2 15:04:05"), 2000+k, ip, 40000+k)
		}
		q, err := http.NewRequestWithContext(ctx, "POST", s.url+"/ingest", strings.NewReader(b.String()))
		if err != nil {
			cancel()
			return err
		}
		q.Header.Set("Authorization", "Bearer "+s.key)
		t := time.Now()
		res, err := http.DefaultClient.Do(q)
		if err != nil {
			cancel()
			return err
		}
		res.Body.Close()
		s.sent.Add(12)
		for {
			var out struct{ Total int }
			if err := s.do(ctx, s.admin, "GET", "/alerts?src="+ip, nil, &out); err != nil {
				cancel()
				return err
			}
			if out.Total > 0 {
				all = append(all, time.Since(t))
				break
			}
			if time.Since(t) > 30*time.Second {
				cancel()
				return fmt.Errorf("the attack from %s was not noticed", ip)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	cancel()
	if err := <-done; err != nil {
		return err
	}
	slices.Sort(all)
	fmt.Printf("\n%d SSH brute force attacks between ordinary events: all noticed; from the delivery to the alert in the interface %s in the middle, %s at most.\n", len(all), ms(all[len(all)/2]), ms(all[len(all)-1]))
	return s.settle(ctx)
}

func ms(d time.Duration) string { return fmt.Sprintf("%.1f ms", float64(d.Microseconds())/1000) }

// metrics reads what the server tells Prometheus. Lines without labels are
// kept by name, buckets with their limit.
func (s *site) metrics(ctx context.Context) (map[string]float64, error) {
	r, err := http.NewRequestWithContext(ctx, "GET", strings.TrimSuffix(s.url, "/api/v1")+"/metrics", nil)
	if err != nil {
		return nil, err
	}
	res, err := s.admin.Do(r)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("metrics: %s", res.Status)
	}
	out := map[string]float64{}
	for sc := bufio.NewScanner(res.Body); sc.Scan(); {
		if k, v, ok := strings.Cut(sc.Text(), " "); ok && !strings.HasPrefix(k, "#") {
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				out[k] = f
			}
		}
	}
	return out, nil
}

type bucket struct{ limit, n float64 }
type buckets []bucket

func diff(after, before map[string]float64, name string) (out buckets) {
	for k, v := range after {
		if l, ok := strings.CutPrefix(k, name+`{le="`); ok {
			limit := 1e9
			if f, err := strconv.ParseFloat(strings.TrimSuffix(l, `"}`), 64); err == nil {
				limit = f
			}
			out = append(out, bucket{limit, v - before[k]})
		}
	}
	slices.SortFunc(out, func(a, b bucket) int { return int((a.limit - b.limit) * 1e6) })
	return out
}

func (b buckets) at(q float64) string {
	if len(b) == 0 || b[len(b)-1].n == 0 {
		return "none"
	}
	for i, x := range b {
		if x.n >= q*b[len(b)-1].n {
			if x.limit == 1e9 {
				return fmt.Sprintf("over %g s", b[i-1].limit)
			}
			if x.limit < 1 {
				return fmt.Sprintf("under %g ms", x.limit*1000)
			}
			return fmt.Sprintf("under %g s", x.limit)
		}
	}
	return "?"
}

// usage asks the system for the processor time and the memory of the server.
func (s *site) usage() (cpu, mem float64) {
	b, err := exec.Command("ps", "-o", "time=,rss=", "-p", strconv.Itoa(s.pid)).Output()
	if err != nil {
		return 0, 0
	}
	f := strings.Fields(string(b))
	if len(f) != 2 {
		return 0, 0
	}
	for _, p := range strings.Split(strings.ReplaceAll(f[0], "-", ":"), ":") {
		x, _ := strconv.ParseFloat(p, 64)
		cpu = cpu*60 + x
	}
	mem, _ = strconv.ParseFloat(f[1], 64)
	return cpu, mem * 1024
}

func size(dir string) (n int64) {
	_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if i, err := d.Info(); err == nil {
				n += i.Size()
			}
		}
		return nil
	})
	return n
}
