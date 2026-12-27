package intel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	maxAnswer = 64 << 20
	agentName = "Tameng"
)

// ErrPrivate is returned when an address given by an operator leads into the
// own network.
var ErrPrivate = errors.New("the address belongs to a private network, which must be allowed in the configuration first")

// Client makes an HTTP client for addresses that people have entered. It
// refuses to connect to the own network, also when a public name points there
// or a redirect leads there, unless the operator has allowed that network in
// the configuration file.
func Client(allowed []netip.Prefix, timeout time.Duration) *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address) // the address that was resolved, right before connecting
		if err != nil {
			return err
		}
		a := ap.Addr().Unmap().WithZone("")
		if public(a) {
			return nil
		}
		for _, p := range allowed {
			if p.Contains(a) {
				return nil
			}
		}
		return ErrPrivate
	}}
	return &http.Client{Timeout: timeout,
		Transport: &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 60 * time.Second, MaxIdleConns: 20, IdleConnTimeout: 90 * time.Second, ForceAttemptHTTP2: true},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if r.URL.Host != via[0].URL.Host || r.URL.Scheme != "https" && via[0].URL.Scheme == "https" {
				return errors.New("a redirect to another host would hand over the credentials") // seen by the operator, who can enter the new address
			}
			return nil
		}}
}

// CheckURL refuses addresses that cannot be fetched.
func CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("this is not a complete address")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("only http and https are possible")
	}
	if u.User != nil {
		return errors.New("credentials belong into the field for the secret, not into the address")
	}
	return nil
}

// Later says that a service wants to be asked again after a time.
type Later struct {
	Status int
	Wait   time.Duration
}

func (l *Later) Error() string {
	return fmt.Sprintf("the service answered %d and wants a pause of %s", l.Status, l.Wait.Round(time.Second))
}

var errUnchanged = errors.New("not modified")

// get fetches an answer and limits its size.
func get(ctx context.Context, c *http.Client, r *http.Request) ([]byte, http.Header, error) {
	r = r.WithContext(ctx)
	r.Header.Set("User-Agent", agentName)
	res, err := c.Do(r)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) { // the address may contain a key
			err = u.Err
		}
		return nil, nil, err
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusNotModified:
		return nil, res.Header, errUnchanged
	case res.StatusCode == http.StatusTooManyRequests || res.StatusCode == http.StatusServiceUnavailable:
		wait := 15 * time.Minute
		if s, err := strconv.Atoi(strings.TrimSpace(res.Header.Get("Retry-After"))); err == nil && s > 0 {
			wait = min(time.Duration(s)*time.Second, 24*time.Hour)
		} else if t, err := http.ParseTime(res.Header.Get("Retry-After")); err == nil {
			wait = min(max(time.Until(t), time.Second), 24*time.Hour)
		}
		return nil, res.Header, &Later{res.StatusCode, wait}
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		return nil, res.Header, fmt.Errorf("the service refused the credentials (%d)", res.StatusCode)
	case res.StatusCode == http.StatusNotFound:
		return nil, res.Header, errNotFound
	case res.StatusCode < 200 || res.StatusCode > 299:
		return nil, res.Header, fmt.Errorf("the service answered %d", res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err != nil {
		return nil, res.Header, err
	}
	if len(b) > maxAnswer {
		return nil, res.Header, fmt.Errorf("the answer is longer than %d MiB", maxAnswer>>20)
	}
	return b, res.Header, nil
}

var errNotFound = errors.New("the service answered 404")
