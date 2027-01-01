package logs

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Journald is the name of a source that is not a file: the system log of
// systemd. Many distributions write logins nowhere else.
const Journald = "journald"

// usual lists where the common distributions keep the logs that Tameng reads.
var usual = []string{
	"/var/log/nginx/access.log", "/var/log/apache2/access.log", "/var/log/httpd/access_log", "/var/log/caddy/access.log", "/var/log/traefik/access.log",
	"/opt/homebrew/var/log/nginx/access.log", "/usr/local/var/log/nginx/access.log",
	"/var/log/auth.log", "/var/log/secure", "/var/log/ufw.log", "/var/log/mail.log", "/var/log/maillog", "/var/log/vsftpd.log",
}

// Discover finds the logs of this machine. locked names those that exist and
// that this user may not read.
func Discover() (files, locked []string) {
	system := false
	for _, p := range usual {
		f, err := os.Open(p)
		switch {
		case err == nil:
			f.Close()
			files = append(files, p)
			system = system || p == "/var/log/auth.log" || p == "/var/log/secure"
		case errors.Is(err, os.ErrPermission):
			locked = append(locked, p)
		}
	}
	if _, err := exec.LookPath("journalctl"); err == nil && !system {
		files = append(files, Journald)
	}
	return files, locked
}

// journald reads the system log through journalctl, which belongs to systemd,
// and starts it again if it ends.
func (r *Reader) journald(ctx context.Context, t *tally) {
	for ctx.Err() == nil {
		t.trouble(r.journalctl(ctx, t))
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
}

func (r *Reader) journalctl(ctx context.Context, t *tally) error {
	cmd := exec.CommandContext(ctx, "journalctl", "--follow", "--lines=0", "--output=short", "--no-pager")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var said strings.Builder
	cmd.Stderr = &limited{&said, 500}
	if err := cmd.Start(); err != nil {
		return err
	}
	t.trouble(nil)
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), maxLine)
	for sc.Scan() {
		// Further lines of one message are indented. Whoever chose their words did
		// not write them as the program that the first line names.
		if s := sc.Text(); !strings.HasPrefix(s, " ") {
			r.line(t, s)
		}
	}
	_ = cmd.Process.Kill() // it is of no use once its output cannot be read
	if err := cmd.Wait(); ctx.Err() == nil {
		if s := strings.TrimSpace(said.String()); s != "" {
			return errors.New("journalctl: " + s)
		}
		return errors.Join(errors.New("journalctl ended"), sc.Err(), err)
	}
	return nil
}

type limited struct {
	b    *strings.Builder
	left int
}

func (l *limited) Write(p []byte) (int, error) {
	n := min(len(p), l.left)
	l.b.Write(p[:n])
	l.left -= n
	return len(p), nil
}
