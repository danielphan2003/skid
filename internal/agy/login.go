package agy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Login is one run of `agy acp --login`: agy prints a Google sign-in link and
// reads the authorization code (or the page URL it lands on) from stdin.
type Login struct {
	Account string
	URL     string
	State   string

	cmd   *exec.Cmd
	stdin io.WriteCloser
	done  chan struct{}
	err   error
	once  sync.Once
	out   *tailBuffer
}

var loginURLPattern = regexp.MustCompile(`https://accounts\.google\.com/\S+`)

// NewAccountName returns a fresh account directory name.
func NewAccountName() string { return "a" + randomHex(6) }

// StartLogin starts agy's sign-in for account name and returns once agy has
// printed its link.
func (m *Manager) StartLogin(ctx context.Context, name string) (*Login, error) {
	a, err := m.account(name)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(a.home, 0o700); err != nil {
		return nil, err
	}
	cmd := exec.Command(m.Binary, "acp", "--login")
	cmd.Dir = a.home
	cmd.Env = append(a.env(), "TERM=dumb")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	l := &Login{Account: name, cmd: cmd, stdin: stdin, done: make(chan struct{}), out: newTailBuffer(2048)}
	cmd.Stderr = l.out
	if err = cmd.Start(); err != nil {
		return nil, fmt.Errorf("agy: start login: %w", err)
	}
	found := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
		sent := false
		for scanner.Scan() {
			line := scanner.Text()
			_, _ = l.out.Write([]byte(line + "\n"))
			if !sent {
				if u := loginURLPattern.FindString(line); u != "" {
					found <- u
					sent = true
				}
			}
		}
		l.finish(cmd.Wait())
	}()
	select {
	case u := <-found:
		l.URL = u
		if parsed, errParse := url.Parse(u); errParse == nil {
			l.State = parsed.Query().Get("state")
		}
		return l, nil
	case <-l.done:
		return nil, fmt.Errorf("agy login exited before printing a link: %s", l.out.String())
	case <-time.After(30 * time.Second):
		l.Cancel()
		return nil, errors.New("agy login printed no link within 30s")
	case <-ctx.Done():
		l.Cancel()
		return nil, ctx.Err()
	}
}

func (l *Login) finish(err error) {
	l.once.Do(func() {
		l.err = err
		close(l.done)
	})
}

// Submit passes the authorization code, or the full URL of the page Google's
// redirect lands on, to agy.
func (l *Login) Submit(codeOrURL string) error {
	codeOrURL = strings.TrimSpace(codeOrURL)
	if codeOrURL == "" || strings.ContainsAny(codeOrURL, "\r\n") {
		return errors.New("agy login: empty or multi-line code")
	}
	_, err := io.WriteString(l.stdin, codeOrURL+"\n")
	return err
}

// Wait blocks until agy exits, ctx ends or timeout passes, and reports
// whether the login landed.
func (l *Login) Wait(ctx context.Context, m *Manager, timeout time.Duration) error {
	select {
	case <-l.done:
	case <-ctx.Done():
		l.Cancel()
		return ctx.Err()
	case <-time.After(timeout):
		l.Cancel()
		return errors.New("agy login timed out")
	}
	if l.err != nil {
		return fmt.Errorf("agy login failed: %v: %s", l.err, l.out.String())
	}
	if !m.SignedIn(l.Account) {
		return fmt.Errorf("agy login finished without a token: %s", l.out.String())
	}
	return nil
}

// Cancel stops the login.
func (l *Login) Cancel() {
	_ = l.stdin.Close()
	if l.cmd.Process != nil {
		_ = l.cmd.Process.Kill()
	}
}

// LoginInteractive runs agy's sign-in on the caller's terminal.
func (m *Manager) LoginInteractive(name string) error {
	a, err := m.account(name)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(a.home, 0o700); err != nil {
		return err
	}
	cmd := exec.Command(m.Binary, "acp", "--login")
	cmd.Dir = a.home
	term := os.Getenv("TERM")
	if term == "" {
		term = "xterm"
	}
	cmd.Env = append(a.env(), "TERM="+term)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err = cmd.Run(); err != nil {
		return fmt.Errorf("agy login: %w", err)
	}
	if !a.signedIn() {
		return errors.New("agy login finished without a token")
	}
	return nil
}
