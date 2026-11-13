package skidusers

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"strings"
	"time"
)

// Environment for sign-in mail. Without SKID_PANEL_URL or SKID_SMTP_URL no
// mail is sent; the admin can still copy a user's sign-in link.
const (
	// PanelURLEnv is the dashboard's base URL, such as
	// https://skid.example.ts.net:8317. Sign-in links point there, never at a
	// host taken from a request.
	PanelURLEnv = "SKID_PANEL_URL"
	// SMTPURLEnv is smtp://user:password@host:587 (STARTTLS) or
	// smtps://user:password@host:465 (TLS).
	SMTPURLEnv = "SKID_SMTP_URL"
	// MailFromEnv is the From address, such as "skid <skid@example.com>".
	MailFromEnv = "SKID_MAIL_FROM"
)

// SignInLink returns the dashboard link that redeems token, or "" when the
// dashboard URL is not configured.
func SignInLink(token string) string {
	base := strings.TrimRight(strings.TrimSpace(os.Getenv(PanelURLEnv)), "/")
	u, err := url.Parse(base)
	if base == "" || err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ""
	}
	// The token sits in the fragment, so it never reaches a server log.
	return base + "/management.html#/account?token=" + url.QueryEscape(token)
}

type mailer struct {
	smtpURL *url.URL
	from    *mail.Address
}

func mailerFromEnv() (*mailer, error) {
	raw := strings.TrimSpace(os.Getenv(SMTPURLEnv))
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "smtp" && u.Scheme != "smtps") || u.Hostname() == "" {
		return nil, fmt.Errorf("%s must be smtp://user:password@host:port or smtps://...", SMTPURLEnv)
	}
	from, err := mail.ParseAddress(strings.TrimSpace(os.Getenv(MailFromEnv)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", MailFromEnv, err)
	}
	return &mailer{smtpURL: u, from: from}, nil
}

func (m *mailer) sendSignIn(to, link string) error {
	body := "Hi,\r\n\r\nUse this link to sign in to skid. It works once, for 15 minutes:\r\n\r\n" + link +
		"\r\n\r\nIf you did not ask to sign in, ignore this email.\r\n"
	msg := strings.Join([]string{
		"From: " + m.from.String(),
		"To: " + to,
		"Subject: Sign in to skid",
		"Date: " + time.Now().Format(time.RFC1123Z),
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"",
		body,
	}, "\r\n")
	return m.send(to, []byte(msg))
}

func (m *mailer) send(to string, msg []byte) error {
	host := m.smtpURL.Hostname()
	port := m.smtpURL.Port()
	if port == "" {
		port = "587"
		if m.smtpURL.Scheme == "smtps" {
			port = "465"
		}
	}
	addr := net.JoinHostPort(host, port)
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	var err error
	if m.smtpURL.Scheme == "smtps" {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	// The whole exchange gets one deadline, so a stalled mail server cannot
	// hold a sign-in mail forever.
	if err = conn.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		_ = conn.Close()
		return err
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer func() { _ = c.Close() }()
	if m.smtpURL.Scheme == "smtp" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fmt.Errorf("%s does not offer STARTTLS", host)
		}
		if err = c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	if user := m.smtpURL.User; user != nil {
		password, _ := user.Password()
		if err = c.Auth(smtp.PlainAuth("", user.Username(), password, host)); err != nil {
			return err
		}
	}
	if err = c.Mail(m.from.Address); err != nil {
		return err
	}
	if err = c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err = w.Write(msg); err != nil {
		_ = w.Close()
		return err
	}
	if err = w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
