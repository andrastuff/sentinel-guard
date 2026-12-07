// Package sink mengirim notifikasi ke manusia (email, Telegram) dan ping dead-man.
package sink

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/andrastuff/sentinel-guard/internal/config"
)

// Sender mengirim satu pesan (subjek + teks polos).
type Sender interface {
	Name() string
	Send(ctx context.Context, subject, body string) error
}

type Email struct {
	cfg config.Email
}

func NewEmail(cfg config.Email) *Email { return &Email{cfg: cfg} }

func (e *Email) Name() string { return "email" }

// Send mengirim lewat SMTP. Pesan error tidak memuat kredensial.
func (e *Email) Send(ctx context.Context, subject, body string) error {
	addr := net.JoinHostPort(e.cfg.Host, strconv.Itoa(e.cfg.Port))
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(30 * time.Second)
	}
	dialer := &net.Dialer{Deadline: deadline}
	tlsConfig := &tls.Config{ServerName: e.cfg.Host, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	var err error
	if e.cfg.TLS == "tls" {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, tlsConfig)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp connect %s: %w", addr, scrubErr(err))
	}
	_ = conn.SetDeadline(deadline)
	client, err := smtp.NewClient(conn, e.cfg.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("smtp greeting: %w", scrubErr(err))
	}
	defer client.Close()
	if e.cfg.TLS == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("smtp server does not offer STARTTLS")
		}
		if err := client.StartTLS(tlsConfig); err != nil {
			return fmt.Errorf("smtp starttls: %w", scrubErr(err))
		}
	}
	if e.cfg.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", e.cfg.Username, e.cfg.Password, e.cfg.Host)); err != nil {
			return errors.New("smtp authentication failed (periksa SMTP_USERNAME/SMTP_PASSWORD)")
		}
	}
	if err := client.Mail(envelope(e.cfg.From)); err != nil {
		return fmt.Errorf("smtp MAIL FROM: %w", scrubErr(err))
	}
	for _, to := range e.cfg.To {
		if err := client.Rcpt(envelope(to)); err != nil {
			return fmt.Errorf("smtp RCPT TO: %w", scrubErr(err))
		}
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA: %w", scrubErr(err))
	}
	if _, err := w.Write(e.message(subject, body)); err != nil {
		w.Close()
		return fmt.Errorf("smtp write: %w", scrubErr(err))
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp DATA end: %w", scrubErr(err))
	}
	return client.Quit()
}

func (e *Email) message(subject, body string) []byte {
	var id [12]byte
	_, _ = rand.Read(id[:])
	domain := "sentinel-guard.local"
	if _, d, ok := strings.Cut(envelope(e.cfg.From), "@"); ok {
		domain = d
	}
	headers := []string{
		"From: " + headerAddr(e.cfg.From),
		"To: " + strings.Join(e.cfg.To, ", "),
		"Subject: " + mime.QEncoding.Encode("utf-8", subject),
		"Date: " + time.Now().Format(time.RFC1123Z),
		"Message-ID: <" + hex.EncodeToString(id[:]) + "@" + domain + ">",
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"Content-Transfer-Encoding: 8bit",
		"Auto-Submitted: auto-generated",
		"X-Sentinel-Guard: alert",
	}
	// Normalisasi CRLF dan hindari baris "." tunggal yang mengakhiri DATA.
	body = strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")
	body = strings.ReplaceAll(body, "\r\n.", "\r\n..")
	return []byte(strings.Join(headers, "\r\n") + "\r\n\r\n" + body)
}

// scrubErr menghilangkan detail yang bisa memuat kredensial/URL dari error jaringan.
func scrubErr(err error) error {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return errors.New("timeout")
	}
	msg := err.Error()
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return errors.New(msg)
}

// envelope mengembalikan alamat saja ("a@b.c") untuk MAIL FROM/RCPT TO;
// "Nama <a@b.c>" hanya boleh di header, bukan di amplop SMTP.
func envelope(addr string) string {
	if a, err := mail.ParseAddress(addr); err == nil {
		return a.Address
	}
	return strings.TrimSpace(addr)
}

// headerAddr menulis alamat untuk header From dengan nama yang di-encode bila perlu.
func headerAddr(addr string) string {
	if a, err := mail.ParseAddress(addr); err == nil {
		return a.String()
	}
	return addr
}
