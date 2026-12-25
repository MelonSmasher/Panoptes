// Package email delivers alerts by SMTP.
//
// It always uses TLS, and checks the server's certificate: either from the start, or after
// STARTTLS. A server that doesn't offer it gets nothing.
package email

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

// The ways to use TLS.
const (
	// TLS is there from the start. The port is usually 465.
	TLS = "tls"
	// StartTLS begins in plain text, and then insists on TLS. The port is usually 587.
	StartTLS = "starttls"
)

const (
	// timeout is for everything that it takes to hand over one message.
	timeout = time.Minute
	// maxRecipients is per channel. For more people, there are mailing lists.
	maxRecipients = 50
	// maxSubject is in characters.
	maxSubject = 150
)

// Config says how a channel's alerts get to people.
type Config struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	// Security is TLS or StartTLS.
	Security string `json:"security"`
	// Username signs in. Empty means that the server takes messages without.
	Username string `json:"username,omitempty"`
	// From is an address, with or without a name: Panoptes <panoptes@example.com>
	From string `json:"from"`
	// Recipients are plain addresses. Each one gets a message of its own.
	Recipients []string `json:"recipients"`
}

var hostname = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// Validate says what's wrong with it, for people to read.
func (c Config) Validate() error {
	switch {
	case !hostname.MatchString(c.Host) && net.ParseIP(c.Host) == nil:
		return errors.New("the mail server has to be a name such as mail.example.com, or an address")
	case c.Port < 1 || c.Port > 65535:
		return errors.New("the port has to be between 1 and 65535. It's usually 465 or 587")
	case c.Security != TLS && c.Security != StartTLS:
		return errors.New("the connection has to use TLS or STARTTLS")
	case strings.ContainsAny(c.Username, "\x00\r\n") || len(c.Username) > 320:
		return errors.New("that isn't a user name")
	case len(c.Recipients) == 0:
		return errors.New("at least one recipient is needed")
	case len(c.Recipients) > maxRecipients:
		return fmt.Errorf("a channel can have at most %d recipients", maxRecipients)
	}
	if _, err := parseAddress(c.From); err != nil {
		return fmt.Errorf("the sender: %w", err)
	}
	for i, r := range c.Recipients {
		a, err := parseAddress(r)
		if err != nil {
			return fmt.Errorf("a recipient: %w", err)
		}
		if a.Address != r {
			return errors.New("recipients have to be plain addresses, without a name")
		}
		if slices.Contains(c.Recipients[:i], r) {
			return errors.New("a recipient is there twice")
		}
	}
	return nil
}

// ValidatePassword says what's wrong with a password for this configuration.
func (c Config) ValidatePassword(password string) error {
	switch {
	case c.Username == "" && password != "":
		return errors.New("a password needs a user name")
	case c.Username != "" && password == "":
		return errors.New("the user name needs a password")
	case strings.Contains(password, "\x00") || len(password) > 1024:
		return errors.New("that can't be used as a password")
	}
	return nil
}

// address is what every mail server takes, without quotes or anything but ASCII.
var address = regexp.MustCompile(`^[A-Za-z0-9.!#$%&'*+/=?^_{|}~-]{1,64}@[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

func parseAddress(s string) (*mail.Address, error) {
	a, err := mail.ParseAddress(s)
	if err != nil || !address.MatchString(a.Address) || alert.Visible(s) != s {
		return nil, errors.New("that isn't an e-mail address")
	}
	return a, nil
}

// Sender delivers alerts.
type Sender struct {
	guard *outbound.Guard
}

// NewSender returns a Sender that connects through the guard.
func NewSender(g *outbound.Guard) *Sender { return &Sender{guard: g} }

// Send delivers an alert to one of the recipients. It returns the status of the server's
// answer. The error is a Failure.
func (s *Sender) Send(ctx context.Context, c Config, password, recipient string, a *alert.Alert) (code int, err error) {
	if err := c.Validate(); err != nil {
		return 0, &outbound.Failure{Reason: err.Error(), Permanent: true}
	}
	msg, err := compose(c, recipient, a)
	if err != nil {
		return 0, &outbound.Failure{Reason: "the alert can't be written as a message", Permanent: true, Err: err}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := s.send(ctx, c, password, recipient, msg); err != nil {
		if ctx.Err() != nil {
			err = errors.Join(ctx.Err(), err) // the connection was closed because of it
		}
		f := failed(err)
		return f.Code, f
	}
	return 250, nil
}

func failed(err error) *outbound.Failure {
	var answer *textproto.Error
	var f *outbound.Failure
	if !errors.As(err, &f) && errors.As(err, &answer) {
		f = outbound.Answered(answer.Code, answer.Code >= 500)
		switch answer.Code {
		case 530, 534, 535, 538:
			f.Reason += ": it didn't accept the user name and password"
		case 550, 551, 553:
			f.Reason += ": it didn't accept the sender or the recipient"
		}
		f.Err = err
		return f
	}
	return outbound.Failed(err)
}

func (s *Sender) send(ctx context.Context, c Config, password, recipient string, msg []byte) error {
	conn, err := s.guard.DialContext(ctx, "tcp", net.JoinHostPort(c.Host, strconv.Itoa(c.Port)))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	if c.Security == TLS {
		secure := tls.Client(conn, s.guard.TLS(c.Host))
		if err := secure.HandshakeContext(ctx); err != nil {
			return err
		}
		conn = secure
	}
	client, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		return err
	}
	from, err := parseAddress(c.From)
	if err != nil {
		return err
	}
	if err := client.Hello(domain(from)); err != nil {
		return err
	}
	if c.Security == StartTLS {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return &outbound.Failure{Reason: "the server doesn't offer STARTTLS, so nothing was sent", Permanent: true}
		}
		if err := client.StartTLS(s.guard.TLS(c.Host)); err != nil {
			return err
		}
	}
	if _, encrypted := client.TLSConnectionState(); !encrypted {
		return &outbound.Failure{Reason: "the connection isn't encrypted, so nothing was sent", Permanent: true}
	}
	if c.Username != "" {
		auth, err := signIn(client, c, password)
		if err != nil {
			return err
		}
		if err := client.Auth(auth); err != nil {
			return err
		}
	}
	if err := client.Mail(from.Address); err != nil {
		return err
	}
	if err := client.Rcpt(recipient); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	_ = client.Quit() // the server has the message, whatever it says now
	return nil
}

// signIn picks a way to sign in. The connection is encrypted, so sending the password is fine.
func signIn(client *smtp.Client, c Config, password string) (smtp.Auth, error) {
	_, list := client.Extension("AUTH")
	offered := strings.Fields(strings.ToUpper(list))
	switch {
	case slices.Contains(offered, "PLAIN"):
		return smtp.PlainAuth("", c.Username, password, c.Host), nil
	case slices.Contains(offered, "LOGIN"):
		return &login{c.Username, password}, nil
	}
	return nil, &outbound.Failure{Reason: "the server offers no way to sign in with a password", Permanent: true}
}

// login is the LOGIN mechanism, which some servers have instead of PLAIN.
type login struct{ username, password string }

func (l *login) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS {
		return "", nil, errors.New("the connection isn't encrypted")
	}
	return "LOGIN", nil, nil
}

func (l *login) Next(challenge []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimRight(string(challenge), ": ")) {
	case "username", "user name":
		return []byte(l.username), nil
	case "password":
		return []byte(l.password), nil
	}
	return nil, errors.New("the server asked for something else than the user name and the password")
}

func domain(a *mail.Address) string { return a.Address[strings.LastIndexByte(a.Address, '@')+1:] }

// compose writes the message. It's the same for every attempt.
func compose(c Config, recipient string, a *alert.Alert) ([]byte, error) {
	from, err := parseAddress(c.From)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	parts := multipart.NewWriter(&b)
	if err := parts.SetBoundary("panoptes-" + a.ID); err != nil {
		return nil, err
	}
	for _, h := range [][2]string{
		{"From", from.String()},
		{"To", (&mail.Address{Address: recipient}).String()},
		{"Subject", encodeHeader(shorten("[Panoptes] " + a.Subject()))},
		{"Date", a.CreatedAt.UTC().Format(time.RFC1123Z)},
		{"Message-ID", "<" + a.ID + "@" + domain(from) + ">"},
		{"MIME-Version", "1.0"},
		{"Auto-Submitted", "auto-generated"},
		{"Content-Type", `multipart/alternative; boundary="` + parts.Boundary() + `"`},
	} {
		b.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	b.WriteString("\r\n")

	page := `<!doctype html><html><head><meta charset="utf-8"><title>` + html.EscapeString(a.Subject()) +
		`</title></head><body style="font-family: sans-serif">` + a.HTML(0) + `</body></html>`
	for _, p := range [][2]string{{"text/plain", a.Plain(0)}, {"text/html", page}} {
		w, err := parts.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {p[0] + "; charset=utf-8"},
			"Content-Transfer-Encoding": {"quoted-printable"},
		})
		if err != nil {
			return nil, err
		}
		q := quotedprintable.NewWriter(w)
		if _, err := q.Write([]byte(p[1])); err != nil {
			return nil, err
		}
		if err := q.Close(); err != nil {
			return nil, err
		}
	}
	if err := parts.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func shorten(s string) string {
	if utf8.RuneCountInString(s) <= maxSubject {
		return s
	}
	return string([]rune(s)[:maxSubject-1]) + "…"
}

// encodeHeader encodes a header's text by RFC 2047, unless it's plain ASCII. Package mime does
// that too, but it lets text through that looks encoded already. A hostname could say
// something in there that was never checked.
func encodeHeader(s string) string {
	plain := !strings.Contains(s, "=?")
	for _, r := range s {
		plain = plain && r >= ' ' && r <= '~'
	}
	if plain {
		return s
	}
	const most = 45 // bytes, which make 60 of base64. A word can have 75, with what's around it.
	var words []string
	for s != "" {
		n := 0
		for n < len(s) {
			_, size := utf8.DecodeRuneInString(s[n:])
			if n+size > most {
				break
			}
			n += size
		}
		words = append(words, "=?utf-8?b?"+base64.StdEncoding.EncodeToString([]byte(s[:n]))+"?=")
		s = s[n:]
	}
	return strings.Join(words, "\r\n ")
}
