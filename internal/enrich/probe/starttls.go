package probe

import (
	"context"
	"net"
	"regexp"
	"strings"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// upgrade is how a protocol that starts in the clear goes on with TLS.
type upgrade struct {
	ask   string
	ready *regexp.Regexp // the answer of a server that's waiting for TLS now
}

var upgrades = map[string]upgrade{
	"smtp":  {"STARTTLS\r\n", re(`\A220[ -]`)},
	"imap":  {"a STARTTLS\r\n", re(`(?m)^a OK\b`)},
	"pop3":  {"STLS\r\n", re(`\A\+OK`)},
	"ftp":   {"AUTH TLS\r\n", re(`\A234[ -]`)},
	"sieve": {"STARTTLS\r\n", re(`\AOK\b`)},
}

// upgraded looks at the certificate of a server that has said its greeting on conn, if it can go
// on with TLS there. It closes the connection. Nobody signs in, and no mail is sent.
func (s *session) upgraded(ctx context.Context, conn net.Conn, service *enrichv1.Service) {
	defer func() { _ = conn.Close() }()
	how, ok := upgrades[service.GetProtocol()]
	if !ok {
		return
	}
	if service.GetProtocol() == "smtp" {
		// It only takes STARTTLS after a greeting, and says then what it can do.
		can := printable(ask1(conn, []byte("EHLO panoptes.invalid\r\n")))
		if !strings.HasPrefix(can, "250") {
			return
		}
		service.Data += "\n" + strings.TrimSpace(can)
		if !strings.Contains(strings.ToUpper(can), "STARTTLS") {
			return
		}
	}
	if how.ready.Match(ask1(conn, []byte(how.ask))) {
		service.Ssl = startTLS(ctx, s, conn)
	}
}
