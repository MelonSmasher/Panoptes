package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"regexp"
	"strings"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

// greeted recognises a service by what it said by itself. SSH servers get asked for more, and the
// ones that can go on with TLS for their certificates.
func (s *session) greeted(ctx context.Context) *enrichv1.Service {
	if len(s.heard) == 0 {
		return nil
	}
	// Where nothing may be sent, what it has said has to do.
	mute := s.mute || dial.ReadOnly(s.to.Port())
	if mute && sshStart.Match(s.heard) {
		service := sshGreeting(s.heard)
		s.hangUp()
		return service
	}
	if sshStart.Match(s.heard) {
		conn, err := s.connect(ctx)
		if err != nil {
			return nil
		}
		return askSSH(ctx, conn)
	}
	heard, conn := s.heard, s.conn
	s.heard, s.conn = nil, nil
	service := byGreeting(s.to.Port(), heard)
	if service == nil {
		_ = conn.Close()
		return &enrichv1.Service{Data: printable(heard)}
	}
	if mute {
		_ = conn.Close()
		return service
	}
	s.upgraded(ctx, conn, service)
	return service
}

// sshGreeting is what the greeting of an SSH server says by itself.
func sshGreeting(b []byte) *enrichv1.Service {
	service := &enrichv1.Service{Protocol: "ssh", Ssh: &enrichv1.Ssh{}}
	service.Data, _ = sshBanner(b)
	identify(service, service.GetData(), sshServers)
	return service
}

// greeter is a protocol where the server speaks first, in lines of text.
type greeter struct {
	protocol string
	pattern  *regexp.Regexp
	servers  []software
}

func re(s string) *regexp.Regexp { return regexp.MustCompile(`(?i)` + s) }

var greeters = []greeter{
	{"vnc", re(`\ARFB \d{3}\.\d{3}\n`), nil},
	{"rsync", re(`\A@RSYNCD: ([\d.]+)`), []software{sw(`@RSYNCD`, "rsync", "", "", "")}},
	{"pop3", re(`\A\+OK\b`), mailServers},
	{"imap", re(`\A\* (OK|PREAUTH|BYE)\b`), mailServers},
	// These start with 220, so look for their names first.
	{"vmware-auth", re(`\A220 VMware Authentication Daemon`), nil},
	{"ftp", re(`\A220[ -][^\n]*ftp`), ftpServers},
	{"smtp", re(`\A220[ -][^\n]*(SMTP|LMTP|Postfix|Exim|Sendmail|Dovecot|mail)`), mailServers},
	{"ftp", re(`\A(220|421|530)[ -]`), ftpServers},
	{"irc", re(`\A(:\S+ )?NOTICE (AUTH|\*)`), nil},
	{"nntp", re(`\A20[01] [^\n]*(NNTP|news)`), nil},
	{"mpd", re(`\AOK MPD ([\d.]+)`), []software{sw(`OK MPD ([\d.]+)`, "Music Player Daemon", "musicpd", "music_player_daemon", "")}},
	{"asterisk-ami", re(`\AAsterisk Call Manager/([\d.]+)`), []software{sw(`Asterisk Call Manager`, "Asterisk", "", "", "")}},
	{"sieve", re(`\A"IMPLEMENTATION"`), mailServers},
	{"jetdirect", re(`\A@PJL`), nil},
}

var ftpServers = []software{
	sw(`\bvsftpd ([0-9][0-9.]*)`, "vsftpd", "vsftpd_project", "vsftpd", ""),
	sw(`\bproftpd(?: server)?(?: ([0-9][0-9A-Za-z.]*))?`, "ProFTPD", "proftpd", "proftpd", ""),
	sw(`\bpure-ftpd`, "Pure-FTPd", "pureftpd", "pure-ftpd", ""),
	sw(`\bfilezilla server(?: version)? ?([0-9][0-9.]*)?`, "FileZilla ftpd", "filezilla-project", "filezilla_server", ""),
	sw(`microsoft ftp service`, "Microsoft ftpd", "", "", "Windows"),
	sw(`mikrotik`, "MikroTik router ftpd", "", "", "MikroTik RouterOS"),
}

var mailServers = []software{
	sw(`\bpostfix\b`, "Postfix smtpd", "postfix", "postfix", ""),
	sw(`\bexim ([0-9][0-9.]*)`, "Exim smtpd", "exim", "exim", ""),
	sw(`\bsendmail ([0-9][0-9.]*)`, "Sendmail", "sendmail", "sendmail", ""),
	sw(`microsoft esmtp mail service(?:, version: ([0-9.]+))?`, "Microsoft ESMTP", "", "", "Windows"),
	sw(`microsoft exchange`, "Microsoft Exchange", "microsoft", "exchange_server", "Windows"),
	sw(`\bdovecot\b`, "Dovecot", "dovecot", "dovecot", ""),
	sw(`\bcyrus\b`, "Cyrus", "cyrus", "imap", ""),
	sw(`\bcourier\b`, "Courier", "", "", ""),
}

// submission are the ports where only mail servers are, whatever they call themselves.
var submission = map[uint16]bool{25: true, 465: true, 587: true, 2525: true}

// byGreeting recognises a service by what it says first. It returns nil if it can't.
func byGreeting(port uint16, b []byte) *enrichv1.Service {
	if len(b) == 0 {
		return nil
	}
	if submission[port] && bytes.HasPrefix(b, []byte("220")) {
		s := &enrichv1.Service{Protocol: "smtp", Data: strings.TrimSpace(printable(b))}
		identify(s, s.GetData(), mailServers)
		return s
	}
	if s := mysqlGreeting(b); s != nil {
		return s
	}
	if s := telnetGreeting(b); s != nil {
		return s
	}
	for _, g := range greeters {
		if !g.pattern.Match(b) {
			continue
		}
		text := strings.TrimSpace(printable(b))
		s := &enrichv1.Service{Protocol: g.protocol, Data: text}
		identify(s, text, g.servers)
		return s
	}
	return nil
}

var (
	mysqlVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+[0-9A-Za-z.+~:_-]*$`)
	mariaDB      = regexp.MustCompile(`(?i)^(?:5\.5\.5-)?([0-9.]+)-mariadb`)
	leading      = regexp.MustCompile(`^[0-9.]+`)
	// lookalike are databases of other makers. They talk like MySQL, and what comes first is the version
	// of MySQL that they want to be taken for.
	lookalike = regexp.MustCompile(`(?i)-(tidb|vitess|oceanbase|starrocks|doris)(?:[_-](?:ce-)?v?([0-9][0-9A-Za-z.]*))?`)
)

// mysqlGreeting reads the first packet of a MySQL or MariaDB server: its version, or the reason
// why it talks to nobody from here.
func mysqlGreeting(b []byte) *enrichv1.Service {
	if len(b) < 7 || b[3] != 0 {
		return nil
	}
	size := int(b[0]) | int(b[1])<<8 | int(b[2])<<16
	body := b[4:]
	if size < 3 || size > len(body) {
		return nil
	}
	body = body[:size]
	s := &enrichv1.Service{Protocol: "mysql", Product: "MySQL"}
	switch body[0] {
	case 0xff: // an error
		code, text := binary.LittleEndian.Uint16(body[1:]), string(body[3:])
		if code < 1000 || code > 4999 || !strings.Contains(text, "ost") { // "Host ... is not allowed", "Too many connections" and so on
			return nil
		}
		s.Data = printable(body[3:])
		if strings.Contains(text, "MariaDB") {
			s.Product = "MariaDB"
		}
		return s
	case 10:
		text, _, ok := bytes.Cut(body[1:], []byte{0})
		if !ok || !mysqlVersion.Match(text) {
			return nil
		}
		full := string(text)
		s.Data, s.Os = full, osIn(full)
		if m := mariaDB.FindStringSubmatch(full); m != nil {
			s.Product, s.Version = "MariaDB", m[1]
			s.Cpes = []string{cpe("a", "mariadb", "mariadb", m[1])}
			return s
		}
		if m := lookalike.FindStringSubmatch(full); m != nil {
			maker := lookalikes[strings.ToLower(m[1])]
			s.Product, s.Version = maker.product, m[2]
			if maker.vendor != "" {
				s.Cpes = []string{cpe("a", maker.vendor, maker.name, m[2])}
			}
			return s
		}
		s.Version = leading.FindString(full)
		s.Cpes = []string{cpe("a", "oracle", "mysql", s.GetVersion())}
		return s
	}
	return nil
}

var lookalikes = map[string]struct{ product, vendor, name string }{
	"tidb": {"TiDB", "pingcap", "tidb"}, "vitess": {"Vitess", "linuxfoundation", "vitess"}, "oceanbase": {product: "OceanBase"},
	"starrocks": {product: "StarRocks"}, "doris": {product: "Apache Doris"},
}

// telnetGreeting takes the options out of what a Telnet server says.
func telnetGreeting(b []byte) *enrichv1.Service {
	const iac, sb, se, will, dont = 255, 250, 240, 251, 254
	if len(b) < 3 || b[0] != iac || b[1] < sb {
		return nil
	}
	var text []byte
	for i := 0; i < len(b); i++ {
		if b[i] != iac {
			text = append(text, b[i])
			continue
		}
		i++
		if i >= len(b) {
			break
		}
		switch {
		case b[i] == iac:
			text = append(text, iac)
		case b[i] == sb:
			end := bytes.Index(b[i:], []byte{iac, se})
			if end < 0 {
				i = len(b)
				break
			}
			i += end + 1
		case b[i] >= will && b[i] <= dont:
			i++ // the option
		}
	}
	s := &enrichv1.Service{Protocol: "telnet", Data: strings.TrimSpace(printable(text))}
	identify(s, s.GetData(), []software{sw(`busybox v?([0-9][0-9.]*)`, "BusyBox telnetd", "busybox", "busybox", "Linux")})
	return s
}
