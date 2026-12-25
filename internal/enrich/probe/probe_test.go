package probe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

// loopback connects to servers of the tests, and nowhere else. It checks that the prober has
// one connection at a time.
type loopback struct {
	t     *testing.T
	names map[string]string // where names lead to
	open  atomic.Int32
	dials atomic.Int32
}

func (l *loopback) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if to, err := netip.ParseAddrPort(address); err != nil || !to.Addr().IsLoopback() {
		l.t.Errorf("the prober wants to connect to %s", address)
		return nil, errors.New("no")
	}
	l.dials.Add(1)
	if n := l.open.Add(1); n > 1 {
		l.t.Errorf("the prober has %d connections", n)
	}
	c, err := new(net.Dialer).DialContext(ctx, network, address)
	if err != nil {
		l.open.Add(-1)
		return nil, err
	}
	return &once{Conn: c, closed: func() { l.open.Add(-1) }}, nil
}

type once struct {
	net.Conn
	once   sync.Once
	closed func()
}

func (c *once) Close() error {
	c.once.Do(c.closed)
	return c.Conn.Close()
}

func (l *loopback) TCP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	return l.dial(ctx, "tcp", to.String())
}

func (l *loopback) UDP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	return l.dial(ctx, "udp", to.String())
}

func (l *loopback) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if to := l.names[host]; to != "" {
		return l.dial(ctx, network, to)
	}
	return nil, errors.New("no such name")
}

// listenOn starts a server on loopback that hands its connections to f.
func listenOn(t *testing.T, f func(net.Conn)) netip.AddrPort {
	t.Helper()
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer func() { _ = c.Close() }()
				f(c)
			})
		}
	})
	t.Cleanup(func() { _ = l.Close(); wg.Wait() })
	return netip.MustParseAddrPort(l.Addr().String())
}

// look has a prober look at a port, and checks what's the same for every service.
func look(t *testing.T, l *loopback, to netip.AddrPort) *enrichv1.Service {
	t.Helper()
	if l == nil {
		l = &loopback{}
	}
	l.t = t
	conn, err := l.TCP(t.Context(), to)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	s := New(l).TCP(t.Context(), conn, to)
	if took := time.Since(start); took > portLimit+5*time.Second {
		t.Errorf("it took %v", took)
	}
	if n := l.open.Load(); n != 0 {
		t.Errorf("%d connections are still open", n)
	}
	if s == nil {
		t.Fatal("there's no service")
	}
	if s.GetUnfinished() && time.Since(start) < portLimit {
		t.Error("it says that there was no time to finish")
	}
	tidy := proto.CloneOf(s)
	contract.Tidy(tidy)
	if _, err := proto.Marshal(tidy); err != nil {
		t.Errorf("it can't be sent: %v", err)
	}
	return s
}

// say returns a server that says something and then waits for the other side to go.
func say(text string) func(net.Conn) {
	return func(c net.Conn) {
		_, _ = io.WriteString(c, text)
		_, _ = io.Copy(io.Discard, c)
	}
}

func TestHashesAreShodans(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]int32{"": 0, "shodan": 1201100143, "Google": -573771547} {
		if got := Hash([]byte(text)); got != want {
			t.Errorf("Hash(%q) = %d, want %d", text, got, want)
		}
	}
	// Worked out with another implementation, one for every length of the last block.
	for text, want := range map[string]uint32{
		"a": 0x3c2569b2, "aa": 0x371091a9, "aaa": 0xb4d05fb7, "aaaa": 0x7eeed987, "abc": 0xb3dd93fa,
		"The quick brown fox jumps over the lazy dog": 0x2e4ff723,
	} {
		if got := uint32(Hash([]byte(text))); got != want { //nolint:gosec // the same bits
			t.Errorf("Hash(%q) = %#x, want %#x", text, got, want)
		}
	}
	for _, n := range []int{0, 1, 56, 57, 58, 114, 1000} {
		icon := bytes.Repeat([]byte{0xa5}, n)
		var lines strings.Builder
		for i := 0; i < n; i += 57 { // 57 bytes make 76 characters
			lines.WriteString(base64.StdEncoding.EncodeToString(icon[i:min(i+57, n)]) + "\n")
		}
		if got, want := FaviconHash(icon), Hash([]byte(lines.String())); got != want {
			t.Errorf("an icon of %d bytes: %d, want %d", n, got, want)
		}
	}
}

func TestServicesThatSpeakFirst(t *testing.T) {
	t.Parallel()
	mysql := func(text string) string {
		body := "\x0a" + text + "\x00" + strings.Repeat("\x01", 40)
		return string([]byte{byte(len(body)), 0, 0, 0}) + body
	}
	refusal := "\xff\x6a\x04Host '192.0.2.1' is not allowed to connect to this MariaDB server"
	for name, c := range map[string]struct {
		says                           string
		protocol, product, version, os string
		cpe                            string
	}{
		"vsftpd":      {"220 (vsFTPd 3.0.5)\r\n", "ftp", "vsftpd", "3.0.5", "", "cpe:2.3:a:vsftpd_project:vsftpd:3.0.5:*:*:*:*:*:*:*"},
		"ProFTPD":     {"220 ProFTPD 1.3.8b Server (Debian) [192.0.2.10]\r\n", "ftp", "ProFTPD", "1.3.8b", "Debian", "cpe:2.3:a:proftpd:proftpd:1.3.8b:*:*:*:*:*:*:*"},
		"an FTP mail": {"220 mail.example FTP server ready\r\n", "ftp", "", "", "", ""},
		"Postfix":     {"220 mx.example ESMTP Postfix (Ubuntu)\r\n", "smtp", "Postfix smtpd", "", "Ubuntu", "cpe:2.3:a:postfix:postfix:*:*:*:*:*:*:*:*"},
		"Exim":        {"220 mx.example ESMTP Exim 4.97 Tue, 01 Dec 2026 12:00:00 +0000\r\n", "smtp", "Exim smtpd", "4.97", "", "cpe:2.3:a:exim:exim:4.97:*:*:*:*:*:*:*"},
		"Dovecot":     {"* OK [CAPABILITY IMAP4rev1] Dovecot (Debian) ready.\r\n", "imap", "Dovecot", "", "Debian", "cpe:2.3:a:dovecot:dovecot:*:*:*:*:*:*:*:*"},
		"submission":  {"220 mx.example Dovecot ready.\r\n", "smtp", "Dovecot", "", "", "cpe:2.3:a:dovecot:dovecot:*:*:*:*:*:*:*:*"},
		"POP3":        {"+OK Dovecot ready.\r\n", "pop3", "Dovecot", "", "", "cpe:2.3:a:dovecot:dovecot:*:*:*:*:*:*:*:*"},
		"VNC":         {"RFB 003.008\n", "vnc", "", "", "", ""},
		"rsync":       {"@RSYNCD: 31.0 sha512 sha256\n", "rsync", "rsync", "", "", ""},
		"MySQL":       {mysql("8.0.36-0ubuntu0.22.04.1"), "mysql", "MySQL", "8.0.36", "Ubuntu", "cpe:2.3:a:oracle:mysql:8.0.36:*:*:*:*:*:*:*"},
		"MariaDB":     {mysql("5.5.5-10.11.6-MariaDB-0+deb12u1"), "mysql", "MariaDB", "10.11.6", "Debian", "cpe:2.3:a:mariadb:mariadb:10.11.6:*:*:*:*:*:*:*"},
		"MariaDB, no": {string([]byte{byte(len(refusal)), 0, 0, 0}) + refusal, "mysql", "MariaDB", "", "", ""},
		"TiDB":        {mysql("8.0.11-TiDB-v7.5.0"), "mysql", "TiDB", "7.5.0", "", "cpe:2.3:a:pingcap:tidb:7.5.0:*:*:*:*:*:*:*"},
		"Vitess":      {mysql("8.0.30-Vitess"), "mysql", "Vitess", "", "", "cpe:2.3:a:linuxfoundation:vitess:*:*:*:*:*:*:*:*"},
		"OceanBase":   {mysql("5.7.25-OceanBase_CE-v4.2.1.0"), "mysql", "OceanBase", "4.2.1.0", "", ""},
		"Percona":     {mysql("8.0.46-37"), "mysql", "MySQL", "8.0.46", "", "cpe:2.3:a:oracle:mysql:8.0.46:*:*:*:*:*:*:*"},
		"Telnet":      {"\xff\xfd\x01\xff\xfb\x03\xff\xfa\x18\x01\xff\xf0\r\nrouter login: ", "telnet", "", "", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := look(t, nil, listenOn(t, say(c.says)))
			if s.GetProtocol() != c.protocol || s.GetProduct() != c.product || s.GetVersion() != c.version || s.GetOs() != c.os || s.GetData() == "" {
				t.Errorf("got %v", s)
			}
			if got := strings.Join(s.GetCpes(), " "); got != c.cpe {
				t.Errorf("CPEs %s, want %s", got, c.cpe)
			}
		})
	}
}

// dialog is a server that says something, and has an answer to each line that it knows. After the
// last one it goes on with TLS, if it has a certificate. It writes down what it was told.
func dialog(greeting string, answers map[string]string, cert *tls.Certificate, last string, told *lines) func(net.Conn) {
	return func(c net.Conn) {
		_, _ = io.WriteString(c, greeting)
		for in := bufio.NewReader(c); ; {
			line, err := in.ReadString('\n')
			if err != nil {
				return
			}
			told.add(line)
			_, _ = io.WriteString(c, answers[line])
			if line == last && cert != nil {
				_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}).HandshakeContext(context.Background())
				return
			}
		}
	}
}

type lines struct {
	mu   sync.Mutex
	list []string
}

func (l *lines) add(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.list = append(l.list, s)
}

func (l *lines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.list, "")
}

func TestCertificatesBehindSTARTTLS(t *testing.T) {
	t.Parallel()
	cert := selfMade(t, nil)
	const ehlo = "EHLO panoptes.invalid\r\n"
	postfix, can := "220 mx.example ESMTP Postfix\r\n", "250-mx.example\r\n250-STARTTLS\r\n250 8BITMIME\r\n"
	for name, c := range map[string]struct {
		greeting string
		answers  map[string]string
		last     string
		protocol string
		tls      bool
		told     string // everything that the server heard in the clear
		data     string // something in the banner
	}{
		"SMTP": {postfix, map[string]string{ehlo: can, "STARTTLS\r\n": "220 2.0.0 Ready to start TLS\r\n"}, "STARTTLS\r\n", "smtp", true, ehlo + "STARTTLS\r\n", "250-STARTTLS"},
		"IMAP": {"* OK Dovecot ready.\r\n", map[string]string{"a STARTTLS\r\n": "* OK by the way\r\na OK Begin TLS negotiation now.\r\n"}, "a STARTTLS\r\n", "imap", true, "a STARTTLS\r\n", "Dovecot"},
		"POP3": {"+OK Dovecot ready.\r\n", map[string]string{"STLS\r\n": "+OK Begin TLS negotiation now.\r\n"}, "STLS\r\n", "pop3", true, "STLS\r\n", "Dovecot"},
		"FTP":  {"220 (vsFTPd 3.0.5)\r\n", map[string]string{"AUTH TLS\r\n": "234 Proceed with negotiation.\r\n"}, "AUTH TLS\r\n", "ftp", true, "AUTH TLS\r\n", "vsFTPd"},
		"Sieve": {"\"IMPLEMENTATION\" \"Dovecot Pigeonhole\"\r\n\"STARTTLS\"\r\nOK \"ready\"\r\n", map[string]string{"STARTTLS\r\n": "OK \"Begin TLS\"\r\n"}, "STARTTLS\r\n", "sieve", true,
			"STARTTLS\r\n", "Pigeonhole"},

		"SMTP without TLS":        {postfix, map[string]string{ehlo: "250-mx.example\r\n250 8BITMIME\r\n"}, "", "smtp", false, ehlo, "8BITMIME"},
		"SMTP that's fussy":       {postfix, map[string]string{ehlo: "550 go away\r\n"}, "", "smtp", false, ehlo, "Postfix"},
		"FTP without TLS":         {"220 (vsFTPd 3.0.5)\r\n", map[string]string{"AUTH TLS\r\n": "530 Please login with USER and PASS.\r\n"}, "", "ftp", false, "AUTH TLS\r\n", "vsFTPd"},
		"IMAP without TLS":        {"* OK Dovecot ready.\r\n", map[string]string{"a STARTTLS\r\n": "a BAD TLS support isn't enabled.\r\n"}, "", "imap", false, "a STARTTLS\r\n", "Dovecot"},
		"a server that has gone":  {"+OK Dovecot ready.\r\n", nil, "", "pop3", false, "STLS\r\n", "Dovecot"},
		"something else entirely": {"RFB 003.008\n", nil, "", "vnc", false, "", "RFB"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			told := &lines{}
			s := look(t, nil, listenOn(t, dialog(c.greeting, c.answers, &cert, c.last, told)))
			if s.GetProtocol() != c.protocol || !strings.Contains(s.GetData(), c.data) {
				t.Errorf("got %v", s)
			}
			if got := s.GetSsl().GetCert().GetSubjectCn() == "nas.example"; got != c.tls || (s.GetSsl() != nil) != c.tls || s.GetSsl().GetOnlyAgreed() != c.tls {
				t.Errorf("got the certificate: %v, want %v; %v", got, c.tls, s.GetSsl())
			}
			if told.String() != c.told {
				t.Errorf("the server heard %q, want %q", told, c.told)
			}
		})
	}

	// It says that it's ready, and then doesn't speak TLS.
	liar := map[string]string{"STLS\r\n": "+OK\r\n"}
	if s := look(t, nil, listenOn(t, dialog("+OK Dovecot ready.\r\n", liar, nil, "", &lines{}))); s.GetProtocol() != "pop3" || s.GetSsl() != nil {
		t.Errorf("a server that lies: %v", s)
	}
}

func TestTelnetText(t *testing.T) {
	t.Parallel()
	s := telnetGreeting([]byte("\xff\xfd\x01\xff\xfa\x18\x01\xff\xf0hi \xff\xff there\xff"))
	if s.GetData() != `hi \xff there` {
		t.Errorf("got %q", s.GetData())
	}
}

func TestSomethingUnknown(t *testing.T) {
	t.Parallel()
	if s := look(t, nil, listenOn(t, say("\x00\x01hello\x02"))); s.GetProtocol() != "" || s.GetData() != `\x00\x01hello\x02` {
		t.Errorf("got %v", s)
	}
	if s := look(t, nil, listenOn(t, func(net.Conn) {})); s.GetProtocol() != "" || s.GetData() != "" {
		t.Errorf("a server that hangs up: %v", s)
	}
}

// Whatever a printer's raw port gets, it prints.
// Printers, controllers and serial ports get nothing, not even another connection.
func TestSomePortsGetNothing(t *testing.T) {
	t.Parallel()
	for _, port := range []uint16{9100, 102, 502, 2222, 4840, 20000, 44818, 47808, 4001} {
		t.Run(strconv.Itoa(int(port)), func(t *testing.T) {
			t.Parallel()
			a, b := net.Pipe()
			got := make(chan string, 1)
			go func() {
				all, _ := io.ReadAll(b)
				got <- string(all)
			}()
			d := &noDialer{}
			if s := New(d).TCP(t.Context(), a, netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), port)); s.GetProtocol() != "" {
				t.Errorf("got %v", s)
			}
			if all := <-got; all != "" || d.dials.Load() != 0 {
				t.Errorf("it got %q, and %d more connections", all, d.dials.Load())
			}
		})
	}
}

// A server that says what it is does so on these ports as well, and still gets nothing.
func TestSomePortsAreHeard(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ says, protocol, product, version, data string }{
		{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n", "ssh", "OpenSSH", "9.6p1", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"},
		{"220 mail.example ESMTP Postfix\r\n", "smtp", "Postfix", "", ""},
		{"220 ProFTPD 1.3.8 Server ready.\r\n", "ftp", "ProFTPD", "1.3.8", ""},
	} {
		t.Run(tt.product, func(t *testing.T) {
			t.Parallel()
			a, b := net.Pipe()
			got := make(chan string, 1)
			go func() {
				_, _ = io.WriteString(b, tt.says)
				all, _ := io.ReadAll(b)
				got <- string(all)
			}()
			d := &noDialer{}
			s := New(d).TCP(t.Context(), a, netip.MustParseAddrPort("192.0.2.10:2222"))
			if s.GetProtocol() != tt.protocol || !strings.HasPrefix(s.GetProduct(), tt.product) || s.GetVersion() != tt.version || tt.data != "" && s.GetData() != tt.data {
				t.Errorf("got %v", s)
			}
			if all := <-got; all != "" || d.dials.Load() != 0 {
				t.Errorf("it got %q, and %d more connections", all, d.dials.Load())
			}
		})
	}
}

// Nothing is typed into a console, or into anything else that has said something nobody knows, on
// whatever port it is.
func TestConsolesGetNothing(t *testing.T) {
	t.Parallel()
	for _, port := range []uint16{23, 2323, 80, 443, 6379, 8080, 9999} {
		for _, says := range []string{"\r\nswitch-7 login: ", "Password:", "READY\r\n> ", "\x02\x10\x00\x01",
			"MAC address 00204A000000\r\nSoftware version V6.10.0.1\r\n\r\nPress Enter for Setup Mode\r\n"} {
			t.Run(fmt.Sprintf("%d %q", port, says), func(t *testing.T) {
				t.Parallel()
				a, b := net.Pipe()
				got := make(chan string, 1)
				go func() {
					_, _ = io.WriteString(b, says)
					all, _ := io.ReadAll(b)
					got <- string(all)
				}()
				d := &noDialer{}
				if s := New(d).TCP(t.Context(), a, netip.AddrPortFrom(netip.MustParseAddr("192.0.2.10"), port)); s.GetProtocol() != "" || s.GetData() == "" {
					t.Errorf("got %v", s)
				}
				if all := <-got; all != "" || d.dials.Load() != 0 {
					t.Errorf("it got %q, and %d more connections", all, d.dials.Load())
				}
			})
		}
	}
}

// One that only answers once it's asked gets no second question.
func TestAnAnswerThatNobodyKnows(t *testing.T) {
	t.Parallel()
	var connections atomic.Int32
	s := look(t, nil, listenOn(t, func(c net.Conn) {
		connections.Add(1)
		if _, err := c.Read(make([]byte, 4096)); err == nil {
			_, _ = io.WriteString(c, "?SYNTAX ERROR\r\nlogin: ")
		}
	}))
	if s.GetProtocol() != "" || !strings.Contains(s.GetData(), "SYNTAX") || connections.Load() != 1 {
		t.Errorf("got %v after %d connections", s, connections.Load())
	}
}

type noDialer struct{ dials atomic.Int32 }

func (d *noDialer) TCP(context.Context, netip.AddrPort) (net.Conn, error) {
	d.dials.Add(1)
	return nil, errors.New("no")
}
func (d *noDialer) UDP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	return d.TCP(ctx, to)
}
func (d *noDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	return d.TCP(ctx, netip.AddrPort{})
}

func TestSSH(t *testing.T) {
	t.Parallel()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	var logins atomic.Int32
	config := &ssh.ServerConfig{
		Config:        ssh.Config{Ciphers: []string{"aes128-ctr", ssh.InsecureCipherTripleDESCBC}, MACs: []string{"hmac-sha2-256", ssh.InsecureHMACSHA196}},
		ServerVersion: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			logins.Add(1)
			return nil, errors.New("no")
		},
		AuthLogCallback: func(ssh.ConnMetadata, string, error) { logins.Add(1) },
	}
	config.AddHostKey(key)
	to := listenOn(t, func(c net.Conn) { _, _, _, _ = ssh.NewServerConn(c, config) })
	s := look(t, nil, to)
	if s.GetProtocol() != "ssh" || s.GetProduct() != "OpenSSH" || s.GetVersion() != "9.6p1" || s.GetOs() != "Ubuntu" {
		t.Errorf("got %v", s)
	}
	if s.GetSsh().GetType() != "ssh-ed25519" || s.GetSsh().GetFingerprint() != ssh.FingerprintSHA256(key.PublicKey()) || len(s.GetSsh().GetHassh()) != 32 {
		t.Errorf("got %v", s.GetSsh())
	}
	for _, part := range []string{"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\n", "Key type: ssh-ed25519\n", "Kex Algorithms:\n\t", "MAC Algorithms:\n\t"} {
		if !strings.Contains(s.GetData(), part) {
			t.Errorf("the banner lacks %q:\n%s", part, s.GetData())
		}
	}
	offers := s.GetSsh()
	if !slices.Contains(offers.GetKexAlgorithms(), "curve25519-sha256") || !slices.Equal(offers.GetHostKeyAlgorithms(), []string{"ssh-ed25519"}) ||
		!slices.Equal(offers.GetCiphers(), []string{"aes128-ctr", "3des-cbc"}) || !slices.Equal(offers.GetMacs(), []string{"hmac-sha2-256", "hmac-sha1-96"}) {
		t.Errorf("it offers %v", offers)
	}
	if again := look(t, nil, to); again.GetData() != s.GetData() || again.GetSsh().GetHassh() != s.GetSsh().GetHassh() {
		t.Error("the same server looks different the second time")
	}
	if logins.Load() != 0 {
		t.Errorf("it tried to log in %d times", logins.Load())
	}
}

func TestSSHServersThatStop(t *testing.T) {
	t.Parallel()
	for _, says := range []string{"SSH-2.0-dropbear_2022.83\r\n", "SSH-2.0-dropbear_2022.83\r\n\x00\x00\x00\x0c\x0a\x14short", "Welcome\r\nSSH-2.0-dropbear_2022.83\r\n"} {
		s := look(t, nil, listenOn(t, func(c net.Conn) {
			_, _ = io.WriteString(c, says)
			time.Sleep(time.Second)
		}))
		if s.GetProtocol() != "ssh" || s.GetProduct() != "Dropbear sshd" || s.GetVersion() != "2022.83" || s.GetSsh().GetFingerprint() != "" {
			t.Errorf("%q: %v", says, s)
		}
	}
}

func TestHassh(t *testing.T) {
	t.Parallel()
	lists := []string{"curve25519-sha256", "ssh-ed25519", "aes-in", "aes-out", "mac-in", "mac-out", "none-in", "none-out", "", ""}
	var b bytes.Buffer
	b.Write([]byte{0, 0, 1, 0, 4, 20})
	b.Write(make([]byte, 16))
	for _, l := range lists {
		b.Write([]byte{0, 0, 0, byte(len(l))})
		b.WriteString(l)
	}
	k := parseKexInit(b.Bytes())
	if k == nil || *k != (kexInit{"curve25519-sha256", "ssh-ed25519", "aes-out", "mac-out", "none-out", "aes-in", "mac-in"}) {
		t.Fatalf("got %+v", k)
	}
	if got := algorithms(k.ciphers, k.ciphersIn, "aes-out,,x"); !slices.Equal(got, []string{"aes-out", "aes-in", "x"}) {
		t.Errorf("together they're %v", got)
	}
	if want := fmt.Sprintf("%x", md5Of("curve25519-sha256;aes-out;mac-out;none-out")); k.hassh() != want {
		t.Errorf("got %s, want %s", k.hassh(), want)
	}
	if parseKexInit(b.Bytes()[:60]) != nil {
		t.Error("half a packet will do")
	}
}

// ---------------------------------------------------------------- hostile servers

// Each of these would keep a careless client busy for ever. The dialer, which isn't part of
// this test, ends their connections too.
func TestHostileServers(t *testing.T) {
	t.Parallel()
	forever := func(b string, pause time.Duration) func(net.Conn) {
		return func(c net.Conn) {
			go func() { _, _ = io.Copy(io.Discard, c) }()
			for {
				if _, err := io.WriteString(c, b); err != nil {
					return
				}
				time.Sleep(pause)
			}
		}
	}
	answer := func(start string, then func(net.Conn)) func(net.Conn) {
		return func(c net.Conn) {
			_, _ = c.Read(make([]byte, 4096))
			_, _ = io.WriteString(c, start)
			then(c)
		}
	}
	for name, f := range map[string]func(net.Conn){
		"an endless banner":   forever(strings.Repeat("hello ", 1000), 0),
		"a slow banner":       forever("x", 100*time.Millisecond),
		"an endless header":   answer("HTTP/1.1 200 OK\r\n", forever("X-A: "+strings.Repeat("b", 5000)+"\r\n", 0)),
		"an endless line":     answer("HTTP/1.1 200 OK\r\nX-A: ", forever(strings.Repeat("b", 5000), 0)),
		"an endless body":     answer("HTTP/1.1 200 OK\r\n\r\n", forever("<title>a</title>"+strings.Repeat("<a>", 1000), 0)),
		"a slow body":         answer("HTTP/1.1 200 OK\r\n\r\n", forever("<", 100*time.Millisecond)),
		"endless preliminary": answer("", forever("HTTP/1.1 100 Continue\r\n\r\n", 0)),
		"a body that lies":    answer("HTTP/1.1 200 OK\r\nContent-Length: 9223372036854775807\r\n\r\nhi", func(net.Conn) {}),
		"chunks that lie":     answer("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7fffffffffffffff\r\nhi", func(net.Conn) {}),
		"SSH without an end":  forever("SSH-2.0-x\r\n", time.Millisecond),
		"SSH with a big packet": func(c net.Conn) {
			_, _ = io.WriteString(c, "SSH-2.0-x\r\n\xff\xff\xff\xff\x04\x14")
			forever("a", time.Millisecond)(c)
		},
		"an endless answer to STARTTLS": func(c net.Conn) {
			_, _ = io.WriteString(c, "220 mx.example ESMTP Postfix\r\n")
			_, _ = c.Read(make([]byte, 4096))
			forever("250-STARTTLS\r\n", 0)(c)
		},
		"half a TLS record": func(c net.Conn) {
			_, _ = c.Read(make([]byte, 4096))
			_, _ = c.Write([]byte{22, 3, 3, 0xff, 0xff, 2, 0xff})
			_, _ = io.Copy(io.Discard, c)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			look(t, nil, listenOn(t, f))
		})
	}
}

func TestAJobThatEndsHangsUp(t *testing.T) {
	t.Parallel()
	to := listenOn(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	l := &loopback{t: t}
	ctx, cancel := context.WithCancel(t.Context())
	conn, err := l.TCP(ctx, to)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	if s := New(l).TCP(ctx, conn, to); !s.GetUnfinished() {
		t.Errorf("got %v", s)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("it took %v", took)
	}
}

// ---------------------------------------------------------------- anything at all

func FuzzGreeting(f *testing.F) {
	f.Add(uint16(3306), []byte("\x4a\x00\x00\x00\x0a8.0.36\x00"))
	f.Add(uint16(3306), []byte("\x07\x00\x00\x00\xff\x6a\x04Host"))
	f.Add(uint16(23), []byte("\xff\xfa\x18\xff\xf0login"))
	f.Add(uint16(25), []byte("220 mx.example ESMTP Exim 4.97"))
	f.Fuzz(func(t *testing.T, port uint16, b []byte) {
		if len(b) > 64<<10 {
			return
		}
		s := byGreeting(port, b)
		s2 := byGreeting(port, b)
		if !proto.Equal(s, s2) {
			t.Fatal("nondeterministic byGreeting")
		}
		if s == nil {
			return
		}
		if s.GetProtocol() == "" {
			t.Errorf("%q is a service without a protocol", b)
		}
		s.ObservedAt = timestamppb.New(time.Unix(1, 0))
		contract.Tidy(s)
		if err := contract.CheckService(s); err != nil {
			t.Errorf("service failed CheckService: %v", err)
		}
	})
}

func FuzzSSHPackets(f *testing.F) {
	f.Add([]byte("SSH-2.0-x\r\n\x00\x00\x01\x00\x04\x14"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 64<<10 {
			return
		}
		line1, rest1 := sshBanner(b)
		line2, rest2 := sshBanner(b)
		if line1 != line2 || !bytes.Equal(rest1, rest2) {
			t.Fatal("nondeterministic sshBanner")
		}
		k1 := parseKexInit(rest1)
		k2 := parseKexInit(rest1)
		if (k1 == nil) != (k2 == nil) {
			t.Fatal("nondeterministic parseKexInit")
		}
		if k1 != nil {
			h1, h2 := k1.hassh(), k2.hassh()
			if len(h1) != 32 || h1 != h2 {
				t.Fatalf("bad HASSH %q vs %q", h1, h2)
			}
		}
	})
}

func FuzzServerHello(f *testing.F) {
	f.Add([]byte{22, 3, 3, 0, 44, 2, 0, 0, 40})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 64<<10 {
			return
		}
		h1 := parseServerHello(b)
		h2 := parseServerHello(b)
		if (h1 == nil) != (h2 == nil) {
			t.Fatal("nondeterministic parseServerHello")
		}
		if h1 != nil {
			j1, j2 := h1.ja3s(), h2.ja3s()
			if len(j1) != 32 || j1 != j2 {
				t.Fatalf("bad JA3S %q vs %q", j1, j2)
			}
		}
	})
}

// canned is a connection to a server whose answer is known.
type canned struct {
	net.Conn
	r io.Reader
}

func (c *canned) Read(b []byte) (int, error)     { return c.r.Read(b) }
func (*canned) Write(b []byte) (int, error)      { return len(b), nil }
func (*canned) Close() error                     { return nil }
func (*canned) SetDeadline(time.Time) error      { return nil }
func (*canned) SetReadDeadline(time.Time) error  { return nil }
func (*canned) SetWriteDeadline(time.Time) error { return nil }

func FuzzHTTP(f *testing.F) {
	f.Add([]byte("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nSet-Cookie: a=b\r\n\r\n<title>hi</title><link rel=icon href=/x>"))
	f.Add([]byte("HTTP/1.1 302 Found\r\nLocation: http://192.0.2.10/a b\r\n\r\n"))
	f.Add([]byte("HTTP/1.1 200 OK\nContent-Type: text/html; charset=shift_jis\n\n\x82\xa0"))
	f.Add([]byte("HTTP/1.0 200 OK\r\n\r\n{\"version\":{\"number\":\"8.1.0\"},\"tagline\":\"You Know, for Search\"}"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > maxBody+maxHead {
			return
		}
		to := netip.MustParseAddrPort("192.0.2.10:80")
		run := func() (*enrichv1.Service, error) {
			web := &site{scheme: "http", to: to, open: func(context.Context, string) (net.Conn, error) {
				return &canned{r: bytes.NewReader(b)}, nil
			}}
			return web.browse(t.Context(), &canned{r: bytes.NewReader(b)})
		}
		s, err := run()
		s2, err2 := run()
		if (err == nil) != (err2 == nil) {
			t.Fatalf("nondeterministic browse: %v vs %v", err, err2)
		}
		if err != nil {
			return
		}
		if !proto.Equal(s, s2) {
			t.Fatal("nondeterministic HTTP service")
		}
		s.ObservedAt = timestamppb.New(time.Unix(1, 0))
		contract.Tidy(s)
		if err := contract.CheckService(s); err != nil {
			t.Errorf("service failed CheckService: %v", err)
		}
		if _, err := proto.Marshal(s); err != nil {
			t.Error(err)
		}
		if status := s.GetHttp().GetStatus(); status < 101 || status > 999 {
			t.Errorf("a status of %d", status)
		}
	})
}

func md5Of(s string) [16]byte { return md5Sum([]byte(s)) }
