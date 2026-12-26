// Package probe finds out what's behind an open port, and puts it by Shodan's names.
//
// It only ever asks what a service tells everyone. It doesn't log in anywhere, not even with an
// empty password, it changes nothing, and it sends nothing that's meant to go wrong. All
// connections come from the Dialer that it's given.
//
// It's all our own code. The libraries for this either try passwords (fingerprintx logs in to
// SSH as admin), or connect by themselves, past the Dialer (naabu, httpx, tlsx).
package probe

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"
	"unicode/utf8"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

// Dialer is what the probes need of dial.Dialer.
type Dialer interface {
	TCP(ctx context.Context, to netip.AddrPort) (net.Conn, error)
	UDP(ctx context.Context, to netip.AddrPort) (net.Conn, error)
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Prober implements scan.Prober.
type Prober struct{ dialer Dialer }

// New returns a prober that connects through d.
func New(d Dialer) *Prober { return &Prober{d} }

const (
	// portLimit is how long one port may take, with everything that's asked there.
	portLimit = 45 * time.Second
	// answerWait is how long a service gets to answer, or to go on with its answer.
	answerWait = 5 * time.Second
	// greetingWait is how long a service gets to say something by itself. The ones that do, do
	// it right away.
	greetingWait = 1500 * time.Millisecond
	// quickWait is the same for ports where something else than a greeting is usual. It's only there
	// so that nothing gets typed into a console that is on such a port.
	quickWait = 300 * time.Millisecond
	// greetingPause is how long a pause means that a greeting is over.
	greetingPause = 200 * time.Millisecond
	// maxGreeting is the most that's read of one.
	maxGreeting = 8 << 10
)

// session is what's known about a port while it's being asked.
type session struct {
	*Prober
	to netip.AddrPort
	// conn is a connection that nothing has been sent on yet, or nil.
	conn net.Conn
	// heard is what the service has said on conn by itself.
	heard []byte
	// mute says that nothing may be sent to the port, whatever it says.
	mute bool
	// first is what a new connection takes before anything can be asked on it, or nil. It reports whether that has worked.
	first func(net.Conn) bool
	// as is the name that the port is asked by, or empty for its address.
	as string
	// hungUp says that it closed the connection right after the first message of TLS.
	hungUp bool
}

// An ask tries one way of talking to a service. It returns nil if that isn't what the service
// speaks.
type ask struct {
	what string
	f    func(context.Context, *session) *enrichv1.Service
}

// TCP implements scan.Prober.
func (p *Prober) TCP(ctx context.Context, conn net.Conn, to netip.AddrPort) *enrichv1.Service {
	ctx, cancel := context.WithTimeout(ctx, portLimit)
	defer cancel()
	s := &session{Prober: p, to: to, conn: guarded(ctx, conn)}
	defer s.hangUp()
	service := s.identify(ctx)
	service.Unfinished = ctx.Err() != nil
	return service
}

func (s *session) identify(ctx context.Context) *enrichv1.Service {
	// The ones that are usual for the port first, and then what's tried on every port. But nothing is
	// ever sent to a service that has said something already, unless it's clear what it is.
	var asks []ask
	if first := asksFor(s.to.Port()); len(first) > 0 {
		asks = append([]ask{{"glance", func(ctx context.Context, s *session) *enrichv1.Service { return askNothing(ctx, s, quickWait) }}}, first...)
	}
	asks = append(asks, ask{"listen", func(ctx context.Context, s *session) *enrichv1.Service { return askNothing(ctx, s, greetingWait) }})
	if !dial.ReadOnly(s.to.Port()) {
		asks = append(asks, ask{"http", askHTTP}, ask{"tls", askTLS})
	}
	asked := map[string]bool{}
	for _, a := range asks {
		if ctx.Err() != nil || asked[a.what] {
			continue
		}
		asked[a.what] = true
		service := a.f(ctx, s)
		if service.GetProtocol() != "" || service.GetData() != "" {
			// Either it's known, or it said something that nobody knows. That can be a console that
			// waits for a login, or a machine that takes the next line for an order.
			if refused := s.saysNoSession(service); refused != nil {
				return refused
			}
			return service
		}
	}
	return &enrichv1.Service{HangsUp: s.hungUp && contract.HangsUp(uint32(s.to.Port()))}
}

// askNothing listens. If the service says nothing, the connection is as good as new for the next
// one that asks.
func askNothing(ctx context.Context, s *session, wait time.Duration) *enrichv1.Service {
	conn, err := s.connect(ctx)
	if err != nil {
		return nil
	}
	var open bool
	s.conn = conn
	if s.heard, open = listen(conn, wait, maxGreeting); len(s.heard) == 0 && !open {
		s.hangUp() // it did so itself
	}
	return s.greeted(ctx)
}

// connect returns a connection that nothing has been sent on: the one that's there, or a new
// one. There's only one at a time.
func (s *session) connect(ctx context.Context) (net.Conn, error) {
	if conn := s.conn; conn != nil {
		s.conn = nil
		if len(s.heard) > 0 {
			conn = &replayed{Conn: conn, first: s.heard}
			s.heard = nil
		}
		return conn, nil
	}
	conn, err := s.dialer.TCP(ctx, s.to)
	if err != nil {
		return nil, err
	}
	conn = guarded(ctx, conn)
	if s.first != nil && !s.first(conn) {
		_ = conn.Close()
		return nil, errNoSession
	}
	return conn, nil
}

var errNoSession = errors.New("the connection isn't good for any question")

func (s *session) hangUp() {
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}
	s.heard = nil
}

// ---------------------------------------------------------------- connections

// guarded returns a connection that's closed when ctx is over, whoever is reading from it.
func guarded(ctx context.Context, conn net.Conn) net.Conn {
	return &guardedConn{Conn: conn, stop: context.AfterFunc(ctx, func() { _ = conn.Close() })}
}

type guardedConn struct {
	net.Conn
	stop func() bool
}

func (c *guardedConn) Close() error {
	c.stop()
	return c.Conn.Close()
}

// replayed is a connection that some of has been read already.
type replayed struct {
	net.Conn
	first []byte
}

func (c *replayed) Read(b []byte) (int, error) {
	if len(c.first) > 0 {
		n := copy(b, c.first)
		c.first = c.first[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}

// recorded keeps the start of what's read from a connection.
type recorded struct {
	net.Conn
	start []byte
	limit int
}

func (c *recorded) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.start = append(c.start, b[:min(n, c.limit-len(c.start))]...)
	return n, err
}

// give gives the service some time from now for the next answer.
func give(conn net.Conn, d time.Duration) { _ = conn.SetDeadline(time.Now().Add(d)) }

// listen reads until there's a pause, or until it has heard enough. It reports whether the
// connection is still open.
func listen(conn net.Conn, wait time.Duration, limit int) (heard []byte, open bool) {
	buf := make([]byte, 4096)
	end := time.Now().Add(answerWait + wait)
	for len(heard) < limit && time.Now().Before(end) {
		give(conn, wait)
		n, err := conn.Read(buf[:min(len(buf), limit-len(heard))])
		heard = append(heard, buf[:n]...)
		if err != nil {
			return heard, errors.Is(err, os.ErrDeadlineExceeded)
		}
		wait = greetingPause
	}
	return heard, true
}

// exchange sends a question on a new connection, and returns the start of the answer.
func (s *session) exchange(ctx context.Context, question []byte) []byte {
	conn, err := s.connect(ctx)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()
	return ask1(conn, question)
}

func ask1(conn net.Conn, question []byte) []byte {
	give(conn, answerWait)
	if _, err := conn.Write(question); err != nil {
		return nil
	}
	heard, _ := listen(conn, answerWait, maxGreeting)
	return heard
}

// ---------------------------------------------------------------- text

// printable makes text out of bytes that may not be any. What isn't text looks like \x1f.
func printable(b []byte) string {
	const digits = "0123456789abcdef"
	text := utf8.Valid(b)
	for _, c := range b {
		if c < ' ' && c != '\n' && c != '\r' && c != '\t' {
			text = false
			break
		}
	}
	if text {
		return string(b)
	}
	var out bytes.Buffer
	for _, c := range b {
		if c >= ' ' && c < 0x7f || c == '\n' || c == '\r' || c == '\t' {
			out.WriteByte(c)
			continue
		}
		out.Write([]byte{'\\', 'x', digits[c>>4], digits[c&15]})
	}
	return out.String()
}

// asksFor returns what to try on a port before anything else, going by what's usually there.
// Nothing: listen first.
func asksFor(port uint16) []ask {
	for _, l := range usual {
		if slices.Contains(l.ports, port) {
			return []ask{l.ask}
		}
	}
	return nil
}

var redisPorts = []uint16{6379, 6380, 26379}

var usual = []struct {
	ask   ask
	ports []uint16
}{
	{ask{"tls", askTLS}, []uint16{
		443, 465, 563, 636, 853, 989, 990, 992, 993, 994, 995, 2083, 2376, 3269, 4443, 5061, 5986, 6443, 6514, 6697, 7443, 8006, 8443, 8444, 8448, 8843, 8883,
		9443, 9444, 10250, 10443, 12443, 16993, 20443, 47990, 55443,
	}},
	{ask{"http", askHTTP}, []uint16{80, 81, 591, 631, 3000, 5000, 5601, 8000, 8008, 8080, 8081, 8088, 8096, 8123, 8888, 9000, 9090, 9200, 32400}},
	{ask{"dns", askDNSOverTCP}, []uint16{53}},
	{ask{"redis", askRedis}, redisPorts},
	{ask{"postgresql", askPostgres}, []uint16{5432, 5433, 6432}},
	{ask{"mongodb", askMongo}, []uint16{27017, 27018, 27019}},
	{ask{"memcached", askMemcached}, []uint16{11211}},
	{ask{"mssql", askMSSQL}, []uint16{1433}},
	{ask{"smb", askSMB}, []uint16{445}},
	{ask{"smb", askSMBOverNetBIOS}, []uint16{sessionPort}},
	{ask{"rdp", askRDP}, []uint16{3389}},
	{ask{"rtsp", askRTSP}, []uint16{554, 8554, 10554}},
}
