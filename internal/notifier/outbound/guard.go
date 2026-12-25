// Package outbound is how the notifier reaches webhooks, mail servers and the homeserver.
//
// Administrators choose where alerts go, and names in the DNS choose what's behind that. A
// Guard keeps such a destination from being one of Panoptes's own services, or something else
// that's only reachable from here. For every connection it looks the name up once, checks
// each address, and connects to the very address that it checked. So a name that points
// somewhere else a moment later gains nothing.
//
// These are out of bounds, unless an administrator allows a destination by its address:
//
//   - this host: loopback, and the addresses of its own interfaces
//   - link-local addresses, with the metadata services of clouds
//   - Panoptes's own services: the database, the message bus, the search index and the others
//   - multicast, broadcast and reserved addresses
//
// Private networks aren't among them. Homeservers and mail servers are often there.
package outbound

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/melonsmasher/panoptes/internal/roles"
)

// AllowSetting is the name of the setting with the allowed destinations, for error messages.
const AllowSetting = roles.EnvPrefix + "NOTIFIER_ALLOW"

const (
	// connectTimeout is how long all the addresses of a name together may take to answer.
	connectTimeout = 15 * time.Second
	// tryTimeout is how long one of several may take.
	tryTimeout = 5 * time.Second
	// ownFor is how long to go on with what the names of Panoptes's own services meant.
	ownFor = 30 * time.Second
)

// Destination is an address, or a range of them, and a port. Port 0 stands for every port.
type Destination struct {
	Prefix netip.Prefix
	Port   uint16
}

// ParseDestination reads 192.0.2.10, 192.0.2.10:443, [2001:db8::1]:443 or 192.0.2.0/24.
//
// Names aren't allowed, because whoever runs the DNS would then decide what is.
func ParseDestination(s string) (Destination, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil && ap.Port() != 0 {
		a := ap.Addr().Unmap()
		return Destination{netip.PrefixFrom(a, a.BitLen()), ap.Port()}, nil
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return Destination{netip.PrefixFrom(a, a.BitLen()), 0}, nil
	}
	if p, err := netip.ParsePrefix(s); err == nil && !p.Addr().Is4In6() {
		return Destination{p.Masked(), 0}, nil
	}
	return Destination{}, fmt.Errorf("%q isn't an address, an address with a port, or a range", s)
}

func (d Destination) covers(a netip.Addr, port uint16) bool {
	return d.Prefix.Contains(a) && (d.Port == 0 || d.Port == port)
}

// Resolver looks names up. net.DefaultResolver is one.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Config is what a Guard goes by.
type Config struct {
	// Own has the names or addresses of Panoptes's own services.
	Own []string
	// Allow has the destinations that are all right, whatever they are.
	Allow []Destination
	// CA has certificates to trust along with the system's. It's PEM, and may be empty.
	CA string

	// Resolver is for tests. So are Interfaces, which returns this host's own addresses, and
	// Now.
	Resolver   Resolver
	Interfaces func() ([]net.Addr, error)
	Now        func() time.Time
}

// Guard makes connections to where alerts go.
type Guard struct {
	cfg   Config
	roots *x509.CertPool // nil: the system's

	mu    sync.Mutex
	own   map[netip.Addr]string // the service at each address
	ownAt time.Time
}

// New returns a Guard.
func New(cfg Config) (*Guard, error) {
	g := &Guard{cfg: cfg}
	if g.cfg.Resolver == nil {
		g.cfg.Resolver = net.DefaultResolver
	}
	if g.cfg.Interfaces == nil {
		g.cfg.Interfaces = net.InterfaceAddrs
	}
	if g.cfg.Now == nil {
		g.cfg.Now = time.Now
	}
	if cfg.CA != "" {
		roots, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("outbound: the system's certificates: %w", err)
		}
		if !roots.AppendCertsFromPEM([]byte(cfg.CA)) {
			return nil, errors.New("outbound: there's no PEM certificate in the CA")
		}
		g.roots = roots
	}
	return g, nil
}

// BlockedError means that a destination is out of bounds.
type BlockedError struct {
	Addr netip.Addr
	// Why says what's there.
	Why string
}

func (e *BlockedError) Error() string {
	return fmt.Sprintf("%s is blocked: %s. An administrator can allow it with %s", e.Addr, e.Why, AllowSetting)
}

// Ranges that nothing should be delivered to, and why.
var denied = []struct {
	prefix netip.Prefix
	why    string
}{
	{netip.MustParsePrefix("0.0.0.0/8"), "it means this host"},
	{netip.MustParsePrefix("127.0.0.0/8"), "it's this host"},
	{netip.MustParsePrefix("169.254.0.0/16"), "it's a link-local address, where clouds keep credentials"},
	{netip.MustParsePrefix("100.100.100.200/32"), "clouds keep credentials there"},
	{netip.MustParsePrefix("168.63.129.16/32"), "clouds keep credentials there"},
	{netip.MustParsePrefix("192.0.0.0/24"), "it's reserved"},
	{netip.MustParsePrefix("224.0.0.0/3"), "it's a multicast or reserved address"},
	{netip.MustParsePrefix("::/128"), "it means this host"},
	{netip.MustParsePrefix("::1/128"), "it's this host"},
	{netip.MustParsePrefix("fe80::/10"), "it's a link-local address"},
	{netip.MustParsePrefix("fec0::/10"), "it's a reserved address"},
	{netip.MustParsePrefix("ff00::/8"), "it's a multicast address"},
	{netip.MustParsePrefix("fd00:ec2::254/128"), "clouds keep credentials there"},
	{netip.MustParsePrefix("fd20:ce::254/128"), "clouds keep credentials there"},
	// These have an IPv4 address inside that a gateway would send the traffic on to.
	{netip.MustParsePrefix("::/96"), "it's an IPv4 address in disguise"},
	{netip.MustParsePrefix("::ffff:0:0:0/96"), "it's an IPv4 address in disguise"},
	{netip.MustParsePrefix("64:ff9b:1::/48"), "it's an IPv4 address in disguise"},
	{netip.MustParsePrefix("2001::/32"), "it's an IPv4 address in disguise"},
	{netip.MustParsePrefix("2002::/16"), "it's an IPv4 address in disguise"},
}

// nat64 is how a network without IPv4 reaches the rest of the internet, so it's in ordinary
// use. What counts is the IPv4 address in the last four bytes.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

func (g *Guard) allowed(a netip.Addr, port uint16) bool {
	return slices.ContainsFunc(g.cfg.Allow, func(d Destination) bool { return d.covers(a, port) })
}

// check returns a BlockedError if a connection to this address and port isn't all right.
func (g *Guard) check(ctx context.Context, a netip.Addr, port uint16) error {
	a = a.Unmap()
	plain := a.WithZone("")
	if g.allowed(plain, port) {
		return nil
	}
	if nat64.Contains(plain) {
		b := plain.As16()
		if err := g.check(ctx, netip.AddrFrom4([4]byte(b[12:])), port); err != nil {
			var blocked *BlockedError
			if errors.As(err, &blocked) {
				return &BlockedError{plain, blocked.Why}
			}
			return err
		}
		return nil
	}
	for _, d := range denied {
		if d.prefix.Contains(plain) {
			return &BlockedError{a, d.why}
		}
	}
	ifaces, err := g.cfg.Interfaces()
	if err != nil {
		return fmt.Errorf("outbound: this host's own addresses: %w", err)
	}
	for _, i := range ifaces {
		if p, err := netip.ParsePrefix(i.String()); err == nil && p.Addr().Unmap() == plain {
			return &BlockedError{a, "it's this host"}
		}
	}
	own, err := g.services(ctx)
	if err != nil {
		return err
	}
	if name := own[plain]; name != "" {
		return &BlockedError{a, "it's one of Panoptes's own services, " + name}
	}
	return nil
}

// services returns the addresses of Panoptes's own services.
func (g *Guard) services(ctx context.Context) (map[netip.Addr]string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if now := g.cfg.Now(); g.own != nil && now.Sub(g.ownAt) < ownFor && !now.Before(g.ownAt) {
		return g.own, nil
	}
	own := map[netip.Addr]string{}
	for _, name := range g.cfg.Own {
		if a, err := netip.ParseAddr(name); err == nil {
			own[a.Unmap()] = name
			continue
		}
		addrs, err := g.cfg.Resolver.LookupNetIP(ctx, "ip", name)
		var dns *net.DNSError
		if errors.As(err, &dns) && dns.IsNotFound {
			continue // it isn't running, so it has no address to protect
		}
		if err != nil {
			// Without knowing where it is, nothing is safe.
			return nil, fmt.Errorf("outbound: looking up Panoptes's own service %s: %w", name, err)
		}
		for _, a := range addrs {
			own[a.Unmap()] = name
		}
	}
	g.own, g.ownAt = own, g.cfg.Now()
	return own, nil
}

// DialContext connects to a host and port over TCP. If some of a name's addresses are out of
// bounds, it only tries the others.
func (g *Guard) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return g.dial(ctx, network, address, nil)
}

// DialOnly is DialContext over TCP, for what has no business but on a few ports. For any other port, an
// administrator has to have allowed the destination on the host.
func (g *Guard) DialOnly(ctx context.Context, address string, ports ...uint16) (net.Conn, error) {
	return g.dial(ctx, "tcp", address, ports)
}

func (g *Guard) dial(ctx context.Context, network, address string, only []uint16) (net.Conn, error) {
	host, service, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(service, 10, 16)
	if err != nil || port == 0 || !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("outbound: can't connect to %s over %s", address, network)
	}
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()

	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else if addrs, err = g.cfg.Resolver.LookupNetIP(ctx, "ip", host); err != nil {
		return nil, err
	}
	var problems []error
	var fine []netip.Addr
	for _, a := range addrs {
		err := g.check(ctx, a, uint16(port))
		if err == nil && len(only) > 0 && !slices.Contains(only, uint16(port)) && !g.allowed(a.Unmap().WithZone(""), uint16(port)) {
			err = &BlockedError{a, fmt.Sprintf("nothing here has any business on port %d", port)}
		}
		if err != nil {
			problems = append(problems, err)
			continue
		}
		fine = append(fine, a.Unmap())
	}
	if len(fine) == 0 {
		if len(problems) == 0 {
			return nil, &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true}
		}
		return nil, errors.Join(problems...)
	}

	problems = nil
	for i, a := range fine {
		conn, err := connect(ctx, netip.AddrPortFrom(a, uint16(port)), i < len(fine)-1)
		if err == nil {
			return conn, nil
		}
		problems = append(problems, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(problems...)
}

// connect connects to exactly this address. If there are more to try, it doesn't wait as long.
func connect(ctx context.Context, to netip.AddrPort, more bool) (net.Conn, error) {
	if more {
		// Half of what's left, so that one that's dead never uses up the time of the next.
		wait := tryTimeout
		if until, ok := ctx.Deadline(); ok {
			wait = min(wait, time.Until(until)/2)
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, wait)
		defer cancel()
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", to.String())
}

// TLS is for connections to a server with this name. It's always verified.
func (g *Guard) TLS(serverName string) *tls.Config {
	return &tls.Config{ServerName: serverName, RootCAs: g.roots, MinVersion: tls.VersionTLS12}
}

// ErrPlainHTTP means that a URL would send alerts, and maybe secrets, unencrypted.
var ErrPlainHTTP = errors.New("outbound: this takes HTTPS")

// Client returns a client that connects through the guard. It doesn't follow redirects: it
// returns them as the response. It uses no proxy, and only speaks plain HTTP if it's told
// that it may.
func (g *Guard) Client(timeout time.Duration, plainHTTP bool) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &transport{plainHTTP: plainHTTP, next: &http.Transport{
			Proxy:                  nil,
			DialContext:            g.DialContext,
			TLSClientConfig:        g.TLS(""),
			TLSHandshakeTimeout:    10 * time.Second,
			ForceAttemptHTTP2:      true,
			MaxIdleConnsPerHost:    2,
			IdleConnTimeout:        90 * time.Second,
			MaxResponseHeaderBytes: 64 << 10,
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type transport struct {
	plainHTTP bool
	next      *http.Transport
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if s := req.URL.Scheme; s != "https" && (s != "http" || !t.plainHTTP) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, ErrPlainHTTP
	}
	return t.next.RoundTrip(req)
}

// CloseIdleConnections is what http.Client.CloseIdleConnections calls.
func (t *transport) CloseIdleConnections() { t.next.CloseIdleConnections() }
