package dial

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/time/rate"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

var (
	// ErrClosed means that the host itself said that nothing is on the port.
	ErrClosed = errors.New("the port is closed")
	// ErrSilent means that nobody answered, or that somebody other than the host did.
	ErrSilent = errors.New("the port didn't answer")
	// ErrReset means that the port took the connection, and ended it before anybody could use it. So
	// it's open, and there's nothing to find out about it.
	ErrReset = errors.New("the port took the connection and reset it at once")
	// ErrNoRoute means that there's no way to the address from here. It says nothing about the host.
	ErrNoRoute = errors.New("the worker's host has no route to it")
	// ErrTooFar means that the address isn't on a network of the worker's host, and may only be connected to
	// if it is. A router got what was sent, and didn't pass it on. It's an ErrNoRoute, too.
	ErrTooFar = fmt.Errorf("%w: a router is in between", ErrNoRoute)
	// ErrTooMuch means that a connection has said more than anyone wants to know.
	ErrTooMuch = errors.New("the connection sent too much")
	// ErrReadOnly means that nothing may be written to the port.
	ErrReadOnly = errors.New("nothing is ever sent to this port")
	errLookups  = errors.New("the job has looked up too many names")
)

// Config says how a worker connects, over all of its jobs. Zero values mean the defaults.
type Config struct {
	// Rate is how many connections and probes it starts in a second. Default 500.
	Rate int
	// Concurrency is how many connections it has at a time. Default 500.
	Concurrency int
	// Lifetime is how long a connection may last. Default 20 s.
	Lifetime time.Duration
	// MaxRead is how much a connection may say, in bytes. Default 1 MiB.
	MaxRead int64
	// Own returns the addresses of the worker itself and of the services that it uses. It's
	// asked at the start of each job. If it fails, so does the job.
	Own func(context.Context) ([]netip.Prefix, error)
	// NearHops is how far away the networks of the worker's host are, for the job's near targets. Default 1:
	// the worker runs on the host itself. In a container with a network of its own, it's 2, because the host
	// is a router then. More than that would let packets out.
	NearHops int
	// Limits are what's excluded right now. Somebody has to keep them up to date.
	Limits *Limits
	// Lets reports whether the firewall guard on the worker's host lets it through to an address, as far as that's
	// known. It can change at any time. Default: it does.
	Lets func(ip netip.Addr) bool
	// Nets returns the networks that the worker's host is on. What's outside of them may be behind a router.
	// Default: those of its interfaces.
	Nets func() []netip.Prefix
	// Lookup finds the addresses of a name. Default: the system's resolver.
	Lookup func(ctx context.Context, name string) ([]netip.Addr, error)
}

// maxLookups is how many names the devices of one job can make the worker look up.
const maxLookups = 50

// MaxNearHops is the most that Config.NearHops can be.
const MaxNearHops = 2

// lookupTimeout is how long one lookup may take.
const lookupTimeout = 3 * time.Second

// Gate is what the jobs of a worker have in common: its limits.
type Gate struct {
	cfg   Config
	rate  *rate.Limiter
	slots chan struct{}
	// routers has the limit for everything that goes through one.
	routers routers

	mu    sync.Mutex
	conns map[*conn]bool // the ones that are open
}

// NewGate returns the gate of a worker. It needs Config.Own and Config.Limits.
func NewGate(cfg Config) (*Gate, error) {
	if cfg.Own == nil {
		return nil, errors.New("dial: the worker has to say which addresses are its own")
	}
	if cfg.Limits == nil {
		return nil, errors.New("dial: the worker has to know what's excluded")
	}
	if cfg.Rate <= 0 {
		cfg.Rate = 500
	}
	if cfg.NearHops == 0 {
		cfg.NearHops = 1
	}
	if cfg.NearHops < 1 || cfg.NearHops > MaxNearHops {
		return nil, fmt.Errorf("dial: near targets can be 1 to %d hops away, not %d", MaxNearHops, cfg.NearHops)
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 500
	}
	if cfg.Lifetime <= 0 {
		cfg.Lifetime = 20 * time.Second
	}
	if cfg.MaxRead <= 0 {
		cfg.MaxRead = 1 << 20
	}
	if cfg.Lookup == nil {
		cfg.Lookup = func(ctx context.Context, name string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", name)
		}
	}
	g := &Gate{cfg: cfg, rate: limiter(cfg.Rate), slots: make(chan struct{}, cfg.Concurrency), conns: map[*conn]bool{}}
	cfg.Limits.mu.Lock()
	defer cfg.Limits.mu.Unlock()
	cfg.Limits.changed = append(cfg.Limits.changed, g.hangUp)
	return g, nil
}

// hangUp ends the connections that wouldn't be allowed any more.
func (g *Gate) hangUp() {
	g.mu.Lock()
	var over []*conn
	for c := range g.conns {
		if c.allowed() != nil {
			over = append(over, c)
		}
	}
	g.mu.Unlock()
	for _, c := range over {
		_ = c.Conn.Close() // whoever has it still has to close it, but it says nothing any more
	}
}

// limiter spreads n events over each second. A tenth of them may come at once.
func limiter(n int) *rate.Limiter { return rate.NewLimiter(rate.Limit(n), max(1, n/10)) }

// Dialer connects to the targets of one job.
type Dialer struct {
	gate  *Gate
	rules rules
	// These two are for all of the job's targets together. They're addresses of one device, which
	// has to cope with everything that arrives at any of them.
	rate     *rate.Limiter
	slots    chan struct{}
	timeout  time.Duration
	lookups  *atomic.Int32
	maxRead  int64
	lifetime time.Duration
	// near are the targets that nothing may be sent to beyond the first router.
	near map[netip.Addr]bool
	// port is one of those that the job tries anyway.
	port uint16
	// knocks are the ones that show whether a target is near, nets returns the networks that the host is directly
	// attached to, and controls holds each target's real empty controls from the job.
	knocks   []uint16
	nets     func() []netip.Prefix
	controls map[netip.Addr][]netip.Addr
	tries    *tries
	// listens reports whether nothing may be written to a TCP port, besides ReadOnly. It can be nil.
	listens func(port uint16) bool
}

// WithMaxRead returns a dialer for the same job with the same limits, except for how much a
// connection may say. A web page's pictures are bigger than any banner.
func (d *Dialer) WithMaxRead(n int64) *Dialer {
	c := *d
	c.maxRead = n
	return &c
}

// WithLifetime returns a dialer for the same job with the same limits, except for how long a
// connection may stay open. A camera stream needs time after a timeout to give the stream back.
func (d *Dialer) WithLifetime(t time.Duration) *Dialer {
	c := *d
	c.lifetime = t
	return &c
}

// For returns the dialer of a job that has passed contract.CheckJob.
func (g *Gate) For(ctx context.Context, job *enrichv1.Job) (*Dialer, error) {
	exclusions, err := contract.Exclusions(job.GetExclusions())
	if err != nil {
		return nil, err
	}
	own, err := g.cfg.Own(ctx)
	if err != nil {
		return nil, fmt.Errorf("finding out which addresses are the worker's own: %w", err)
	}
	p := job.GetProfile()
	netsFn := g.cfg.Nets
	if netsFn == nil {
		var snap []netip.Prefix
		if g.cfg.NearHops == 1 {
			snap = OwnNets()
		}
		netsFn = func() []netip.Prefix { return snap }
	}
	d := &Dialer{
		gate:     g,
		rules:    rules{targets: map[netip.Addr]bool{}, own: own, exclusions: exclusions, space: job.GetAddressSpaceId(), limits: g.cfg.Limits, lets: g.cfg.Lets},
		timeout:  p.GetConnectTimeout().AsDuration(),
		lookups:  &atomic.Int32{},
		maxRead:  g.cfg.MaxRead,
		lifetime: g.cfg.Lifetime,
		near:     map[netip.Addr]bool{},
		port:     1,
		nets:     netsFn,
		tries:    &tries{},
	}
	if ports, err := contract.PortsIn(p.GetTcpPorts()); err == nil && len(ports.List()) > 0 {
		d.port = ports.List()[0]
		for _, k := range knocks {
			if ports.Has(k) {
				d.knocks = append(d.knocks, k)
			}
		}
	}
	if p.GetRate() == 0 || p.GetConcurrency() == 0 || d.timeout <= 0 {
		return nil, errors.New("dial: the job has no limits")
	}
	for i, t := range contract.Targets(job) {
		ip, ok := contract.Addr(t.GetIp())
		if !ok {
			return nil, errors.New("dial: the job has a malformed target")
		}
		d.rules.targets[ip] = true
		if i >= len(job.GetTargets()) {
			d.near[ip] = true
		} else {
			var ctls []netip.Addr
			for _, c := range t.GetControls() {
				if c.GetNobodyCanHave() {
					continue // a router can drop an address nobody can have before answering
				}
				if cip, ok := contract.Addr(c.GetIp()); ok {
					ctls = append(ctls, cip.Unmap())
				}
			}
			if len(ctls) > 0 {
				if d.controls == nil {
					d.controls = map[netip.Addr][]netip.Addr{}
				}
				d.controls[ip.Unmap()] = ctls
			}
		}
	}
	d.rate, d.slots = limiter(int(p.GetRate())), make(chan struct{}, p.GetConcurrency())
	return d, nil
}

// Controls returns a dialer for the addresses that the job's targets are compared with. It has the same limits,
// and connects to nothing else, as the dialer of the targets doesn't connect to these.
func (d *Dialer) Controls(job *enrichv1.Job) *Dialer {
	c := *d
	c.rules.targets, c.near = map[netip.Addr]bool{}, map[netip.Addr]bool{}
	for _, t := range job.GetTargets() {
		for _, control := range t.GetControls() {
			if ip, ok := contract.Addr(control.GetIp()); ok {
				c.rules.targets[ip] = true
			}
		}
	}
	return &c
}

// ForBlock returns a dialer for the whole-block phase of job. It shares the same Gate (including
// the shared routed limiter and near-host cache), enforces block-only stops, and uses the block's
// per-device rate and concurrency if specified. Nothing can be written to the ports that listens names, whoever has the
// connection.
func (d *Dialer) ForBlock(job *enrichv1.Job, listens func(port uint16) bool) *Dialer {
	c := *d
	c.rules.block, c.listens = true, listens
	if b := job.GetBlock(); b != nil {
		if b.GetRate() > 0 {
			c.rate = limiter(int(b.GetRate()))
		}
		if b.GetConcurrency() > 0 {
			c.slots = make(chan struct{}, b.GetConcurrency())
		}
	}
	return &c
}

// CheckBlock reports whether whole-block scanning is currently allowed for ip.
func (d *Dialer) CheckBlock(ip netip.Addr) error {
	r := d.rules
	r.block = true
	return r.check(ip)
}

// KnockNear probes the standard near-detection ports (22, 445, 139, 62078) with a hop limit so a
// standalone block job can detect directly connected hosts before scanning.
func (d *Dialer) KnockNear(ctx context.Context, ip netip.Addr) {
	if d.routed(ip) {
		d.knock(ctx, ip, knocks)
	}
}

// Check returns a RefusedError if the job may not connect to this address, and ErrOutdated if
// that isn't known right now.
func (d *Dialer) Check(ip netip.Addr) error { return d.rules.check(ip) }

// admit waits for the connection's turn. Whoever gets nil has to call release once.
func (d *Dialer) admit(ctx context.Context, ip netip.Addr, hops int) (release func(), err error) {
	if err := d.allowed(ctx, ip); err != nil {
		return nil, err
	}
	places := []chan struct{}{d.slots, d.gate.slots}
	if hops > 0 {
		places = places[1:] // the port that it's about may still have the job's only one, see opened
	}
	release = func() {}
	for _, place := range places {
		select {
		case place <- struct{}{}:
			before := release
			release = func() { <-place; before() }
		case <-ctx.Done():
			release()
			return nil, ctx.Err()
		}
	}
	for _, l := range []*rate.Limiter{d.rate, d.gate.rate} {
		if err := l.Wait(ctx); err != nil {
			release()
			return nil, err
		}
	}
	if hops == 0 && d.routed(ip) { // or else it doesn't get as far as a router's table
		if err := waitFor(ctx, d.gate.routers.limit(d.rules.space)); err != nil {
			release()
			return nil, err
		}
	}
	// It may have waited for a while.
	if err := d.allowed(ctx, ip); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// allowed is Check, but if it isn't known right now what's excluded, it waits until it is.
// For whole-block connections, stale checks (ErrOutdated) end the block immediately instead of waiting.
func (d *Dialer) allowed(ctx context.Context, ip netip.Addr) error {
	for {
		err := d.Check(ip)
		if !errors.Is(err, ErrOutdated) || d.rules.block {
			return err
		}
		if err := d.rules.limits.Wait(ctx); err != nil {
			return fmt.Errorf("%w: %w", ErrOutdated, err)
		}
	}
}

// Route returns ErrNoRoute if there's no way to the address at all, such as to an IPv6 address from
// a container without IPv6. If the address may be behind a router, it also finds out whether it really is, see knock.
// Other than that it sends nothing, except to a near target: a router that's in between only says so
// if it gets something. That's one attempt to connect to one of the job's ports, and the error is ErrTooFar.
func (d *Dialer) Route(ctx context.Context, ip netip.Addr) error {
	if err := d.route(ctx, ip); err != nil {
		return err
	}
	if !d.near[ip.Unmap()] {
		if d.routed(ip) {
			d.knock(ctx, ip, d.knocks)
		}
		return nil
	}
	conn, err := d.dial(ctx, "tcp", netip.AddrPortFrom(ip, d.port))
	if err == nil {
		return conn.Close()
	}
	var refused *RefusedError
	if errors.Is(err, ErrTooFar) || ctx.Err() != nil || errors.As(err, &refused) || errors.Is(err, ErrOutdated) {
		return err
	}
	return nil // which is about the port
}

func (d *Dialer) route(ctx context.Context, ip netip.Addr) error {
	// Connecting a UDP socket only looks for a route, and the port doesn't matter.
	conn, err := d.dial(ctx, "udp", netip.AddrPortFrom(ip, 9))
	if err == nil {
		return conn.Close()
	}
	var refused *RefusedError
	if ctx.Err() != nil || errors.As(err, &refused) || errors.Is(err, ErrOutdated) {
		return err
	}
	if errors.Is(err, ErrSilent) { // a route that says that it's unreachable
		return ErrNoRoute
	}
	for _, none := range []error{syscall.ENETUNREACH, syscall.EADDRNOTAVAIL, syscall.EAFNOSUPPORT, syscall.EACCES} {
		if errors.Is(err, none) {
			return fmt.Errorf("%w: %w", ErrNoRoute, err)
		}
	}
	return err
}

// TCP connects to a port. The error is a RefusedError, ErrClosed, ErrReset or ErrSilent if the port is
// the reason. With any other error, the port wasn't really tried.
func (d *Dialer) TCP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	conn, err := d.dial(ctx, "tcp", to)
	if err == nil {
		d.opened(ctx, netip.AddrPortFrom(to.Addr().Unmap(), to.Port()))
	}
	return conn, err
}

// UDP returns a connection that only sends to a port, and only hears from it. Reads return
// ErrClosed if the host says that nothing is there.
func (d *Dialer) UDP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	return d.dial(ctx, "udp", to)
}

func (d *Dialer) dial(ctx context.Context, network string, to netip.AddrPort) (net.Conn, error) {
	return d.dialWithin(ctx, network, to, 0)
}

// dialWithin is dial, but nothing that's sent gets any further than some hops. 0 means as far as it takes.
func (d *Dialer) dialWithin(ctx context.Context, network string, to netip.AddrPort, hops int) (net.Conn, error) {
	to = netip.AddrPortFrom(to.Addr().Unmap(), to.Port())
	if to.Port() == 0 {
		return nil, errors.New("dial: there's no port 0")
	}
	release, err := d.admit(ctx, to.Addr(), hops)
	if err != nil {
		return nil, err
	}
	var errs *errorQueue
	dialer := net.Dialer{
		Timeout:   d.timeout,
		KeepAlive: -1,
		// Right before the kernel connects, look at where it's going to. Everything before this
		// could have a mistake in it.
		ControlContext: func(_ context.Context, _, address string, c syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("dial: connecting to %q: %w", address, err)
			}
			if err := d.Check(ap.Addr()); err != nil {
				return err
			}
			if d.near[ap.Addr().Unmap()] {
				hops = d.gate.cfg.NearHops
			}
			if hops > 0 {
				if err := limitHops(c, ap.Addr(), hops); err != nil {
					return fmt.Errorf("dial: keeping a connection on the network: %w", err)
				}
			}
			errs, err = watch(c)
			return err
		},
	}
	dialer.SetMultipathTCP(false)
	due := time.Now().Add(d.timeout)
	c, err := dialer.DialContext(ctx, network, to.String())
	if err != nil {
		defer release()
		defer errs.close()
		if err := cutShort(ctx, due, err); err != nil {
			return nil, err
		}
		return nil, d.classify(err, to.Addr(), errs)
	}
	return d.adopt(c, network, to, errs, release)
}

// adopt takes charge of a connection that was just made. If it returns an error, it has given back
// everything that belongs to the connection.
func (d *Dialer) adopt(c net.Conn, network string, to netip.AddrPort, errs *errorQueue, release func()) (net.Conn, error) {
	until := time.Now().Add(d.lifetime)
	out := &conn{Conn: c, to: to, until: until, errs: errs, release: release}
	out.readOnly = network == "tcp" && (ReadOnly(to.Port()) || d.listens != nil && d.listens(to.Port()))
	out.left.Store(d.maxRead)
	out.allowed = func() error { return d.Check(to.Addr()) }
	out.gate = d.gate
	out.classify = func(err error) error { return d.classify(err, to.Addr(), errs) }
	d.gate.mu.Lock()
	d.gate.conns[out] = true
	d.gate.mu.Unlock()
	// From here on, hangUp sees it. Something may have changed right before that.
	if err := out.allowed(); err != nil {
		_ = out.Close()
		return nil, err
	}
	if err := c.SetDeadline(until); err != nil {
		// hangUp was here in the meantime, and closed it.
		_ = out.Close()
		if refused := out.allowed(); refused != nil {
			return nil, refused
		}
		return nil, err
	}
	return out, nil
}

// cutShort returns an error if a connection failed because ctx didn't leave it the time until due.
// That says nothing about the port. ctx.Err isn't enough to tell: the socket gets the deadline of
// ctx too, and often notices first.
func cutShort(ctx context.Context, due time.Time, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var timeout net.Error
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(due) && errors.As(err, &timeout) && timeout.Timeout() {
		return context.DeadlineExceeded
	}
	return nil
}

// classify works out what a failure to connect says about the port, or for a near target, about where it is.
func (d *Dialer) classify(err error, to netip.Addr, errs *errorQueue) error {
	said := errs.read(to)
	if d.near[to] && said.expired {
		return ErrTooFar
	}
	return classify(err, func() heard { return said })
}

// limitHops sees to it that nothing that a socket sends gets past this many hops. The last one to get it
// drops it, if that isn't who it's for.
func limitHops(c syscall.RawConn, to netip.Addr, hops int) error {
	level, option := unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	if to.Unmap().Is4() {
		level, option = unix.IPPROTO_IP, unix.IP_TTL
	}
	var err error
	if cerr := c.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), level, option, hops) //nolint:gosec // descriptors are small
	}); cerr != nil {
		return cerr
	}
	return err
}

// classify works out what a failure to connect says about the port.
func classify(err error, icmp func() heard) error {
	var refused *RefusedError
	var timeout net.Error
	switch {
	case errors.As(err, &refused):
		return refused
	case errors.Is(err, syscall.ECONNREFUSED):
		if icmp().others {
			return fmt.Errorf("%w: a firewall or router answered instead", ErrSilent)
		}
		return ErrClosed
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE), errors.Is(err, syscall.ENOTCONN):
		// A connection that nobody took would have been refused instead.
		return fmt.Errorf("%w: %w", ErrReset, err)
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ETIMEDOUT), errors.Is(err, syscall.EHOSTDOWN),
		errors.As(err, &timeout) && timeout.Timeout():
		return fmt.Errorf("%w: %w", ErrSilent, err)
	case (errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EACCES)) && icmp() != (heard{}):
		// Without a message, it's this host that has no route, or doesn't allow it. With one, a router
		// can't get there, or somebody on the way has a rule against it. That can be the host itself.
		return fmt.Errorf("%w: it's unreachable or forbidden: %w", ErrSilent, err)
	}
	return err
}

// DialContext connects to an address that can have a name in it, for HTTP clients that follow
// redirects. If several addresses go by the name, it takes the first one that's allowed.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("dial: %s isn't for this", network)
	}
	host, service, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(service, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("dial: a bad port in %q", address)
	}
	addrs := []netip.Addr{}
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = append(addrs, ip)
	} else if addrs, err = d.lookup(ctx, host); err != nil {
		return nil, err
	}
	err = fmt.Errorf("dial: %q has no address", host)
	for _, ip := range addrs {
		if err = d.Check(ip); err == nil {
			return d.TCP(ctx, netip.AddrPortFrom(ip, uint16(port)))
		}
	}
	return nil, err
}

func (d *Dialer) lookup(ctx context.Context, name string) ([]netip.Addr, error) {
	if d.lookups.Add(1) > maxLookups {
		return nil, errLookups
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	return d.gate.cfg.Lookup(ctx, name)
}

// conn is a connection with an end.
type conn struct {
	net.Conn
	to       netip.AddrPort
	until    time.Time
	left     atomic.Int64
	readOnly bool
	errs     *errorQueue
	release  func()
	closed   atomic.Bool
	gate     *Gate
	classify func(error) error
	// allowed returns an error if this connection couldn't be made now.
	allowed func() error
}

func (c *conn) Read(b []byte) (int, error) {
	left := c.left.Load()
	if left <= 0 {
		return 0, ErrTooMuch
	}
	if int64(len(b)) > left {
		b = b[:left]
	}
	n, err := c.Conn.Read(b)
	c.left.Add(-int64(n))
	return n, c.explain(err)
}

func (c *conn) Write(b []byte) (int, error) {
	if c.readOnly {
		return 0, ErrReadOnly
	}
	if err := c.allowed(); err != nil {
		return 0, err
	}
	n, err := c.Conn.Write(b)
	return n, c.explain(err)
}

// ReadOnly reports whether nothing may be written to the connection.
func (c *conn) ReadOnly() bool { return c.readOnly }

// explain turns what the kernel knows from an ICMP message into the errors of this package.
// That's for UDP. On an open TCP connection, neither can happen.
func (c *conn) explain(err error) error {
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		return err
	}
	for _, unreachable := range []error{syscall.ECONNREFUSED, syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EACCES} {
		if errors.Is(err, unreachable) {
			return c.classify(err)
		}
	}
	return err
}

// The deadlines can only come closer than the end of the connection.
func (c *conn) cap(t time.Time) time.Time {
	if t.IsZero() || t.After(c.until) {
		return c.until
	}
	return t
}

func (c *conn) SetDeadline(t time.Time) error      { return c.Conn.SetDeadline(c.cap(t)) }
func (c *conn) SetReadDeadline(t time.Time) error  { return c.Conn.SetReadDeadline(c.cap(t)) }
func (c *conn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(c.cap(t)) }

func (c *conn) Close() error {
	if c.closed.Swap(true) {
		return net.ErrClosed
	}
	defer c.release()
	c.gate.mu.Lock()
	delete(c.gate.conns, c)
	c.gate.mu.Unlock()
	c.errs.close()
	return c.Conn.Close()
}
