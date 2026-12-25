package dial

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

// job returns a job for these addresses, with exclusions if they have a slash.
func job(list ...string) *enrichv1.Job {
	j := &enrichv1.Job{AddressSpaceId: "lan", Profile: &enrichv1.Profile{Rate: 1000, Concurrency: 100, ConnectTimeout: durationpb.New(500 * time.Millisecond)}}
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			j.Exclusions = append(j.Exclusions, contract.Prefix(p))
			continue
		}
		j.Targets = append(j.Targets, &enrichv1.Target{Ip: netip.MustParseAddr(s).AsSlice(), Generation: 1})
	}
	return j
}

func dialer(t *testing.T, cfg Config, j *enrichv1.Job) *Dialer {
	t.Helper()
	if cfg.Own == nil {
		cfg.Own = func(context.Context) ([]netip.Prefix, error) {
			return []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("203.0.113.0/28")}, nil
		}
	}
	if cfg.Limits == nil {
		cfg.Limits = nothingExcluded()
	}
	g, err := NewGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d, err := g.For(t.Context(), j)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// nothingExcluded are limits as of a time that's far ahead, so that they last for the whole test.
func nothingExcluded() *Limits {
	l := &Limits{}
	l.Set(Moment()+24*time.Hour, map[string][]netip.Prefix{"lan": nil})
	return l
}

func why(err error) Why {
	if refused, ok := errors.AsType[*RefusedError](err); ok {
		return refused.Why
	}
	return ""
}

// Even a job that names these as its targets doesn't get a worker to connect to them. A device
// can claim any address at all, and so end up with it in the inventory.
func TestSomeAddressesAreNeverConnectedTo(t *testing.T) {
	t.Parallel()
	for _, ip := range []string{
		"0.0.0.0", "0.1.2.3", "127.0.0.1", "127.255.255.254", "169.254.169.254", "169.254.0.1", "224.0.0.251", "240.0.0.1", "255.255.255.255",
		"100.100.100.200", "168.63.129.16",
		"::", "::1", "::127.0.0.1", "::ffff:0:127.0.0.1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::7f00:1",
		"2001:0:7f00:1::1", "2002:7f00:1::1", "fe80::1", "fec0::1", "ff02::1", "fd00:ec2::254", "fd20:ce::254",
		"192.0.2.1", "203.0.113.5", // the worker's own
	} {
		d := dialer(t, Config{}, job(ip))
		addr := netip.MustParseAddr(ip)
		if got := why(d.Check(addr)); got != Forbidden {
			t.Errorf("%s: %q", ip, got)
		}
		for name, dial := range map[string]func(context.Context, netip.AddrPort) (net.Conn, error){"TCP": d.TCP, "UDP": d.UDP} {
			if c, err := dial(t.Context(), netip.AddrPortFrom(addr, 80)); why(err) != Forbidden {
				t.Errorf("%s to %s: %v, %v", name, ip, c, err)
			}
		}
		if addr.Is4() {
			if got := why(d.Check(netip.AddrFrom16(addr.As16()))); got != Forbidden {
				t.Errorf("%s in IPv6 clothes: %q", ip, got)
			}
		}
	}
}

// Where the host's firewall guard drops everything, nothing is tried. It's the last reason: whatever is so
// because of a person, or because of the job, is said first.
func TestWhereTheGuardLetsItThrough(t *testing.T) {
	t.Parallel()
	open := atomic.Bool{}
	asked := func(ip netip.Addr) bool { return open.Load() || ip == netip.MustParseAddr("192.0.2.10") }
	d := dialer(t, Config{Lets: asked}, job("192.0.2.10", "192.0.2.11", "192.0.2.200", "192.0.2.128/25", "127.0.0.1"))
	want := map[string]Why{"192.0.2.10": "", "192.0.2.11": Guarded, "::ffff:192.0.2.11": Guarded, "192.0.2.200": Excluded, "192.0.2.12": NotATarget, "127.0.0.1": Forbidden}
	for range 2 {
		for ip, want := range want {
			if got := why(d.Check(netip.MustParseAddr(ip))); got != want {
				t.Errorf("%s: %q, want %q", ip, got, want)
			}
		}
		if _, err := d.TCP(t.Context(), netip.MustParseAddrPort("192.0.2.11:80")); why(err) != want["192.0.2.11"] && !open.Load() {
			t.Errorf("connecting: %v", err)
		}
		// Somebody lets it in while the job runs.
		open.Store(true)
		want["192.0.2.11"], want["::ffff:192.0.2.11"] = "", ""
	}
}

func TestOnlyTargetsCanBeConnectedTo(t *testing.T) {
	t.Parallel()
	d := dialer(t, Config{}, job("192.0.2.10", "192.0.2.200", "2001:db8::10", "2001:db8:bad::10", "192.0.2.128/25", "2001:db8:bad::/48"))
	for ip, want := range map[string]Why{
		"192.0.2.10":         "",
		"::ffff:192.0.2.10":  "",
		"2001:db8::10":       "",
		"192.0.2.11":         NotATarget,
		"2001:db8::11":       NotATarget,
		"198.51.100.1":       NotATarget,
		"192.0.2.200":        Excluded, // though it's a target
		"::ffff:192.0.2.200": Excluded,
		"2001:db8:bad::10":   Excluded,
		"2001:db8::10%eth0":  Forbidden,
	} {
		if got := why(d.Check(netip.MustParseAddr(ip))); got != want {
			t.Errorf("%s: %q, want %q", ip, got, want)
		}
	}
	if got := why(d.Check(netip.Addr{})); got != Forbidden {
		t.Errorf("no address: %q", got)
	}
}

// Names and odd spellings, as a redirect might have them. A server on loopback counts who gets
// through.
func TestNamesDontGetAround(t *testing.T) {
	t.Parallel()
	l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	var reached atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			reached.Add(1)
			_ = c.Close()
		}
	}()
	_, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	names := map[string][]string{
		"localhost":        {"127.0.0.1", "::1"},
		"inside.example":   {"127.0.0.1"},
		"metadata.example": {"169.254.169.254"},
		"mapped.example":   {"::ffff:127.0.0.1"},
		"nat64.example":    {"64:ff9b::7f00:1"},
		"other.example":    {"192.0.2.11"},
		"excluded.example": {"192.0.2.200"},
		"scoped.example":   {"fe80::1%lo"},
		// The way inet_aton reads them, which some resolvers do.
		"127.1": {"127.0.0.1"}, "2130706433": {"127.0.0.1"}, "0x7f.0.0.1": {"127.0.0.1"}, "0177.0.0.1": {"127.0.0.1"},
	}
	d := dialer(t, Config{Lookup: func(_ context.Context, name string) ([]netip.Addr, error) {
		var list []netip.Addr
		for _, ip := range names[name] {
			list = append(list, netip.MustParseAddr(ip))
		}
		return list, nil
	}}, job("192.0.2.10", "192.0.2.200", "192.0.2.128/25"))
	hosts := []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "::ffff:7f00:1", "0.0.0.0", "::", "169.254.169.254", "192.0.2.11", "192.0.2.200", "fe80::1%lo"}
	for name := range names {
		hosts = append(hosts, name)
	}
	for _, host := range hosts {
		if c, err := d.DialContext(t.Context(), "tcp", net.JoinHostPort(host, port)); why(err) == "" {
			t.Errorf("%s: %v, %v", host, c, err)
		}
	}
	for _, bad := range []string{"nowhere.example:80", "192.0.2.10", "192.0.2.10:http", "192.0.2.10:65616", "192.0.2.10:0", ""} {
		if _, err := d.DialContext(t.Context(), "tcp", bad); err == nil {
			t.Errorf("it connected to %q", bad)
		}
	}
	if _, err := d.DialContext(t.Context(), "unix", "/run/docker.sock"); err == nil {
		t.Error("it connected to a Unix socket")
	}
	if n := reached.Load(); n != 0 {
		t.Errorf("%d connections reached loopback", n)
	}
}

func TestADeviceCantMakeTheWorkerLookUpNamesForever(t *testing.T) {
	t.Parallel()
	lookups := 0
	d := dialer(t, Config{Lookup: func(context.Context, string) ([]netip.Addr, error) {
		lookups++
		return nil, nil
	}}, job("192.0.2.10"))
	for range 3 * maxLookups {
		if _, err := d.DialContext(t.Context(), "tcp", "a.example:80"); err == nil {
			t.Fatal("it connected")
		}
	}
	if lookups != maxLookups {
		t.Errorf("%d lookups, want %d", lookups, maxLookups)
	}
}

func TestAWorkerThatDoesntKnowItselfDoesNothing(t *testing.T) {
	t.Parallel()
	if _, err := NewGate(Config{Limits: nothingExcluded()}); err == nil {
		t.Error("a gate without Own")
	}
	g, err := NewGate(Config{Limits: nothingExcluded(), Own: func(context.Context) ([]netip.Prefix, error) { return nil, errors.New("no") }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.For(t.Context(), job("192.0.2.10")); err == nil {
		t.Error("a dialer without knowing its own addresses")
	}
	own := func(context.Context) ([]netip.Prefix, error) { return nil, nil }
	if _, err := NewGate(Config{Own: own}); err == nil {
		t.Error("a gate that doesn't know what's excluded")
	}
	if g, err = NewGate(Config{Own: own, Limits: nothingExcluded()}); err != nil {
		t.Fatal(err)
	}
	j := job("192.0.2.10", "192.0.2.128/25")
	j.Exclusions[0].Bits = 1 // it's not clear any more what it excludes
	if _, err := g.For(t.Context(), j); err == nil {
		t.Error("a dialer with a broken exclusion")
	}
	j = job("192.0.2.10")
	j.Profile.Rate = 0
	if _, err := g.For(t.Context(), j); err == nil {
		t.Error("a dialer without a limit")
	}
}

func TestWhatAFailureSaysAboutThePort(t *testing.T) {
	t.Parallel()
	op := func(err error) error { return &net.OpError{Op: "dial", Net: "tcp", Err: err} }
	for _, c := range []struct {
		err  error
		from heard
		want error
	}{
		{op(syscall.ECONNREFUSED), heard{}, ErrClosed},
		{op(syscall.ECONNREFUSED), heard{others: true}, ErrSilent},
		{op(os.NewSyscallError("connect", syscall.ECONNRESET)), heard{}, ErrReset},
		{op(syscall.EHOSTUNREACH), heard{}, ErrSilent},
		{op(syscall.ETIMEDOUT), heard{}, ErrSilent},
		{op(context.DeadlineExceeded), heard{}, ErrSilent},
		{op(syscall.ENETUNREACH), heard{others: true}, ErrSilent},
		{op(syscall.EACCES), heard{others: true}, ErrSilent},
		{op(syscall.ENETUNREACH), heard{host: true}, ErrSilent},
		{op(syscall.EACCES), heard{host: true}, ErrSilent},
		// The worker's own problems.
		{op(syscall.ENETUNREACH), heard{}, nil},
		{op(syscall.EACCES), heard{}, nil},
		{op(syscall.EMFILE), heard{}, nil},
		{op(syscall.EADDRNOTAVAIL), heard{}, nil},
		{op(syscall.EPERM), heard{}, nil},
	} {
		got := classify(c.err, func() heard { return c.from })
		for _, e := range []error{ErrClosed, ErrReset, ErrSilent} {
			if errors.Is(got, e) != errors.Is(c.want, e) {
				t.Errorf("%v, from %+v: %v", c.err, c.from, got)
			}
		}
	}
}

// The context's own timer may be later than the socket's, which has the same deadline.
type lateTimer struct {
	context.Context
	deadline time.Time
}

func (c lateTimer) Deadline() (time.Time, bool) { return c.deadline, true }

func TestRunningOutOfTimeSaysNothingAboutThePort(t *testing.T) {
	t.Parallel()
	due := time.Now().Add(time.Second)
	over, cancel := context.WithCancel(t.Context())
	cancel()
	timeout := &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	for _, c := range []struct {
		what string
		ctx  context.Context
		err  error
		want error
	}{
		{"no time limit", t.Context(), timeout, nil},
		{"stopped", over, timeout, context.Canceled},
		{"less time than it's due", lateTimer{t.Context(), due.Add(-time.Millisecond)}, timeout, context.DeadlineExceeded},
		{"all the time it's due", lateTimer{t.Context(), due}, timeout, nil},
		{"an answer just in time", lateTimer{t.Context(), due.Add(-time.Millisecond)}, refused, nil},
	} {
		if got := cutShort(c.ctx, due, c.err); !errors.Is(got, c.want) || (got == nil) != (c.want == nil) {
			t.Errorf("%s: %v, want %v", c.what, got, c.want)
		}
	}
}

func TestSomePortsAreOnlyListenedTo(t *testing.T) {
	t.Parallel()
	for port, want := range map[uint16]bool{9099: false, 9100: true, 9107: true, 9108: false, 515: true, 80: false, 631: false,
		102: true, 502: true, 4840: true, 20000: true, 44818: true, 47808: true, 4001: true, 104: true, 22: false, 443: false, 8080: false,
		// Label printers, meters, buildings, and more serial adapters.
		6101: true, 4059: true, 3671: true, 11001: true, 48898: true, 2001: true, 10002: true, 2222: true,
		// These are nearly always something else, such as a NAS.
		4000: false, 5000: false, 5001: false, 5005: false, 5006: false, 9999: false, 19999: false,
		// Controllers only use these over UDP.
		55000: false, 47809: false, 18246: false} {
		if ReadOnly(port) != want {
			t.Errorf("port %d: %v", port, !want)
		}
	}
	for _, r := range readOnly {
		if r.first == 0 || r.last < r.first {
			t.Errorf("%d to %d aren't ports in order", r.first, r.last)
		}
	}
}

// The copy that reads more is still the same job, and nothing else about it is different.
func TestReadingMore(t *testing.T) {
	t.Parallel()
	limits := nothingExcluded()
	d := dialer(t, Config{Limits: limits}, job("192.0.2.10"))
	more := d.WithMaxRead(1 << 24)
	if d.maxRead == more.maxRead || d.lookups != more.lookups || d.gate != more.gate || d.rate != more.rate || d.slots != more.slots {
		t.Error("the copy doesn't share what it should")
	}
	if more.Check(netip.MustParseAddr("192.0.2.10")) != nil || more.Check(netip.MustParseAddr("192.0.2.11")) == nil {
		t.Error("the copy has other targets")
	}
	limits.Set(Moment()+48*time.Hour, map[string][]netip.Prefix{"lan": {netip.MustParsePrefix("192.0.2.10/32")}})
	if more.Check(netip.MustParseAddr("192.0.2.10")) == nil {
		t.Error("the copy doesn't hear of an exclusion")
	}
}

// A copy with a longer lifetime keeps the job's other limits, and its connections get the longer cap.
func TestLongerLifetime(t *testing.T) {
	t.Parallel()
	limits := nothingExcluded()
	d := dialer(t, Config{Lifetime: time.Second, Limits: limits}, job("192.0.2.10"))
	longer := d.WithLifetime(5 * time.Second)
	if d.lifetime != time.Second || longer.lifetime != 5*time.Second || d.lookups != longer.lookups || d.gate != longer.gate || d.rate != longer.rate || d.slots != longer.slots {
		t.Error("the copy doesn't share what it should")
	}
	a, b := net.Pipe()
	t.Cleanup(func() { _ = b.Close() })
	got, err := longer.adopt(a, "tcp", netip.MustParseAddrPort("192.0.2.10:554"), nil, func() {})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = got.Close() }()
	if left := time.Until(got.(*conn).until); left < 3*time.Second {
		t.Errorf("the connection's lifetime is %v, want about 5s", left)
	}
}

// The guard may close while a connection waits for a slot.
func TestAdmissionChecksAgain(t *testing.T) {
	t.Parallel()
	allowed := true
	d := dialer(t, Config{Lets: func(netip.Addr) bool { was := allowed; allowed = false; return was }}, job("192.0.2.10"))
	release, err := d.admit(t.Context(), netip.MustParseAddr("192.0.2.10"), 0)
	if release != nil {
		release()
	}
	if why(err) != Guarded {
		t.Errorf("admission after the guard closed: %v", err)
	}
	left(t, d, 0)
}
