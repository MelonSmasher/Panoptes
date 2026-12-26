package collect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	hasNames     = envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_NAMES
	hasNoName    = envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_NO_NAME
	lookupFailed = envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_FAILED
)

var dnsJob = Job{Method: envelopev1.Method_METHOD_REVERSE_DNS, Range: "r1"}

// A dnsQuery is one that the eye sent.
type dnsQuery struct {
	server  string
	network string
	name    string
}

// nameServers stand in for all DNS servers.
type nameServers struct {
	mu      sync.Mutex
	queries []dnsQuery
	at      []time.Time
	// answer returns the records, code and truncation of the answer, or nil for none.
	answer func(dnsQuery) *dns.Msg
}

func (n *nameServers) exchange(ctx context.Context, network string, server netip.AddrPort, q *dns.Msg) (*dns.Msg, error) {
	query := dnsQuery{server.String(), network, q.Question[0].Name}
	n.mu.Lock()
	n.queries, n.at = append(n.queries, query), append(n.at, time.Now())
	m := n.answer(query)
	n.mu.Unlock()
	if m == nil {
		if err := sleep(ctx, SystemClock(), queryWait); err != nil {
			return nil, err
		}
		return nil, context.DeadlineExceeded
	}
	reply := new(dns.Msg)
	reply.SetReply(q)
	reply.RecursionAvailable = true
	reply.Rcode, reply.Truncated, reply.Answer = m.Rcode, m.Truncated, m.Answer
	return reply, nil
}

// asked returns the names that were asked for since the last call, in order.
func (n *nameServers) asked() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []string
	for _, q := range n.queries {
		out = append(out, q.name)
	}
	n.queries = nil
	slices.Sort(out)
	return out
}

func ptr(names ...string) *dns.Msg {
	m := new(dns.Msg)
	for _, n := range names {
		m.Answer = append(m.Answer, &dns.PTR{Hdr: dns.RR_Header{Rrtype: dns.TypePTR, Class: dns.ClassINET}, Ptr: n})
	}
	return m
}

func dnsEngine(t testing.TB, cfg Config, answer func(dnsQuery) *dns.Msg) (*Engine, *nameServers) {
	t.Helper()
	e := newTestEngine(t, &wire{}, cfg)
	n := &nameServers{answer: answer}
	e.exchange = n.exchange
	e.resolvers = func() ([]netip.AddrPort, error) {
		return []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")}, nil
	}
	return e, n
}

func dnsRows(s *envelopev1.SnapshotChunk) []string {
	var out []string
	for _, r := range s.GetReverseDns().GetRows() {
		a, _ := netip.AddrFromSlice(r.Ip)
		out = append(out, fmt.Sprintf("%v %v %q", a, r.Outcome, r.Names))
	}
	return out
}

func dnsRow(a string, o envelopev1.ReverseDnsOutcome, names ...string) string {
	return fmt.Sprintf("%s %v %q", a, o, names)
}

func TestReverseDNSOutcomes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, n := dnsEngine(t, attachedConfig("192.0.2.0/24", "192.0.2.9/32"), func(q dnsQuery) *dns.Msg {
			switch q.name {
			case "1.2.0.192.in-addr.arpa.":
				return ptr("printer.example.", `Front\ Desk.example.`, "printer.example.")
			case "3.2.0.192.in-addr.arpa.":
				return &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeNameError}}
			case "4.2.0.192.in-addr.arpa.":
				return ptr()
			case "5.2.0.192.in-addr.arpa.":
				return &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeServerFailure}}
			case "6.2.0.192.in-addr.arpa.": // too long for UDP
				if q.network == "udp" {
					m := ptr("a.example.")
					m.Truncated = true
					return m
				}
				return ptr("a.example.", "b.example.")
			case "7.2.0.192.in-addr.arpa.": // and TCP doesn't work
				if q.network == "udp" {
					m := ptr("a.example.")
					m.Truncated = true
					return m
				}
			}
			return nil
		})
		for _, a := range ips("192.0.2.1", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.8",
			"192.0.2.9", "198.51.100.1") { // excluded, and outside the range
			e.names.found(testLink, a, mac(1), time.Now())
		}
		start := time.Now()
		s := mustRun(t, e, dnsJob)
		mustComplete(t, s)
		want := []string{
			dnsRow("192.0.2.1", hasNames, "printer.example.", `Front\ Desk.example.`),
			dnsRow("192.0.2.3", hasNoName),
			dnsRow("192.0.2.4", hasNoName),
			dnsRow("192.0.2.5", lookupFailed),
			dnsRow("192.0.2.6", hasNames, "a.example.", "b.example."),
			dnsRow("192.0.2.7", lookupFailed),
			dnsRow("192.0.2.8", lookupFailed),
		}
		if got := dnsRows(s); !slices.Equal(got, want) {
			t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		for _, r := range s.GetReverseDns().Rows {
			if at := r.LookedUpAt.AsTime(); at.Before(start) || at.After(time.Now()) {
				t.Errorf("a row from %v", at)
			}
		}
		n.asked()
		// Only the ones that failed are asked about again.
		mustRun(t, e, dnsJob)
		if got, want := slices.Compact(n.asked()), []string{"5.2.0.192.in-addr.arpa.", "7.2.0.192.in-addr.arpa.", "8.2.0.192.in-addr.arpa."}; !slices.Equal(got, want) {
			t.Errorf("asked for %v, want %v", got, want)
		}
	})
}

func TestReverseDNSAsksAboutNewAddressesAndOthersDaily(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		h := &arpHost{mac: mac(9), ip: ip("192.0.2.9")}
		w.arpHosts(h)
		e, n := dnsEngine(t, attachedConfig("192.0.2.0/28"), func(dnsQuery) *dns.Msg { return ptr("a.example.") })
		e.openLink = w.open
		round := func() []string {
			mustRun(t, e, sweepJob)
			mustRun(t, e, dnsJob)
			return n.asked()
		}
		nine := []string{"9.2.0.192.in-addr.arpa."}
		if s := mustRun(t, e, dnsJob); !s.Header.Complete || s.GetReverseDns() == nil {
			t.Errorf("a run with nothing to ask: %v", s)
		}
		if got := round(); !slices.Equal(got, nine) {
			t.Errorf("a new address: asked for %v", got)
		}
		if got := round(); len(got) > 0 {
			t.Errorf("a known address: asked for %v", got)
		}
		h.mac = mac(8)
		if got := round(); !slices.Equal(got, nine) {
			t.Errorf("an address with a new MAC: asked for %v", got)
		}
		for i := range 47 {
			time.Sleep(30 * time.Minute)
			if got := round(); len(got) > 0 {
				t.Errorf("after %d half hours: asked for %v", i+1, got)
			}
		}
		time.Sleep(30 * time.Minute)
		if got := round(); !slices.Equal(got, nine) {
			t.Errorf("a day later: asked for %v", got)
		}
		// It's gone, and nobody needs to know its name.
		w.arpHosts()
		time.Sleep(DefaultNamesGoodFor + time.Hour)
		if got := round(); len(got) > 0 {
			t.Errorf("an address that wasn't found for a day: asked for %v", got)
		}
	})
}

// The config can say how long names are good for, for each range and interface.
func TestReverseDNSAsksAgainWhenTheConfigSays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := attachedConfig("192.0.2.0/24")
		cfg.Ranges[0].NamesGoodFor, cfg.Interfaces[0].NamesGoodFor = 2*time.Hour, 5*time.Hour
		e, n := dnsEngine(t, cfg, func(dnsQuery) *dns.Msg { return ptr("a.example.") })
		var inRange, onInterface []int
		for hour := range 11 {
			e.names.found(testLink, ip("192.0.2.9"), mac(9), time.Now())
			e.names.found(testLink, ip("198.51.100.9"), mac(9), time.Now())
			mustRun(t, e, dnsJob)
			if len(n.asked()) > 0 {
				inRange = append(inRange, hour)
			}
			mustRun(t, e, Job{Method: dnsJob.Method, Interface: testLink})
			if len(n.asked()) > 0 {
				onInterface = append(onInterface, hour)
			}
			time.Sleep(time.Hour)
		}
		if want := []int{0, 2, 4, 6, 8, 10}; !slices.Equal(inRange, want) {
			t.Errorf("in the range, it asked after %v hours, want %v", inRange, want)
		}
		if want := []int{0, 5, 10}; !slices.Equal(onInterface, want) {
			t.Errorf("on the interface, it asked after %v hours, want %v", onInterface, want)
		}
	})
}

func TestReverseDNSOnAnInterfaceIsForAddressesInNoRange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := attachedConfig("192.0.2.0/24")
		cfg.Interfaces = append(cfg.Interfaces, Interface{Name: "vlan6", AddressSpaceID: "as2"}, Interface{Name: "eth0"})
		cfg.Ranges = append(cfg.Ranges,
			Range{ID: "r2", AddressSpaceID: testSpace, Prefix: cidr("2001:db8:1::/64"), Interface: testLink},
			Range{ID: "r3", AddressSpaceID: "as2", Prefix: cidr("2001:db8:2::/64"), Interface: "vlan6"})
		e, n := dnsEngine(t, cfg, func(dnsQuery) *dns.Msg { return ptr("a.example.") })
		for _, a := range ips("192.0.2.9", "2001:db8:1::9", "2001:db8:2::9", "fe80::9") {
			e.names.found(testLink, a, mac(9), time.Now())
		}
		e.names.found("vlan6", ip("2001:db8:3::9"), mac(9), time.Now())
		s := mustRun(t, e, Job{Method: dnsJob.Method, Interface: testLink})
		mustComplete(t, s)
		// The range r3 is in another address space.
		if got, want := dnsRows(s), []string{dnsRow("2001:db8:2::9", hasNames, "a.example.")}; !slices.Equal(got, want) {
			t.Errorf("rows %q, want %q", got, want)
		}
		if s.Header.Target.GetInterface().GetName() != testLink {
			t.Errorf("target %v", s.Header.Target)
		}
		if got := n.asked(); len(got) != 1 || !strings.HasPrefix(got[0], "9.0.0.0.") || !strings.HasSuffix(got[0], ".ip6.arpa.") {
			t.Errorf("asked for %v", got)
		}
		if _, err := e.Run(t.Context(), Job{Method: dnsJob.Method, Interface: "eth0"}); !errors.Is(err, ErrNotInConfig) {
			t.Errorf("an interface without an address space: %v", err)
		}
	})
}

func TestReverseDNSOfARoutedRange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newRoutedNet(map[string]*farHost{"198.18.1.1": {echo: true}})
		cfg := routedConfig("198.18.1.0/28")
		cfg.Ranges[0].Resolvers = []netip.AddrPort{netip.MustParseAddrPort("198.18.0.53:5353"), netip.MustParseAddrPort("[2001:db8::53]:53")}
		e := routedEngine(t, n, cfg)
		servers := &nameServers{answer: func(q dnsQuery) *dns.Msg {
			if q.server == "[2001:db8::53]:53" {
				return ptr("far.example.")
			}
			return nil // the first server is down
		}}
		e.exchange = servers.exchange
		e.resolvers = func() ([]netip.AddrPort, error) { t.Error("the host's own servers were asked"); return nil, nil }
		mustRun(t, e, ipSweepJob)
		s := mustRun(t, e, dnsJob)
		mustComplete(t, s)
		if got, want := dnsRows(s), []string{dnsRow("198.18.1.1", hasNames, "far.example.")}; !slices.Equal(got, want) {
			t.Errorf("rows %q, want %q", got, want)
		}
	})
}

func TestReverseDNSGivesUpOnDeadServers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, n := dnsEngine(t, attachedConfig("192.0.2.0/24"), func(dnsQuery) *dns.Msg { return nil })
		for i := range 200 {
			e.names.found(testLink, netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 3)}), mac(1), time.Now())
		}
		s := mustRun(t, e, dnsJob)
		wantIncomplete(t, s, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT)
		if got := len(slices.Compact(n.asked())); got > deadServers+2*lookupWorkers {
			t.Errorf("it asked about %d addresses before it gave up", got)
		}
		if msg := s.Header.Errors[0].Message; !strings.Contains(msg, "192.0.2.53:53") {
			t.Errorf("the error doesn't name the server: %s", msg)
		}
	})
}

func TestReverseDNSKeepsItsRateAndStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := attachedConfig("192.0.2.0/24")
		cfg.LookupRate = 20
		e, n := dnsEngine(t, cfg, func(dnsQuery) *dns.Msg { return ptr("a.example.") })
		for i := range 200 {
			e.names.found(testLink, netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 3)}), mac(1), time.Now())
		}
		var stoppedAt time.Time
		time.AfterFunc(3*time.Second, func() {
			stoppedAt = time.Now()
			e.Stop()
			if took := time.Since(stoppedAt); took > 0 {
				t.Errorf("it took %v to stop", took)
			}
		})
		s := mustRun(t, e, dnsJob)
		wantIncomplete(t, s, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED)
		if err := checkRate(n.at, 20, 1, 0); err != nil {
			t.Error(err)
		}
		if got := len(s.GetReverseDns().Rows); got < 55 || got > 61 {
			t.Errorf("%d rows after 3 seconds at 20 a second", got)
		}
	})
}

func TestReverseDNSWithoutServers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _ := dnsEngine(t, attachedConfig("192.0.2.0/24"), func(dnsQuery) *dns.Msg { return nil })
		e.resolvers = func() ([]netip.AddrPort, error) { return nil, errors.New("the host has no DNS server") }
		mustComplete(t, mustRun(t, e, dnsJob)) // there's nothing to ask
		e.names.found(testLink, ip("192.0.2.9"), mac(1), time.Now())
		wantIncomplete(t, mustRun(t, e, dnsJob), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL)
	})
}

func TestReverseNames(t *testing.T) {
	answer := func(code int, set func(*dns.Msg)) *dns.Msg {
		m := new(dns.Msg)
		m.Rcode, m.RecursionAvailable = code, true
		set(m)
		return m
	}
	many := make([]string, maxNames+1)
	for i := range many {
		many[i] = fmt.Sprintf("host%d.example.", i)
	}
	record := func(line string) dns.RR {
		rr, err := dns.NewRR(line)
		if err != nil {
			t.Fatal(err)
		}
		return rr
	}
	for name, c := range map[string]struct {
		m       *dns.Msg
		want    []string
		wantErr bool
	}{
		"a name": {answer(0, func(m *dns.Msg) { m.Answer = ptr("a.example.").Answer }), []string{"a.example."}, false},
		"what systemd-resolved calls its gateway": {answer(0, func(m *dns.Msg) { m.Answer = ptr("_gateway.").Answer }), nil, false},
		"that and a name":                         {answer(0, func(m *dns.Msg) { m.Answer = ptr("_gateway.", "a.example.").Answer }), []string{"a.example."}, false},
		"through a CNAME": {answer(0, func(m *dns.Msg) {
			m.Answer = []dns.RR{
				record("1.2.0.192.in-addr.arpa. CNAME 1.0-63.2.0.192.in-addr.arpa."),
				record("1.0-63.2.0.192.in-addr.arpa. PTR a.example."),
			}
		}), []string{"a.example."}, false},
		"a CNAME to nothing": {answer(0, func(m *dns.Msg) {
			m.Answer = []dns.RR{record("1.2.0.192.in-addr.arpa. CNAME 1.0-63.2.0.192.in-addr.arpa.")}
		}), nil, false},
		"records of other types": {answer(0, func(m *dns.Msg) { m.Answer = []dns.RR{record("a.example. TXT hello")} }), nil, false},
		"nothing":                {answer(0, func(*dns.Msg) {}), nil, false},
		"no such name":           {answer(dns.RcodeNameError, func(*dns.Msg) {}), nil, false},
		"cut short":              {answer(0, func(m *dns.Msg) { m.Answer, m.Truncated = ptr("a.example.").Answer, true }), nil, true},
		"no such name, cut short": {answer(dns.RcodeNameError, func(m *dns.Msg) {
			m.Truncated = true
		}), nil, true},
		"refused":        {answer(dns.RcodeRefused, func(*dns.Msg) {}), nil, true},
		"server failure": {answer(dns.RcodeServerFailure, func(m *dns.Msg) { m.Answer = ptr("a.example.").Answer }), nil, true},
		"a referral": {answer(0, func(m *dns.Msg) {
			m.RecursionAvailable = false
			m.Ns = []dns.RR{record("in-addr.arpa. NS ns.example.")}
		}), nil, true},
		"nothing, from the zone's own server": {answer(0, func(m *dns.Msg) { m.RecursionAvailable, m.Authoritative = false, true }), nil, false},
		"too many names":                      {answer(0, func(m *dns.Msg) { m.Answer = ptr(many...).Answer }), nil, true},
	} {
		got, err := reverseNames(c.m)
		if !slices.Equal(got, c.want) || (err != nil) != c.wantErr {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

func TestFoundAddresses(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	every := func(netip.Addr) bool { return true }
	a := ip("192.0.2.9")
	f := newFoundAddrs()
	f.found("l", a, macAddr{}, t0)
	f.lookedUp("l", a, macAddr{}, t0)
	f.found("l", a, mac(1), t0.Add(time.Minute))
	if got := f.due("l", t0.Add(time.Minute), DefaultNamesGoodFor, every); len(got) > 0 {
		t.Error("learning the MAC of an address made it new")
	}
	// The address changes hands while the server is thinking.
	f.found("l", a, mac(2), t0.Add(2*time.Minute))
	f.lookedUp("l", a, mac(1), t0.Add(3*time.Minute))
	if got := f.due("l", t0.Add(3*time.Minute), DefaultNamesGoodFor, every); len(got) != 1 {
		t.Error("a lookup from before the MAC changed counts for the new one")
	}
	// An old sighting that arrives late changes nothing.
	f.lookedUp("l", a, mac(2), t0.Add(3*time.Minute))
	f.found("l", a, mac(1), t0)
	if got := f.due("l", t0.Add(4*time.Minute), DefaultNamesGoodFor, every); len(got) > 0 {
		t.Error("an old sighting made the address new")
	}
	if got := f.due("other", t0, DefaultNamesGoodFor, every); len(got) > 0 {
		t.Errorf("another place has %v", got)
	}
	f.found("l", ip("fe80::1"), mac(1), t0)
	f.found("l", ip("169.254.1.1"), mac(1), t0)
	if got := f.due("l", t0.Add(4*time.Minute), DefaultNamesGoodFor, every); len(got) > 0 {
		t.Errorf("link-local addresses %v have names", got)
	}
}

// Anyone on a link can make up addresses. They don't take the place of those that were there first,
// and one MAC only gets a share.
func TestFoundAddressesHaveLimits(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	every := func(netip.Addr) bool { return true }
	f := newFoundAddrs()
	first := ip("2001:db8::1")
	f.found("l", first, mac(1), t0)
	for i := range 2 * maxPerMAC {
		f.found("l", madeUp(i), mac(2), t0.Add(time.Second))
	}
	if got := len(f.due("l", t0, DefaultNamesGoodFor, every)); got != 1+maxPerMAC {
		t.Errorf("one MAC took %d places", got-1)
	}
	for i := range 2 * maxFound {
		f.found("l", madeUp(-i-1), madeUpMAC(i), t0.Add(2*time.Second))
		f.found("l", netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), madeUpMAC(i), t0.Add(2*time.Second))
	}
	got := f.due("l", t0, DefaultNamesGoodFor, every)
	if len(got) != maxFound || !got[0].Is4() {
		t.Fatalf("there are %d addresses, and the first is %v", len(got), got[0])
	}
	six := got[slices.IndexFunc(got, netip.Addr.Is6):]
	if len(six) != maxIPv6Found || six[0] != first {
		t.Errorf("there are %d IPv6 addresses, and the first is %v", len(six), six[0])
	}
	// After a day without them, there's room again.
	f.due("l", t0.Add(foundWithin+time.Hour), DefaultNamesGoodFor, every)
	f.found("l", first, mac(2), t0.Add(foundWithin+time.Hour))
	if p := f.places["l"]; len(p.addrs) != 1 || p.all6 != 1 || len(p.ipv6) != 1 || p.ipv6[mac(2)] != 1 {
		t.Errorf("there's still something left: %d addresses, %d of them IPv6, of %d MACs", len(p.addrs), p.all6, len(p.ipv6))
	}
}

// The real exchange, with real servers on loopback.
func TestExchangeDNS(t *testing.T) {
	e, err := New(Options{Guard: func() error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	packets, err := new(net.ListenConfig).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := netip.MustParseAddrPort(packets.LocalAddr().String())
	stream, err := new(net.ListenConfig).Listen(t.Context(), "tcp", server.String())
	if err != nil {
		t.Skipf("the TCP port is taken: %v", err)
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		_, udp := w.RemoteAddr().(*net.UDPAddr)
		switch name := q.Question[0].Name; name {
		case "big.example.":
			m.Truncated = udp
			if !udp {
				m.Answer = ptr("whole.example.").Answer
				m.Answer[0].Header().Name = name
			}
		case "forged.example.":
			for _, change := range []func(*dns.Msg){
				func(m *dns.Msg) { m.Id++ },
				func(m *dns.Msg) { m.Question[0].Name = "other.example." },
				func(m *dns.Msg) { m.Response = false },
				func(m *dns.Msg) { m.Question = nil },
			} {
				bad := m.Copy()
				change(bad)
				_ = w.WriteMsg(bad)
			}
			_, _ = w.Write([]byte("not DNS"))
			m.Answer = ptr("real.example.").Answer
			m.Answer[0].Header().Name = name
		case "garbled.example.":
			b, _ := m.Pack()
			b[7] = 1 // says that there's an answer, and there's none
			_, _ = w.Write(b)
			return
		case "silent.example.":
			return
		}
		_ = w.WriteMsg(m)
	})
	for _, s := range []*dns.Server{{PacketConn: packets, Handler: handler}, {Listener: stream, Handler: handler}} {
		go func() { _ = s.ActivateAndServe() }()
		t.Cleanup(func() { _ = s.Shutdown() })
	}
	ask := func(ctx context.Context, network, name string) (*dns.Msg, error) {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypePTR)
		return e.exchangeDNS(ctx, network, server, q)
	}
	if m, err := ask(t.Context(), "udp", "big.example."); err != nil || !m.Truncated {
		t.Errorf("over UDP: %v, %v", m, err)
	}
	if m, err := ask(t.Context(), "tcp", "big.example."); err != nil || m.Truncated || len(m.Answer) != 1 {
		t.Errorf("over TCP: %v, %v", m, err)
	}
	if m, err := ask(t.Context(), "udp", "forged.example."); err != nil || len(m.Answer) != 1 || m.Answer[0].(*dns.PTR).Ptr != "real.example." {
		t.Errorf("after forged answers: %v, %v", m, err)
	}
	if m, err := ask(t.Context(), "tcp", "forged.example."); !errors.Is(err, errBadAnswer) {
		t.Errorf("a forged answer over TCP: %v, %v", m, err)
	}
	if m, err := ask(t.Context(), "udp", "garbled.example."); !errors.Is(err, errBadAnswer) {
		t.Errorf("a garbled answer: %v, %v", m, err)
	}
	start := time.Now()
	if m, err := ask(t.Context(), "udp", "silent.example."); err == nil || errors.Is(err, errBadAnswer) {
		t.Errorf("no answer: %v, %v", m, err)
	}
	if took := time.Since(start); took < queryWait || took > queryWait+5*time.Second {
		t.Errorf("it waited for %v", took)
	}
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	start = time.Now()
	if m, err := ask(ctx, "udp", "silent.example."); err == nil {
		t.Errorf("after it was canceled: %v", m)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("it took %v to stop", took)
	}
}

func FuzzReverseNames(f *testing.F) {
	m := ptr("a.example.")
	m.Response, m.RecursionAvailable = true, true
	m.Answer[0].Header().Name = "1.2.0.192.in-addr.arpa."
	b, err := m.Pack()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		m := new(dns.Msg)
		if m.Unpack(b) != nil {
			return
		}
		names, err := reverseNames(m)
		if err != nil && len(names) > 0 || len(names) > maxNames {
			t.Errorf("%d names, %v", len(names), err)
		}
		for _, n := range names {
			if n == "" || strings.ContainsFunc(n, func(r rune) bool { return r < ' ' || r > '~' }) {
				t.Errorf("name %q", n)
			}
		}
	})
}
