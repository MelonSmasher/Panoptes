package snmp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A lan is a socket on a network with simulated devices.
type lan struct {
	t      *testing.T
	agents map[string]*snmptest.Agent
	// also says what else comes when an address is asked.
	also func(at netip.Addr, question, answer []byte) []packetFrom

	mu    sync.Mutex
	asked []string
	sent  [][]byte
	in    chan packetFrom
	gone  chan struct{}
}

type packetFrom struct {
	from string
	msg  []byte
}

func newLAN(t *testing.T) *lan {
	return &lan{t: t, agents: map[string]*snmptest.Agent{}, in: make(chan packetFrom, 100), gone: make(chan struct{})}
}

func (l *lan) WriteTo(b []byte, to net.Addr) (int, error) {
	at := to.(*net.UDPAddr).AddrPort()
	l.mu.Lock()
	l.asked, l.sent = append(l.asked, at.Addr().Unmap().String()), append(l.sent, bytes.Clone(b))
	l.mu.Unlock()
	if at.Port() != DefaultPort {
		l.t.Errorf("it asks at the port %d", at.Port())
	}
	if a := l.agents[at.Addr().Unmap().String()]; a != nil {
		c := a.Dial()
		_, _ = c.Write(b)
		buf := make([]byte, 2000)
		n, _ := c.Read(buf)
		_ = c.Close()
		if n == 0 {
			return len(b), nil // it doesn't answer this
		}
		l.in <- packetFrom{at.String(), bytes.Clone(buf[:n])}
		if l.also != nil {
			for _, p := range l.also(at.Addr().Unmap(), b, bytes.Clone(buf[:n])) {
				l.in <- p
			}
		}
	}
	return len(b), nil
}

func (l *lan) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-l.in:
		return copy(b, p.msg), net.UDPAddrFromAddrPort(netip.MustParseAddrPort(p.from)), nil
	case <-l.gone:
		return 0, nil, net.ErrClosed
	}
}

func (l *lan) Close() error                     { close(l.gone); return nil }
func (l *lan) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (l *lan) SetDeadline(time.Time) error      { return nil }
func (l *lan) SetReadDeadline(time.Time) error  { return nil }
func (l *lan) SetWriteDeadline(time.Time) error { return nil }

func (l *lan) device(at, engine string) {
	_, u := testUser()
	l.agents[at] = snmptest.New(l.t, snmptest.Options{Users: []snmptest.User{u}, Contexts: map[string]*snmptest.View{}, EngineID: []byte("\x80\x00\x7e\xd9\x04" + engine)})
}

func found(rows []*envelopev1.EngineDiscoveryRow) string {
	var out []string
	for _, r := range rows {
		ip, _ := netip.AddrFromSlice(r.GetIp())
		out = append(out, fmt.Sprintf("%v %s %d %d", ip, r.GetEngine().GetId()[5:], r.GetEngine().GetBoots(), r.GetEngine().GetSeconds()))
	}
	return strings.Join(out, ", ")
}

var gear = Network{ID: "gear", Space: "lan", Prefix: netip.MustParsePrefix("192.0.2.0/28"), Every: time.Hour}

// Every address is asked once, but for those that are left alone, and nothing of it is a secret.
func TestAskANetwork(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLAN(t)
		l.device("192.0.2.2", "core")
		l.device("192.0.2.9", "attic")
		l.device("192.0.2.5", "leave me alone")
		// Somebody answers for others, says two things at once, and answers what nobody has asked.
		l.also = func(at netip.Addr, _, answer []byte) []packetFrom {
			other := bytes.Replace(answer, []byte("core"), []byte("liar"), 1)
			return []packetFrom{{"192.0.2.12:161", answer}, {"192.0.2.77:161", answer}, {at.String() + ":162", other}, {at.String() + ":161", other}, {at.String() + ":161", []byte("junk")}}
		}
		may := func(ip netip.Addr) (int, bool) { return 0, ip != netip.MustParseAddr("192.0.2.5") }
		started := time.Now()
		rows, err := askAll(t.Context(), gear, may, noGuard, func() (net.PacketConn, error) { return l, nil })
		if err != nil {
			t.Fatal(err)
		}
		if got, want := found(rows), "192.0.2.2 core 3 3600, 192.0.2.9 attic 3 3600"; got != want {
			t.Errorf("it found %s, want %s", got, want)
		}
		if got := strings.Join(l.asked, " "); got != "192.0.2.1 192.0.2.2 192.0.2.3 192.0.2.4 192.0.2.6 192.0.2.7 192.0.2.8 192.0.2.9 192.0.2.10 192.0.2.11 192.0.2.12 192.0.2.13 192.0.2.14" {
			t.Errorf("it asked %s", got)
		}
		if took := time.Since(started); took != 13*time.Second/AskRate+askSettle {
			t.Errorf("it took %v", took)
		}
		for _, msg := range l.sent {
			flags, sec, err := openV3(msg)
			if err != nil || flags != 4 || len(sec.User)+len(sec.Auth)+len(sec.Priv)+len(sec.EngineID) != 0 {
				t.Errorf("a question has %+v in it, and the flags %d: %v", sec, flags, err)
			}
		}
	})
}

// An eye that may only send slowly asks slowly, and one that may send a lot isn't any faster than usual.
func TestAskANetworkAtTheEyesPace(t *testing.T) {
	t.Parallel()
	for rate, each := range map[int]time.Duration{0: time.Second / AskRate, 5: 200 * time.Millisecond, 10_000: time.Second / AskRate} {
		synctest.Test(t, func(t *testing.T) {
			started := time.Now()
			n := Network{ID: "gear", Space: "home", Prefix: netip.MustParsePrefix("192.0.2.0/28"), Every: time.Hour, Rate: rate}
			if _, err := askAll(t.Context(), n, func(netip.Addr) (int, bool) { return 0, true }, noGuard, func() (net.PacketConn, error) { return newLAN(t), nil }); err != nil {
				t.Fatal(err)
			}
			if took := time.Since(started); took != 14*each+askSettle {
				t.Errorf("at %d a second, it took %v, want %v", rate, took, 14*each+askSettle)
			}
		})
	}
}

// If the guard goes, or the eye has something else to do, it stops, and says so. What it has found stays.
func TestAskANetworkStops(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		guard func(asked int) error
		after time.Duration
		want  envelopev1.SnapshotErrorCode
	}{
		"without a guard": {func(int) error { return errors.New("gone") }, time.Hour, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_GUARD},
		"canceled":        {func(int) error { return nil }, 100 * time.Millisecond, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newLAN(t)
				l.device("192.0.2.2", "core")
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				time.AfterFunc(test.after, cancel)
				_, err := askAll(ctx, gear, func(netip.Addr) (int, bool) { return 0, true }, func() error { return test.guard(len(l.asked)) }, func() (net.PacketConn, error) { return l, nil })
				if err == nil || snapshotError(err).GetCode() != test.want {
					t.Errorf("it says %v, want %v", err, test.want)
				}
				if len(l.asked) > 5 {
					t.Errorf("it still asked %d addresses", len(l.asked))
				}
			})
		})
	}
}

func TestNetworksToAsk(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*Network){
		"no ID": func(n *Network) { n.ID = "" }, "IPv6": func(n *Network) { n.Prefix = netip.MustParsePrefix("2001:db8::/64") },
		"too large": func(n *Network) { n.Prefix = netip.MustParsePrefix("10.0.0.0/15") }, "no network": func(n *Network) { n.Prefix = netip.Prefix{} },
		"all the time": func(n *Network) { n.Every = time.Second },
	} {
		n := gear
		if err := n.Validate(); err != nil {
			t.Fatal(err)
		}
		if change(&n); n.Validate() == nil {
			t.Errorf("%s: it's taken", name)
		}
	}
}

// The snapshot is one that ingest takes, whether or not it went well.
func TestAskANetworkForReal(t *testing.T) {
	t.Parallel()
	n := Network{ID: "gear", Space: "lan", Prefix: netip.MustParsePrefix("127.0.0.0/30"), Every: time.Hour}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c := AskNetwork(ctx, n, func(netip.Addr) (int, bool) { return 0, false }, noGuard)
	h := c.GetHeader()
	if h.GetComplete() || len(h.GetErrors()) != 1 || h.GetTarget().GetRange().GetRangeId() != "gear" || h.GetTarget().GetRange().GetPrefix().GetLength() != 30 || c.GetEngineDiscovery() == nil || h.GetSnapshotId() == "" {
		t.Errorf("a run that was stopped is %v", c)
	}
	if c = AskNetwork(t.Context(), n, func(netip.Addr) (int, bool) { return 0, false }, noGuard); !c.GetHeader().GetComplete() || len(c.GetHeader().GetErrors()) != 0 {
		t.Errorf("a run that asked nobody is %v", c)
	}
}
