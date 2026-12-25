//go:build netns

package worker

import (
	"context"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/netnstest"
)

// A device gets excluded while it's being scanned. From when the worker knows, not a single packet
// goes there, and the other device in the job is scanned to the end.
func TestNetnsAnExclusionInTheMiddleOfAScan(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	near, far := netnstest.Current(t), netnstest.New(t)
	near.Run(t, "ip", "link", "set", "lo", "up")
	netnstest.Join(t, near, "eth0", far, "lan0")
	near.AddAddr(t, "eth0", "192.0.2.1/24")
	far.AddAddr(t, "lan0", "192.0.2.10/24")
	far.AddAddr(t, "lan0", "192.0.2.11/24")
	eventually(t, "the cable is up", func() bool { return strings.Contains(near.Run(t, "ip", "-o", "link", "show", "eth0"), "state UP") })
	far.Run(t, "nft", `add table ip count; add chain ip count in { type filter hook input priority 0; };
		add rule ip count in ip daddr 192.0.2.10 ip protocol { tcp, udp } counter`)
	packets := func() string {
		t.Helper()
		_, rest, _ := strings.Cut(far.Run(t, "nft", "list", "table", "ip", "count"), "counter packets ")
		n, _, _ := strings.Cut(rest, " ")
		return n
	}

	p := newPlant(t, "home")
	r, _ := p.worker(t, "w1", "home")
	next := p.results(t)
	excluded := map[string][]netip.Prefix{"home": {netip.MustParsePrefix("192.0.2.10/32")}}
	var known atomic.Bool
	go func() {
		moment := dial.Moment() + 25*time.Hour
		_ = r.watch(t.Context(), func(context.Context) (map[string][]netip.Prefix, error) {
			if !known.Load() {
				return map[string][]netip.Prefix{"home": nil}, nil
			}
			r.limits.Set(moment, excluded) // later than the ones that the test started with
			return excluded, nil
		})
	}()
	start(t, r)
	j := job("1", "home", "192.0.2.10", "192.0.2.11")
	j.Profile.TcpPorts = []*enrichv1.PortRange{{First: 1, Last: 600}}
	j.Profile.Rate, j.Profile.Concurrency = 100, 5 // so it takes six seconds
	p.issue(t, j)
	eventually(t, "the scan is on its way", func() bool { return len(packets()) >= 2 }) // ten or more
	known.Store(true)
	eventually(t, "the worker knows", func() bool { return r.limits.Check("home", netip.MustParseAddr("192.0.2.10")) != nil })
	time.Sleep(50 * time.Millisecond) // what's on the wire arrives
	before := packets()

	attempted := map[string]int{}
	for {
		result := next()
		for _, target := range result.GetTargets() {
			ip, _ := contract.Addr(target.GetIp())
			ports, err := contract.PortsIn(target.GetTcp().GetAttempted())
			if err != nil {
				t.Fatal(err)
			}
			attempted[ip.String()] = len(ports.List())
		}
		if result.GetOutcome() != 0 {
			if result.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT {
				t.Errorf("the outcome is %v", result.GetOutcome())
			}
			break
		}
	}
	if after := packets(); after != before {
		t.Errorf("the excluded device had %s packets when the worker knew, and %s in the end", before, after)
	}
	if n := attempted["192.0.2.10"]; n < 10 || n > 550 {
		t.Errorf("%d ports of the excluded device were tried", n)
	}
	if n := attempted["192.0.2.11"]; n != 600 {
		t.Errorf("%d ports of the other device were tried, want all 600", n)
	}
}

// A whole job, from the bus to a device behind a cable and back.
func TestNetnsAJobFromEndToEnd(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	near, far := netnstest.Current(t), netnstest.New(t)
	near.Run(t, "ip", "link", "set", "lo", "up")
	netnstest.Join(t, near, "eth0", far, "lan0")
	near.AddAddr(t, "eth0", "192.0.2.1/24")
	for _, ip := range []string{"192.0.2.10/24", "192.0.2.200/24"} {
		far.AddAddr(t, "lan0", ip)
	}
	eventually(t, "the cable is up", func() bool { return strings.Contains(near.Run(t, "ip", "-o", "link", "show", "eth0"), "state UP") })
	touched := make(chan string, 100)
	for address, says := range map[string]string{
		"192.0.2.10:22": "220 device.example FTP server ready\r\n", "192.0.2.10:91": "", "192.0.2.200:80": "",
	} {
		var l net.Listener
		far.Do(t, func() {
			var err error
			if l, err = new(net.ListenConfig).Listen(t.Context(), "tcp", address); err != nil {
				t.Fatal(err)
			}
		})
		defer func() { _ = l.Close() }()
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				select {
				case touched <- address:
				default:
				}
				_, _ = io.WriteString(c, says)
				_, _ = io.Copy(io.Discard, c)
				_ = c.Close()
			}
		}()
	}

	p := newPlant(t, "home")
	r, _ := p.worker(t, "w1", "home")
	next := p.results(t)
	start(t, r)
	// One target is a device, one is excluded, and one is the worker itself.
	j := job("1", "home", "192.0.2.10", "192.0.2.200", "192.0.2.1")
	j.Exclusions = []*enrichv1.Prefix{contract.Prefix(netip.MustParsePrefix("192.0.2.128/25"))}
	p.issue(t, j)

	refusals := map[string]enrichv1.TargetRefusal{}
	for {
		result := next()
		if err := contract.CheckAnswers(j, result.Result); err != nil {
			t.Error(err)
		}
		for _, target := range result.GetTargets() {
			ip, _ := contract.Addr(target.GetIp())
			refusals[ip.String()] = target.GetRefusal()
			if ip.String() != "192.0.2.10" {
				continue
			}
			attempted, err := contract.PortsIn(target.GetTcp().GetAttempted())
			if err != nil {
				t.Fatal(err)
			}
			closed, err := contract.PortsIn(target.GetTcp().GetClosed())
			if err != nil {
				t.Fatal(err)
			}
			if len(attempted.List()) != 12 || len(closed.List()) != 11 || !target.GetResponded() || target.GetGeneration() != 7 {
				t.Errorf("attempted %v, closed %v", attempted.List(), closed.List())
			}
			if len(target.GetServices()) != 1 || target.GetServices()[0].GetProtocol() != "ftp" || target.GetServices()[0].GetPort() != 22 {
				t.Errorf("services: %v", target.GetServices())
			}
		}
		if result.GetOutcome() != 0 {
			if result.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
				t.Errorf("the outcome is %v", result.GetOutcome())
			}
			break
		}
	}
	if len(refusals) != 3 || refusals["192.0.2.200"] != enrichv1.TargetRefusal_TARGET_REFUSAL_EXCLUDED || refusals["192.0.2.1"] != enrichv1.TargetRefusal_TARGET_REFUSAL_FORBIDDEN {
		t.Errorf("refused: %v", refusals)
	}
	time.Sleep(100 * time.Millisecond)
	var all []string
	for len(touched) > 0 {
		all = append(all, <-touched)
	}
	if slices.ContainsFunc(all, func(a string) bool { return a != "192.0.2.10:22" }) {
		t.Errorf("it connected to %v", all)
	}
}
