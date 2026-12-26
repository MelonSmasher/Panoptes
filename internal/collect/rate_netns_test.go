//go:build netns

package collect

import (
	"context"
	"encoding/binary"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/netnstest"
)

// byTheEye says what a frame on the cable is for, or "" if the host sent it on its own account: the
// kernel joins groups, and makes sure that nobody else has its addresses.
func byTheEye(frame []byte) string {
	if p, ok := parseARP(frame); ok {
		switch {
		case p.op != arpRequest || p.senderIP == p.targetIP:
			return ""
		case macAddr(frame) == broadcastMAC:
			return "sweep"
		}
		return "check"
	}
	if _, dst, _, ok := parseUDP(frame); ok {
		if dst.Port() == 53 {
			return "name"
		}
		return "question"
	}
	if len(frame) > 54 && binary.BigEndian.Uint16(frame[12:]) == 0x86dd && frame[20] == 58 {
		from := netip.AddrFrom16([16]byte(frame[22:38]))
		if kind := frame[54]; kind == 128 || kind == 135 && !from.IsUnspecified() {
			return "IPv6"
		}
	}
	return ""
}

// One number is one limit: however many things an eye does on an interface at the same time, all that
// it sends there together stays below it.
func TestNetnsOneRateForEverything(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	const rate = 20
	f := layCable(t, "192.0.2.2/24", "2001:db8::2/64")
	there := map[string]macAddr{}
	for n := byte(100); n < 140; n++ {
		there[fmt.Sprintf("192.0.2.%d", n)] = mac(n)
	}
	// The kernel doesn't have to ask where the DNS server is.
	sh(t, "ip neigh add 192.0.2.53 lladdr "+mac(53).String()+" dev eye0 nud permanent")

	cfg := eye0Config("192.0.2.0/24")
	cfg.Interfaces[0].Rate, cfg.Interfaces[0].Listen = rate, allProtocols
	cfg.Ranges[0].Rate, cfg.Ranges[0].Resolvers = rate, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")}
	e := netnsEngine(t, cfg)
	untilListening(t, e)
	// It has found them before, so there's something to check, to ask and to look up.
	for a, m := range there {
		p := arpPair{netip.MustParseAddr(a), m}
		e.known.answered("eye0", p, time.Now())
		e.names.found("eye0", p.ip, p.mac, time.Now())
	}
	f.answerARP(there, nil)

	ctx, stop := context.WithTimeout(t.Context(), 12*time.Second)
	defer stop()
	var busy sync.WaitGroup
	again := func(do func()) {
		busy.Go(func() {
			for ctx.Err() == nil {
				do()
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
	for _, job := range []Job{
		sweepJob, refreshJob, {Method: envelopev1.Method_METHOD_IPV6_PROBE, Interface: "eye0"},
		{Method: envelopev1.Method_METHOD_REVERSE_DNS, Range: "r1"}, {Method: envelopev1.Method_METHOD_NEIGHBOR_TABLE, Interface: "eye0"},
	} {
		again(func() { _, _ = e.Run(ctx, job) })
	}
	again(func() { _ = e.Ask(ctx, "eye0") })
	busy.Wait()

	f.mu.Lock()
	defer f.mu.Unlock()
	var at []time.Time
	what := map[string]int{}
	for _, h := range f.heard {
		if kind := byTheEye(h.frame); kind != "" {
			what[kind]++
			at = append(at, h.at)
		}
	}
	t.Logf("%d packets in 12 seconds: %v", len(at), what)
	if err := checkRate(at, rate, limiterBurst(rate), 100*time.Millisecond); err != nil {
		t.Error(err)
	}
	// Only that it doesn't stop sending: on a busy machine, it can't send nearly as much as it may.
	if len(at) < 5*rate {
		t.Errorf("%d packets are far less than it may send", len(at))
	}
	if got, want := slices.Sorted(maps.Keys(what)), []string{"IPv6", "check", "name", "question", "sweep"}; !slices.Equal(got, want) {
		t.Errorf("it has sent %q, want %q", got, want)
	}
	// A sweep doesn't keep the eye from noticing who has gone, and the other way round.
	if what["check"] < what["sweep"] || what["sweep"] < rate {
		t.Errorf("%d checks and %d packets of the sweep", what["check"], what["sweep"])
	}
}
