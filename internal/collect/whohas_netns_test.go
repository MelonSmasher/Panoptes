//go:build netns

package collect

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/bpf"

	"github.com/melonsmasher/panoptes/internal/netnstest"
)

// answersLate has a host in a namespace say that it has an address, some time after it was asked.
func answersLate(t *testing.T, ns *netnstest.NS, ip string, after time.Duration) (stop func()) {
	t.Helper()
	at := netip.MustParseAddr(ip)
	var conn linkConn
	var mac macAddr
	ns.Do(t, func() {
		state, err := readHost()
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range state.links {
			if l.name == "eth0" {
				if conn, err = openPacket(l, []bpf.Instruction{bpf.RetConstant{Val: maxFrame}}); err != nil {
					t.Fatal(err)
				}
				mac = macAddr(l.mac)
			}
		}
	})
	if conn == nil {
		t.Fatal("there's no eth0")
	}
	go func() {
		buf := make([]byte, maxFrame)
		for {
			n, err := conn.Receive(buf)
			if err != nil {
				return
			}
			if p, ok := parseARP(buf[:n]); ok && p.op == arpRequest && p.targetIP == at {
				time.AfterFunc(after, func() {
					_ = conn.Send(appendARP(nil, mac, p.senderMAC, arpPacket{op: arpReply, senderMAC: mac, targetMAC: p.senderMAC, senderIP: at, targetIP: p.senderIP}))
				})
			}
		}
	}()
	return func() { _ = conn.Close() }
}

// Who could get what's sent to an address: everybody who answers for it, and whoever the kernel remembers there.
func TestNetnsWhoHas(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	host, one, two := netnstest.New(t), netnstest.New(t), netnstest.New(t)
	netnstest.Join(t, host, "p1", one, "eth0")
	netnstest.Join(t, host, "p2", two, "eth0")
	run := func(ns *netnstest.NS, args string) { t.Helper(); ns.Run(t, "ip", strings.Fields(args)...) }
	run(host, "link add lan type bridge")
	for _, port := range []string{"p1", "p2"} {
		run(host, "link set "+port+" master lan")
	}
	run(host, "link set lan up")
	host.AddAddr(t, "lan", "192.0.2.1/24")
	one.AddAddr(t, "eth0", "192.0.2.10/24")
	run(one, "link set eth0 address 00:00:5e:00:53:01")
	run(two, "link set eth0 address 00:00:5e:00:53:02")
	run(two, "link set eth0 up")

	is := func(what, ip, want string) {
		t.Helper()
		host.Do(t, func() {
			all, err := WhoHas(t.Context(), netip.MustParseAddr(ip))
			if err != nil {
				t.Errorf("%s: %v", what, err)
			}
			var got []string
			for _, m := range all {
				got = append(got, m.String()[15:])
			}
			if strings.Join(got, " ") != want {
				t.Errorf("%s: %q has it, want %q", what, got, want)
			}
		})
	}
	is("one has it", "192.0.2.10", "01")
	if out := host.Run(t, "ip", "neigh", "show", "192.0.2.10"); strings.Contains(out, "53:01") {
		t.Errorf("asking has filled the host's own cache: %s", out)
	}
	is("nobody has it", "192.0.2.77", "")
	two.AddAddr(t, "eth0", "192.0.2.10/24")
	is("two have it", "192.0.2.10", "01 02")
	run(one, "addr del 192.0.2.10/24 dev eth0")
	is("it has gone to the other one", "192.0.2.10", "02")
	run(host, "neigh replace 192.0.2.10 lladdr 00:00:5e:00:53:01 nud stale dev lan")
	is("the kernel would still send to the first one", "192.0.2.10", "01 02")

	// Everybody has the time to answer. And what the kernel only remembers is no answer.
	all := func(what, want string) {
		t.Helper()
		host.Do(t, func() {
			list, err := WhoHasAll(t.Context(), netip.MustParseAddr("192.0.2.10"))
			var got []string
			for _, m := range list {
				got = append(got, m.String()[15:])
			}
			if err != nil || strings.Join(got, " ") != want {
				t.Errorf("%s: %q has it, want %q: %v", what, got, want, err)
			}
		})
	}
	run(host, "neigh replace 192.0.2.10 lladdr 00:00:5e:00:53:01 nud permanent dev lan") // or an answer would overwrite it
	all("the kernel sends to the first one, and the other one answers", "01 02")
	run(two, "addr del 192.0.2.10/24 dev eth0")
	run(host, "neigh replace 192.0.2.10 lladdr 00:00:5e:00:53:01 nud stale dev lan")
	all("the kernel remembers the first one, and nobody answers", "")
	run(host, "neigh flush dev lan")
	one.AddAddr(t, "eth0", "192.0.2.10/24")
	stop := answersLate(t, two, "192.0.2.10", 600*time.Millisecond)
	defer stop()
	is("one answers at once", "192.0.2.10", "01")
	time.Sleep(time.Second) // the late answer to that isn't one to the next question
	all("the other one takes 600 ms", "01 02")

	host.Do(t, func() {
		for _, ip := range []string{"198.51.100.1", "2001:db8::1"} {
			if _, err := WhoHas(t.Context(), netip.MustParseAddr(ip)); !errors.Is(err, ErrNotAttached) {
				t.Errorf("%s: %v, want %v", ip, err, ErrNotAttached)
			}
		}
	})
}
