//go:build netns

package worker

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/netnstest"
)

// routed puts a router between the worker, at 192.0.2.3, and a network of hosts, 198.51.100.0/24. rules are what the
// router's firewall does with what goes through it, in the chain "pre" of an nftables table for NAT.
func routed(t *testing.T, rules string, hosts ...string) (router, behind *netnstest.NS) {
	t.Helper()
	near, router, behind := netnstest.Current(t), netnstest.New(t), netnstest.New(t)
	near.Run(t, "ip", "link", "set", "lo", "up")
	netnstest.Join(t, near, "eth0", router, "lan0")
	netnstest.Join(t, router, "lan1", behind, "eth0")
	near.AddAddr(t, "eth0", "192.0.2.3/24")
	router.AddAddr(t, "lan0", "192.0.2.1/24")
	router.AddAddr(t, "lan1", "198.51.100.1/24")
	for _, ip := range hosts {
		behind.AddAddr(t, "eth0", ip+"/24")
	}
	near.Run(t, "ip", "route", "add", "default", "via", "192.0.2.1")
	behind.Run(t, "ip", "route", "add", "default", "via", "198.51.100.1")
	// A new namespace starts with what the host has, and a container may not change it.
	if strings.TrimSpace(router.Run(t, "cat", "/proc/sys/net/ipv4/ip_forward")) != "1" {
		t.Skip("this host doesn't forward packets, so there's no router")
	}
	router.Run(t, "nft", "add table ip nat; add chain ip nat pre { type nat hook prerouting priority -100; }; "+rules)
	for ns, iface := range map[*netnstest.NS]string{near: "eth0", behind: "eth0"} {
		eventually(t, "the cable is up", func() bool { return strings.Contains(ns.Run(t, "ip", "-o", "link", "show", iface), "state UP") })
	}
	return router, behind
}

// listen has a namespace take connections on a port of all of its addresses.
func listen(t *testing.T, ns *netnstest.NS, port int, serve func(net.Conn)) {
	t.Helper()
	var l net.Listener
	ns.Do(t, func() {
		var err error
		if l, err = new(net.ListenConfig).Listen(t.Context(), "tcp", fmt.Sprint("0.0.0.0:", port)); err != nil {
			t.Fatal(err)
		}
	})
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer func() { _ = c.Close() }(); serve(c) }()
		}
	}()
}

// resolver has a namespace answer DNS, over UDP and TCP.
func resolver(t *testing.T, ns *netnstest.NS, version string) {
	t.Helper()
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		a := new(dns.Msg).SetReply(q)
		a.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassCHAOS}, Txt: []string{version}}}
		_ = w.WriteMsg(a)
	})
	ns.Do(t, func() {
		c, err := new(net.ListenConfig).ListenPacket(t.Context(), "udp", "0.0.0.0:53")
		if err != nil {
			t.Fatal(err)
		}
		l, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "0.0.0.0:53")
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []*dns.Server{{PacketConn: c, Handler: h}, {Listener: l, Handler: h}} {
			go func() { _ = s.ActivateAndServe() }()
			t.Cleanup(func() { _ = s.Shutdown() })
		}
	})
}

func says(greeting string) func(net.Conn) {
	return func(c net.Conn) { _, _ = io.WriteString(c, greeting); _, _ = io.Copy(io.Discard, c) }
}

// shut is what found has for a port that's closed, because the host itself said so.
func shut(port uint16) string { return fmt.Sprintf("tcp %d closed", port) }

// notIts is what found has for a port that something else has answered.
func notIts(transport string, port uint32) string {
	return fmt.Sprintf("%s %d isn't its own", transport, port)
}

func control(ip string, nobodyCanHave bool) *enrichv1.Control {
	return &enrichv1.Control{Ip: netip.MustParseAddr(ip).AsSlice(), NobodyCanHave: nobodyCanHave}
}

// open does a job, and returns what each of its targets said about its ports. Each is compared with the controls.
func open(t *testing.T, ports []*enrichv1.PortRange, controls []*enrichv1.Control, targets ...string) map[string][]string {
	t.Helper()
	p := newPlant(t, "home")
	r, _ := p.worker(t, "w1", "home")
	next := p.results(t)
	start(t, r)
	j := job("1", "home", targets...)
	j.Profile.TcpPorts, j.Profile.UdpProbes = ports, []enrichv1.UdpProbe{enrichv1.UdpProbe_UDP_PROBE_DNS}
	for _, target := range j.GetTargets() {
		target.Controls = controls
	}
	if err := contract.CheckJob(j); err != nil {
		t.Fatal(err)
	}
	p.issue(t, j)
	found := map[string][]string{}
	for {
		result := next()
		for _, target := range result.GetTargets() {
			ip, _ := contract.Addr(target.GetIp())
			for _, s := range target.GetServices() {
				found[ip.String()] = append(found[ip.String()], fmt.Sprintf("%s %d %s %s", strings.ToLower(strings.TrimPrefix(s.GetTransport().String(), "TRANSPORT_")), s.GetPort(), s.GetProtocol(), s.GetProduct()))
			}
			for _, s := range target.GetStandIns() {
				found[ip.String()] = append(found[ip.String()], notIts(strings.ToLower(strings.TrimPrefix(s.GetTransport().String(), "TRANSPORT_")), s.GetPort()))
			}
			closed, err := contract.PortsIn(target.GetTcp().GetClosed())
			if err != nil {
				t.Fatal(err)
			}
			for _, port := range closed.List() {
				found[ip.String()] = append(found[ip.String()], shut(port))
			}
			slices.Sort(found[ip.String()])
		}
		if result.GetOutcome() != 0 {
			return found
		}
	}
}

// A router redirects DNS to itself. That's not the DNS server of anybody behind it, and an address that nobody has
// tells the difference, or the network's own.
func TestNetnsARouterAnswersDNSForEveryAddress(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	router, behind := routed(t, "add rule ip nat pre udp dport 53 redirect; add rule ip nat pre tcp dport 53 redirect", "198.51.100.20")
	resolver(t, router, "unbound 1.19.0")
	listen(t, behind, 22, says("SSH-2.0-OpenSSH_9.6\r\n"))
	ports := contract.Ports(22, 53, 80).Ranges()
	for what, c := range map[string]struct {
		controls []*enrichv1.Control
		want     []string
	}{
		"nothing to compare with":   {nil, []string{"tcp 22 ssh OpenSSH", "tcp 53 dns Unbound", "udp 53 dns Unbound", shut(80)}},
		"two that nobody has":       {[]*enrichv1.Control{control("198.51.100.200", false), control("198.51.100.201", false)}, []string{"tcp 22 ssh OpenSSH", notIts("tcp", 53), notIts("udp", 53), shut(80)}},
		"the network's own address": {[]*enrichv1.Control{control("198.51.100.0", true)}, []string{"tcp 22 ssh OpenSSH", notIts("tcp", 53), notIts("udp", 53), shut(80)}},
	} {
		slices.Sort(c.want)
		if found := open(t, ports, c.controls, "198.51.100.20")["198.51.100.20"]; !slices.Equal(found, c.want) {
			t.Errorf("%s: got %q, want %q", what, found, c.want)
		}
	}
}

// A network where every host really has a DNS server, all the same one, isn't taken for that.
func TestNetnsEveryHostHasADNSServer(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	_, behind := routed(t, "", "198.51.100.20", "198.51.100.21")
	resolver(t, behind, "unbound 1.19.0")
	want := []string{"tcp 53 dns Unbound", "udp 53 dns Unbound"}
	found := open(t, contract.Ports(53).Ranges(), []*enrichv1.Control{control("198.51.100.200", false), control("198.51.100.201", false)}, "198.51.100.20", "198.51.100.21")
	for _, ip := range []string{"198.51.100.20", "198.51.100.21"} {
		if !slices.Equal(found[ip], want) {
			t.Errorf("%s: got %q, want %q", ip, found[ip], want)
		}
	}
}

// A firewall takes every connection. Only a port that says something is the host's.
func TestNetnsAFirewallTakesEveryConnection(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	router, behind := routed(t, "add rule ip nat pre ip daddr 198.51.100.0/24 tcp dport != 22 redirect to :9", "198.51.100.20")
	listen(t, router, 9, says(""))
	listen(t, behind, 22, says("SSH-2.0-OpenSSH_9.6\r\n"))
	found := open(t, contract.Ports(22, 80, 110).Ranges(), []*enrichv1.Control{control("198.51.100.200", false), control("198.51.100.201", false)}, "198.51.100.20")
	if want := []string{notIts("tcp", 0), "tcp 22 ssh OpenSSH"}; !slices.Equal(found["198.51.100.20"], want) {
		t.Errorf("got %q, want %q", found["198.51.100.20"], want)
	}
}

// A web proxy that nobody sees answers for a host without a web server, and passes on what the others say.
func TestNetnsAWebProxyThatNobodySees(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	// A host with a page of its own is let through here. A real proxy would fetch the page, with the same result.
	router, behind := routed(t, "add rule ip nat pre ip daddr != 198.51.100.21 tcp dport 80 redirect to :3128", "198.51.100.20", "198.51.100.21")
	answer := func(status, title string) func(net.Conn) {
		return func(c net.Conn) {
			_, _ = c.Read(make([]byte, 4096))
			body := "<title>" + title + "</title>"
			_, _ = fmt.Fprintf(c, "HTTP/1.1 %s\r\nServer: example\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, len(body), body)
		}
	}
	listen(t, router, 3128, answer("504 Gateway Timeout", "The page can't be reached"))
	listen(t, behind, 80, answer("200 OK", "Printer"))
	found := open(t, contract.Ports(80).Ranges(), []*enrichv1.Control{control("198.51.100.200", false), control("198.51.100.201", false)}, "198.51.100.20", "198.51.100.21")
	if want := []string{notIts("tcp", 80)}; !slices.Equal(found["198.51.100.20"], want) {
		t.Errorf("without a page of its own: got %q, want %q", found["198.51.100.20"], want)
	}
	if want := []string{"tcp 80 http "}; !slices.Equal(found["198.51.100.21"], want) {
		t.Errorf("with a page of its own: got %q, want %q", found["198.51.100.21"], want)
	}
}
