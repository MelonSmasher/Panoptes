package collect

import (
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// dhcpRequest is what a host sends to every server when it wants an address. With renews, it has the address already.
func dhcpRequest(m macAddr, want string, renews bool, change ...func(*layers.DHCPv4)) []byte {
	d := &layers.DHCPv4{
		Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: 7, ClientHWAddr: m[:],
		Options: layers.DHCPOptions{layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{3})},
	}
	if renews {
		d.ClientIP = ip(want).AsSlice()
	} else {
		d.Options = append(d.Options, layers.NewDHCPOption(layers.DHCPOptRequestIP, ip(want).AsSlice()))
	}
	for _, c := range change {
		c(d)
	}
	d.Options = append(d.Options, layers.NewDHCPOption(layers.DHCPOptEnd, nil))
	buf := gopacket.NewSerializeBuffer()
	if err := d.SerializeTo(buf, gopacket.SerializeOptions{FixLengths: true}); err != nil {
		panic(err)
	}
	return udpFrame(m, "0.0.0.0:68", "255.255.255.255:67", buf.Bytes())
}

// rangedConfig listens for these on an interface with one range.
func rangedConfig(prefix string, listen ...envelopev1.PassiveProtocol) Config {
	cfg := listenConfig(listen...)
	cfg.Ranges = []Range{{ID: "r1", AddressSpaceID: testSpace, Prefix: cidr(prefix), Interface: testLink, Exclude: cidrs("192.0.2.66/32")}}
	return cfg
}

// A host that has asked for an address and says nothing after that is asked for, and what it answers is reported.
func TestARequestedAddressIsAskedFor(t *testing.T) {
	const wanted = "192.0.2.9"
	relayed := func(d *layers.DHCPv4) { d.RelayAgentIP = ip("192.0.2.1").AsSlice() }
	for name, c := range map[string]struct {
		cfg    Config
		frames [][]byte
		then   []byte // what's heard a second later
		hosts  []*arpHost
		want   []time.Duration // when it asks. It looks once a second, so for a request that comes later, that's one more
		from   macAddr         // who has it then
	}{
		"it answers":                          {frames: [][]byte{dhcpRequest(mac(9), wanted, false)}, hosts: []*arpHost{{mac: mac(9), ip: ip(wanted)}}, want: []time.Duration{2 * time.Second}, from: mac(9)},
		"it renews its address":               {frames: [][]byte{dhcpRequest(mac(9), wanted, true)}, hosts: []*arpHost{{mac: mac(9), ip: ip(wanted)}}, want: []time.Duration{2 * time.Second}, from: mac(9)},
		"it's slow":                           {frames: [][]byte{dhcpRequest(mac(9), wanted, false)}, hosts: []*arpHost{{mac: mac(9), ip: ip(wanted), deaf: 1}}, want: []time.Duration{2 * time.Second, 32 * time.Second}, from: mac(9)},
		"somebody else has it":                {frames: [][]byte{dhcpRequest(mac(9), wanted, false)}, hosts: []*arpHost{{mac: mac(8), ip: ip(wanted)}}, want: []time.Duration{2 * time.Second}, from: mac(8)},
		"nobody answers":                      {frames: [][]byte{dhcpRequest(mac(9), wanted, false)}, want: []time.Duration{2 * time.Second, 32 * time.Second}},
		"it asks again and again":             {frames: [][]byte{dhcpRequest(mac(9), wanted, false), dhcpRequest(mac(9), wanted, false), dhcpRequest(mac(9), wanted, false)}, want: []time.Duration{2 * time.Second, 32 * time.Second}},
		"it comes from another network":       {frames: [][]byte{dhcpRequest(mac(9), "198.51.100.9", false), dhcpRequest(mac(9), wanted, false)}, hosts: []*arpHost{{mac: mac(9), ip: ip(wanted)}}, want: []time.Duration{3 * time.Second}, from: mac(9)},
		"it has to take another one":          {frames: [][]byte{dhcpRequest(mac(9), "192.0.2.10", false), dhcpRequest(mac(9), wanted, false)}, hosts: []*arpHost{{mac: mac(9), ip: ip(wanted)}}, want: []time.Duration{3 * time.Second}, from: mac(9)},
		"it asks for no address, and has one": {frames: [][]byte{dhcpRequest(mac(9), "0.0.0.0", false, func(d *layers.DHCPv4) { d.ClientIP = ip(wanted).AsSlice() })}, hosts: []*arpHost{{mac: mac(9), ip: ip(wanted)}}, want: []time.Duration{2 * time.Second}, from: mac(9)},
		"it can't make up its mind":           {frames: [][]byte{dhcpRequest(mac(9), "192.0.2.10", false), dhcpRequest(mac(9), "192.0.2.11", false), dhcpRequest(mac(9), wanted, false), dhcpRequest(mac(9), "192.0.2.12", false)}, want: []time.Duration{3 * time.Second, 33 * time.Second}},
		"it says so by itself":                {frames: [][]byte{dhcpRequest(mac(9), wanted, false)}, then: arpClaim(mac(9), wanted), hosts: []*arpHost{{mac: mac(9), ip: ip(wanted)}}, from: mac(9)},
		"it only looks for a server":          {frames: [][]byte{dhcpDiscover(mac(9))}},
		"it's excluded":                       {frames: [][]byte{dhcpRequest(mac(9), "192.0.2.66", false)}},
		"it's the eye's own":                  {frames: [][]byte{dhcpRequest(mac(9), "192.0.2.2", false)}},
		"it's in no range":                    {cfg: rangedConfig("192.0.2.128/25", onARP, onDHCP), frames: [][]byte{dhcpRequest(mac(9), wanted, false)}},
		"it's on another network":             {cfg: rangedConfig("192.0.2.0/24", onARP, onDHCP), frames: [][]byte{dhcpRequest(mac(9), "198.51.100.9", false)}},
		"a relay passes it on":                {frames: [][]byte{dhcpRequest(mac(9), wanted, false, relayed)}},
		"it's for another MAC":                {frames: [][]byte{dhcpRequest(mac(9), wanted, false, func(d *layers.DHCPv4) { m := mac(7); d.ClientHWAddr = m[:] })}},
		"it can't hear the answer":            {cfg: rangedConfig("192.0.2.0/24", onDHCP), frames: [][]byte{dhcpRequest(mac(9), wanted, false)}},
		"it's only to listen": {cfg: func() Config {
			cfg := rangedConfig("192.0.2.0/24", onARP, onDHCP)
			cfg.Interfaces[0].Quiet = true
			return cfg
		}(), frames: [][]byte{dhcpRequest(mac(9), wanted, false)}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				if c.cfg.Version == 0 {
					c.cfg = rangedConfig("192.0.2.0/24", onARP, onDHCP)
				}
				w := &wire{}
				w.arpHosts(c.hosts...)
				e := listenEngine(t, w)
				defer e.Stop()
				if err := e.Apply(c.cfg); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				start := time.Now()
				for _, f := range c.frames {
					w.hears(f)
				}
				if c.then != nil {
					time.Sleep(time.Second)
					w.hears(c.then)
				}
				time.Sleep(5 * time.Minute)
				synctest.Wait()
				var at []time.Duration
				for i, sent := range w.sentAt() {
					if to := w.asked()[i]; to != ip(wanted) {
						t.Errorf("it asked for %v", to)
					}
					at = append(at, sent.Sub(start).Round(time.Second))
				}
				if !slices.Equal(at, c.want) {
					t.Errorf("it asked after %v, want %v", at, c.want)
				}
				var from macAddr
				for _, ev := range w.taken() {
					if a := ev.Event.GetArp(); a != nil {
						if got, _ := netip.AddrFromSlice(a.GetSenderIp()); got == ip(wanted) {
							from = macAddr(a.GetSenderMac())
						}
					}
				}
				if from != c.from {
					t.Errorf("going by what it reports, %v has the address, want %v", from, c.from)
				}
			})
		})
	}
}

// Anybody can make up requests. However many there are, the eye asks for a few in a second, and remembers some.
func TestMadeUpRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := listenEngine(t, w)
		defer e.Stop()
		if err := e.Apply(rangedConfig("192.0.2.0/24", onARP, onDHCP)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		start := time.Now()
		for i := range 5000 {
			m := macAddr{0x02, 0, 0x5e, 1, byte(i >> 8), byte(i)}
			w.hears(dhcpRequest(m, netip.AddrFrom4([4]byte{192, 0, 2, byte(3 + i%60)}).String(), false))
		}
		time.Sleep(9 * time.Minute)
		synctest.Wait()
		sent := w.sentAt()
		if len(sent) == 0 || len(sent) > 2*maxRequested {
			t.Errorf("it asked %d times, after %d MACs that it remembers", len(sent), maxRequested)
		}
		if err := checkRate(sent, requestedAtOnce, requestedAtOnce, 0); err != nil {
			t.Error(err)
		}
		if len(sent) > 0 && sent[0].Sub(start) < requestedWait {
			t.Error("it asked before anybody could have taken an address")
		}
	})
}

func TestRequestedAfterRemovingRange(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := listenEngine(t, w)
		defer e.Stop()
		cfg := rangedConfig("192.0.2.0/24", onARP, onDHCP)
		cfg.Interfaces[0].Rate = 10
		cfg.Ranges[0].Exclude = nil
		if err := e.Apply(cfg); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		for i := range 20 {
			w.hears(dhcpRequest(mac(byte(3+i)), netip.AddrFrom4([4]byte{192, 0, 2, byte(3 + i)}).String(), false))
		}
		time.Sleep(requestedWait + time.Second + 100*time.Millisecond)
		synctest.Wait()
		before := len(w.asked())
		if before == 0 {
			t.Fatal("no requests underway")
		}
		next := cfg
		next.Version++
		next.Ranges = nil
		if err := e.Apply(next); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		if got := w.asked()[before:]; len(got) > 0 {
			t.Errorf("asked after removal: %v", got)
		}
	})
}

func TestAddingARangeKeepsPendingQuestions(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		cfg := rangedConfig("192.0.2.0/24", onARP, onDHCP)
		e := newTestEngine(t, w, cfg)
		defer e.Stop()
		synctest.Wait()
		w.hears(dhcpRequest(mac(9), "192.0.2.9", false))
		cfg.Version++
		cfg.Ranges = append(cfg.Ranges, Range{ID: "other", AddressSpaceID: testSpace, Interface: testLink, Prefix: cidr("198.51.100.0/24")})
		if err := e.Apply(cfg); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Second)
		if got := w.asked(); !slices.Equal(got, []netip.Addr{ip("192.0.2.9")}) {
			t.Errorf("the pending question was lost: %v", got)
		}
	})
}
