package api

import (
	"net/netip"
	"slices"
	"testing"
)

// networkOf is a network with one device at each address, by the device's name.
func networkOf(devices map[string]*presentDevice) *presence {
	n := &presence{devices: devices, at: map[netip.Addr][]*presentDevice{}, macs: map[*presentDevice]map[netip.Addr]string{}, by: map[string]*presentDevice{}}
	for ip, d := range devices {
		d.id = "device at " + ip
		at := netip.MustParseAddr(ip)
		n.at[at], n.macs[d], n.by["mac at "+ip] = []*presentDevice{d}, map[netip.Addr]string{at: "mac at " + ip}, d
	}
	return n
}

func callsItself(names ...string) map[string]bool {
	out := map[string]bool{}
	for _, n := range names {
		out[n] = true
	}
	return out
}

func TestWhatADeviceCallsItself(t *testing.T) {
	t.Parallel()
	c := &knownComputer{Host: "accounting-pc-0042.example.com", Account: "ACCOUNTING-PC-0042"}
	for what, tt := range map[string]struct {
		d             presentDevice
		same, another bool
	}{
		"nothing":                      {presentDevice{}, false, false},
		"its full name":                {presentDevice{full: callsItself("accounting-pc-0042.example.com")}, true, false},
		"its short name":               {presentDevice{short: callsItself("accounting-pc-0042")}, true, false},
		"cut off, as NetBIOS does":     {presentDevice{short: callsItself("accounting-pc-0")}, true, false},
		"cut off somewhere else":       {presentDevice{short: callsItself("accounting-pc")}, false, true},
		"another name":                 {presentDevice{short: callsItself("kitchen")}, false, true},
		"the same in another domain":   {presentDevice{full: callsItself("accounting-pc-0042.example.org"), short: callsItself("accounting-pc-0042")}, false, true},
		"two names, one of them right": {presentDevice{short: callsItself("kitchen", "accounting-pc-0042")}, true, false},
	} {
		if same, another := tt.d.calls(c); same != tt.same || another != tt.another {
			t.Errorf("%s: %v, %v", what, same, another)
		}
	}
}

// What was found stays while a computer is off. It ends as soon as something speaks against it.
func TestWhereComputersAre(t *testing.T) {
	t.Parallel()
	const here, there = "192.0.2.1", "192.0.2.2"
	at := func(ips ...string) (out []netip.Addr) {
		for _, ip := range ips {
			out = append(out, netip.MustParseAddr(ip))
		}
		return out
	}
	pc := func(ips ...string) *knownComputer {
		return &knownComputer{ID: "pc", Host: "pc.example.com", Account: "PC", Windows: true, At: at(ips...)}
	}
	other := &knownComputer{ID: "other", Host: "other.example.com", Account: "OTHER", Windows: true, At: at(here)}
	before := computerPlace{"pc", "mac at " + here}
	for what, tt := range map[string]struct {
		all          []*knownComputer
		devices      map[string]*presentDevice
		found, ended []computerPlace
	}{
		"it's there":              {[]*knownComputer{pc(here)}, map[string]*presentDevice{here: {short: callsItself("pc")}}, []computerPlace{before}, nil},
		"it runs what it should":  {[]*knownComputer{pc(here)}, map[string]*presentDevice{here: {short: callsItself("pc"), system: "windows"}}, []computerPlace{before}, nil},
		"it's off":                {[]*knownComputer{pc(here)}, nil, nil, nil},
		"it's silent":             {[]*knownComputer{pc(here)}, map[string]*presentDevice{here: {}}, nil, nil},
		"DNS forgot it":           {[]*knownComputer{pc()}, map[string]*presentDevice{here: {short: callsItself("pc")}}, nil, nil},
		"it has another name":     {[]*knownComputer{pc(here)}, map[string]*presentDevice{here: {short: callsItself("kitchen")}}, nil, []computerPlace{before}},
		"it has another system":   {[]*knownComputer{pc(here)}, map[string]*presentDevice{here: {short: callsItself("pc"), system: "debian"}}, nil, []computerPlace{before}},
		"it's a dock, or a guest": {[]*knownComputer{pc(here)}, map[string]*presentDevice{here: {short: callsItself("pc"), apart: true}}, nil, []computerPlace{before}},
		"it has moved":            {[]*knownComputer{pc(there)}, map[string]*presentDevice{there: {short: callsItself("pc")}}, []computerPlace{{"pc", "mac at " + there}}, []computerPlace{before}},
		"DNS leads elsewhere":     {[]*knownComputer{pc(there)}, map[string]*presentDevice{here: {}, there: {}}, nil, []computerPlace{before}},
		"two devices have it":     {[]*knownComputer{pc(here, there)}, map[string]*presentDevice{here: {short: callsItself("pc")}, there: {short: callsItself("pc")}}, nil, nil},
		"nobody has one of them":  {[]*knownComputer{pc(here, "2001:db8::1")}, map[string]*presentDevice{here: {short: callsItself("pc")}}, nil, nil},
		"an old name leads there": {[]*knownComputer{pc(here), other}, map[string]*presentDevice{here: {short: callsItself("pc")}}, []computerPlace{before}, nil},
		"it says two names":       {[]*knownComputer{pc(here), other}, map[string]*presentDevice{here: {short: callsItself("pc", "other")}}, nil, nil},
		"no directory has it":     {nil, map[string]*presentDevice{here: {short: callsItself("kitchen")}}, nil, nil},
	} {
		found, ended := networkOf(tt.devices).settle(tt.all, []computerPlace{before})
		if !slices.Equal(found, tt.found) || !slices.Equal(ended, tt.ended) {
			t.Errorf("%s: found %v, and ended %v", what, found, ended)
		}
	}
	// Several could have an address.
	n := networkOf(map[string]*presentDevice{here: {short: callsItself("pc")}})
	n.at[netip.MustParseAddr(here)] = append(n.at[netip.MustParseAddr(here)], nil)
	if found, ended := n.settle([]*knownComputer{pc(here)}, nil); found != nil || ended != nil {
		t.Errorf("at an address that nobody can tell about: %v, %v", found, ended)
	}
}
