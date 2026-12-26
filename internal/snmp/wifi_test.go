package snmp

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	dot11Entry    = "1.2.840.10036.1.1.1"
	unifiEntry    = "1.3.6.1.4.1.41112.1.6.1.2.1"
	mikrotikEntry = "1.3.6.1.4.1.14988.1.1.1.3.1"
	mikrotikNew   = "1.3.6.1.4.1.14988.1.1.21.5.1"
)

// accessPoint answers what every device does, with who made it and how it describes itself.
func accessPoint(maker, descr string) *snmptest.View {
	return snmptest.NewView().Set("1.3.6.1.2.1.1.1.0", snmptest.Str(descr)).Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1."+maker)).
		Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100_000)).Set("1.3.6.1.2.1.1.5.0", snmptest.Str("ap-hall"))
}

// saysWiFi returns the names as "name@interface", with a + if there can be others, or "nothing" if they weren't read.
func saysWiFi(rows *envelopev1.SnmpSystemRows) string {
	if rows == nil || rows.MoreWifiNames == nil {
		return "nothing"
	}
	var list []string
	for _, n := range rows.GetWifiNames() {
		at := n.GetInterface()
		if n.IfIndex != nil {
			at = fmt.Sprint(n.GetIfIndex())
		}
		list = append(list, string(n.GetSsid())+"@"+at)
	}
	slices.Sort(list)
	if rows.GetMoreWifiNames() {
		list = append(list, "+")
	}
	return strings.Join(list, " ")
}

func TestNamesOfAccessPoints(t *testing.T) {
	t.Parallel()
	const linux = "8072.3.2.10"
	str, up, down := snmptest.Str, snmptest.Int(1), snmptest.Int(2)
	unifi := func(v *snmptest.View) *snmptest.View {
		return v.Row(unifiEntry, "1", snmptest.Columns{6: str("Home"), 7: str("ath0"), 22: up}).Row(unifiEntry, "2", snmptest.Columns{6: str("Home"), 7: str("ath1"), 22: up}).
			Row(unifiEntry, "3", snmptest.Columns{6: str("Guests"), 7: str("ath2"), 22: up}).Row(unifiEntry, "4", snmptest.Columns{6: str("Old"), 7: str("ath3"), 22: down})
	}
	many := accessPoint("41112", "U6-Lite")
	for i := range 70 {
		many.Row(unifiEntry, fmt.Sprint(i+1), snmptest.Columns{6: str("Home"), 7: str("a"), 22: up})
	}
	standard := func(v *snmptest.View) *snmptest.View {
		return v.Row(dot11Entry, "5", snmptest.Columns{9: str("Home")}).Row(dot11Entry, "6", snmptest.Columns{9: str("")})
	}
	for name, tt := range map[string]struct {
		view    *snmptest.View
		numbers []uint32 // of its interfaces, the radios first
		radios  int
		want    string
	}{
		"the standard's":                     {standard(accessPoint("99999.1", "A made-up access point")), []uint32{5, 6, 1}, 2, "Home@5 +"},
		"a switch isn't asked":               {standard(accessPoint("99999.1", "A made-up switch")), []uint32{5, 6}, 0, "nothing"},
		"UniFi":                              {unifi(accessPoint("41112", "U6-Lite 6.5.28")), nil, 0, "Guests@ath2 Home@ath0 Home@ath1"},
		"UniFi that doesn't say who made it": {unifi(accessPoint(linux, "UAP-AC-Pro-Gen2 6.5.28")), nil, 0, "Guests@ath2 Home@ath0 Home@ath1"},
		"UniFi's own table knows better":     {unifi(standard(accessPoint("41112", "U6-Lite 6.5.28"))), []uint32{5}, 1, "Guests@ath2 Home@ath0 Home@ath1"},
		"any other Linux":                    {unifi(accessPoint(linux, "Linux server 6.1.0")), []uint32{1}, 0, "nothing"},
		"MikroTik":                           {accessPoint("14988.1", "RouterOS").Row(mikrotikEntry, "7", snmptest.Columns{4: str("Barn")}), []uint32{7, 1}, 1, "Barn@7"},
		"MikroTik with the newer driver":     {accessPoint("14988.1", "RouterOS").Row(mikrotikNew, "8", snmptest.Columns{2: str("wifi1"), 3: str("Loft")}), []uint32{1, 8}, 0, "Loft@wifi1"},
		"one that sends out no name":         {unifi(accessPoint("41112", "U6-Lite")).Row(unifiEntry, "5", snmptest.Columns{6: str(""), 7: str("ath4"), 22: up}), nil, 0, "Guests@ath2 Home@ath0 Home@ath1 +"},
		"one without a name that's off":      {unifi(accessPoint("41112", "U6-Lite")).Row(unifiEntry, "5", snmptest.Columns{6: str(""), 7: str("ath4"), 22: down}), nil, 0, "Guests@ath2 Home@ath0 Home@ath1"},
		"an interface with a very long name": {unifi(accessPoint("41112", "U6-Lite")).Row(unifiEntry, "5", snmptest.Columns{6: str("Home"), 7: str(strings.Repeat("x", 65)), 22: up}), nil, 0, "nothing"},
		"more than anybody asks for":         {many, nil, 0, strings.TrimSpace(strings.Repeat("Home@a ", 64)) + " +"},
		"MikroTik with both drivers": {accessPoint("14988.1", "RouterOS").Row(mikrotikEntry, "7", snmptest.Columns{4: str("Barn")}).Row(mikrotikNew, "8", snmptest.Columns{2: str("wifi1"), 3: str("Loft")}),
			[]uint32{7, 8}, 1, "Barn@7 Loft@wifi1"},
		"MikroTik, and one of both has no name": {accessPoint("14988.1", "RouterOS").Row(mikrotikEntry, "7", snmptest.Columns{4: str("Barn")}).Row(mikrotikNew, "8", snmptest.Columns{2: str("wifi1"), 3: str("")}),
			[]uint32{7, 8}, 1, "Barn@7 +"},
		"UniFi with a gap":                    {unifi(accessPoint("41112", "U6-Lite")).Row(unifiEntry, "6", snmptest.Columns{6: str("Attic"), 7: str("ath5"), 22: up}), nil, 0, "Attic@ath5 Guests@ath2 Home@ath0 Home@ath1 +"},
		"MikroTik without Wi-Fi":              {accessPoint("14988.1", "RouterOS"), []uint32{1, 2}, 0, ""},
		"names needn't be text":               {accessPoint("99999.1", "x").Row(dot11Entry, "5", snmptest.Columns{9: snmptest.Bytes(0xff, 0)}), []uint32{5}, 1, "\xff\x00@5 +"},
		"one that's too long says it's wrong": {accessPoint("99999.1", "x").Row(dot11Entry, "5", snmptest.Columns{9: str(strings.Repeat("x", 33))}), []uint32{5}, 1, "nothing"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := open(t, testDevice(), testAgent(t, map[string]*snmptest.View{"": tt.view}))
			s.forNames, s.limits.tried, s.limits.numbers, s.limits.radios = true, true, tt.numbers, tt.radios
			chunk, _ := s.read(t.Context(), envelopev1.Method_METHOD_SNMP_SYSTEM, profiles[ProfileStandard], place{})
			if got := saysWiFi(chunk.GetSnmpSystem()); got != tt.want {
				t.Errorf("it says %q, want %q", got, tt.want)
			}
			if !chunk.Header.Complete || len(chunk.Header.Errors) > 0 {
				t.Errorf("complete is %v, with %v", chunk.Header.Complete, chunk.Header.Errors)
			}
		})
	}
}

// Keys aren't far from the names, so there's a rule for these tables: never a GETBULK or a GETNEXT, which also bring what comes after the
// last name. There's only a GET, each for one of these columns in one row. This holds everything that the eye asks in a day to it, and also
// what the device sends back. A switch without a radio isn't asked for any of it.
func TestOnlyTheNamesAreAskedFor(t *testing.T) {
	t.Parallel()
	columns := []string{dot11Entry + ".9", unifiEntry + ".6", unifiEntry + ".7", unifiEntry + ".22", mikrotikEntry + ".4", mikrotikNew + ".2", mikrotikNew + ".3"}
	private := []string{"1.2.840.10036", "1.3.6.1.4.1.41112", "1.3.6.1.4.1.14988"}
	under := func(o oid.OID, names []string) bool {
		return slices.ContainsFunc(names, func(name string) bool { return o.HasPrefix(oid.MustParse(name)) })
	}
	oneRow := func(o oid.OID) bool {
		return slices.ContainsFunc(columns, func(name string) bool { c := oid.MustParse(name); return o.HasPrefix(c) && len(o) == len(c)+1 })
	}
	// Every other column has a key in it, and so have the tables around these.
	full := func(v *snmptest.View, names map[int]snmptest.Value, entry string, rows ...string) *snmptest.View {
		for _, row := range rows {
			all := snmptest.Columns{}
			for c := 1; c <= 24; c++ {
				all[c] = snmptest.Str("made-up key")
			}
			maps.Copy(all, names)
			v.Row(entry, row, all)
		}
		for _, name := range private {
			v.Set(name+".1.3.1.2.5.1", snmptest.Str("made-up key")).Set(name+".9.9.9.0", snmptest.Str("made-up key"))
		}
		return v
	}
	with := func(maker, descr, radio string, kind int64) *snmptest.View {
		v := accessPoint(maker, descr)
		for i, name := range []string{"eth0", radio} {
			typ := int64(typeEthernet)
			if i == 1 {
				typ = kind
			}
			v.Row(ifTable.entry.String(), fmt.Sprint(5+i), snmptest.Columns{1: snmptest.Int(int64(5 + i)), 2: snmptest.Str(name), 3: snmptest.Int(typ), 7: snmptest.Int(1), 8: snmptest.Int(1)})
		}
		return v
	}
	home, up := snmptest.Str("Home"), snmptest.Int(1)
	for name, tt := range map[string]struct {
		view *snmptest.View
		want string // "" if it's never asked for any of it
	}{
		"UniFi":                          {full(with("41112", "U6-Lite", "ath0", typeEthernet), snmptest.Columns{6: home, 7: snmptest.Str("ath0"), 22: up}, unifiEntry, "1", "2", "3"), "Home@ath0 Home@ath0 Home@ath0"},
		"UniFi with a full block":        {full(with("41112", "U6-Lite", "ath0", typeEthernet), snmptest.Columns{6: home, 7: snmptest.Str("a"), 22: up}, unifiEntry, strings.Fields("1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16")...), strings.TrimSpace(strings.Repeat("Home@a ", 16))},
		"UniFi without a name":           {full(with("41112", "U6-Lite", "ath0", typeEthernet), nil, unifiEntry), "none"},
		"MikroTik":                       {full(with("14988.1", "RouterOS", "wlan1", typeRadio), snmptest.Columns{4: home}, mikrotikEntry, "6"), "Home@6"},
		"MikroTik with the newer driver": {full(with("14988.1", "RouterOS", "attic", typeEthernet), snmptest.Columns{2: snmptest.Str("attic"), 3: home}, mikrotikNew, "6"), "Home@attic"},
		"the standard's":                 {full(with("99999.1", "x", "radio", typeRadio), snmptest.Columns{9: home}, dot11Entry, "6"), "Home@6 +"},
		"a switch":                       {full(with("99999.1", "x", "eth1", typeEthernet), snmptest.Columns{9: home}, dot11Entry, "6"), ""},
	} {
		for how, faults := range map[string][]snmptest.Fault{"": nil, ", which loses some": {snmptest.Lossy(9)}, ", which can't send much": {snmptest.TooBigOver(4), snmptest.AtMost(4)}} {
			t.Run(name+how, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					b := newBench(t, 0)
					a := testAgent(t, map[string]*snmptest.View{"": tt.view.Clone()})
					var asked atomic.Int32
					a.SetFaults(append(slices.Clone(faults), func(r snmptest.Request, reply *snmptest.Reply) {
						its := false
						for _, o := range r.OIDs {
							if !under(o, private) {
								continue
							}
							its = true
							asked.Add(1)
							if r.PDU != snmptest.Get || !oneRow(o) {
								t.Errorf("a message of the kind %#x asks for %s", byte(r.PDU), o)
							}
						}
						for _, v := range reply.Vars {
							if its && !under(v.OID, columns) {
								t.Errorf("it sends %s", v.OID)
							}
						}
					})...)
					b.agents["ap"] = a
					d := testDevice()
					d.ID, d.Profile = "ap", ProfileAuto
					b.apply(1, d)
					time.Sleep(26 * time.Hour)
					says := map[string]bool{}
					for _, r := range b.taken() {
						if rows := r.Snapshot.GetSnmpSystem(); rows != nil && rows.MoreWifiNames != nil {
							says[cmp.Or(saysWiFi(rows), "none")] = true
						}
					}
					// They come after everything else in a round. If the device hangs over them, nothing else suffers.
					var last time.Time
					for _, r := range a.Requests() {
						if about := under(r.OIDs[0], private); about {
							last = r.At
						} else if !last.IsZero() && r.At.Sub(last) < 20*time.Second && !slices.Equal(r.OIDs[0], sysUpTime) {
							t.Fatalf("%s is asked for %v after the names", r.OIDs[0], r.At.Sub(last))
						}
					}
					if tt.want == "" && (asked.Load() > 0 || len(says) > 0) || tt.want != "" && (asked.Load() == 0 || len(says) != 1 || !says[tt.want]) {
						t.Errorf("it was asked for %d values and says %v, want %q", asked.Load(), says, tt.want)
					}
				})
			})
		}
	}
}

// A device that answers with something else than it was asked, such as what comes after a name, can have a key there. Then it has no names, and
// after two tries its peace.
func TestAKeyIsNobodysName(t *testing.T) {
	t.Parallel()
	str := snmptest.Str
	for name, v := range map[string]*snmptest.View{
		"UniFi":          accessPoint("41112", "U6-Lite").Row(unifiEntry, "1", snmptest.Columns{6: str("Home"), 7: str("ath0"), 22: snmptest.Int(1)}).Set(unifiEntry+".6.1.1", str(madeUpKey)).Set(unifiEntry+".7.1.1", str(madeUpKey)),
		"MikroTik":       accessPoint("14988.1", "RouterOS").Row(mikrotikEntry, "5", snmptest.Columns{4: str("Barn")}).Set(mikrotikEntry+".4.6.1", str(madeUpKey)),
		"the standard's": accessPoint("99999.1", "x").Row(dot11Entry, "5", snmptest.Columns{9: str("Home")}).Set(dot11Entry+".9.6.1", str(madeUpKey)),
	} {
		for how, fault := range map[string]snmptest.Fault{"what it doesn't have": snmptest.NextInstead(v), "everything": snmptest.Shifted(v)} {
			t.Run(name+", "+how, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					a := testAgent(t, map[string]*snmptest.View{"": v.Clone()})
					s := open(t, testDevice(), a)
					a.SetFaults(fault)
					s.forNames, s.limits.tried, s.limits.numbers, s.limits.radios = true, true, []uint32{5, 6}, 2
					for range 5 {
						chunk, _ := s.read(t.Context(), envelopev1.Method_METHOD_SNMP_SYSTEM, profiles[ProfileStandard], place{})
						if strings.Contains(fmt.Sprint(chunk), madeUpKey) || saysWiFi(chunk.GetSnmpSystem()) != "nothing" {
							t.Fatalf("it says %q in %v", saysWiFi(chunk.GetSnmpSystem()), chunk)
						}
						time.Sleep(time.Hour)
					}
				})
			})
		}
	}
}

// For two days, an access point is asked every hour. One that has a hard time with that has its peace for a day after two tries, also if
// somebody wants it read anew all the time, and then again after each one. One that has never had a row has 17 hours.
func TestHowOftenAccessPointsAreAsked(t *testing.T) {
	t.Parallel()
	about := func(r snmptest.Request) bool { return strings.Contains(r.OIDs[0].String(), "41112.1.6") }
	home := func() *snmptest.View {
		return accessPoint("41112", "U6-Lite").Row(unifiEntry, "1", snmptest.Columns{6: snmptest.Str("Home"), 7: snmptest.Str("ath0"), 22: snmptest.Int(1)})
	}
	var odd atomic.Int32
	for name, tt := range map[string]struct {
		view   *snmptest.View
		faults []snmptest.Fault
		runs   []int // the hours in which it's asked, or nil for all
		says   bool
	}{
		"with names":    {view: home(), says: true},
		"without names": {view: accessPoint("41112", "U6-Lite"), runs: []int{0, 1, 18, 35}, says: true},
		"it takes a long time": {view: home(), runs: []int{0, 1, 25, 49}, faults: []snmptest.Fault{func(r snmptest.Request, reply *snmptest.Reply) {
			if about(r) {
				reply.Delay += 400 * time.Millisecond
			}
		}}},
		"it always takes that long": {view: home(), says: true, faults: []snmptest.Fault{snmptest.Slow(400 * time.Millisecond)}},
		"it doesn't answer":         {view: home(), runs: []int{0, 1, 25, 49}, faults: []snmptest.Fault{snmptest.SilentUnder(unifiEntry)}},
		"it loses every first request": {view: home(), runs: []int{0, 1, 25, 49}, faults: []snmptest.Fault{func(r snmptest.Request, reply *snmptest.Reply) {
			if about(r) {
				reply.Silent = odd.Add(1)%2 == 1
			}
		}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, map[string]*snmptest.View{"": tt.view})
				a.SetFaults(tt.faults...)
				s := open(t, testDevice(), a)
				s.forNames, s.limits.tried = true, true
				var runs []int
				says := false
				for hour := range 50 {
					before := len(a.Requests())
					chunk, _ := s.read(t.Context(), envelopev1.Method_METHOD_SNMP_SYSTEM, profiles[ProfileStandard], place{})
					says = says || saysWiFi(chunk.GetSnmpSystem()) != "nothing"
					if !chunk.Header.Complete || len(chunk.Header.Errors) > 0 {
						t.Errorf("complete is %v, with %v", chunk.Header.Complete, chunk.Header.Errors)
					}
					if slices.ContainsFunc(a.Requests()[before:], about) {
						runs = append(runs, hour)
					}
					// Somebody wants it read anew, and its limits are learned again.
					s.limits.forget()
					fresh := newLimits(0)
					fresh.tried, fresh.names, fresh.enterprise, fresh.enterpriseSet = true, s.limits.names, s.limits.enterprise, true
					s.limits = fresh
					time.Sleep(time.Hour + time.Second)
				}
				if tt.runs == nil && len(runs) != 50 || tt.runs != nil && !slices.Equal(runs, tt.runs) || says != tt.says {
					t.Errorf("it was asked in the hours %v, want %v, and it said something: %v", runs, tt.runs, says)
				}
			})
		})
	}
}

// An access point that doesn't answer about its names has its peace, whatever happens in the meantime: its limits are learned anew after a day,
// and somebody wants it read now all the time. The rest of it is read as ever.
func TestThePeaceOfAnAccessPoint(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		v := accessPoint("41112", "U6-Lite").Row(unifiEntry, "1", snmptest.Columns{6: snmptest.Str("Home"), 7: snmptest.Str("ath0"), 22: snmptest.Int(1)})
		v.Row(ifTable.entry.String(), "1", snmptest.Columns{1: snmptest.Int(1), 2: snmptest.Str("eth0"), 3: snmptest.Int(typeEthernet), 7: snmptest.Int(1), 8: snmptest.Int(1)})
		a := testAgent(t, map[string]*snmptest.View{"": v})
		a.SetFaults(func(r snmptest.Request, reply *snmptest.Reply) {
			// Other tables end right before this one, and nothing is wrong with those.
			reply.Silent = r.PDU == snmptest.Get && r.OIDs[0].HasPrefix(oid.MustParse(unifiEntry))
		})
		b.agents["ap"] = a
		d := testDevice()
		d.ID, d.Profile = "ap", ProfileAuto
		b.apply(1, d)
		for range 20 {
			time.Sleep(3 * time.Hour)
			if _, _, err := b.PollNow("ap"); err != nil {
				t.Fatal(err)
			}
		}
		var runs []time.Time
		for _, r := range a.Requests() {
			if strings.Contains(r.OIDs[0].String(), "41112.1.6") && (len(runs) == 0 || r.At.Sub(runs[len(runs)-1]) > 10*time.Minute) {
				runs = append(runs, r.At)
			}
		}
		if len(runs) != 4 { // twice at first, and once on each of the two days after that
			t.Errorf("in 60 hours, it was asked in %d runs: %v", len(runs), runs)
		}
		if h := b.health("ap"); h.Failure != nil || slices.ContainsFunc(h.Methods, func(m MethodHealth) bool { return m.Method == interfaces && !m.Complete }) {
			t.Errorf("the rest suffers from it: %+v", h)
		}
	})
}

// All names are off at night. It's asked every hour all the same, so they're there again an hour after they're on, also if nobody has asked
// it before that night, and whether it says that they're off or has none.
func TestNamesThatAreOffAtNight(t *testing.T) {
	t.Parallel()
	view := func(name string, state int64) map[string]*snmptest.View {
		return map[string]*snmptest.View{"": accessPoint("41112", "U6-Lite").Row(unifiEntry, "1", snmptest.Columns{6: snmptest.Str(name), 7: snmptest.Str("ath0"), 22: snmptest.Int(state)})}
	}
	for name, tt := range map[string]struct {
		night map[string]*snmptest.View
		none  string
		from  int // the hour in which the night begins
	}{
		"after two hours":           {view("Home", 2), "none", 2},
		"from the start":            {view("Home", 2), "none", 0},
		"from the start, and empty": {view("", 1), "none", 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := testAgent(t, view("Home", 1))
				s := open(t, testDevice(), a)
				s.forNames, s.limits.tried = true, true
				var got []string
				for hour := range 12 {
					switch hour {
					case tt.from:
						a.SetViews(tt.night)
					case 9:
						a.SetViews(view("Home", 1))
					}
					chunk, _ := s.read(t.Context(), envelopev1.Method_METHOD_SNMP_SYSTEM, profiles[ProfileStandard], place{})
					got = append(got, cmp.Or(saysWiFi(chunk.GetSnmpSystem()), "none"))
					time.Sleep(time.Hour)
				}
				want := slices.Concat(slices.Repeat([]string{"Home@ath0"}, tt.from), slices.Repeat([]string{tt.none}, 9-tt.from), slices.Repeat([]string{"Home@ath0"}, 3))
				if !slices.Equal(got, want) {
					t.Errorf("it says %v, want %v", got, want)
				}
			})
		})
	}
}

// It doesn't say what it is any more, and answers everything else. So nobody gets to its names. That's tried about once an hour, and not after
// every round.
func TestAnAccessPointThatDoesntSayWhatItIs(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		with := func(v *snmptest.View) map[string]*snmptest.View {
			v.Row(dot11Entry, "5", snmptest.Columns{9: snmptest.Str("Home")})
			v.Row(ifTable.entry.String(), "5", snmptest.Columns{1: snmptest.Int(5), 2: snmptest.Str("radio"), 3: snmptest.Int(typeRadio), 7: snmptest.Int(1), 8: snmptest.Int(1)})
			return map[string]*snmptest.View{"": v}
		}
		a := testAgent(t, with(accessPoint("99999.1", "x")))
		b.agents["ap"] = a
		d := testDevice()
		d.ID, d.Profile = "ap", ProfileStandard
		b.apply(1, d)
		// last is how often a round ends with the question what it is. That has turns of its own as well, which come by themselves.
		during := func(hours int) (names, last, tables int) {
			from := time.Now()
			time.Sleep(time.Duration(hours) * time.Hour)
			var before time.Time
			for _, r := range a.Requests() {
				if r.At.Before(from) {
					continue
				}
				switch {
				case r.OIDs[0].HasPrefix(oid.MustParse(dot11Entry)):
					names++
				case r.OIDs[0].HasPrefix(oid.MustParse("1.3.6.1.2.1.1.1")) && r.At.Sub(before) < 10*time.Second:
					last++
				case r.OIDs[0].HasPrefix(ifTable.entry):
					tables++
				}
				before = r.At
			}
			return names, last, tables
		}
		if names, _, _ := during(3); names == 0 {
			t.Error("at first, it's never asked for its names")
		}
		time.Sleep(2 * time.Minute) // or it would be in the middle of a round
		a.SetViews(with(snmptest.NewView().Set(sysUpTime.String(), snmptest.Ticks(100_000))))
		const hours = 12
		if names, last, tables := during(hours); names > 0 || last < hours-2 || last > hours+2 || tables < 5*hours {
			t.Errorf("in %d hours, it was asked %d times for names, %d rounds ended with what it is, and %d requests were about its interfaces", hours, names, last, tables)
		}
	})
}

// Something else has been too much for it lately. Until that's forgiven, nobody asks for its names.
func TestNoNamesWhileAnAccessPointHasAHardTime(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 0)
		v := accessPoint("41112", "U6-Lite").Row(unifiEntry, "1", snmptest.Columns{6: snmptest.Str("Home"), 7: snmptest.Str("ath0"), 22: snmptest.Int(1)})
		v.Row(ifTable.entry.String(), "1", snmptest.Columns{1: snmptest.Int(1), 2: snmptest.Str("eth0"), 3: snmptest.Int(typeEthernet), 7: snmptest.Int(1), 8: snmptest.Int(1)})
		a := testAgent(t, map[string]*snmptest.View{"": v})
		b.agents["ap"] = a
		d := testDevice()
		d.ID, d.Profile = "ap", ProfileAuto
		b.apply(1, d)
		asked := func(during time.Duration) (n int) {
			before := len(a.Requests())
			time.Sleep(during)
			for _, r := range a.Requests()[before:] {
				if strings.Contains(r.OIDs[0].String(), "41112.1.6") {
					n++
				}
			}
			return n
		}
		if asked(3*time.Hour+7*time.Minute) == 0 { // the next question comes at four hours, so none is on its way now
			t.Error("it's never asked")
		}
		b.holds.strained("ap", envelopev1.Method_METHOD_SNMP_CDP, "that took too long", false)
		if n := asked(5 * time.Hour); n > 0 {
			t.Errorf("it was asked %d times", n)
		}
	})
}

// The rows of MikroTik's table have the numbers of its interfaces. Those are only good if all of them were read, and until it restarts.
func TestNumbersOfRadios(t *testing.T) {
	t.Parallel()
	view := func(wlan int) *snmptest.View {
		v := accessPoint("14988.1", "RouterOS")
		for i := 5; i <= 7; i++ {
			name, typ := fmt.Sprint("ether", i), int64(typeEthernet)
			if i == wlan {
				name, typ = "wlan1", typeRadio
				v.Row(mikrotikEntry, fmt.Sprint(i), snmptest.Columns{4: snmptest.Str("Barn")})
			}
			v.Row(ifTable.entry.String(), fmt.Sprint(i), snmptest.Columns{1: snmptest.Int(int64(i)), 2: snmptest.Str(name), 3: snmptest.Int(typ), 7: snmptest.Int(1), 8: snmptest.Int(1)})
		}
		return v
	}
	run := func(t *testing.T, fault snmptest.Fault, then func(b *bench, a *snmptest.Agent)) (before, after []string, asked int) {
		b := newBench(t, 0)
		a := testAgent(t, map[string]*snmptest.View{"": view(5)})
		if fault != nil {
			a.SetFaults(fault)
		}
		b.agents["ap"] = a
		d := testDevice()
		d.ID, d.Profile = "ap", ProfileAuto
		b.apply(1, d)
		said := func() (list []string) {
			for _, r := range b.taken() {
				if rows := r.Snapshot.GetSnmpSystem(); len(rows.GetWifiNames()) > 0 {
					list = append(list, saysWiFi(rows))
				}
			}
			return slices.Compact(list)
		}
		time.Sleep(150 * time.Minute)
		before = said()
		then(b, a)
		time.Sleep(4 * time.Hour)
		for _, r := range a.Requests() {
			if strings.Contains(r.OIDs[0].String(), "14988") {
				asked++
			}
		}
		return before, said(), asked
	}
	t.Run("after a restart, the radio has another number", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			before, after, _ := run(t, nil, func(_ *bench, a *snmptest.Agent) {
				a.SetViews(map[string]*snmptest.View{"": view(7)})
				a.SetFaults(running(booted(time.Now())))
			})
			if !slices.Equal(before, []string{"Barn@5"}) || !slices.Equal(after, []string{"Barn@7"}) {
				t.Errorf("it says %v, and after the restart %v", before, after)
			}
		})
	})
	t.Run("nobody has read all of its interfaces", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			before, after, asked := run(t, snmptest.SilentUnder(ifTable.entry.String()+".3"), func(b *bench, _ *snmptest.Agent) {
				if h := b.health("ap"); slices.ContainsFunc(h.Methods, func(m MethodHealth) bool { return m.Method == interfaces && m.Complete }) {
					t.Error("they were all read")
				}
			})
			if len(before)+len(after)+asked > 0 {
				t.Errorf("it was asked %d times, and says %v and %v", asked, before, after)
			}
		})
	})
}

// It has started anew since its interfaces were read, and nobody has read them again yet. Then the server would take a row for another
// interface, so it isn't asked for any before that.
func TestNobodyAsksWithOldNumbers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := testAgent(t, map[string]*snmptest.View{"": accessPoint("14988.1", "RouterOS").Row(mikrotikEntry, "5", snmptest.Columns{4: snmptest.Str("Barn")})})
		s := open(t, testDevice(), a)
		s.forNames = true
		reads := func(what, want string) {
			t.Helper()
			before := len(a.Requests())
			chunk, _ := s.read(t.Context(), envelopev1.Method_METHOD_SNMP_SYSTEM, profiles[ProfileStandard], place{})
			asked := slices.ContainsFunc(a.Requests()[before:], func(r snmptest.Request) bool { return strings.Contains(r.OIDs[0].String(), "14988") })
			if got := saysWiFi(chunk.GetSnmpSystem()); got != want || asked != (want != "nothing") {
				t.Errorf("%s: it says %q, want %q, and it was asked: %v", what, got, want, asked)
			}
		}
		haveRead := func() {
			s.limits.tried, s.limits.numbers, s.limits.radios, s.limits.numbered = true, []uint32{5}, 1, time.Now()
		}
		a.SetFaults(running(booted(time.Now().Add(-24 * time.Hour))))
		haveRead()
		time.Sleep(time.Minute)
		reads("with its interfaces", "Barn@5")
		time.Sleep(time.Hour)
		a.SetFaults(running(booted(time.Now().Add(-5 * time.Minute))))
		reads("five minutes after a restart", "nothing")
		time.Sleep(2 * time.Hour)
		reads("as long as nobody has read them", "nothing")
		haveRead()
		time.Sleep(time.Minute)
		reads("once somebody has", "Barn@5")
	})
}

// chunkOf is a reading of interfaces.
func chunkOf(rows ...*envelopev1.InterfaceRow) []*envelopev1.SnapshotChunk {
	return []*envelopev1.SnapshotChunk{{Rows: &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: &envelopev1.SnmpInterfacesRows{Interfaces: rows}}}}
}

func TestRadios(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{"wlan0": true, "wifi1": true, "ath3": true, "ra0": true, "Dot11Radio0": true, "phy1-ap0": true, "eth0": false, "wlc-uplink": false, "br-lan": false, "GigabitEthernet1/0/1": false, "race": false} {
		if _, radios := radiosFirst(chunkOf(&envelopev1.InterfaceRow{IfIndex: 1, IfName: &name})); radios > 0 != want {
			t.Errorf("%s is a radio: %v", name, !want)
		}
	}
	kind := uint32(typeRadio)
	if numbers, radios := radiosFirst(chunkOf(&envelopev1.InterfaceRow{IfIndex: 1}, &envelopev1.InterfaceRow{IfIndex: 4, IfType: &kind}, &envelopev1.InterfaceRow{IfIndex: 9})); radios != 1 || !slices.Equal(numbers, []uint32{4, 1, 9}) {
		t.Errorf("%d radios in %v", radios, numbers)
	}
}
