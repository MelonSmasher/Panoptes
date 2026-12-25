package identity_test

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/identity"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// story writes down what an inventory does as evidence comes in.
type story struct {
	*lab
	out   strings.Builder
	names map[identity.DeviceID]string
}

// name calls devices d1, d2 and so on, in the order they appear.
func (s *story) name(id identity.DeviceID) string {
	if s.names[id] == "" {
		s.names[id] = fmt.Sprintf("d%d", len(s.names)+1)
	}
	return s.names[id]
}

func clock(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	m := int(t.Sub(t0).Minutes())
	return fmt.Sprintf("%02d:%02d", m/60, m%60)
}

func (s *story) line(format string, args ...any) { fmt.Fprintf(&s.out, format+"\n", args...) }

// tell applies a batch and writes down what it changed.
func (s *story) tell(what string, b identity.Batch) {
	s.Helper()
	b.Org = "org1"
	for _, o := range b.Observations {
		if o.ReceivedAt.After(b.Now) {
			b.Now = o.ReceivedAt
		}
	}
	for _, n := range b.Names {
		if n.ReceivedAt.After(b.Now) {
			b.Now = n.ReceivedAt
		}
	}
	for _, l := range b.Lookups {
		if l.ReceivedAt.After(b.Now) {
			b.Now = l.ReceivedAt
		}
	}
	s.line("%s  %s", clock(b.Now), what)
	s.changes(s.batch(b))
}

func (s *story) see(what string, obs ...identity.Observation) {
	s.Helper()
	s.tell(what, identity.Batch{Observations: obs})
}

func (s *story) changes(ch *identity.Changes) {
	for _, e := range ch.Events {
		detail := ""
		switch e.Type {
		case identity.EventIPChanged:
			detail = fmt.Sprintf(" from %s to %s", e.OldIP, e.IP)
		case identity.EventNew:
			detail = fmt.Sprintf(" at %s", e.IP)
		case identity.EventReturned:
			detail = fmt.Sprintf(" at %s, last seen %s", e.IP, clock(e.LastSeen))
		case identity.EventMerged:
			detail = fmt.Sprintf(", which %s is now part of", s.name(e.Merged))
		case identity.EventUpdated:
			detail = fmt.Sprintf(" (%s)", e.Reason)
		case identity.EventConflict:
			detail = fmt.Sprintf(", %s in %v", e.MAC, e.Spaces)
		case identity.EventIPConflict:
			var hosts []string
			for _, h := range e.Hosts {
				hosts = append(hosts, s.name(h.Device)+" "+h.MAC.String())
			}
			detail = fmt.Sprintf(" at %s, with %s", e.IP, strings.Join(hosts, " and "))
		case identity.EventHostnameChanged:
			detail = fmt.Sprintf(" from %q to %q", e.OldName, e.NewName)
		}
		if e.Baseline {
			detail += " [baseline]"
		}
		s.line("         %s %s%s", e.Type, s.name(e.Device), detail)
	}
	for _, r := range ch.Enrich {
		var targets []string
		for _, t := range r.Targets {
			targets = append(targets, fmt.Sprintf("%s gen %d", t.IP, t.Generation))
		}
		s.line("         enrich %s in %s (%s): %s", s.name(r.Device), r.Space, r.Reason, strings.Join(targets, ", "))
	}
}

// end writes down the inventory as it is at the end.
func (s *story) end() string {
	s.line("\nDevices")
	devices := s.store.AllDevices()
	slices.SortStableFunc(devices, func(a, b identity.Device) int { return strings.Compare(string(a.ID), string(b.ID)) })
	for _, d := range devices {
		var macs []string
		for _, m := range d.MACs {
			macs = append(macs, m.MAC.String())
		}
		s.line("  %s  %s %s  seen %s to %s, alive %s  [%s] %s", s.name(d.ID), d.Status, d.Kind,
			clock(d.FirstSeen), clock(d.LastSeen), clock(d.LastConfirmedAlive), strings.Join(macs, " "), d.PrimaryName().Name)
	}
	s.line("Addresses")
	for _, a := range s.store.AllAddresses() {
		s.line("  %s %s, generation %d, unclaimed answers: [%s]", a.Key.Space, a.Key.IP, a.Generation, s.record(a.Key.IP.String()))
		for _, c := range a.Contests {
			s.line("    contested from %s to %s", clock(c.From), clock(c.Until))
		}
		for _, b := range s.store.AllBindings() {
			if b.Addr != a.Key {
				continue
			}
			who := "nobody"
			if b.Device != "" {
				who = s.name(b.Device)
			}
			s.line("    %s to %s %s  %s %s  gen %d", clock(b.OpenedAt), clock(b.ClosedAt), b.CloseReason, who, b.MAC, b.Generation)
		}
	}
	return s.out.String()
}

// TestGoldenStories checks whole sequences of evidence against the files in testdata. Read
// a changed file as a story: does each step follow from the design?
func TestGoldenStories(t *testing.T) {
	stories := map[string]func(s *story){
		"attached-segment": func(s *story) {
			s.see("an ARP sweep in new coverage finds two hosts and the gateway",
				arp(0, ip1, vrrp, baseline()), arp(1, ip2, macA, baseline()), arp(2, ip3, phone, baseline()))
			s.tell("they get names", identity.Batch{Names: []identity.NameObservation{
				named(identity.NameDHCP, 3, phone, "phone"),
			}, Lookups: []identity.LookupObservation{looked(3, ip2, "host-2.example.com.")}})
			s.see("one of them uses IPv6 too", saw(identity.MethodIPv6Probe, 5, v6a, macA))
			s.tell("DHCP says what it calls itself", identity.Batch{Names: []identity.NameObservation{
				named(identity.NameDHCP, 6, macA, "workstation"),
			}})
			s.see("the hosts swap addresses", arp(30, ip3, macA), arp(31, ip2, phone))
			s.see("an old row arrives from an eye's outbox", arp(10, ip2, macA, receivedAt(40)))
		},
		"routed-range": func(s *story) {
			s.see("an IP sweep gets two answers", answer(0, ip1), answer(1, ip2))
			s.see("an eye's neighbor table knows one of them", saw(identity.MethodNeighborTable, 10, ip1, macA, by("eye2")))
			s.tell("a sweep was the other's chance of a MAC", identity.Batch{Now: at(11), Sweeps: []identity.Sweep{sweepOf(9)}})
			s.see("the next sweep", answer(30, ip1), answer(31, ip2))
			s.see("the neighbor table learns the other MAC", saw(identity.MethodNeighborTable, 40, ip2, macB, by("eye2")))
			s.see("the first host moves, and only the IP sweep notices", answer(60, ip3, noSource()))
			s.see("the neighbor table knows it by its new address", saw(identity.MethodNeighborTable, 70, ip3, macA, by("eye2")))
		},
		"reassigned-after-a-gap": func(s *story) {
			s.see("a host answers where no MAC can be known", answer(0, ip1, noSource()))
			s.see("and again", answer(30, ip1, noSource()))
			s.closeAbsent(ip1, 90)
			s.goStale(s.provisional(ip1).ID, 90)
			s.line("01:30  the absence rules mark it stale")
			s.see("much later, the address answers again", answer(300, ip1, noSource()))
			s.see("and an eye on the segment sees whose it is now", arp(310, ip1, macB))
		},
		"two-hosts-one-address": func(s *story) {
			s.store.PutCoverage(covered(0, 0))
			s.see("a host has an address", arp(0, ip1, macA))
			s.tell("and a name", identity.Batch{Lookups: []identity.LookupObservation{looked(5, ip1, "printer.example")}})
			s.see("another one uses it too", arp(31, ip1, macB))
			s.see("and the first is still there", arp(61, ip1, macA))
			s.see("the address answers, but who was it?", answer(70, ip1, noSource()))
			sweep := func(what string, minute int, hw ...string) {
				b := identity.Batch{Now: at(minute + 1), Sweeps: []identity.Sweep{sweepOf(minute)}}
				for _, m := range hw {
					b.Observations = append(b.Observations, arp(minute, ip1, m))
				}
				s.tell(what, b)
			}
			sweep("a sweep finds both", 90, macA, macB)
			sweep("someone changes the second one's address", 120, macA)
			sweep("so only the first is left", 150, macA)
			sweep("three sweeps in a row found one host", 180, macA)
		},
		"cloned-mac": func(s *story) {
			for i := range 2 {
				s.see("a MAC in one address space", arp(20*i, ip1, macA))
				s.see("and in another", arp(20*i+10, ip1, macA, inSpace("s2")))
			}
			_, ch, err := s.split(s.device(macA).ID, macA, "s2", 40)
			if err != nil {
				s.Fatal(err)
			}
			s.line("00:40  a user splits the device")
			s.changes(ch)
			s.see("both go on", arp(50, ip1, macA), arp(51, ip1, macA, inSpace("s2")))
		},
	}
	for name, tell := range stories {
		t.Run(name, func(t *testing.T) {
			s := &story{lab: newLab(t), names: map[identity.DeviceID]string{}}
			tell(s)
			got := s.end()
			file := filepath.Join("testdata", "stories", name+".txt")
			if *update {
				if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if d := cmp.Diff(string(want), got); d != "" {
				t.Errorf("%s (-want +got):\n%s", file, d)
			}
		})
	}
}
