package api

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/rules"
)

func TestCheckRule(t *testing.T) {
	t.Parallel()
	good := func() *apiv1.AlertRuleSettings {
		return &apiv1.AlertRuleSettings{Name: " Telnet ", Mode: apiv1.AlertRuleMode_ALERT_RULE_MODE_NEW}
	}
	name, mode, repeat, alone, err := checkRule(good())
	if err != nil || name != "Telnet" || mode != rules.New || repeat.Hours() != 24 || alone != nil {
		t.Errorf("got %q, %s, %s, %v, %v", name, mode, repeat, alone, err)
	}
	for what, edit := range map[string]func(*apiv1.AlertRuleSettings){
		"no name":             func(s *apiv1.AlertRuleSettings) { s.Name = " " },
		"no mode":             func(s *apiv1.AlertRuleSettings) { s.Mode = 0 },
		"another mode":        func(s *apiv1.AlertRuleSettings) { s.Mode = 9 },
		"waiting for a year":  func(s *apiv1.AlertRuleSettings) { s.RepeatHours = 721 },
		"no address":          func(s *apiv1.AlertRuleSettings) { s.Ignored = []*apiv1.IgnoredService{{Port: 22}} },
		"a network":           func(s *apiv1.AlertRuleSettings) { s.Ignored = []*apiv1.IgnoredService{{Ip: "192.0.2.0/24"}} },
		"an address's zone":   func(s *apiv1.AlertRuleSettings) { s.Ignored = []*apiv1.IgnoredService{{Ip: "fe80::1%eth0"}} },
		"a port that's none":  func(s *apiv1.AlertRuleSettings) { s.Ignored = []*apiv1.IgnoredService{{Ip: "192.0.2.1", Port: 65536}} },
		"a note in two lines": func(s *apiv1.AlertRuleSettings) { s.Ignored = []*apiv1.IgnoredService{{Ip: "192.0.2.1", Note: "a\nb"}} },
		"too many": func(s *apiv1.AlertRuleSettings) {
			for i := range maxIgnored + 1 {
				s.Ignored = append(s.Ignored, &apiv1.IgnoredService{Ip: "192.0.2.1", Port: uint32(i)}) //nolint:gosec // it's small
			}
		},
	} {
		s := good()
		edit(s)
		if _, _, _, _, err := checkRule(s); err == nil {
			t.Errorf("%s is accepted", what)
		}
	}
}

// Whatever people want ignored either is, or they hear that it's wrong. Two ways to write one address
// count as the same.
func TestPropertyIgnored(t *testing.T) {
	t.Parallel()
	property(t, 2000, func(t *testing.T, r *rand.Rand) {
		var list []*apiv1.IgnoredService
		seen := map[string]bool{}
		wrong := false
		for range r.IntN(12) {
			last, port := r.IntN(8), uint32(r.IntN(3)) //nolint:gosec // it's small
			ip := fmt.Sprintf("192.0.2.%d", last)
			text := pick(r, []string{ip, ip, "::ffff:" + ip})
			if r.IntN(3) == 0 {
				ip = fmt.Sprintf("2001:db8::%x", last)
				text = pick(r, []string{ip, strings.ToUpper(ip), fmt.Sprintf("2001:0db8:0:0:0:0:0:%x", last)})
			}
			if r.IntN(60) == 0 {
				text, wrong = pick(r, []string{"", "x", "192.0.2.1:22", "192.0.2.256"}), true
			}
			at := fmt.Sprint(netip.MustParseAddr(ip), " ", port)
			wrong = wrong || seen[at]
			seen[at] = true
			list = append(list, &apiv1.IgnoredService{Ip: text, Port: port})
		}
		got, err := checkIgnored(list)
		if (err != nil) != wrong {
			t.Errorf("%v: %v, want it refused: %v", list, err, wrong)
			return
		}
		if wrong {
			return
		}
		var stored []string
		var alone []rules.Ignored
		for _, i := range got {
			stored, alone = append(stored, fmt.Sprint(i.IP, " ", i.Port)), append(alone, rules.Ignored{IP: i.IP, Port: int(i.Port)})
		}
		if len(stored) != len(seen) || slices.ContainsFunc(stored, func(s string) bool { return !seen[s] }) {
			t.Errorf("%v becomes %v", list, stored)
		}
		// And a rule goes by it.
		for last := range 8 {
			for port := range 3 {
				m := rules.Match{IP: netip.AddrFrom4([4]byte{192, 0, 2, byte(last)}), Port: port} //nolint:gosec // it's small
				_, left := rules.Split([]rules.Match{m}, alone)
				if want := seen[fmt.Sprint(m.IP, " ", port)] || seen[fmt.Sprint(m.IP, " 0")]; (len(left) == 1) != want {
					t.Errorf("%s port %d is ignored: %v, with %v", m.IP, port, !want, stored)
				}
			}
		}
	})
}
