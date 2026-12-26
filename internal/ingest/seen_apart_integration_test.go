//go:build integration

package ingest

import (
	"slices"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

// One eye reads a switch over SNMPv2c, and another one is in its network. That one also sees the switch at an IPv6 address, with a MAC
// address that the switch doesn't list. So there's a device that has it, and the switch hasn't answered since it turned up. The login was
// kept back then, because nobody seemed to see the switch, and without it, the switch couldn't answer any more.
//
// If that's the one MAC address that the login has been approved for, it's the switch's at once. Of the two of a pair, nobody can say that,
// but the login still goes out.
func TestIntegrationASwitchThatIsSeenKeepsItsLogin(t *testing.T) {
	t.Parallel()
	const answers, other = "00:00:5e:00:53:05", "00:00:5e:00:53:06"
	for name, tt := range map[string]struct {
		approved []string
		its      bool // whether it's the switch's before that has answered again
	}{"one": {[]string{answers}, true}, "a pair": {[]string{answers, other}, false}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			clock := w.at(0)
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			n.registerAt(t, w, w.at(-10), "core-1")
			w.exec(t, `UPDATE infrastructure_devices SET poller_eye_id = 'west'`)
			w.exec(t, `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, approved_macs, address_approved_at) VALUES ('acme', 'core-1', 'x', 'v2c', $1::text[]::macaddr[], $2)`, tt.approved, w.at(-10))
			at := func(minute float64) time.Time { clock = w.at(minute + 2); return w.at(minute) }
			read := func(minute float64) {
				t.Helper()
				envs := n.read(t, w, at(minute), "core-1")
				for _, e := range envs {
					e.Producer.ProducerId = "west"
				}
				w.one(t, i, envs...)
			}
			seen := func(what string, want bool) {
				t.Helper()
				facts, err := mayuse.Facts(t.Context(), w.pool, "acme", "west")
				if err != nil || len(facts) != 1 {
					t.Fatalf("%s: %v, %v", what, facts, err)
				}
				if got := !facts[0].NotSeenNow && !facts[0].OtherMAC && !facts[0].Contested; got != want {
					t.Errorf("%s: whether its login may go out is %v, want %v: %+v", what, got, want, facts[0].Asked)
				}
			}
			const holds = `SELECT d.kind AS a, b.mac::text AS b FROM bindings b JOIN devices d USING (org_id, device_id) WHERE b.ip = '192.0.2.1' AND b.closed_at IS NULL`

			read(0)
			w.one(t, i, w.nd(at(5), answers, "fe80::5"))
			seen("nobody has swept its network yet", true)
			for _, minute := range []float64{6, 36} {
				w.one(t, i, w.sweep(at(minute), answers+" 192.0.2.1"))
				if got := slices.Contains(w.query(t, holds), "infrastructure "+answers); got != tt.its {
					t.Errorf("at minute %v, whether the switch has its address with that MAC is %v, want %v", minute, got, tt.its)
				}
				seen("the other eye sees it", true)
			}
			read(40)
			w.one(t, i, w.sweep(at(66), answers+" 192.0.2.1"))
			w.want(t, "who has the address once it has answered", holds, "infrastructure "+answers)
			seen("it has answered", true)
			w.want(t, "whose the MAC address still is", `SELECT d.kind AS a FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac = '`+answers+`'`, "mac")

			// It's gone. If the sweeps had taken it for gone before, and it answered, its own word from minute 40 stands against them for two hours
			// in the inventory. The login doesn't wait for that.
			for _, minute := range []float64{96, 126, 156} {
				w.one(t, i, w.sweep(at(minute), pc+" "+pcAt))
			}
			seen("three sweeps have missed it", false)
		})
	}
}

// What a person has approved for one switch isn't its own if another one that's read has it.
func TestIntegrationAnApprovedMACOfAnotherSwitch(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	clock := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "core-1", "access-1")
	theirs := n.boxes["access-1"].mac(0)
	w.exec(t, `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, approved_macs, address_approved_at) VALUES ('acme', 'core-1', 'x', 'v2c', ARRAY[$1::text::macaddr], $2)`, theirs, w.at(-10))
	at := func(minute float64) time.Time { clock = w.at(minute + 2); return w.at(minute) }
	w.one(t, i, n.read(t, w, at(0), "core-1", "access-1")...)
	for _, minute := range []float64{6, 36} {
		w.one(t, i, w.sweep(at(minute), theirs+" 192.0.2.1"))
	}
	if got := w.query(t, `SELECT i.name AS a FROM bindings b JOIN infrastructure_devices i USING (org_id, device_id) WHERE b.ip = '192.0.2.1' AND b.closed_at IS NULL AND b.mac = '`+theirs+`'`); slices.Contains(got, "core-1") {
		t.Errorf("the other switch's MAC address counts as this one's: %v", got)
	}
}
