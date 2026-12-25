//go:build integration

package ingest

import (
	"bytes"
	"testing"
	"time"
)

// Two networks with the same addresses in one address space: each eye sees its own hosts. Both are
// devices, the first ones have the addresses, and people are told once for both eyes. Which of them spoke
// first, and so has its host at the address, makes no difference to what they're told: that one may well
// be the one that's wrong.
func TestIntegrationEyesDisagree(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ swept, westFirst bool }{
		"swept": {true, false}, "swept, and West is first": {true, true}, "not swept": {false, false}, "not swept, and West is first": {false, true},
	} {
		swept := tt.swept
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
				('acme', 'office-too', 'hq', 'lan', 'west', 'attached', '192.0.2.0/24', 'eth1')`)
			clock := w.at(0)
			i := w.ingest(t, Config{Now: func() time.Time { return clock }})
			if swept {
				if err := i.syncCoverage(t.Context(), "acme", clock); err != nil {
					t.Fatal(err)
				}
			}
			for m := 0.0; m <= 300; m += 20 {
				for n := range 2 {
					at := m + 10*float64(n)
					clock = w.at(at + 2)
					if (n == 0) == tt.westFirst {
						w.west(t, i, at, macB+" 192.0.2.10", macC+" 192.0.2.12")
					} else {
						w.deliver(t, i, w.sweep(w.at(at), macA+" 192.0.2.10", macC+" 192.0.2.12"))
					}
				}
				if err := i.noticeQuiet(t.Context(), "acme", clock); err != nil {
					t.Fatal(err)
				}
			}
			w.want(t, "who's there", `SELECT m.mac AS a, d.status AS b FROM devices d JOIN device_macs m USING (device_id) ORDER BY 1`, macA+" active", macB+" active", macC+" active")
			w.want(t, "who has the address", `SELECT mac AS a FROM bindings WHERE ip = '192.0.2.10' AND closed_at IS NULL`, map[bool]string{false: macA, true: macB}[tt.westFirst])
			if n := w.query(t, `SELECT count(*) <= 5 AS a FROM bindings WHERE ip = '192.0.2.10'`); n[0] != "true" {
				t.Errorf("there are more bindings than there should be: %v", w.query(t, holders10))
			}
			w.want(t, "what's in dispute", `SELECT host(d.ip) AS a, d.device_id = b.device_id AS b, d.other_device_id <> b.device_id AS c, d.eye_id <> d.other_eye_id AS d, d.other_device_id IS NOT NULL AS e
				FROM address_disputes d JOIN bindings b ON b.ip = d.ip AND b.closed_at IS NULL`, "192.0.2.10 true true true true")
			w.want(t, "how often it's told", `SELECT count(*) AS a FROM events WHERE type = 'eye.disagreement'`, "1")
			d := w.lastEvent(t, "eye.disagreement").GetEyeDisagreement()
			if len(d.GetEyes()) != 2 || d.GetEyes()[0].GetEyeName() != "East" || d.GetEyes()[1].GetEyeName() != "West" || d.GetAddresses() != 1 || d.GetNames() != 0 ||
				!bytes.Equal(d.GetIp(), addr("192.0.2.10")) || len(d.GetDeviceIds()) != 2 {
				t.Errorf("it's told as %v", d)
			}
			want := []string{}
			if swept {
				want = append(want, "1")
			}
			w.want(t, "conflicts, for the address alone", `SELECT count(*) AS a FROM events WHERE type = 'device.ip_conflict' HAVING count(*) > 0`, want...)
			if swept && !w.lastEvent(t, "device.ip_conflict").GetDeviceIpConflict().GetDisputed() {
				t.Error("nothing says that the conflict is between the two eyes")
			}
		})
	}
}
