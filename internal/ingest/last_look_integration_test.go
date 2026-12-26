//go:build integration

package ingest

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/enroll/silence"
)

// Both halves of this /23 are on one link. This applies only to the
// attached eye in the right space, even on the fallback without a sweep.
func TestIntegrationSilenceOnAWideLink(t *testing.T) {
	t.Parallel()
	for _, what := range []string{"sweep", "neighbor", "stale neighbor", "other eye", "other space", "routed"} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			g := newGear(t)
			g.add("core", "198.18.0.10", "east", 0)
			g.add("next", "198.18.1.11", "east", 0)
			g.exec(t, `UPDATE ranges SET cidr='198.18.0.0/23' WHERE range_id='office'`)
			switch what {
			case "other eye":
				g.exec(t, `UPDATE ranges SET eye_id='west' WHERE range_id='office'`)
			case "other space":
				g.exec(t, `UPDATE ranges SET address_space_id='lab' WHERE range_id='office'`)
			case "routed":
				g.exec(t, `UPDATE ranges SET kind='routed', interface=NULL, anchor='198.18.0.1' WHERE range_id='office'`)
			}
			var want []string
			switch what {
			case "sweep":
				env := g.sweep(g.at(aDay), pc+" 198.18.1.50")
				env.GetSnapshot().Header.Target = rangeTarget("office", "198.18.0.0/23")
				g.take(aDay, env)
				want = []string{"sweep"}
			case "stale neighbor":
				g.take(1, g.read("next", "east", 1, "next", chassis{0x31})...)
				g.exec(t, `INSERT INTO eye_addresses (org_id,eye_id,interface,ip,prefix_length,up,containers,since)
					VALUES ('acme','east','vlan30','198.18.0.2',23,true,false,$1)`, g.at(0))
			default:
				g.take(aDay, g.read("next", "east", aDay, "next", chassis{0x31})...)
				if what == "neighbor" {
					want = []string{"neighbor"}
				}
			}
			g.take(aDay+1, g.fails("core", "east", aDay+1, noAnswer))
			g.want(t, what, `SELECT reason FROM infrastructure_silent_days WHERE infrastructure_device_id='core'`, want...)
		})
	}
}

// A daily retry on the only switch of an attached network can corroborate
// the preceding day, but two retries on the same day cannot make up a week.
func TestIntegrationLastLookAfterDailyRetries(t *testing.T) {
	t.Parallel()
	g := newGear(t)
	g.add("core", "192.0.2.10", "east", 0)
	g.take(0, g.read("core", "east", 0, "core", chassis{0x21})...)
	g.exec(t, `UPDATE organizations SET gear_silent_weeks=2`)
	g.exec(t, `INSERT INTO eye_addresses (org_id,eye_id,interface,ip,prefix_length,up,containers,since)
		VALUES ('acme','east','vlan30','192.0.2.2',24,true,false,$1)`, g.at(0))
	for day := 1; day <= 15; day++ {
		m := float64(day) * aDay
		g.take(m, g.fails("core", "east", m, noAnswer))
		g.take(m+60, g.fails("core", "east", m+60, noAnswer))
		if count := g.silent("core", m+65); count != day {
			t.Fatalf("day %d: counted %d", day, count)
		}
		looks, err := silence.LastLooks(t.Context(), g.seen, "acme", g.now)
		if err != nil {
			t.Fatal(err)
		}
		if day < 15 && len(looks) != 0 || day == 15 && (len(looks) != 1 || looks[0].Days != 14 || looks[0].Question != "") {
			t.Fatalf("day %d: got %+v", day, looks)
		}
	}
}

func TestIntegrationLastLookOnAdjacentLinks(t *testing.T) {
	t.Parallel()
	g := newGear(t)
	g.add("core", "192.0.2.10", "east", 0)
	g.add("next", "192.0.2.18", "east", 0)
	g.exec(t, `UPDATE ranges SET cidr='192.0.2.0/28' WHERE range_id='office'`)
	g.exec(t, `INSERT INTO ranges (org_id,range_id,site_id,address_space_id,eye_id,kind,cidr,interface)
		VALUES ('acme','near','hq','lan','east','attached','192.0.2.16/28','vlan31')`)
	for day := 1; day <= 15; day++ {
		m := float64(day) * aDay
		g.take(m, g.read("next", "east", m, "next", chassis{0x31})...)
		g.take(m+1, g.fails("core", "east", m+1, noAnswer))
	}
	g.want(t, "no evidence across the two links", `SELECT count(*) FROM infrastructure_silent_days WHERE infrastructure_device_id='core'`, "0")
}

func TestIntegrationLastLookAfterAnUnclearReading(t *testing.T) {
	t.Parallel()
	g := newGear(t)
	g.add("core", "192.0.2.10", "east", 0)
	g.take(0, g.read("core", "east", 0, "core", chassis{0x21})...)
	g.exec(t, `UPDATE organizations SET gear_silent_weeks=2`)
	g.exec(t, `UPDATE infrastructure_devices SET by_network=true`)
	g.exec(t, `INSERT INTO infrastructure_silent_days (org_id,infrastructure_device_id,day,at,reason)
		SELECT 'acme','core',($1::timestamptz AT TIME ZONE 'UTC')::date+n,$1::timestamptz+n*interval '24 hours','sweep' FROM generate_series(1,14) n`, g.at(0))
	check := func(want int) {
		t.Helper()
		looks, err := silence.LastLooks(t.Context(), g.seen, "acme", g.at(16*aDay))
		if err != nil || len(looks) != want {
			t.Fatalf("got %+v, %v, want %d", looks, err, want)
		}
	}
	check(1)
	// A complete address table from a rebooted engine says nothing about hardware.
	g.take(15*aDay, g.read("core", "east", 15*aDay, "core", chassis{0x21})[1])
	g.want(t, "the reply was inconclusive", `SELECT maybe_at IS NOT NULL FROM infrastructure_contact WHERE infrastructure_device_id='core'`, "true")
	check(0)
}
