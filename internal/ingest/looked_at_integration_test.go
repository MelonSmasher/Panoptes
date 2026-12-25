//go:build integration

package ingest

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// lookedAt has the hours as numbers, the day as how long ago it was.
const lookedAt = `SELECT method AS a, host(cidr) AS b, (now() AT TIME ZONE 'UTC')::date - day AS c, hoursOf(hours) AS d, hoursOf(spoken_for) AS e, hoursOf(alone) AS f, answered AS g, array_to_string(skipped, ',') AS h
	FROM range_days ORDER BY 1, 2, day`

// hoursOf puts what makes bits readable into a query.
func hoursOf(sql string) string {
	for _, column := range []string{"hours", "spoken_for", "alone"} {
		sql = strings.ReplaceAll(sql, "hoursOf("+column+")", `coalesce((SELECT string_agg(h::text, ',' ORDER BY h) FROM generate_series(0, 23) h WHERE `+column+` & (1 << h) <> 0), '-')`)
	}
	return sql
}

// In which hours somebody looked at a range is there for months, though the runs aren't, whatever order they came in.
func TestIntegrationHoursInWhichSomebodyLooked(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{ProxyARPAddresses: 8})
	w.start = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -2)
	hour := func(h float64) time.Time { return w.at(60 * h) }
	leaving := func(at time.Time, skipped ...string) *envelopev1.Envelope {
		env := w.sweep(at, macA+" 192.0.2.10")
		env.GetSnapshot().GetHeader().Target = rangeTarget("office", "192.0.2.0/24", skipped...)
		return env
	}
	failed := w.sweep(hour(7))
	w.failed(failed, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT)
	last := leaving(hour(23.9), "192.0.2.5/32")
	w.deliver(t, i, last)
	w.deliver(t, i, leaving(hour(3.5), "192.0.2.4/32"), failed, w.refresh(hour(9), true))
	w.deliver(t, i, leaving(hour(3)), leaving(hour(0), "192.0.2.4/32"), leaving(hour(24)))
	w.want(t, "when somebody looked", hoursOf(lookedAt), "arp_sweep 192.0.2.0 2 0,3,23 - - 1 192.0.2.4/32,192.0.2.5/32", "arp_sweep 192.0.2.0 1 0 - - 1 ")

	before := w.query(t, `SELECT xmin::text AS a FROM public.range_days WHERE org_id = 'acme' ORDER BY day`)
	w.deliver(t, i, last, leaving(hour(3.7), "192.0.2.5/32"))
	if after := w.query(t, `SELECT xmin::text AS a FROM public.range_days WHERE org_id = 'acme' ORDER BY day`); !slices.Equal(before, after) || len(after) != 2 {
		t.Errorf("the rows were %v and are %v, though there was nothing new to write", before, after)
	}

	// An eye that leaves out ever more hasn't looked.
	w.exec(t, `UPDATE range_days SET skipped = ARRAY(SELECT set_masklen('10.0.0.0'::inet + n, 32)::cidr FROM generate_series(1, 1000) n) WHERE skipped = '{}'`)
	w.deliver(t, i, leaving(hour(30), "192.0.2.4/32"))
	w.want(t, "the hours of a day with too much left out", hoursOf(`SELECT hoursOf(hours) AS a, cardinality(skipped) AS b FROM range_days ORDER BY day DESC LIMIT 1`), "0 1000")

	if err := i.tidy(t.Context(), "acme", hour(24*399)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "days that are kept for a year", `SELECT count(*) AS a FROM range_days`, "2")
	if err := i.tidy(t.Context(), "acme", hour(24*401.5)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "days that are kept after that", `SELECT count(*) AS a FROM range_days`, "1")
}

// If something answers in place of others, a sweep says less, and it's written down that it was so.
func TestIntegrationHoursInWhichSomebodyAnsweredForOthers(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{ProxyARPAddresses: 8})
	w.start = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -2)
	hour := func(h float64) time.Time { return w.at(60 * h) }
	firewall := w.answers(hour(5), "198.51.100.10")
	firewall.GetSnapshot().GetHeader().GetIpSweepRun().BlanketResponder = true
	for _, env := range []*envelopev1.Envelope{
		w.sweep(hour(1), macA+" 192.0.2.10"), w.sweep(hour(2), answersFor(macR, 20, 40)...), w.sweep(hour(3), answersFor(macR, 20, 40)...), w.sweep(hour(4), macA+" 192.0.2.10"),
		w.answers(hour(4), "198.51.100.10"), firewall,
	} {
		w.deliver(t, i, env)
	}
	w.want(t, "when somebody answered for others", hoursOf(lookedAt), "arp_sweep 192.0.2.0 2 1,2,3,4 2,3 2,3 1 ", "ip_sweep 198.51.100.0 2 4,5 5 - 1 ")
}

// The same goes for reading a router's cache, for each of its contexts.
func TestIntegrationHoursInWhichARouterWasRead(t *testing.T) {
	t.Parallel()
	w, n, i := behindARouter(t, Config{})
	w.start = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -2)
	for _, minutes := range []float64{5 * 60, 5*60 + 5, 60, 25 * 60} {
		w.one(t, i, only(n.read(t, w, w.at(minutes), "router-1"), cache)...)
	}
	days := hoursOf(`SELECT infrastructure_device_id AS a, context AS b, (now() AT TIME ZONE 'UTC')::date - day AS c, hoursOf(hours) AS d FROM router_days ORDER BY day`)
	w.want(t, "when the router was read", days, "router-1  2 1,5", "router-1  1 1")
	if err := i.tidySwitches(t.Context(), "acme", w.at(20*24*60)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "what's left of it weeks later", days, "router-1  2 1,5", "router-1  1 1")
	if err := i.tidy(t.Context(), "acme", w.at(500*24*60)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "what's left of it months later", `SELECT count(*) AS a FROM router_days`, "0")
}

// An eye that only ever hears its gateway may be kept from everybody else. Then silence says nothing.
func TestIntegrationHoursInWhichTheEyeWasAlone(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.start = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -2)
	hour := func(h float64) time.Time { return w.at(60 * h) }
	w.exec(t, `INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, said_at) VALUES ('acme', 'east', 'vlan30', '192.0.2.1', $1::text::macaddr, now())`, macR)
	for _, env := range []*envelopev1.Envelope{
		w.sweep(hour(1), macR+" 192.0.2.1"), w.sweep(hour(2), macR+" 192.0.2.1", macR+" 192.0.2.2"), w.sweep(hour(3)),
		w.sweep(hour(4), macR+" 192.0.2.1", macA+" 192.0.2.10", macA+" 192.0.2.11", macB+" 192.0.2.12"),
		w.answers(hour(6), "198.51.100.1"), w.answers(hour(7), "198.51.100.1", "198.51.100.10"),
	} {
		w.deliver(t, i, env)
	}
	w.want(t, "when it was alone", hoursOf(lookedAt), "arp_sweep 192.0.2.0 2 1,2,3,4 - 1,2,3 2 ", "ip_sweep 198.51.100.0 2 6,7 - 6 1 ")
}

// signsAt has the days as how long ago they were.
const signsAt = `SELECT host(ip) AS a, today - seen_on AS b, today - spoken_for_on AS c, today - listed_on AS d
	FROM address_signs, (SELECT (now() AT TIME ZONE 'UTC')::date AS today) t ORDER BY ip`

// Whatever says that there may be somebody at an address counts, also what isn't good enough to say who it is.
func TestIntegrationLastSignAtEachAddress(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{ProxyARPAddresses: 8})
	w.start = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -5)
	day := func(d float64) time.Time { return w.at(24 * 60 * d) }

	firewall := w.answers(day(1.5), "198.51.100.20", "198.51.100.21")
	firewall.GetSnapshot().GetHeader().GetIpSweepRun().BlanketResponder = true
	refused := firewall.GetSnapshot().GetIpSweep().GetRows()[1]
	refused.Answer, refused.TcpPort = envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_TCP_CONNECTED, proto.Uint32(443)
	forAClient := w.arp(day(2.2), macB, "192.0.2.66") // a controller answers for somebody who has left
	forAClient.GetPassive().GetSource().Mac = hw(macC)
	forAClient.GetPassive().GetSource().Ip = nil
	forAClient.GetPassive().GetArp().Operation = envelopev1.ArpOperation_ARP_OPERATION_REPLY
	for _, env := range []*envelopev1.Envelope{
		w.arp(day(3.1), macA, "192.0.2.10"), w.sweep(day(1.1), macA+" 192.0.2.10", macB+" 192.0.2.11"), w.sweep(day(2.1), answersFor(macR, 30, 40)...), firewall, forAClient,
		w.arp(day(2.3), macA, "0.0.0.0"), w.arp(day(2.3), macA, "203.0.113.7"), // a probe, and a network that nobody has as a range
	} {
		w.deliver(t, i, env)
	}
	w.want(t, "the last signs of some", strings.Replace(signsAt, "t ORDER", "t WHERE ip NOT BETWEEN '192.0.2.31' AND '192.0.2.40' ORDER", 1),
		"192.0.2.10 2 - -", "192.0.2.11 4 - -", "192.0.2.30 - 3 -", "192.0.2.66 - 3 -", "198.51.100.20 4 - -", "198.51.100.21 - 4 -")

	before := w.query(t, `SELECT xmin::text || xmax::text AS a FROM public.address_signs WHERE org_id = 'acme' ORDER BY ip`)
	w.deliver(t, i, w.arp(day(3.2), macA, "192.0.2.10"), w.sweep(day(1.2), macA+" 192.0.2.10", macB+" 192.0.2.11"))
	if after := w.query(t, `SELECT xmin::text || xmax::text AS a FROM public.address_signs WHERE org_id = 'acme' ORDER BY ip`); !slices.Equal(before, after) {
		t.Errorf("the rows were written, though there was nothing new on these days")
	}
	// Whatever is known of an address stays for as long as somebody keeps track of it.
	if err := i.tidy(t.Context(), "acme", day(5000)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "addresses with a sign, years later", `SELECT count(*) AS a FROM address_signs`, "16")
	w.exec(t, `DELETE FROM ranges`)
	if err := i.tidy(t.Context(), "acme", day(1.5+400)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "addresses with a sign in the last year", `SELECT count(*) AS a FROM address_signs`, "16")
	if err := i.tidy(t.Context(), "acme", day(3.5+400)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "addresses with a sign after that", signsAt, "192.0.2.10 2 - -")
}

// A router's list goes after two weeks, and that somebody was in it stays.
func TestIntegrationLastTimeThatARouterHadAnAddress(t *testing.T) {
	t.Parallel()
	w, n, i := behindARouter(t, Config{})
	w.start = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -5)
	r := n.boxes["router-1"]
	r.cache["198.51.100.10"], r.cache["198.51.100.11"] = farA, farB
	w.one(t, i, n.read(t, w, w.at(60), "router-1")...)
	delete(r.cache, "198.51.100.10")
	w.one(t, i, only(n.read(t, w, w.at(2*24*60), "router-1"), cache)...)
	listedOn := `SELECT host(ip) AS a, (now() AT TIME ZONE 'UTC')::date - listed_on AS b FROM address_signs WHERE listed_on IS NOT NULL AND ip <> '198.51.100.1' ORDER BY ip`
	w.want(t, "when they were listed", listedOn, "198.51.100.10 5", "198.51.100.11 3")
	if err := i.tidySwitches(t.Context(), "acme", w.at(40*24*60)); err != nil {
		t.Fatal(err)
	}
	if err := i.tidy(t.Context(), "acme", w.at(40*24*60)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "when they were listed, weeks later", listedOn, "198.51.100.10 5", "198.51.100.11 3")
}

// An installation that's updated starts with what's still known of the last days: what it would have written then.
func TestIntegrationWhatWasLookedAtBeforeTheUpdate(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w, n := newWorldOn(t, d), newLAN()
	r := n.add("router-1", 1)
	r.serves, r.cache = "198.51.100.1", map[string]string{"198.51.100.10": farA}
	n.register(t, w, "router-1")
	i := w.ingest(t, Config{})
	w.start = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	skipping := w.sweep(w.at(130), macA+" 192.0.2.10", macB+" 192.0.2.11")
	skipping.GetSnapshot().GetHeader().Target = rangeTarget("office", "192.0.2.0/24", "192.0.2.5/32")
	w.one(t, i, append(n.read(t, w, w.at(0), "router-1"), w.sweep(w.at(5), macA+" 192.0.2.10", macB+" 192.0.2.11"), skipping,
		w.sweep(w.at(25*60), macA+" 192.0.2.10", macC+" 192.0.2.12"), w.answers(w.at(70), "198.51.100.10", "198.51.100.11"))...)
	delete(r.cache, "198.51.100.10")
	w.one(t, i, only(n.read(t, w, w.at(26*60), "router-1"), cache)...)
	w.exec(t, `UPDATE address_signs SET listed_on = NULL WHERE ip = '198.51.100.1'`) // its own, which isn't kept as a listing

	all := []string{hoursOf(lookedAt), `SELECT context AS a, day AS b, hours AS c FROM router_days ORDER BY day`, signsAt}
	var before [][]string
	for _, sql := range all {
		before = append(before, w.query(t, sql))
	}
	w.exec(t, `DELETE FROM range_days`)
	w.exec(t, `DELETE FROM router_days`)
	w.exec(t, `DELETE FROM address_signs`)
	files, err := filepath.Glob("../db/migrations/*_ingest_looked_at.sql")
	if err != nil || len(files) != 1 {
		t.Fatalf("the migration: %v, %v", files, err)
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	up, _, _ := strings.Cut(string(raw), "-- +goose Down")
	_, inserts, _ := strings.Cut(up, "GRANT ")
	_, inserts, _ = strings.Cut(inserts, ";")
	if _, err := d.Owner(t).Exec(t.Context(), inserts); err != nil {
		t.Fatal(err)
	}
	for n, sql := range all {
		if len(before[n]) == 0 {
			t.Errorf("there's nothing to compare: %s", sql)
		}
		w.want(t, "what an update makes of it", sql, before[n]...)
	}
}

// A sweep counts in the hour in which it ended, and one taking longer than an hour doesn't set named (so it doesn't
// qualify for looks-free).
func TestIntegrationSweepFinishHourAndDuration(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.start = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -2)

	// Starts at 09:58, finishes at 10:02: must count in hour 10, not hour 9.
	cross := w.answers(w.at(9*60+58), "198.51.100.10")
	cross.CreatedAt, cross.GetSnapshot().GetHeader().CompletedAt = timestamppb.New(w.at(10*60+2)), timestamppb.New(w.at(10*60+2))
	// Starts at 12:00, finishes at 13:05 (> 1 hour): hours gets bit 13, named stays 0.
	slow := w.answers(w.at(12*60), "198.51.100.10")
	slow.CreatedAt, slow.GetSnapshot().GetHeader().CompletedAt = timestamppb.New(w.at(13*60+5)), timestamppb.New(w.at(13*60+5))

	w.deliver(t, i, cross, slow)
	w.want(t, "finish hour and >1h named exclusion",
		hoursOf(`SELECT hoursOf(hours) AS a, coalesce((SELECT string_agg(h::text, ',' ORDER BY h) FROM generate_series(0, 23) h WHERE named & (1 << h) <> 0), '-') AS b FROM range_days WHERE method = 'ip_sweep'`),
		"10,13 10")
}
