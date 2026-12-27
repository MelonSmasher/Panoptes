//go:build integration

package rules

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
)

// rig is the organization "acme", with an index of the test's own.
type rig struct {
	t       *testing.T
	pool    *pgxpool.Pool
	db      *dbtest.DB
	r       *Runner
	now     time.Time
	version int64
	// The last ones that told has read.
	event string
	seq   int64
}

func newRig(t *testing.T) *rig {
	t.Helper()
	at := os.Getenv("PANOPTES_TEST_OS")
	if at == "" {
		t.Fatal("integration tests need PANOPTES_TEST_OS, the address of a test OpenSearch")
	}
	client, err := opensearch.New(opensearch.Config{URLs: []string{at}})
	if err != nil {
		t.Fatal(err)
	}
	name := strings.ToLower(cmp.Or(os.Getenv("PANOPTES_TEST_PREFIX"), "panoptes_test") + "_rules_" + rand.Text())
	body := hostindex.Index(query.Default(), indexer.Phase)
	settings := body["settings"].(hostindex.Object)
	settings["index.number_of_shards"], settings["index.number_of_replicas"] = 1, 0
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := client.Do(ctx, http.MethodDelete, "/"+name, nil, nil); err != nil {
			t.Errorf("removing the test's index: %v", err)
		}
	})
	if err := client.Do(t.Context(), http.MethodPut, "/"+name, body, nil); err != nil {
		t.Fatal(err)
	}
	base := dbtest.NewBeside(t, dbtest.Usual, "alert_rules", "alert_rule_matches", "alert_rule_news", "events", "outbox")
	g := &rig{t: t, pool: base.Seen, db: base, now: start}
	g.r = &Runner{Pool: dbtest.AppOf(g.pool), Index: Index{Client: client, Name: name}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return g.now }}
	g.exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme'), ('other', 'Other')`)
	return g
}

func (g *rig) exec(sql string, args ...any) {
	g.t.Helper()
	if _, err := g.pool.Exec(g.t.Context(), sql, args...); err != nil {
		g.t.Fatalf("%s: %v", sql, err)
	}
}

// want checks the only column of a query's rows.
func (g *rig) want(what, sql string, want ...string) {
	g.t.Helper()
	rows, _ := g.pool.Query(g.t.Context(), sql)
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		g.t.Fatalf("%s: %v", what, err)
	}
	if !slices.Equal(got, want) {
		g.t.Errorf("%s: got %q, want %q", what, got, want)
	}
}

// search saves a search, or changes it.
func (g *rig) search(id, text string) {
	g.t.Helper()
	q := query.Parse(text, query.Options{Phase: indexer.Phase})
	if err := q.Err(); err != nil {
		g.t.Fatal(err)
	}
	g.exec(`
		INSERT INTO saved_searches (org_id, search_id, name, query, normalized, shared) VALUES ('acme', $1, $1, $2, $3, true)
		ON CONFLICT (org_id, search_id) DO UPDATE SET query = $2, normalized = $3`, id, text, q.Normalized)
}

func (g *rig) rule(id, search string, mode Mode) {
	g.t.Helper()
	g.exec(`INSERT INTO alert_rules (org_id, rule_id, name, search_id, mode, enabled, updated_at) VALUES ('acme', $1, 'Rule ' || $1, $2, $3, true, $4)`, id, search, mode, g.now)
}

// dev is a device at a site, or at none, with its services: a port, or one with an address, as in
// "22" and "192.0.2.7:22".
func (g *rig) dev(id, site string, services ...string) indexer.Device {
	g.version++
	d := indexer.Device{
		State:     indexer.State{Key: indexer.Key{OrgID: "acme", DeviceID: id}, Version: g.version},
		FirstSeen: start.Add(-time.Hour), LastSeen: g.now, Names: []indexer.Name{{Name: id + ".example.com", Source: "rdns"}},
	}
	if site != "" {
		d.Site = &indexer.Ref{ID: site, Name: "Site " + site}
	}
	for _, s := range services {
		if at, err := netip.ParseAddrPort(s); err == nil {
			d.Bindings = append(d.Bindings, indexer.Binding{Space: indexer.Ref{ID: "lan", Name: "LAN"}, IP: at.Addr(), Open: true})
			d.Services = append(d.Services, indexer.Service{Port: int(at.Port()), Transport: "tcp", Protocol: "ssh", Source: "active", IP: at.Addr().String(), FirstSeen: start, LastSeen: g.now})
			continue
		}
		var port int
		if _, err := fmt.Sscan(s, &port); err != nil {
			g.t.Fatal(err)
		}
		d.Services = append(d.Services, indexer.Service{Port: port, Transport: "udp", Protocol: "mdns", Source: "passive", FirstSeen: start, LastSeen: g.now})
	}
	return d
}

func (g *rig) store(devices ...indexer.Device) {
	g.t.Helper()
	for some := range slices.Chunk(devices, 500) {
		var writes []opensearch.Write
		for _, d := range some {
			doc, err := json.Marshal(indexer.Project(d))
			if err != nil {
				g.t.Fatal(err)
			}
			writes = append(writes, opensearch.Write{Index: g.r.Index.Name, ID: d.OrgID + "." + d.DeviceID, Version: d.Version, Doc: doc})
		}
		for i, err := range g.r.Index.Client.Bulk(g.t.Context(), writes) {
			if err != nil {
				g.t.Fatalf("%s: %v", writes[i].ID, err)
			}
		}
	}
	if err := g.r.Index.Client.Do(g.t.Context(), http.MethodPost, "/"+g.r.Index.Name+"/_refresh", nil, nil); err != nil {
		g.t.Fatal(err)
	}
}

func (g *rig) check() {
	g.t.Helper()
	if err := g.r.Check(g.t.Context()); err != nil {
		g.t.Fatal(err)
	}
}

// told returns the events since the last time, as "rule@site total: device ip:port ...". Those in
// the log and those on their way to the bus have to be the same.
func (g *rig) told() []string {
	g.t.Helper()
	read := func(sql string, last any) []string {
		rows, _ := g.pool.Query(g.t.Context(), sql, last)
		all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
			var raw []byte
			if err := row.Scan(last, &raw); err != nil {
				return "", err
			}
			ev := &eventsv1.Event{}
			if err := proto.Unmarshal(raw, ev); err != nil {
				return "", err
			}
			d := ev.GetRuleMatched()
			var on []string
			for _, m := range d.GetMatches() {
				text := m.GetDeviceId()
				if ip, ok := netip.AddrFromSlice(m.GetIp()); ok {
					text += " " + ip.String()
				}
				if m.GetPort() != 0 {
					text += fmt.Sprintf(":%d", m.GetPort())
				}
				on = append(on, text)
			}
			if ev.GetOrgId() != "acme" || !ev.GetOccurredAt().AsTime().Equal(g.now) || wire.EventType(ev) != "rule.matched" || d.GetRuleName() != "Rule "+d.GetRuleId() {
				g.t.Errorf("the event is %v", ev)
			}
			device := ""
			if ev.DeviceId != nil {
				device = " (" + ev.GetDeviceId() + ")"
			}
			return fmt.Sprintf("%s@%s%s %d: %s", d.GetRuleId(), d.GetSiteId(), device, d.GetTotal(), strings.Join(on, ", ")), nil
		})
		if err != nil {
			g.t.Fatal(err)
		}
		return all
	}
	logged := read(`SELECT event_id, event FROM events WHERE event_id > $1 ORDER BY event_id`, &g.event)
	sent := read(`SELECT seq, payload FROM outbox WHERE seq > $1 ORDER BY seq`, &g.seq)
	if !slices.Equal(logged, sent) {
		g.t.Errorf("the log has %q, and what's on its way is %q", logged, sent)
	}
	return logged
}

func (g *rig) tells(what string, want ...string) {
	g.t.Helper()
	if got := g.told(); !slices.Equal(got, want) {
		g.t.Errorf("%s: told about %q, want %q", what, got, want)
	}
}

func TestIntegrationFind(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	foreign := g.dev("foreign", "", "192.0.2.7:22")
	foreign.OrgID = "other"
	announced := g.dev("tv", "", "5353", "5353")
	announced.Services[0].MDNS = &indexer.MDNS{Service: "_airplay._tcp", Name: "TV"}
	announced.Services[1].MDNS = &indexer.MDNS{Service: "_googlecast._tcp", Name: "TV"}
	announced.Bindings = []indexer.Binding{{Space: indexer.Ref{ID: "lan"}, IP: netip.MustParseAddr("192.0.2.9"), Open: true}}
	g.store(g.dev("nas", "hq", "192.0.2.7:22", "192.0.2.7:80", "192.0.2.8:22"), g.dev("bare", ""), announced, foreign)

	find := func(text string) string {
		t.Helper()
		q := query.Parse(text, query.Options{Phase: indexer.Phase})
		found, err := g.r.Index.Find(t.Context(), "acme", Parse(q.Normalized), g.now)
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		var all []string
		keys := map[key]bool{}
		for _, m := range found {
			text := m.DeviceID
			if m.Port != 0 {
				text += fmt.Sprintf(" %s:%d", m.IP, m.Port)
			}
			all, keys[m.key()] = append(all, text), true
			if m.Name != m.DeviceID+".example.com" || m.LastSeen.IsZero() || (m.Site != nil) != (m.DeviceID == "nas") {
				t.Errorf("%s: %+v", text, m)
			}
		}
		if len(keys) != len(found) {
			t.Errorf("%s finds %+v, some of which can't be told apart", text, found)
		}
		slices.Sort(all)
		return strings.Join(all, ", ")
	}
	for text, want := range map[string]string{
		"port:22":                         "nas 192.0.2.7:22, nas 192.0.2.8:22",
		"port:22 site:hq":                 "nas 192.0.2.7:22, nas 192.0.2.8:22",
		"port:22 ip:192.0.2.7":            "nas 192.0.2.7:22, nas 192.0.2.8:22", // which is about the device
		"port:5353":                       "tv 192.0.2.9:5353, tv 192.0.2.9:5353",
		"site:hq":                         "nas",
		"-port:22":                        "bare, tv",
		"port:80 OR hostname:bare":        "bare, nas 192.0.2.7:80",
		"hostname:nas OR port:80":         "nas 192.0.2.7:80",
		"port:23":                         "",
		"hostname:foreign OR hostname:tv": "tv",
	} {
		if got := find(text); got != want {
			t.Errorf("%s finds %q, want %q", text, got, want)
		}
	}
}

func TestIntegrationFindMany(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	const many = 2*page + 1
	var devices []indexer.Device
	for i := range many {
		devices = append(devices, g.dev(fmt.Sprintf("d%04d", i), "", "5353"))
	}
	g.store(devices...)
	for _, text := range []string{"port:5353", "status:active,stale"} {
		found, err := g.r.Index.Find(t.Context(), "acme", Parse(text), g.now)
		if err != nil {
			t.Fatal(err)
		}
		ids := map[string]bool{}
		for _, m := range found {
			ids[m.DeviceID] = true
		}
		if len(found) != many || len(ids) != many {
			t.Errorf("%s finds %d matches on %d devices, want %d", text, len(found), len(ids), many)
		}
	}
	x := g.r.Index
	x.most = many
	if _, err := x.Find(t.Context(), "acme", Parse("port:5353"), g.now); err != nil {
		t.Errorf("as many as it may find: %v", err)
	}
	x.most--
	if _, err := x.Find(t.Context(), "acme", Parse("port:5353"), g.now); !errors.Is(err, ErrTooMany) {
		t.Errorf("one too many: %v", err)
	}
	x.Name += "_not_there"
	if _, err := x.Find(t.Context(), "acme", Parse("port:5353"), g.now); !errors.Is(err, ErrNoIndex) {
		t.Errorf("without the index: %v", err)
	}
	if _, err := (Index{}).Find(t.Context(), "acme", Parse("port:5353"), g.now); !errors.Is(err, ErrNoIndex) {
		t.Errorf("without OpenSearch: %v", err)
	}
}

// crowded is a device with n services of its own, each on another port.
func (g *rig) crowded(id string, n int) indexer.Device {
	g.t.Helper()
	d := g.dev(id, "hq", "192.0.2.7:1")
	for port := 2; port <= n; port++ {
		s := d.Services[0]
		s.Port = port
		d.Services = append(d.Services, s)
	}
	return d
}

// A device can have more services that match than a page of results shows.
func TestIntegrationFindEveryService(t *testing.T) {
	t.Parallel()
	for _, n := range []int{101, 4000, 4001} {
		g := newRig(t)
		g.store(g.crowded("busy", n), g.dev("pi", "", "192.0.2.10:22"))
		found, err := g.r.Index.Find(t.Context(), "acme", Parse("source:active"), g.now)
		if err != nil {
			t.Fatal(err)
		}
		ports := map[int]bool{}
		for _, m := range found {
			if m.DeviceID == "busy" {
				ports[m.Port] = true
			}
			if m.Incomplete != (n > 4000 && m.DeviceID == "busy") {
				t.Fatalf("with %d services, %s counts as incomplete: %v", n, m.DeviceID, m.Incomplete)
			}
		}
		if want := min(n, 4000); len(ports) != want || len(found) != want+1 {
			t.Errorf("of %d services, it finds %d, and %d matches in all", n, len(ports), len(found))
		}
	}
}

// A rule alerts about what's new on a crowded device, and not about what it hadn't been shown before.
func TestIntegrationCrowdedDevice(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.search("open", "source:active")
	g.rule("a", "open", New)
	g.store(g.crowded("busy", 300))
	g.check()
	g.tells("where it starts")
	const state = `SELECT concat_ws(' ', matches, incomplete, nullif(problem, '')) FROM alert_rules`
	g.want("after the first look", state, "300 0")

	// The first few ports close. Those behind them have been there all along.
	d := g.crowded("busy", 300)
	d.Services = d.Services[150:]
	g.store(d)
	g.now = g.now.Add(DefaultEvery)
	g.check()
	g.tells("some have closed")
	g.store(g.crowded("busy", 301))
	g.now = g.now.Add(DefaultEvery)
	g.check()
	g.tells("one more is open", "a@hq (busy) 1: busy 192.0.2.7:301")

	// Past what the index holds, the rule says that it may miss some.
	g.store(g.crowded("busy", 4005))
	g.now = g.now.Add(DefaultEvery)
	g.check()
	g.want("with more than there's room for", state, "4000 1")
	g.store(g.crowded("busy", 301))
	g.now = g.now.Add(DefaultEvery)
	g.check()
	g.want("with fewer again", state, "301 0")
}

// Too many services are too much, and the rule says so.
func TestIntegrationTooManyMatches(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.search("open", "source:active")
	g.rule("a", "open", New)
	var devices []indexer.Device
	for i := range maxMatches/4000 + 1 {
		devices = append(devices, g.crowded(fmt.Sprintf("busy%d", i), 4000))
	}
	g.store(devices[1:]...)
	g.check()
	g.want("as many as it may have", `SELECT concat_ws(' ', matches, problem) FROM alert_rules`, "20000 ")
	g.store(devices[0])
	g.now = g.now.Add(DefaultEvery)
	g.check()
	g.want("with more", `SELECT concat_ws(' ', matches, problem) FROM alert_rules`, "20000 the search finds more than 20000 services; make it narrower")
	g.tells("nothing of it")
}

// Somebody has signed in to the network on a device, and nobody else has seen it, or not for long. A rule says nothing about it until somebody
// does, unless it knows the device already.
func TestIntegrationADeviceThatNobodyHasSeen(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	const state = `SELECT concat_ws(' ', matches, last_matched_at IS NOT NULL, nullif(problem, '')) FROM alert_rules ORDER BY rule_id`
	g.search("ssh", "port:22")
	g.rule("a", "ssh", New)
	saw := func(device, method string, daysAgo int) {
		g.exec(`UPDATE device_macs SET presence = jsonb_set(presence, '{0,sources}', (presence->0->'sources') || jsonb_build_object('method', $2::text, 'reporter', 'x', 'last', $3::timestamptz)) WHERE device_id = $1`,
			device, method, g.now.AddDate(0, 0, -daysAgo))
	}
	for n, device := range []string{"laptop", "back", "known"} {
		g.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', $1, 1, 'mac', 'active', now(), false, now(), now(), now())`, device)
		g.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor, presence) VALUES ('acme', ('00:00:5e:00:53:4' || $1::text)::macaddr, $2, '', '[{"space": "lan", "sources": []}]')`, strconv.Itoa(n), device)
	}
	saw("back", "arp", 40)
	saw("known", "arp", 1)
	next := func() {
		g.now = g.now.Add(DefaultEvery)
		g.check()
	}
	known, laptop, back := g.dev("known", "hq", "192.0.2.4:22"), g.dev("laptop", "hq", "192.0.2.6:22"), g.dev("back", "hq", "192.0.2.5:22")
	g.store(known)
	g.check()
	g.tells("where it starts")

	for _, device := range []string{"laptop", "back", "known"} {
		saw(device, "sign_in", 0)
	}
	g.store(known, laptop, back)
	next()
	g.tells("nobody has seen them")
	g.want("what there is", state, "1 f")
	saw("laptop", "arp", -1)
	next()
	g.tells("an eye has seen one", "a@hq (laptop) 1: laptop 192.0.2.6:22")
	saw("back", "snmp_fdb", -1)
	next()
	g.tells("a switch has seen the other", "a@hq (back) 1: back 192.0.2.5:22")
}

func TestIntegrationRules(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	const state = `SELECT concat_ws(' ', matches, last_matched_at IS NOT NULL, nullif(problem, '')) FROM alert_rules ORDER BY rule_id`
	g.search("ssh", "port:22")
	g.rule("a", "ssh", New)
	g.exec(`INSERT INTO alert_rule_ignored (org_id, rule_id, ip, port) VALUES ('acme', 'a', '192.0.2.9', 22)`)
	g.store(g.dev("nas", "hq", "192.0.2.7:22"), g.dev("bastion", "hq", "192.0.2.9:22"))
	g.check()
	g.tells("where it starts")
	g.want("after the first look", state, "1 f")

	next := func() {
		g.now = g.now.Add(DefaultEvery)
		g.check()
	}
	g.store(g.dev("nas", "hq", "192.0.2.7:22", "198.51.100.7:22"), g.dev("bastion", "hq", "192.0.2.9:22", "192.0.2.9:80"), g.dev("pi", "", "192.0.2.10:22"), g.dev("desk", "hq", "192.0.2.6:22"))
	g.now = g.now.Add(DefaultEvery - time.Second)
	g.check()
	g.tells("before it's due")
	g.now = g.now.Add(time.Second)
	g.check()
	g.tells("what's new", "a@ (pi) 1: pi 192.0.2.10:22", "a@hq 2: desk 192.0.2.6:22, nas 198.51.100.7:22")
	g.want("what there is now", state, "4 t")
	next()
	g.tells("nothing new")

	// It's gone for a few hours, and then for more than a day.
	g.store(g.dev("pi", ""))
	next()
	g.store(g.dev("pi", "", "192.0.2.10:22"))
	g.now = g.now.Add(23 * time.Hour)
	g.check()
	g.tells("back within a day")
	g.store(g.dev("pi", ""))
	next()
	g.now = g.now.Add(24 * time.Hour)
	g.check()
	g.want("what's remembered", `SELECT device_id FROM alert_rule_matches WHERE device_id = 'pi'`)
	g.store(g.dev("pi", "", "192.0.2.10:22"))
	next()
	g.tells("back after a day", "a@ (pi) 1: pi 192.0.2.10:22")

	// The pi turns out to be the desk: neither has anything new.
	g.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, merged_into)
		VALUES ('acme', 'desk', 1, 'mac', 'active', now(), false, now(), now(), now(), NULL), ('acme', 'pi', 1, 'mac', 'merged', now(), false, now(), now(), now(), 'desk')`)
	g.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'pi', 'desk', now())`)
	g.store(g.dev("pi", ""), g.dev("desk", "hq", "192.0.2.6:22", "192.0.2.10:22"))
	next()
	g.tells("after a merge")

	// Another search starts over, and a rule that's turned off doesn't run.
	g.search("ssh", "port:80")
	next()
	g.tells("another search")
	g.want("what the other one finds", state, "1 t")
	g.exec(`UPDATE alert_rules SET enabled = false`)
	g.store(g.dev("web", "lab", "192.0.2.80:80"))
	next()
	g.tells("turned off")
	g.exec(`UPDATE alert_rules SET enabled = true`)
	next()
	g.tells("turned on, without starting over", "a@lab (web) 1: web 192.0.2.80:80")

	// What's wrong with a rule stays with it.
	g.exec(`UPDATE saved_searches SET normalized = 'nonsense:1'`)
	g.search("other", "port:81")
	g.rule("b", "other", New)
	next()
	g.want("a search that's broken", `SELECT (problem LIKE 'the search doesn''t work any more: %')::text FROM alert_rules ORDER BY rule_id`, "true", "false")
	g.search("ssh", "port:80")
	g.store(g.dev("web2", "lab", "192.0.2.81:80"))
	next()
	g.tells("once it's fixed", "a@lab (web2) 1: web2 192.0.2.81:80")
	g.want("then", state, "3 t", "0 f")
}

// The index hears of a merge a little later than the database. A rule that looks in between finds the device that's gone.
func TestIntegrationMergedBeforeTheIndexKnows(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.search("ssh", "port:22")
	g.rule("a", "ssh", New)
	g.store(g.dev("pi", "", "192.0.2.10:22"), g.dev("desk", "hq", "192.0.2.6:22"))
	g.check()
	g.tells("where it starts")
	g.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, merged_into)
		VALUES ('acme', 'desk', 1, 'mac', 'active', now(), false, now(), now(), now(), NULL), ('acme', 'pi', 1, 'mac', 'merged', now(), false, now(), now(), now(), 'desk')`)
	g.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'pi', 'desk', now())`)
	for _, what := range []string{"before the index knows", "still before that"} {
		g.now = g.now.Add(DefaultEvery)
		g.check()
		g.tells(what)
	}
	g.store(g.dev("pi", ""), g.dev("desk", "hq", "192.0.2.6:22", "192.0.2.10:22"))
	g.now = g.now.Add(DefaultEvery)
	g.check()
	g.tells("once it knows")
	g.want("what there is", `SELECT device_id || ' ' || matches FROM alert_rule_matches JOIN alert_rules USING (org_id, rule_id)`, "desk 2", "desk 2")
}

// Two sites can use the same addresses. Ignoring one of them says nothing about the other.
func TestIntegrationIgnoredAtOneSite(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN'), ('acme', 'lab', 'Lab')`)
	g.search("ssh", "port:22")
	for _, id := range []string{"everywhere", "lab", "nowhere"} {
		g.rule(id, "ssh", New)
	}
	g.exec(`INSERT INTO alert_rule_ignored (org_id, rule_id, ip, port, address_space_id) VALUES ('acme', 'everywhere', '192.0.2.7', 22, ''), ('acme', 'lab', '192.0.2.7', 22, 'lab')`)
	g.check()
	g.tells("where it starts")

	bench := g.dev("bench", "lab", "192.0.2.7:22")
	bench.Bindings[0].Space, bench.Services[0].SpaceID = indexer.Ref{ID: "lab", Name: "Lab"}, "lab"
	desk := g.dev("desk", "hq", "192.0.2.7:22")
	desk.Services[0].SpaceID = "lan"
	g.store(bench, desk)
	g.now = g.now.Add(DefaultEvery)
	g.check()
	g.tells("both are new", "lab@hq (desk) 1: desk 192.0.2.7:22", "nowhere@hq (desk) 1: desk 192.0.2.7:22", "nowhere@lab (bench) 1: bench 192.0.2.7:22")

	// An address space that goes takes what's ignored in it along, and nothing else.
	g.exec(`DELETE FROM address_spaces WHERE address_space_id = 'lab'`)
	g.want("what's left", `SELECT rule_id FROM alert_rule_ignored`, "everywhere")
}

func TestIntegrationManyMatches(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.search("ssh", "port:22")
	g.rule("a", "ssh", New)
	g.check()
	var devices []indexer.Device
	for i := range maxTold + 5 {
		devices = append(devices, g.dev(fmt.Sprintf("d%02d", i), "hq", fmt.Sprintf("192.0.2.%d:22", i+1)))
	}
	g.store(devices...)
	g.now = g.now.Add(DefaultEvery)
	g.check()
	if got := g.told(); len(got) != 1 || !strings.HasPrefix(got[0], "a@hq 25: d00 192.0.2.1:22, d01 192.0.2.2:22") || strings.Count(got[0], ",") != maxTold-1 {
		t.Errorf("told about %q", got)
	}
}

func TestIntegrationEveryTime(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.search("telnet", "port:23")
	g.rule("a", "telnet", EveryTime)
	g.exec(`UPDATE alert_rules SET repeat_every = '3 hours'`)
	g.store(g.dev("switch", "hq", "192.0.2.2:23"))
	g.check()
	g.tells("where it starts")
	for hour := 1; hour <= 9; hour++ {
		g.now = g.now.Add(time.Hour)
		if hour <= 6 {
			g.store(g.dev("switch", "hq", "192.0.2.2:23")) // seen again, until then
		}
		g.check()
		var want []string
		if hour == 3 || hour == 6 {
			want = []string{"a@hq (switch) 1: switch 192.0.2.2:23"}
		}
		g.tells(fmt.Sprint("after ", hour, " hours"), want...)
	}
}

func TestIntegrationIndexDown(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.search("ssh", "port:22")
	g.rule("a", "ssh", New)
	g.rule("b", "ssh", New)
	g.rule("off", "ssh", New)
	g.exec(`UPDATE alert_rules SET enabled = false WHERE rule_id = 'off'`)
	g.check()
	up := g.r.Index
	g.r.Index.Name += "_not_there"
	g.now = g.now.Add(DefaultEvery)
	for range 2 {
		if err := g.r.Check(t.Context()); !errors.Is(err, ErrNoIndex) {
			t.Errorf("without the index: %v", err)
		}
	}
	g.want("the problem of each", `SELECT rule_id || ' ' || problem FROM alert_rules ORDER BY rule_id`, "a "+ErrNoIndex.Error(), "b "+ErrNoIndex.Error(), "off ")
	g.r.Index = up
	g.store(g.dev("nas", "hq", "192.0.2.7:22"))
	g.check() // right away
	g.tells("once it's back", "a@hq (nas) 1: nas 192.0.2.7:22", "b@hq (nas) 1: nas 192.0.2.7:22")
	g.want("the problem's gone", `SELECT DISTINCT problem FROM alert_rules`, "")
}

// If the server's clock was ahead for a while, the rules don't wait until it gets there.
func TestIntegrationAfterAWrongClock(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.search("telnet", "port:23")
	g.rule("new", "telnet", New)
	g.rule("each", "telnet", EveryTime)
	g.exec(`UPDATE alert_rules SET repeat_every = '3 hours' WHERE rule_id = 'each'`)
	g.check()
	right := g.now
	g.now = right.Add(300 * 24 * time.Hour)
	g.store(g.dev("switch", "hq", "192.0.2.2:23"))
	g.check()
	g.tells("while the clock is wrong", "each@hq (switch) 1: switch 192.0.2.2:23", "new@hq (switch) 1: switch 192.0.2.2:23")

	g.now = right.Add(time.Hour)
	g.store(g.dev("switch", "hq", "192.0.2.2:23"), g.dev("nas", "hq", "192.0.2.7:23"))
	g.check()
	g.tells("once it's right", "each@hq (nas) 1: nas 192.0.2.7:23", "new@hq (nas) 1: nas 192.0.2.7:23")
	g.now = g.now.Add(3 * time.Hour)
	g.store(g.dev("switch", "hq", "192.0.2.2:23"))
	g.check()
	g.tells("3 hours later", "each@hq (switch) 1: switch 192.0.2.2:23")
}

// Whoever counts on a rule has to see that nothing comes of it, also if the reason is only in the log.
func TestIntegrationWhatMatchedCannotBeStored(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.search("ssh", "port:22")
	g.rule("a", "ssh", New)
	g.check()
	owner := g.db.Owner(t)
	alter := func(sql string) {
		if _, err := owner.Exec(t.Context(), "ALTER TABLE alert_rule_matches "+sql); err != nil {
			t.Fatal(err)
		}
	}
	alter(`ADD CONSTRAINT broken CHECK (device_id <> 'nas')`)
	g.store(g.dev("nas", "hq", "192.0.2.7:22"))
	g.now = g.now.Add(DefaultEvery)
	if err := g.r.Check(t.Context()); err == nil {
		t.Error("nothing went wrong")
	}
	g.want("the problem", `SELECT problem FROM alert_rules`, "something went wrong with this rule; the server's log says what")
	g.tells("while it can't be stored")
	alter(`DROP CONSTRAINT broken`)
	g.check() // right away
	g.tells("once it can", "a@hq (nas) 1: nas 192.0.2.7:22")
	g.want("the problem's gone", `SELECT problem FROM alert_rules`, "")
}

// Whatever happens to a rule while its search runs, the results aren't taken for those of the new one.
func TestIntegrationChangedMeanwhile(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	g.search("ssh", "port:22")
	g.search("web", "port:80")
	for what, change := range map[string]string{
		"another search": `UPDATE alert_rules SET search_id = 'web' WHERE rule_id = 'a'`,
		"another query":  `UPDATE saved_searches SET normalized = 'port:81' WHERE search_id = 'ssh'`,
		"other settings": `UPDATE alert_rules SET updated_at = updated_at + interval '1 microsecond' WHERE rule_id = 'a'`,
		"turned off":     `UPDATE alert_rules SET enabled = false WHERE rule_id = 'a'`,
		"deleted":        `DELETE FROM alert_rules WHERE rule_id = 'a'`,
	} {
		g.search("ssh", "port:22")
		g.exec(`DELETE FROM alert_rules`)
		g.rule("a", "ssh", New)
		old := rule{OrgID: "acme", ID: "a", Name: "Rule a", Mode: New, Query: "port:22", Checked: proto.String("port:22"), At: &start, Updated: g.now}
		g.exec(change)
		if err := pgx.BeginFunc(t.Context(), dbtest.AppOf(g.pool), func(tx pgx.Tx) error {
			return g.r.apply(t.Context(), tx, old, []Match{{DeviceID: "nas"}}, g.now.Add(time.Hour))
		}); err != nil {
			t.Fatal(err)
		}
		g.want(what, `SELECT device_id FROM alert_rule_matches`)
		g.want(what, `SELECT event_id FROM events`)
	}
}

// Automatic tags only need to know which devices there are, and how new each is in the index.
func TestIntegrationFindDevices(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	foreign := g.dev("foreign", "", "192.0.2.7:22")
	foreign.OrgID = "other"
	a, b := g.dev("a", "hq", "192.0.2.7:22", "192.0.2.8:22"), g.dev("b", "", "192.0.2.9:80")
	g.store(a, b, foreign)
	find := func(text string, only []string) []string {
		t.Helper()
		ids, err := g.r.Index.FindDevices(t.Context(), "acme", query.Parse(text, query.Options{Phase: indexer.Phase}), g.now, only)
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		return ids
	}
	for _, c := range []struct {
		text       string
		only, want []string
	}{
		{"port:22", nil, []string{"a"}}, {"port:22 OR port:80", nil, []string{"a", "b"}},
		{"port:22 OR port:80", []string{"b", "gone", "foreign"}, []string{"b"}}, {"port:22", []string{}, nil},
	} {
		if got := find(c.text, c.only); !slices.Equal(got, c.want) {
			t.Errorf("%s among %q finds %q, want %q", c.text, c.only, got, c.want)
		}
	}
	versions, err := g.r.Index.Versions(t.Context(), "acme", []string{"a", "gone", "foreign"})
	if err != nil || len(versions) != 1 || versions["a"] != a.Version {
		t.Errorf("the versions are %v, %v, and a's is %d", versions, err, a.Version)
	}
	g.r.Index.most = 1
	if _, err := g.r.Index.FindDevices(t.Context(), "acme", query.Parse("port:22 OR port:80", query.Options{Phase: indexer.Phase}), g.now, nil); !errors.Is(err, ErrTooMany) {
		t.Errorf("too many: %v", err)
	}
	if _, err := (Index{}).FindDevices(t.Context(), "acme", query.Parse("port:22", query.Options{Phase: indexer.Phase}), g.now, nil); !errors.Is(err, ErrNoIndex) {
		t.Errorf("without an index: %v", err)
	}
}

// late returns a client for the test's OpenSearch that runs out of time with every search that has a text in it, as long as on is
// set. OpenSearch answers all the same then, with what it has found by that time.
func late(t *testing.T, text string, on *atomic.Bool) *opensearch.Client {
	t.Helper()
	target, err := url.Parse(os.Getenv("PANOPTES_TEST_OS"))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err == nil && on.Load() && strings.Contains(r.URL.Path, "_search") && strings.Contains(string(body), text) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"timed_out": true, "hits": {"total": {"value": 0}, "hits": []}}`)
			return
		}
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	client, err := opensearch.New(opensearch.Config{URLs: []string{server.URL}})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// The index ran out of time and has only looked at some devices. That's no answer: the rest would be news the next time. It's
// only about that one rule, so the others go on.
func TestIntegrationCutOffSearch(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	var on atomic.Bool
	g.r.Index.Client = late(t, "6379", &on)
	g.search("redis", "port:6379")
	g.search("ssh", "port:22")
	g.store(g.dev("cache", "hq", "192.0.2.7:6379"))
	g.rule("a", "redis", New)
	g.rule("b", "ssh", New)
	on.Store(true)
	g.check()
	g.now = g.now.Add(DefaultEvery)
	g.store(g.dev("nas", "hq", "192.0.2.8:22"))
	g.check()
	g.tells("while one is cut off", "b@hq (nas) 1: nas 192.0.2.8:22")
	g.want("what's wrong", `SELECT rule_id || ' ' || problem FROM alert_rules ORDER BY rule_id`, "a "+ErrLate.Error(), "b ")
	on.Store(false)
	g.now = g.now.Add(DefaultEvery)
	g.check()
	g.tells("what was there from the start is no news")
	g.want("what's wrong now", `SELECT rule_id || ' ' || problem || matches FROM alert_rules ORDER BY rule_id`, "a 1", "b 1")

	// It knows the match, and goes on knowing it, however long this lasts.
	on.Store(true)
	for range 3 {
		g.now = g.now.Add(forgetAfter)
		g.check()
	}
	on.Store(false)
	g.now = g.now.Add(DefaultEvery)
	g.check()
	g.tells("after three days")

	on.Store(true)
	q := Parse("port:6379")
	if _, err := g.r.Index.FindDevices(t.Context(), "acme", q, g.now, nil); !errors.Is(err, ErrLate) {
		t.Errorf("looking for devices: %v", err)
	}
}

// An alert on a bare word is about devices, by what they're called and what their services say. It finds the same ones whatever sites
// a web server has, and before Panoptes knew any.
func TestIntegrationSitesChangeNoRule(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	proxy := g.dev("proxy", "", "192.0.2.7:443")
	proxy.Services[0].HTTP = &indexer.HTTP{Status: 200, Title: "Everybody"}
	g.store(proxy, g.dev("wiki", "", "192.0.2.8:443"))
	texts := []string{"wiki", "wiki.example.com", "staging.example.com", "-staging", "port:443 wiki", "port:443 -staging", "port:443 staging.example.com", "service.text:staging", "-service.text:staging", "wiki OR staging", "front desk hp staging"}
	find := func() map[string][]string {
		all := map[string][]string{}
		for _, text := range texts {
			found, err := g.r.Index.Find(t.Context(), "acme", Parse(text), g.now)
			if err != nil {
				t.Fatalf("%s: %v", text, err)
			}
			for _, m := range found {
				all[text] = append(all[text], fmt.Sprint(m.DeviceID, " ", m.Port))
			}
		}
		return all
	}
	before := find()
	if len(before["wiki"]) != 1 || len(before["port:443 -staging"]) != 2 {
		t.Fatalf("before, there are %v", before)
	}
	proxy = g.dev("proxy", "", "192.0.2.7:443")
	proxy.Services[0].HTTP = &indexer.HTTP{Status: 200, Title: "Everybody", Host: []string{"staging.example.com", "wiki.example.com"}}
	g.store(proxy)
	if after := find(); !reflect.DeepEqual(before, after) {
		t.Errorf("rules found %v, and with its sites %v", before, after)
	}
	if found, err := g.r.Index.Find(t.Context(), "acme", Parse("http.host:staging.example.com"), g.now); err != nil || len(found) != 1 {
		t.Errorf("whoever asks for the site finds %v, %v", found, err)
	}
}
