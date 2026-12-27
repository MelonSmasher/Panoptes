//go:build integration

package api

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	resultsdb "github.com/melonsmasher/panoptes/internal/results"
)

// twoCards is two network cards that somebody merges, and what's found at their addresses.
type twoCards struct {
	*fixture
	db           *dbtest.DB
	admin        *browser
	cable, radio string
	merge        string // the decision
}

const both = "10.0.0.50" // an address that both use

func newTwoCards(t *testing.T) *twoCards {
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App)
	f.networks()
	x := &twoCards{fixture: f, db: d, admin: f.as("acme-admin")}
	x.cable, x.radio = f.laptop("acme")
	return x
}

func (x *twoCards) merged() {
	x.t.Helper()
	x.merge = call(x.t, x.admin.same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: x.cable, OtherDeviceId: x.radio}).GetDecisionId()
	x.clock.advance(time.Minute)
}

func (x *twoCards) undo() *apiv1.UndoDecisionResponse {
	x.t.Helper()
	x.clock.advance(time.Minute)
	return call(x.t, x.admin.same().UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: x.merge})
}

// at has a MAC address answer at the address of both, a while after the last thing.
func (x *twoCards) at(mac, ip string) {
	x.t.Helper()
	x.clock.advance(10 * time.Minute)
	x.sees("acme", x.clock.now(), host{mac: mac, ip: ip})
}

// open has a worker find a port open.
func (x *twoCards) open(ip string, port int) {
	x.t.Helper()
	x.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, service, worker_id, first_seen, since, last_seen)
		SELECT org_id, address_space_id, ip, 'tcp', $2, generation, device_id, '', 'w1', $3, $3, $3 FROM bindings WHERE org_id = 'acme' AND ip = $1::text::inet AND closed_at IS NULL`, ip, port, x.clock.now())
}

// announces has a device announce something.
func (x *twoCards) announces(device, ip, instance string, until any) {
	x.t.Helper()
	x.exec(`INSERT INTO passive_services (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, reporter, first_seen, last_seen, expires_at)
		VALUES ('acme', $1, 'mdns', 'tcp', 445, $2, 'lan', $3::text::inet, $3, 'east', $4, $4, $5) ON CONFLICT (org_id, device_id, protocol, port, transport, instance)
		DO UPDATE SET ip = EXCLUDED.ip, data = EXCLUDED.data, last_seen = EXCLUDED.last_seen, expires_at = EXCLUDED.expires_at`, device, instance, ip, x.clock.now(), until)
}

// list returns a column of a query, with the names of the two.
func (x *twoCards) list(sql string, args ...any) string {
	x.t.Helper()
	rows, err := x.pool.Query(x.t.Context(), sql, args...)
	if err != nil {
		x.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			x.t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		x.t.Fatal(err)
	}
	return strings.NewReplacer(x.cable, "cable", x.radio, "radio").Replace(strings.Join(out, ", "))
}

func (x *twoCards) want(what, got, want string) {
	x.t.Helper()
	if got != want {
		x.t.Errorf("%s: %s\nwant: %s", what, got, want)
	}
}

// had says who had the address of both, by the table that says so, the oldest first.
func (x *twoCards) had() string {
	x.t.Helper()
	return x.list(`SELECT device_id || ' ' || mac || CASE WHEN closed_at IS NULL THEN ' open' ELSE '' END || CASE WHEN cardinality(earlier_macs) > 0 THEN ' mixed' ELSE '' END FROM (
			SELECT device_id, mac, closed_at, opened_at, earlier_macs FROM bindings WHERE org_id = 'acme' AND ip = $1::text::inet
			UNION ALL SELECT device_id, mac, closed_at, opened_at, earlier_macs FROM binding_history WHERE org_id = 'acme' AND ip = $1::text::inet) b ORDER BY opened_at`, both)
}

// ports are the open ones, as a search finds them: by the address and the generation of whoever has it.
func (x *twoCards) ports() string {
	x.t.Helper()
	return x.list(`SELECT s.port || ' ' || s.device_id || CASE WHEN b.binding_id IS NULL THEN ' lost' ELSE '' END FROM active_services s
		LEFT JOIN bindings b ON (b.org_id, b.address_space_id, b.ip, b.generation, b.device_id) = (s.org_id, s.address_space_id, s.ip, s.generation, s.device_id) ORDER BY s.port`)
}

func TestIntegrationUndoneMergeDividesASharedAddress(t *testing.T) {
	t.Parallel()
	x := newTwoCards(t)
	x.at(wired, both)
	x.open(both, 22)
	x.merged()
	before := x.clock.now()
	x.at(wireless, both)
	x.open(both, 80)
	x.exec(`INSERT INTO web_pages(org_id,address_space_id,ip,port,device_id,page,since,last_seen,before_shot_id)
		SELECT org_id,address_space_id,ip,port,device_id,'{}',since,last_seen,'old' FROM active_services WHERE port=80`)
	x.exec(`INSERT INTO web_sites (org_id, address_space_id, ip, name, port, device_id, generation, secure, status, title, leads_to, cert_for_another, like_address, first_seen, last_seen, asked_at)
		SELECT org_id, address_space_id, ip, 's' || port || '.example.com', port, device_id, generation, true, 200, '', '', false, false, first_seen, last_seen, last_seen FROM active_services`)
	last := x.clock.now()
	x.want("while they're one", x.had(), "cable "+wireless+" open mixed")
	u := x.undo()
	x.want("who had it", x.had(), "cable "+wired+", radio "+wireless+" open")
	x.want("the open ports", x.ports(), "22 cable, 80 radio")
	x.want("the sites", x.list(`SELECT s.name || ' ' || s.device_id || CASE WHEN s.generation <> a.generation THEN ' lost' ELSE '' END FROM web_sites s JOIN active_services a USING (org_id, address_space_id, ip, port) ORDER BY 1`),
		"s22.example.com cable, s80.example.com radio")
	x.want("the web page", x.list(`SELECT device_id || ' ' || before_shot_id FROM web_pages`), "radio old")
	if s := u.GetShared(); len(s) != 1 || s[0].GetIp() != both || s[0].GetAddressSpace().GetName() != "acme LAN" || s[0].GetFrom().AsTime().After(before) || !s[0].GetTo().AsTime().Equal(last) {
		t.Errorf("what nobody can tell is %v", s)
	}
	if len(u.GetDeviceIds()) != 2 {
		t.Errorf("undoing it leaves %v", u.GetDeviceIds())
	}

	// Whoever asks for an address of that time hears that it can have been either.
	when := timestamppb.New(before.Add(5 * time.Minute))
	resp := call(t, x.admin.addresses().ListAddressHolders, &apiv1.ListAddressHoldersRequest{Ip: both, At: when})
	if h, o := resp.GetHolders(), resp.GetOthers(); len(h) != 1 || h[0].GetCertain() || len(o) != 1 || o[0].GetDevice().GetId() == h[0].GetDevice().GetId() || o[0].GetEndedBecause() != "contested" {
		t.Errorf("who had it then: %v, or %v", h, o)
	}
	_, key := x.key("acme", 0, "lan")
	if got := x.ask(key, "/"+both+"?at="+url.QueryEscape(when.AsTime().Format(time.RFC3339)), "", nil); got.status != http.StatusOK || *got.body.Results[0].Certain {
		t.Errorf("the lookup API says %s", got.raw)
	}
}

// By then, evidence can't change the address any more, and it's in the history. If it's too old for that as well, nobody
// brings it back.
func TestIntegrationUndoneMergeLongAfter(t *testing.T) {
	t.Parallel()
	for _, expired := range []bool{false, true} {
		x := newTwoCards(t)
		x.at(wired, both)
		x.merged()
		x.at(wireless, both)
		over := func(ip string) {
			x.exec(`UPDATE bindings SET closed_at = last_observed, close_reason = 'absent', relevant_until = last_observed WHERE ip = $1::text::inet AND closed_at IS NULL`, ip)
		}
		over(both)
		// The last one of an address and of a device isn't archived, so there are others.
		x.at("00:00:5e:00:53:99", both)
		over(both)
		x.at(wireless, "10.0.0.51")
		over("10.0.0.51")
		x.clock.advance(20 * 24 * time.Hour)
		x.admin = x.as("acme-admin") // nobody stays signed in for that long
		if err := x.srv.inventory.Archive(t.Context(), "acme", x.clock.now().Add(-inventory.EvidenceKept)); err != nil {
			t.Fatal(err)
		}
		var archived int
		if err := x.pool.QueryRow(t.Context(), `SELECT count(*) FROM binding_history WHERE ip = $1::text::inet`, both).Scan(&archived); err != nil || archived != 1 {
			t.Fatalf("%d bindings are in the history (%v)", archived, err)
		}
		want := "cable " + wired + ", radio " + wireless + ", "
		if expired {
			want = ""
			if _, err := x.db.Owner(t).Exec(t.Context(), `DELETE FROM binding_history WHERE ip = $1::text::inet`, both); err != nil {
				t.Fatal(err)
			}
		}
		x.undo()
		if got := x.had(); !strings.HasPrefix(got, want) || strings.Count(got, ",") != strings.Count(want, ",") {
			t.Errorf("expired: %v. Who had it: %s\nwant: %s, and then the third one", expired, got, want)
		}
	}
}

// A record isn't a way around how long history is kept.
func TestIntegrationRecordOfAMergeForgetsWhatHasExpired(t *testing.T) {
	t.Parallel()
	x := newTwoCards(t)
	x.at(wired, both)
	x.sees("acme", x.clock.now(), host{mac: wireless, ip: wirelessIP})
	x.announces(x.radio, wirelessIP, "ended", nil)
	x.announces(x.radio, wirelessIP, "still there", nil)
	x.merged()
	x.ends(wirelessIP, "ended")
	forget := func(history time.Duration) string {
		if err := x.srv.inventory.ForgetMerged(t.Context(), "acme", x.clock.now(), x.clock.now().Add(-history)); err != nil {
			t.Fatal(err)
		}
		return x.list(`SELECT v FROM device_decisions d CROSS JOIN LATERAL (SELECT host((h #>> '{Addr,IP}')::inet) FROM jsonb_array_elements(d.record -> 'Held') h UNION SELECT a ->> 'instance' FROM jsonb_array_elements(d.record -> 'Announced') a) u (v)
			WHERE v IN ($1, $2, 'ended', 'still there') ORDER BY v`, both, wirelessIP)
	}
	x.want("right after it", forget(time.Hour), wirelessIP+", "+both+", ended, still there")
	x.clock.advance(15 * 24 * time.Hour)
	x.admin = x.as("acme-admin")
	x.want("two weeks later", forget(time.Hour), wirelessIP+", "+both+", still there")
	if _, err := x.db.Owner(t).Exec(t.Context(), `DELETE FROM bindings WHERE ip = $1::text::inet`, both); err != nil {
		t.Fatal(err)
	}
	x.want("once its history has expired", forget(time.Hour), wirelessIP+", still there")
	x.undo()

	x = newTwoCards(t)
	x.at(wired, both)
	x.merged()
	x.at(wireless, both)
	x.undo()
	shared := `SELECT coalesce(jsonb_array_length(shared), 0)::text FROM device_decisions`
	forget(time.Hour)
	x.want("the shared address", x.list(shared), "1")
	x.clock.advance(3 * time.Hour)
	forget(time.Hour)
	x.want("the shared address, once that has expired", x.list(shared), "0")
}

// If both announce the same, there's one row for it while they're one. Each gets its own back, as long as that still
// counts.
func TestIntegrationUndoneMergePutsBackWhatWasAnnounced(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		do   func(x *twoCards)
		want string
	}{
		"the other one has announced it since": {func(x *twoCards) { x.announces(x.cable, wiredIP, "den", nil) }, "cable " + wiredIP + ", radio " + wirelessIP},
		"it has itself":                        {func(x *twoCards) { x.announces(x.cable, wirelessIP, "den", nil) }, "radio " + wirelessIP},
		"nothing has happened":                 {func(*twoCards) {}, "radio " + wirelessIP},
		"it has ended": {func(x *twoCards) {
			x.ends(wirelessIP, "den")
			x.exec(`INSERT INTO passive_service_history (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, fields, reporter, first_seen, last_seen, ended_at, end_reason)
				VALUES ('acme', $1, 'mdns', 'tcp', 445, 'den', 'lan', $2::text::inet, '', '{}', 'east', $3, $3, $3, 'goodbye')`, x.cable, wirelessIP, x.clock.now())
		}, ""},
		"it has expired": {func(x *twoCards) {
			x.exec(`DELETE FROM passive_services`)
			x.clock.advance(2 * time.Hour)
		}, ""},
	} {
		x := newTwoCards(t)
		x.sees("acme", x.clock.now(), host{mac: wired, ip: wiredIP}, host{mac: wireless, ip: wirelessIP})
		x.announces(x.radio, wirelessIP, "den", x.clock.now().Add(time.Hour))
		x.merged()
		x.sees("acme", x.clock.now(), host{mac: wired, ip: wiredIP}, host{mac: wireless, ip: wirelessIP})
		tt.do(x)
		x.undo()
		x.want(name, x.list(`SELECT device_id || ' ' || host(ip) FROM passive_services ORDER BY (device_id = $1) DESC`, x.cable), tt.want)
	}
	// Both had it before. The merge keeps the newer one, and the record the other.
	x := newTwoCards(t)
	x.sees("acme", x.clock.now(), host{mac: wired, ip: wiredIP}, host{mac: wireless, ip: wirelessIP})
	x.announces(x.cable, wiredIP, "den", nil)
	x.announces(x.radio, wirelessIP, "den", nil)
	x.merged()
	x.want("as one", x.list(`SELECT count(*)::text FROM passive_services`), "1")
	x.undo()
	x.want("as two", x.list(`SELECT device_id || ' ' || host(ip) FROM passive_services ORDER BY ip`), "cable "+wiredIP+", radio "+wirelessIP)
}

// A merge on top of a merge: what the innermost one had goes along, wherever it's written down.
func TestIntegrationUndoneMergeOfAMergedDevice(t *testing.T) {
	t.Parallel()
	x := newTwoCards(t)
	const dockMAC, dockIP = "00:00:5e:00:53:a3", "10.0.0.24"
	x.sees("acme", x.clock.now(), host{mac: dockMAC, ip: dockIP}, host{mac: wireless, ip: wirelessIP}, host{mac: wired, ip: wiredIP})
	dock := x.having("acme", dockMAC)
	x.announces(dock, dockIP, "dock", nil)
	x.open(dockIP, 443)
	x.exec(`INSERT INTO active_service_history (org_id, address_space_id, ip, transport, port, device_id, protocol, product, version, data, service, worker_id, since, last_seen, ended_at, end_reason)
		VALUES ('acme', 'lan', $1::text::inet, 'tcp', 8080, $2, '', '', '', '', '', 'w1', $3, $3, $3, 'closed')`, dockIP, dock, x.clock.now())
	x.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1 WHERE ip = $2::text::inet`, x.clock.now(), dockIP) // it's off by now
	x.clock.advance(time.Minute)
	inner := call(t, x.admin.same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: x.radio, OtherDeviceId: dock})
	x.clock.advance(time.Minute)
	x.merged()
	everything := func() string {
		return x.list(`SELECT what || ' ' || coalesce(a.new_device_id, device_id) FROM (SELECT 'announced' AS what, device_id FROM passive_services UNION ALL SELECT 'open', device_id FROM active_services
			UNION ALL SELECT 'was open', device_id FROM active_service_history UNION ALL SELECT 'address', device_id FROM bindings WHERE ip = $1::text::inet) s
			LEFT JOIN device_aliases a ON a.org_id = 'acme' AND a.old_device_id = s.device_id ORDER BY 1`, dockIP)
	}
	x.want("all in one", everything(), "address cable, announced cable, open cable, was open cable")
	x.undo()
	x.want("the outer one is undone", everything(), "address radio, announced radio, open radio, was open radio")
	x.clock.advance(time.Minute)
	call(t, x.admin.same().UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: inner.GetDecisionId()})
	x.want("both are", strings.ReplaceAll(everything(), dock, "dock"), "address dock, announced dock, open dock, was open dock")
}

// If nobody had the address at that time, nobody can say whose something was, and it stays where it is.
func TestIntegrationUndoneMergeGuessesNothing(t *testing.T) {
	t.Parallel()
	x := newTwoCards(t)
	x.merged()
	x.at(wireless, both)
	early := x.clock.now().Add(-9 * time.Minute)
	x.exec(`INSERT INTO passive_service_history (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, fields, reporter, first_seen, last_seen, ended_at, end_reason) VALUES
		('acme', $1, 'mdns', 'tcp', 1, 'then', 'lan', $2::text::inet, '', '{}', 'east', $3, $3, $3, 'goodbye'), ('acme', $1, 'mdns', 'tcp', 2, 'before', 'lan', $2::text::inet, '', '{}', 'east', $4, $4, $4, 'goodbye')`,
		x.cable, both, x.clock.now(), early)
	x.undo()
	x.want("whose it was", x.list(`SELECT instance || ' ' || device_id FROM passive_service_history ORDER BY port`), "then radio, before cable")
}

// Whoever was known only by an address, until one's MAC turned up there, was that one. It doesn't matter what the other one
// did in the same moment, or how long ago that was.
func TestIntegrationUndoneMergeTakesAlongWhoJoined(t *testing.T) {
	t.Parallel()
	const elsewhere = "10.0.0.51"
	for name, tt := range map[string]struct {
		there, other string // whose MAC turns up, and who gets another address in the same moment
		archived     bool
		want         string
	}{
		"the one that goes":                   {wireless, wired, false, "radio radio"},
		"the one that goes, a while ago":      {wireless, wired, true, "radio radio"},
		"the one that stays":                  {wired, wireless, false, "cable cable"},
		"the one that stays, and a while ago": {wired, wireless, true, "cable cable"},
	} {
		x := newTwoCards(t)
		x.merged()
		x.clock.advance(time.Hour)
		x.sees("acme", x.clock.now(), host{ip: both})
		x.clock.advance(5 * time.Minute)
		x.sees("acme", x.clock.now(), host{ip: both})
		joined := x.having("acme", both)
		x.clock.advance(10 * time.Minute)
		x.sees("acme", x.clock.now(), host{mac: tt.there, ip: both}, host{mac: tt.other, ip: elsewhere})
		leads := func() string {
			return x.list(`SELECT a.new_device_id || ' ' || d.merged_into FROM device_aliases a JOIN devices d ON d.device_id = a.old_device_id AND d.org_id = a.org_id WHERE a.old_device_id = $1`, joined)
		}
		if joined == x.cable || leads() == "" {
			t.Fatalf("%s was never a device of its own", both)
		}
		x.want("while they're one", leads(), "cable cable")
		if tt.archived {
			x.exec(`UPDATE bindings SET closed_at = last_observed, close_reason = 'absent', relevant_until = last_observed WHERE closed_at IS NULL`)
			x.at("00:00:5e:00:53:98", both) // the last one of an address and of a device stays, so there are others
			x.at("00:00:5e:00:53:99", elsewhere)
			x.at(wired, "10.0.0.52")
			x.at(wireless, "10.0.0.53")
			x.exec(`UPDATE bindings SET closed_at = last_observed, close_reason = 'absent', relevant_until = last_observed WHERE closed_at IS NULL`)
			x.clock.advance(20 * 24 * time.Hour)
			x.admin = x.as("acme-admin")
			if err := x.srv.inventory.Archive(t.Context(), "acme", x.clock.now().Add(-inventory.EvidenceKept)); err != nil {
				t.Fatal(err)
			}
			x.want(name+": where the addresses are", x.list(`SELECT DISTINCT host(ip) FROM binding_history WHERE ip IN ($1::text::inet, $2::text::inet) AND device_id IS NOT NULL ORDER BY 1`, both, elsewhere), both+", "+elsewhere)
		}
		x.undo()
		x.want(name, leads(), tt.want)
	}
}

// A split of an address that nobody knows a MAC for says so with a null. That's no reason to fail.
func TestIntegrationUndoneMergeAfterASplitWithoutAMAC(t *testing.T) {
	t.Parallel()
	x := newTwoCards(t)
	x.merged()
	x.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval, sources, relevant_until)
		SELECT 'acme', 'quiet', 'lan', '10.0.0.60', $1, 1, $2, $2, '1 hour', '[]', NULL`, x.cable, x.clock.now())
	x.exec(`INSERT INTO addresses (org_id, address_space_id, ip, generation) VALUES ('acme', 'lan', '10.0.0.60', 1) ON CONFLICT DO NOTHING`)
	same := x.admin.same()
	split := call(t, same.SplitDevice, &apiv1.SplitDeviceRequest{DeviceId: x.cable, Off: &apiv1.SplitOff{Addresses: []*apiv1.SplitOff_Address{{Ip: "10.0.0.60", AddressSpaceId: "lan"}}}})
	x.want("what the split says of MAC addresses", x.list(`SELECT jsonb_typeof(had -> 'MACs') FROM device_decisions WHERE decision_id = $1`, split.GetDecisionId()), "null")
	x.clock.advance(time.Minute)
	call(t, same.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: split.GetDecisionId()})
	x.undo()
}

// The history is divided by months, and an address can have been in use for longer than that. The application may cut that too.
func TestIntegrationUndoneMergeAcrossMonths(t *testing.T) {
	t.Parallel()
	x := newTwoCards(t)
	x.at(wired, both)
	x.merged()
	then := x.clock.now()
	x.clock.advance(50 * 24 * time.Hour)
	x.at(wireless, both)
	x.exec(`UPDATE bindings SET closed_at = last_observed, close_reason = 'absent', relevant_until = last_observed WHERE ip = $1::text::inet AND closed_at IS NULL`, both)
	owner := x.db.Owner(t)
	for _, m := range []time.Time{then, x.clock.now()} {
		from := time.Date(m.Year(), m.Month(), 1, 0, 0, 0, 0, time.UTC)
		if _, err := owner.Exec(t.Context(), `CREATE TABLE binding_history_p`+from.Format("200601")+` PARTITION OF binding_history FOR VALUES FROM ('`+from.Format(time.DateOnly)+`') TO ('`+from.AddDate(0, 1, 0).Format(time.DateOnly)+`')`); err != nil {
			t.Fatal(err)
		}
	}
	x.at("00:00:5e:00:53:99", both)
	x.at(wireless, "10.0.0.51")
	x.exec(`UPDATE bindings SET closed_at = last_observed, close_reason = 'absent', relevant_until = last_observed WHERE closed_at IS NULL`)
	x.clock.advance(20 * 24 * time.Hour)
	x.admin = x.as("acme-admin")
	if err := x.srv.inventory.Archive(t.Context(), "acme", x.clock.now().Add(-inventory.EvidenceKept)); err != nil {
		t.Fatal(err)
	}
	const parts = `SELECT right(tableoid::regclass::text, 6) || ' ' || device_id FROM binding_history WHERE ip = $1::text::inet ORDER BY closed_at`
	last := x.clock.now().Add(-20 * 24 * time.Hour).Format("200601")
	x.want("before", x.list(parts, both), last+" cable")
	x.undo()
	x.want("each half is in its month", x.list(parts, both), then.Format("200601")+" cable, "+last+" radio")
}

// Each is scanned as before. And nothing is scanned that somebody has said to leave alone, whenever that was.
func TestIntegrationUndoneMergeKeepsScanningOff(t *testing.T) {
	t.Parallel()
	off, on, full := resultsdb.Settings{Off: true}, resultsdb.Settings{}, resultsdb.Settings{Full: true}
	type chosen = []resultsdb.Settings
	for name, tt := range map[string]struct {
		cable, radio, since chosen // since: what somebody chose for the two together, one after the other
		want                string
	}{
		"nothing was chosen":                             {nil, nil, nil, ""},
		"the one that goes was off":                      {nil, chosen{off}, nil, "radio off default"},
		"it was off, and then on for all":                {nil, chosen{off}, chosen{on}, "radio off default"},
		"the one that stays was off":                     {chosen{off}, nil, nil, "cable off default"},
		"both are off since":                             {nil, nil, chosen{off}, "cable off default, radio off default"},
		"both are off since, and one was scanned fully":  {nil, chosen{full}, chosen{off}, "cable off default, radio off full"},
		"the one that stays was off, then on, then off":  {chosen{off}, nil, chosen{on, off}, "cable off default, radio off default"},
		"the one that goes was off, then on, then off":   {nil, chosen{off}, chosen{on, off}, "cable off default, radio off default"},
		"both were off, and on again before it's undone": {nil, chosen{full}, chosen{off, on}, "radio on full"},
	} {
		x := newTwoCards(t)
		set := func(id string, list chosen) {
			for _, s := range list {
				if err := x.srv.inventory.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
					return resultsdb.Configure(ctx, tx, "acme", identity.DeviceID(id), s, x.clock.now())
				}); err != nil {
					t.Fatal(err)
				}
			}
		}
		set(x.cable, tt.cable)
		set(x.radio, tt.radio)
		x.merged()
		set(x.cable, tt.since)
		x.undo()
		x.want(name, x.list(`SELECT device_id || CASE WHEN off THEN ' off ' ELSE ' on ' END || profile FROM enrichment_settings ORDER BY (device_id = $1) DESC`, x.cable), tt.want)
	}
}

// ends has an announcement end at an address, as ingest does it. The history has no room for it.
func (x *twoCards) ends(ip, instance string) {
	x.t.Helper()
	x.clock.advance(time.Minute)
	if err := x.srv.inventory.Update(x.t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		var a inventory.Announced
		if err := tx.QueryRow(ctx, `DELETE FROM passive_services WHERE org_id = 'acme' AND ip = $1::text::inet AND instance = $2 RETURNING device_id, protocol, transport, port, instance, address_space_id, ip, last_seen`, ip, instance).
			Scan(&a.Device, &a.Protocol, &a.Transport, &a.Port, &a.Instance, &a.Space, &a.IP, &a.Last); err != nil {
			return err
		}
		return tx.Ended(ctx, []inventory.Announced{a})
	}); err != nil {
		x.t.Fatal(err)
	}
}

// What one of them takes back while they're one ends for that one, and not for the other one, which has announced the same
// at its own address.
func TestIntegrationUndoneMergeKnowsWhoTookItBack(t *testing.T) {
	t.Parallel()
	goodbye := func(x *twoCards, ip, mac string) {
		if err := x.srv.inventory.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			return tx.Goodbye(ctx, "mdns", "lan", "den", []netip.Addr{netip.MustParseAddr(ip)}, mac, x.clock.now())
		}); err != nil {
			t.Fatal(err)
		}
	}
	const cableHas, radioHas, stranger = "cable " + wiredIP, "radio " + wirelessIP, "00:00:5e:00:53:99"
	for name, tt := range map[string]struct {
		cable, radio bool // who had announced it before
		do           func(x *twoCards)
		want         string
	}{
		"the one that stays, after it had taken the other one's place": {false, true, func(x *twoCards) { x.announces(x.cable, wiredIP, "den", nil); x.ends(wiredIP, "den") }, radioHas},
		"the one that goes, after it had taken the other one's place":  {true, false, func(x *twoCards) { x.announces(x.cable, wirelessIP, "den", nil); x.ends(wirelessIP, "den") }, cableHas},
		"the one that goes, its own":                                   {false, true, func(x *twoCards) { x.ends(wirelessIP, "den") }, ""},
		"the one that stays, its own":                                  {true, false, func(x *twoCards) { x.ends(wiredIP, "den") }, ""},
		"the one that goes, though the other one's is what's there": {true, true, func(x *twoCards) {
			x.announces(x.cable, wiredIP, "den", nil)
			goodbye(x, wirelessIP, wireless)
		}, cableHas},
		"somebody else, in its name": {true, true, func(x *twoCards) {
			x.announces(x.cable, wiredIP, "den", nil)
			goodbye(x, wirelessIP, stranger)
		}, cableHas + ", " + radioHas},
		"both, one after the other": {true, true, func(x *twoCards) {
			x.announces(x.cable, wiredIP, "den", nil)
			x.ends(wiredIP, "den")
			x.announces(x.cable, wirelessIP, "den", nil)
			x.ends(wirelessIP, "den")
		}, ""},
	} {
		x := newTwoCards(t)
		both := []host{{mac: wired, ip: wiredIP}, {mac: wireless, ip: wirelessIP}}
		x.sees("acme", x.clock.now(), both...)
		if tt.cable {
			x.announces(x.cable, wiredIP, "den", nil)
		}
		if tt.radio {
			x.announces(x.radio, wirelessIP, "den", nil)
		}
		x.merged()
		x.sees("acme", x.clock.now(), both...)
		tt.do(x)
		x.sees("acme", x.clock.now(), both...)
		if err := x.srv.inventory.ForgetMerged(t.Context(), "acme", x.clock.now().Add(15*24*time.Hour), x.clock.now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		x.undo()
		x.want(name, x.list(`SELECT device_id || ' ' || host(ip) FROM passive_services ORDER BY ip`), tt.want)
	}
}

// What's noted while three are one counts for the merge below too, also if the one on top had nothing announced.
func TestIntegrationUndoneMergeHandsDownWhatEnded(t *testing.T) {
	t.Parallel()
	x := newTwoCards(t)
	const dockMAC, dockIP = "00:00:5e:00:53:a3", "10.0.0.24"
	all := []host{{mac: dockMAC, ip: dockIP}, {mac: wireless, ip: wirelessIP}, {mac: wired, ip: wiredIP}}
	x.sees("acme", x.clock.now(), all...)
	dock := x.having("acme", dockMAC)
	x.announces(dock, dockIP, "den", nil)
	x.clock.advance(time.Minute)
	x.announces(x.radio, wirelessIP, "den", nil)
	inner := call(t, x.admin.same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: x.radio, OtherDeviceId: dock})
	x.ends(wirelessIP, "den")
	x.clock.advance(time.Minute)
	x.merged()
	x.want("what the newer record has", x.list(`SELECT coalesce(nullif(record -> 'Announced', 'null'), '[]')::text FROM device_decisions WHERE decision_id = $1`, x.merge), "[]")
	x.sees("acme", x.clock.now(), all...)
	if err := x.srv.inventory.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		return tx.Goodbye(ctx, "mdns", "lan", "den", []netip.Addr{netip.MustParseAddr(dockIP)}, dockMAC, x.clock.now())
	}); err != nil {
		t.Fatal(err)
	}
	x.undo()
	x.clock.advance(time.Minute)
	call(t, x.admin.same().UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: inner.GetDecisionId()})
	x.want("what comes back", x.list(`SELECT host(ip) FROM passive_services`), "")
}

// What one of three has taken back goes with it. It says nothing about the one that was merged before.
func TestIntegrationUndoneMergeTakesItsEndingsAlong(t *testing.T) {
	t.Parallel()
	x := newTwoCards(t)
	const dockMAC, dockIP = "00:00:5e:00:53:a3", "10.0.0.24"
	all := []host{{mac: dockMAC, ip: dockIP}, {mac: wireless, ip: wirelessIP}, {mac: wired, ip: wiredIP}}
	x.sees("acme", x.clock.now(), all...)
	dock := x.having("acme", dockMAC)
	x.announces(dock, dockIP, "den", nil)
	x.clock.advance(time.Minute)
	first := call(t, x.admin.same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: x.cable, OtherDeviceId: dock})
	x.clock.advance(time.Minute)
	x.announces(x.cable, wiredIP, "den", nil)
	x.clock.advance(time.Minute)
	x.announces(x.radio, wirelessIP, "den", nil)
	x.sees("acme", x.clock.now(), all...)
	x.clock.advance(time.Minute)
	x.merged()
	x.want("while they're one", x.list(`SELECT host(ip) FROM passive_services`), wirelessIP)
	x.ends(wirelessIP, "den")
	x.sees("acme", x.clock.now(), all...)
	x.undo()
	x.want("once the newer one is undone", x.list(`SELECT device_id || ' ' || host(ip) FROM passive_services`), "cable "+wiredIP)
	x.clock.advance(time.Minute)
	call(t, x.admin.same().UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: first.GetDecisionId()})
	x.want("once both are", strings.ReplaceAll(x.list(`SELECT device_id || ' ' || host(ip) FROM passive_services ORDER BY ip`), dock, "dock"), "cable "+wiredIP+", dock "+dockIP)
}

// If nobody answers for a service any more, that can come up long after its device has left the address. It's about what was
// announced there, whoever has the address by then.
func TestIntegrationUndoneMergeAfterNobodyAnswered(t *testing.T) {
	t.Parallel()
	for _, taken := range []bool{false, true} {
		x := newTwoCards(t)
		x.sees("acme", x.clock.now(), host{mac: wired, ip: wiredIP}, host{mac: wireless, ip: wirelessIP})
		x.announces(x.cable, wiredIP, "den", nil)
		x.clock.advance(time.Second)
		x.sees("acme", x.clock.now(), host{mac: wireless, ip: wirelessIP}) // who announces something is there
		x.announces(x.radio, wirelessIP, "den", nil)
		x.merged()
		x.sees("acme", x.clock.now(), host{mac: wired, ip: wiredIP})
		if taken {
			x.at("00:00:5e:00:53:99", wirelessIP)
		} else {
			x.exec(`UPDATE bindings SET closed_at = last_observed, close_reason = 'absent', relevant_until = last_observed WHERE ip = $1::text::inet`, wirelessIP)
		}
		x.clock.advance(time.Hour)
		if err := x.srv.inventory.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			return tx.Goodbye(ctx, "mdns", "lan", "den", []netip.Addr{netip.MustParseAddr(wirelessIP)}, nil, x.clock.now())
		}); err != nil {
			t.Fatal(err)
		}
		x.ends(wirelessIP, "den")
		x.undo()
		x.want("what comes back", x.list(`SELECT device_id || ' ' || host(ip) FROM passive_services`), "cable "+wiredIP)
	}
}

// A MAC address can be one device's in one address space and another one's in the others. Then what answers where the
// device is read isn't the one that goes.
func TestIntegrationUndoneMergeOfACloneThatIsReadElsewhere(t *testing.T) {
	t.Parallel()
	x := newTwoCards(t)
	x.sees("acme", x.clock.now(), host{mac: wired, ip: wiredIP}, host{mac: wireless, ip: wirelessIP})
	x.exec(`UPDATE device_macs SET address_space_id = 'lab' WHERE org_id = 'acme' AND mac = $1::text::macaddr`, wireless)
	x.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id, presence) SELECT org_id, mac, '', $2, presence FROM device_macs WHERE org_id = 'acme' AND mac = $1::text::macaddr`, wireless, x.cable)
	x.exec(`UPDATE bindings SET device_id = $2 WHERE org_id = 'acme' AND mac = $1::text::macaddr`, wireless, x.cable)
	x.merged()
	x.exec(`UPDATE devices SET kind = 'infrastructure' WHERE device_id = $1`, x.cable)
	x.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ('acme', 'sw', 'Switch', $1::text::inet, 'hq', 'lan', $2)`, wirelessIP, x.cable)
	x.undo()
	x.want("whose it is", x.list(`SELECT address_space_id || ' ' || device_id FROM device_macs WHERE org_id = 'acme' AND mac = $1::text::macaddr ORDER BY 1`, wireless), " cable, lab radio")
}

// A port that comes back with its device keeps the time when it was last seen, however long ago that was. If it's closed
// while the two are one, that's the other one's all the same.
func TestIntegrationUndoneMergeOfAPortThatCameBack(t *testing.T) {
	t.Parallel()
	x := newTwoCards(t)
	x.at(wireless, both)
	seen := x.clock.now()
	x.at(wireless, "10.0.0.51")
	x.at("00:00:5e:00:53:99", both)
	x.clock.advance(30 * 24 * time.Hour)
	x.admin = x.as("acme-admin")
	x.merged()
	x.at(wireless, both)
	x.exec(`INSERT INTO active_service_history (org_id, address_space_id, ip, transport, port, device_id, protocol, product, version, data, service, worker_id, since, last_seen, ended_at, end_reason)
		VALUES ('acme', 'lan', $1::text::inet, 'tcp', 22, $2, '', '', '', '', '', 'w1', $3, $3, $4, 'closed')`, both, x.cable, seen, x.clock.now())
	x.undo()
	x.want("whose port it was", x.list(`SELECT device_id FROM active_service_history`), "radio")
}

// A switch that's out of service isn't read at its last address any more, so it doesn't matter who answers there.
func TestIntegrationUndoneMergeOfWhatIsOutOfService(t *testing.T) {
	t.Parallel()
	x := newTwoCards(t)
	x.sees("acme", x.clock.now(), host{mac: wired, ip: wiredIP}, host{mac: wireless, ip: wirelessIP})
	x.merged()
	x.exec(`UPDATE devices SET kind = 'infrastructure' WHERE device_id = $1`, x.cable)
	x.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id, out_of_service_at) VALUES ('acme', 'sw', 'Switch', $1::text::inet, 'hq', 'lan', $2, $3)`, wirelessIP, x.cable, x.clock.now())
	x.undo()
	x.want("whose it is", x.list(`SELECT device_id FROM device_macs WHERE org_id = 'acme' AND mac = $1::text::macaddr`, wireless), "radio")
}

// The merged device is read as a switch, at an address where the other one answers. Then that's what is being read. And
// if it answers somewhere else, no reading merges the two again.
func TestIntegrationUndoneMergeOfWhatIsReadNow(t *testing.T) {
	t.Parallel()
	x := newTwoCards(t)
	x.sees("acme", x.clock.now(), host{mac: wired, ip: wiredIP}, host{mac: wireless, ip: wirelessIP})
	x.merged()
	x.exec(`UPDATE devices SET kind = 'infrastructure' WHERE device_id = $1`, x.cable)
	x.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ('acme', 'sw', 'Switch', $1::text::inet, 'hq', 'lan', $2)`, wirelessIP, x.cable)
	refused(t, "undoing it while the other one is what's read", x.admin.same().UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: x.merge}, connect.CodeFailedPrecondition, "stop reading it there first")
	x.exec(`UPDATE infrastructure_devices SET address = $1::text::inet`, wiredIP)
	x.undo()
	m := []identity.MAC{identity.MustParseMAC(wired), identity.MustParseMAC(wireless)}
	for range 2 {
		x.clock.advance(time.Hour)
		now := x.clock.now()
		p := identity.Poll{Org: "acme", Device: identity.DeviceID(x.cable), Space: "lan", Site: "hq", Name: "Switch", At: now, MACs: m, Interfaces: now, Addresses: now, New: true,
			Seen: map[identity.MAC]identity.Seen{m[0]: {Answering: now, Anywhere: true, Listed: true}, m[1]: {Answering: now, Anywhere: true, Listed: true}}}
		if err := x.srv.inventory.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			st, err := x.srv.engine.LoadPoll(ctx, tx, p)
			if err != nil {
				return err
			}
			_, ch, err := x.srv.engine.ApplyPoll(st, p, now)
			if err != nil {
				return err
			}
			return tx.Write(ctx, ch)
		}); err != nil {
			t.Fatal(err)
		}
	}
	x.want("who it is after two readings", strings.Join([]string{x.having("acme", wired), x.having("acme", wireless)}, " "), x.cable+" "+x.radio)
}

// Splitting off what a merge brought undoes it, and taking that back merges them again. If one of them is a part of a third
// device by then, that one would come along, so it comes first.
func TestIntegrationSplitIsNotTakenBackWithAThirdDevice(t *testing.T) {
	t.Parallel()
	x := newTwoCards(t)
	x.sees("acme", x.clock.now(), host{mac: "00:00:5e:00:53:a3", ip: "10.0.0.24"})
	third := x.having("acme", "00:00:5e:00:53:a3")
	x.merged()
	same := x.admin.same()
	split := call(t, same.SplitDevice, &apiv1.SplitDeviceRequest{DeviceId: x.cable, Off: &apiv1.SplitOff{Macs: []*apiv1.SplitOff_Mac{{Mac: wireless}}}})
	x.clock.advance(time.Minute)
	m := call(t, same.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: third, OtherDeviceId: x.radio})
	x.clock.advance(time.Minute)
	req := &apiv1.UndoDecisionRequest{DecisionId: split.GetDecisionId()}
	refused(t, "taking the split back", same.UndoDecision, req, connect.CodeFailedPrecondition, "undo that first")
	if d := call(t, same.ListDecisions, &apiv1.ListDecisionsRequest{DeviceId: x.cable}).GetDecisions(); len(d) != 1 || d[0].GetCanUndo() {
		t.Errorf("the page offers %v", d)
	}
	call(t, same.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: m.GetDecisionId()})
	call(t, same.UndoDecision, req)
	x.want("who's one then", strings.Join([]string{x.having("acme", wireless), x.having("acme", "00:00:5e:00:53:a3")}, " "), x.cable+" "+third)
}

// On a day while they were one, only the one that was seen is known to have been there. For the other one, nobody can say.
func TestIntegrationUndoneMergeOnWhichDays(t *testing.T) {
	t.Parallel()
	x := newTwoCards(t)
	x.exec(`INSERT INTO device_days (org_id, day, device_id) SELECT 'acme', $1::date, d FROM unnest($2::text[]) d ON CONFLICT DO NOTHING`, x.clock.now(), []string{x.cable, x.radio})
	x.merged()
	first := x.clock.now()
	for range 3 {
		x.clock.advance(24 * time.Hour)
		x.sees("acme", x.clock.now(), host{mac: wireless, ip: wirelessIP})
	}
	x.undo()
	days := func(id string) string {
		return x.list(`SELECT (day - $2::date)::text FROM device_days WHERE org_id = 'acme' AND device_id = $1 AND day >= $2::date ORDER BY day`, id, first)
	}
	x.want("the one that was seen", days(x.radio), "0, 1, 2, 3")
	x.want("the other one", days(x.cable), "0")
	x.watches("east", 60)
	for id, want := range map[string]string{x.cable: "???", x.radio: "SSS"} {
		if got := x.admin.days(id, 3); got != want {
			t.Errorf("the last days of %s are %s, want %s", id, got, want)
		}
	}
}

// Somebody who undoes a merge and evidence that arrives lock the same things in the same order.
func TestIntegrationUndoneMergeTakesTurnsWithEvidence(t *testing.T) {
	t.Parallel()
	x := newTwoCards(t)
	x.at(wired, both)
	x.at(wireless, both) // the cable's is over by now, so it's only in the record
	x.merged()
	tx, err := x.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	var me int32
	if err := tx.QueryRow(t.Context(), `SELECT pg_backend_pid() FROM addresses WHERE org_id = 'acme' AND ip = $1::text::inet FOR UPDATE`, both).Scan(&me); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := x.admin.same().UndoDecision(t.Context(), connect.NewRequest(&apiv1.UndoDecisionRequest{DecisionId: x.merge}))
		done <- err
	}()
	for waiting := false; !waiting; time.Sleep(5 * time.Millisecond) {
		select {
		case err := <-done:
			t.Fatalf("it didn't wait for the address (%v)", err)
		default:
		}
		if err := x.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY (pg_blocking_pids(pid)))`, me).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	// If undoing it had the devices already, this would never end.
	if _, err := tx.Exec(t.Context(), `SET LOCAL lock_timeout = '5s'`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), `SELECT FROM devices WHERE org_id = 'acme' AND device_id = ANY ($1) FOR UPDATE`, []string{x.cable, x.radio}); err != nil {
		t.Errorf("evidence can't have the devices: %v", err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// A merge from before records were kept can be undone as before.
func TestIntegrationUndoneMergeWithoutARecord(t *testing.T) {
	t.Parallel()
	x := newTwoCards(t)
	x.merged()
	x.exec(`UPDATE device_decisions SET record = NULL`)
	x.undo()
	if got := []string{x.having("acme", wired), x.having("acme", wireless)}; !slices.Equal(got, []string{x.cable, x.radio}) {
		t.Errorf("they're %v", got)
	}
	x = newTwoCards(t)
	x.merged()
	x.exec(`UPDATE device_decisions SET record = jsonb_set(record, '{Version}', '99')`)
	refused(t, "undoing a merge by a newer version", x.admin.same().UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: x.merge}, connect.CodeFailedPrecondition, "newer version")
}

// What people said about the maker, the model and the system of either device is there again once a merge is undone,
// whatever they did to the whole meanwhile. What they changed since stays with the one that stayed.
func TestIntegrationUndoneMergeKeepsCorrections(t *testing.T) {
	t.Parallel()
	t.Run("choosing the inherited answer again", func(t *testing.T) {
		t.Parallel()
		x := newTwoCards(t)
		choose := func(id, key string) {
			x.clock.advance(time.Second)
			call(t, x.admin.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: id, ReverseProxy: proto.String(key)})
		}
		choose(x.radio, "no")
		x.merged()
		choose(x.cable, "caddy")
		choose(x.cable, "no")
		x.undo()
		for _, id := range []string{x.cable, x.radio} {
			x.want(id, x.list(`SELECT value FROM device_fact_choices_now WHERE org_id = 'acme' AND device_id = $1 AND fact = 'reverse_proxy'`, id), "no")
		}
	})
	for name, tc := range map[string]struct {
		first, meanwhile *apiv1.UpdateDeviceRequest // about the one that stays
		record           string                     // what happens to what was written down when they were merged
		merged           string
		stays, goes      string
	}{
		"nothing":               {nil, nil, "", "maker Acme Radios, model B-1, os debian", "", "maker Acme Radios, model B-1, os debian"},
		"a correction":          {nil, &apiv1.UpdateDeviceRequest{Model: proto.String("C-3")}, "", "maker Acme Radios, model C-3, os debian", "model C-3", "maker Acme Radios, model B-1, os debian"},
		"a clearing":            {nil, &apiv1.UpdateDeviceRequest{Maker: proto.String(""), System: proto.String("")}, "", "model B-1", "", "maker Acme Radios, model B-1, os debian"},
		"both had one":          {&apiv1.UpdateDeviceRequest{Maker: proto.String("Acme Cables")}, nil, "", "maker Acme Cables, model B-1, os debian", "maker Acme Cables", "maker Acme Radios, model B-1, os debian"},
		"both, and a clearing":  {&apiv1.UpdateDeviceRequest{Maker: proto.String("Acme Cables")}, &apiv1.UpdateDeviceRequest{Maker: proto.String("")}, "", "model B-1, os debian", "", "maker Acme Radios, model B-1, os debian"},
		"a version from before": {nil, &apiv1.UpdateDeviceRequest{Model: proto.String("C-3")}, `DELETE FROM device_fact_choices WHERE device_id = $1`, "model C-3", "model C-3", "maker Acme Radios, model B-1, os debian"},
		"a record from before":  {nil, &apiv1.UpdateDeviceRequest{Model: proto.String("C-3")}, `UPDATE device_decisions SET said = said #- '{device,facts}' #- '{other,facts}' #- '{merged,facts}' WHERE other_device_id = $1`, "maker Acme Radios, model C-3, os debian", "model C-3", "maker Acme Radios, model B-1, os debian"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := newTwoCards(t)
			says := func(id string, r *apiv1.UpdateDeviceRequest) {
				t.Helper()
				if r != nil {
					r.DeviceId = id
					call(t, x.admin.devices().UpdateDevice, r)
				}
			}
			facts := func(id string) string {
				t.Helper()
				return x.list(`SELECT fact || ' ' || value FROM device_facts_now WHERE org_id = 'acme' AND device_id = $1 ORDER BY fact`, id)
			}
			says(x.radio, &apiv1.UpdateDeviceRequest{Maker: proto.String("Acme Radios"), Model: proto.String("B-1"), System: proto.String("debian")})
			says(x.cable, tc.first)
			x.merged()
			says(x.cable, tc.meanwhile)
			if tc.record != "" {
				if _, err := x.db.Owner(t).Exec(t.Context(), tc.record, x.radio); err != nil {
					t.Fatal(err)
				}
			}
			x.want("merged", facts(x.cable), tc.merged)
			x.undo()
			x.want("the one that stayed", facts(x.cable), tc.stays)
			x.want("the one that's back", facts(x.radio), tc.goes)
			x.want("what's set aside", x.list(`SELECT device_id FROM device_fact_choices WHERE set_aside`), "")
		})
	}
}
