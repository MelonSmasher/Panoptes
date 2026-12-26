//go:build integration

package api

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Panoptes has found out that two devices are gear that it reads: one with a MAC address, and one that's only an address. What
// people said about them and what was found there goes along, everybody sees that nobody has decided it, and undoing it gives
// each of them its own back.
func TestIntegrationWhatTurnedOutToBeGear(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	const farIP = "10.0.9.1"
	at := f.clock.now().Add(-time.Hour)
	f.sees("acme", at, host{mac: wired, ip: wiredIP}, host{ip: farIP})
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'gear', 1, 'infrastructure', 'active', $1, false, 'hq', $1, $1, $1)`, at)
	known, far := f.having("acme", wired), f.having("acme", farIP)
	b := f.as("acme-member")
	call(t, b.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: known, Name: proto.String("Way out"), Tags: &apiv1.UpdateDeviceRequest_Tags{Tags: []string{"core"}}, Notes: proto.String("in the cellar"), Type: proto.String("router"), Maker: proto.String("Example Networks")})
	f.expectUserEdit(known)
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, product, version, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', b.ip, 'tcp', 22, b.generation, b.device_id, 'OpenSSH', '9.6', '', 'w', $1, $1, $1 FROM bindings b`, at)
	wasKnown, wasFar := f.told(known), f.told(far)
	services := func(id string) (n int) {
		t.Helper()
		if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM active_services s JOIN bindings b USING (org_id, address_space_id, ip, generation) WHERE s.org_id = 'acme' AND b.closed_at IS NULL AND b.device_id = $1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for id, because := range map[string]inventory.Because{
		known: {MAC: wired, Engine: "x", HeardBy: "y", At: []inventory.At{{Space: "lan", IP: netip.MustParseAddr(wiredIP)}}},
		far:   {Engine: "x", HostKey: "z", At: []inventory.At{{Space: "lan", IP: netip.MustParseAddr(farIP)}}},
	} {
		if err := f.srv.inventory.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			return tx.Join(ctx, f.srv.engine, "gear", identity.DeviceID(id), because, f.clock.now())
		}); err != nil {
			t.Fatal(err)
		}
		f.clock.advance(time.Minute)
	}
	for _, id := range []string{known, far} { // links to either lead there
		if d, err := b.device(id); err != nil || d.GetDeviceId() != "gear" {
			t.Errorf("%s leads to %v (%v)", id, d, err)
		}
	}
	if got := f.told("gear"); !strings.Contains(got, `tags [core], notes "in the cellar"`) || !strings.HasPrefix(got, "Way out:") || !strings.HasSuffix(got, `type "router"`) {
		t.Errorf("the gear is %s", got)
	}
	maker := func(id string) string {
		t.Helper()
		o, err := outlineOf(t.Context(), f.pool, "acme", id)
		if err != nil {
			t.Fatal(err)
		}
		return o.facts["maker"]
	}
	if got := maker("gear"); got != "Example Networks" {
		t.Errorf("the gear is made by %q", got)
	}
	if n := services("gear"); n != 2 {
		t.Errorf("the gear has %d of the services", n)
	}
	list := call(t, b.same().ListDecisions, &apiv1.ListDecisionsRequest{DeviceId: "gear"}).GetDecisions()
	if len(list) != 2 {
		t.Fatalf("the decisions are %v", list)
	}
	for _, d := range list {
		if !d.GetItself() || d.GetDecidedBy() != "" || d.GetMerged() == nil {
			t.Errorf("it's told as %v", d)
		}
	}

	// One about an address that has left the gear isn't shown any more.
	left := func(sql string) int {
		t.Helper()
		f.exec(`UPDATE device_decisions SET because = ` + sql + ` WHERE org_id = 'acme' AND NOT because ? 'mac'`)
		return len(call(t, b.same().ListDecisions, &apiv1.ListDecisionsRequest{DeviceId: "gear"}).GetDecisions())
	}
	if n := left(`jsonb_set(because, '{at,0,left}', '"2028-05-14T12:00:00Z"')`); n != 1 {
		t.Errorf("after the address has left, there are %d", n)
	}
	if n := left(`because #- '{at,0,left}'`); n != 2 {
		t.Errorf("before that, there were %d", n)
	}

	// The newest goes first.
	for range list {
		now := call(t, b.same().ListDecisions, &apiv1.ListDecisionsRequest{DeviceId: "gear"}).GetDecisions()
		if !now[0].GetCanUndo() {
			t.Fatalf("the newest can't be undone: %v", now[0])
		}
		call(t, b.same().UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: now[0].GetDecisionId()})
		f.clock.advance(time.Minute)
	}
	if got := f.told(known); got != wasKnown {
		t.Errorf("the one with a MAC address is\n%s\nwant\n%s", got, wasKnown)
	}
	if got := f.told(far); got != wasFar {
		t.Errorf("the one that's only an address is\n%s\nwant\n%s", got, wasFar)
	}
	if a, b, c := maker("gear"), maker(known), maker(far); a != "" || b != "Example Networks" || c != "" {
		t.Errorf("afterwards, they're made by %q, %q and %q", a, b, c)
	}
	if got := f.told("gear"); !strings.Contains(got, `tags [], notes ""`) || !strings.HasSuffix(got, `type ""`) {
		t.Errorf("afterwards, the gear is %s", got)
	}
	if a, b, c := services("gear"), services(known), services(far); a != 0 || b != 1 || c != 1 {
		t.Errorf("the services are split %d, %d and %d", a, b, c)
	}
	var again bool
	if err := f.pool.QueryRow(t.Context(), `SELECT bool_and(undone_at IS NOT NULL AND decided_by IS NULL) FROM device_decisions WHERE org_id = 'acme' AND kind = 'merge'`).Scan(&again); err != nil || !again {
		t.Errorf("that somebody took it back isn't remembered (%v)", err)
	}
}

// Whoever takes a host out of the gear again by splitting it off gets it back as it was, though Panoptes has found out more about the gear since. That
// has to be taken back for it, and it isn't remembered as wrong. What a person has merged since then is in the way.
func TestIntegrationSplittingOffWhatTurnedOutToBeGear(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	const farIP, port = "10.0.9.1", "00:00:5e:00:53:a3"
	at := f.clock.now().Add(-time.Hour)
	f.sees("acme", at, host{mac: wired, ip: wiredIP}, host{mac: wireless, ip: wirelessIP}, host{mac: port, ip: "10.0.0.23"}, host{ip: farIP})
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'gear', 1, 'infrastructure', 'active', $1, false, 'hq', $1, $1, $1)`, at)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ('acme', 'core', 'core', '10.0.0.1', 'hq', 'lan', 'gear')`)
	known, also, far, theirs := f.having("acme", wired), f.having("acme", port), f.having("acme", farIP), f.having("acme", wireless)
	b := f.as("acme-member")
	call(t, b.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: known, Notes: proto.String("in the cellar")})
	wasKnown, wasAlso, wasFar := f.told(known), f.told(also), f.told(far)
	join := func(id string, because inventory.Because) {
		t.Helper()
		if err := f.srv.inventory.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			return tx.Join(ctx, f.srv.engine, "gear", identity.DeviceID(id), because, f.clock.now())
		}); err != nil {
			t.Fatal(err)
		}
		f.clock.advance(time.Minute)
	}
	join(known, inventory.Because{MAC: wired, Engine: "x", HeardBy: "y", At: []inventory.At{{Space: "lan", IP: netip.MustParseAddr(wiredIP)}}})
	join(far, inventory.Because{Engine: "x", HostKey: "z", At: []inventory.At{{Space: "lan", IP: netip.MustParseAddr(farIP)}}})
	join(also, inventory.Because{MAC: port, Engine: "x", HeardBy: "y", At: []inventory.At{{Space: "lan", IP: netip.MustParseAddr("10.0.0.23")}}})
	off := &apiv1.SplitDeviceRequest{DeviceId: "gear", Off: &apiv1.SplitOff{Macs: []*apiv1.SplitOff_Mac{{Mac: wired}}}}

	// Only to look at, and it changes nothing.
	before := (&stage{fixture: f}).everything()
	call(t, b.same().PreviewSplit, &apiv1.PreviewSplitRequest{DeviceId: "gear", Off: off.Off})
	if diff := cmp.Diff(before, (&stage{fixture: f}).everything()); diff != "" {
		t.Errorf("a preview has changed something:\n%s", diff)
	}

	merged := call(t, b.same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: "gear", OtherDeviceId: theirs})
	f.clock.advance(time.Minute)
	for _, d := range call(t, b.same().ListDecisions, &apiv1.ListDecisionsRequest{DeviceId: "gear"}).GetDecisions() {
		if d.GetCanUndo() != (d.GetDecisionId() == merged.GetDecisionId()) {
			t.Errorf("whether it can be undone: %v", d)
		}
	}
	call(t, b.same().UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: merged.GetDecisionId()})
	f.clock.advance(time.Minute)
	for _, d := range call(t, b.same().ListDecisions, &apiv1.ListDecisionsRequest{DeviceId: "gear"}).GetDecisions() {
		if !d.GetCanUndo() {
			t.Errorf("it can't be undone: %v", d)
		}
	}

	if got := call(t, b.same().SplitDevice, off).GetNewDeviceId(); got != known {
		t.Errorf("it's %s, want %s", got, known)
	}
	if got := f.told(known); got != wasKnown {
		t.Errorf("the one with a MAC address is\n%s\nwant\n%s", got, wasKnown)
	}
	if got := f.told(far); got != wasFar {
		t.Errorf("the one that's only an address is\n%s\nwant\n%s", got, wasFar)
	}
	if got := f.told(also); got != wasAlso {
		t.Errorf("the other one with a MAC address is\n%s\nwant\n%s", got, wasAlso)
	}
	var marked []string // nobody has decided anything about the others, so the next reading can have them again
	if err := f.pool.QueryRow(t.Context(), `SELECT array_agg(mac::text) FROM device_macs WHERE org_id = 'acme' AND by_hand AND mac IN ($1::text::macaddr, $2::text::macaddr)`, wired, port).Scan(&marked); err != nil || !slices.Equal(marked, []string{wired}) {
		t.Errorf("marked as decided are %v (%v)", marked, err)
	}
	var how []string
	if err := f.pool.QueryRow(t.Context(), `SELECT array_agg(other_device_id || ' ' || (because ? 'along') ORDER BY decided_at) FROM device_decisions WHERE org_id = 'acme' AND decided_by IS NULL AND undone_at IS NOT NULL`).Scan(&how); err != nil {
		t.Fatal(err)
	}
	if want := []string{known + " false", far + " true", also + " true"}; !slices.Equal(how, want) {
		t.Errorf("what's remembered is %v, want %v", how, want)
	}
}
