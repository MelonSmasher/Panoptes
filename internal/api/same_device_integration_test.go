//go:build integration

package api

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	resultsdb "github.com/melonsmasher/panoptes/internal/results"
)

func (b *browser) same() apiv1connect.SameDeviceServiceClient {
	return apiv1connect.NewSameDeviceServiceClient(b, b.f.web.URL)
}

// host is one that's seen by its MAC address, or at an address where nobody sees one.
type host struct {
	mac, ip string
	// name is what it calls itself, and says how: dhcp if it's empty.
	name string
	says identity.NameSource
	// site is hq if it's empty.
	site identity.SiteID
}

// sees has the inventory take in what an eye has seen, the way that ingest does.
func (f *fixture) sees(org string, at time.Time, hosts ...host) {
	f.t.Helper()
	b := identity.Batch{Org: identity.OrgID(org), Now: at}
	for _, h := range hosts {
		if h.site == "" {
			h.site = "hq"
		}
		if h.says == "" {
			h.says = identity.NameDHCP
		}
		o := identity.Observation{
			Space: "lan", Site: h.site, Link: "eth0", Method: identity.MethodARPSweep, Reporter: "east",
			ObservedAt: at, ReceivedAt: at, Interval: 30 * time.Minute, IP: netip.MustParseAddr(h.ip),
		}
		n := identity.NameObservation{Space: "lan", Source: h.says, Name: h.name, Reporter: "east", ObservedAt: at, ReceivedAt: at}
		if h.mac == "" {
			o.Method, o.NoBindingSource, n.IP = identity.MethodIPSweep, true, o.IP
		} else {
			o.MAC, n.MAC = identity.MustParseMAC(h.mac), identity.MustParseMAC(h.mac)
		}
		b.Observations = append(b.Observations, o)
		if h.name != "" {
			b.Names = append(b.Names, n)
		}
	}
	if err := f.srv.inventory.Update(f.t.Context(), b.Org, func(ctx context.Context, tx *inventory.Tx) error {
		st, err := f.srv.engine.Load(ctx, tx, b)
		if err != nil {
			return err
		}
		ch, err := f.srv.engine.Apply(st, b)
		if err != nil {
			return err
		}
		return tx.Write(ctx, ch)
	}); err != nil {
		f.t.Fatal(err)
	}
}

// having returns the device that has a MAC address, or that's at an address.
func (f *fixture) having(org, address string) (id string) {
	f.t.Helper()
	sql := `SELECT device_id FROM device_macs WHERE org_id = $1 AND mac = $2::text::macaddr`
	if _, err := netip.ParseAddr(address); err == nil {
		sql = `SELECT device_id FROM bindings WHERE org_id = $1 AND ip = $2::text::inet AND closed_at IS NULL`
	}
	if err := f.pool.QueryRow(f.t.Context(), sql, org, address).Scan(&id); err != nil {
		f.t.Fatalf("who has %s: %v", address, err)
	}
	return id
}

const (
	wired, wireless = "00:00:5e:00:53:a1", "00:00:5e:00:53:a2"
	wiredIP         = "10.0.0.21"
	wirelessIP      = "10.0.0.22"
)

// laptop adds one that's there with both of its network cards, and returns the two devices that it is.
func (f *fixture) laptop(org string) (cable, radio string) {
	f.t.Helper()
	f.sees(org, f.clock.now().Add(-time.Hour), host{mac: wired, ip: wiredIP, name: "den-laptop"}, host{mac: wireless, ip: wirelessIP, name: "Den-Laptop.local", says: identity.NameMDNS})
	return f.having(org, wired), f.having(org, wireless)
}

// decided gives acme a laptop that's two devices, one that somebody has made one of, and one with two addresses
// that aren't undone before it's split.
func (s *stage) decided() {
	s.t.Helper()
	s.ids["wired"], s.ids["wireless"] = s.laptop("acme")
	s.sees("acme", s.clock.now().Add(-time.Hour), host{mac: "00:00:5e:00:53:a3", ip: "10.0.0.23"}, host{mac: "00:00:5e:00:53:a4", ip: "10.0.0.24"},
		host{mac: "00:00:5e:00:53:a5", ip: "10.0.0.25"}, host{mac: "00:00:5e:00:53:a6", ip: "10.0.0.26"})
	merge := func(a, b string) *apiv1.MergeDevicesResponse {
		return call(s.t, s.admin.same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: s.having("acme", a), OtherDeviceId: s.having("acme", b)})
	}
	s.ids["merge"] = merge("00:00:5e:00:53:a3", "00:00:5e:00:53:a4").GetDecisionId()
	s.ids["double"] = merge("00:00:5e:00:53:a5", "00:00:5e:00:53:a6").GetDeviceId()
}

// told is what's known about a device, and what people have said about it.
func (f *fixture) told(id string) string {
	f.t.Helper()
	o, err := outlineOf(f.t.Context(), f.pool, "acme", id)
	if err != nil {
		f.t.Fatal(err)
	}
	var macs, ips []string
	for _, m := range o.GetMacAddresses() {
		macs = append(macs, m.GetMac())
	}
	for _, a := range o.GetIpAddresses() {
		ips = append(ips, a.GetIp())
	}
	return fmt.Sprintf("%s: %s, names %v, %v at %v, tags %v, notes %q, known %v, type %q", o.GetDevice().GetName(), o.GetStatus(), o.GetNames(), macs, ips, o.GetTags(), o.GetNotes(), o.GetKnown(), o.GetType())
}

// Consume each bypass so a later operation cannot pass on the earlier edit.
func (f *fixture) expectUserEdit(ids ...string) {
	f.t.Helper()
	for _, id := range ids {
		tag, err := f.pool.Exec(f.t.Context(), `DELETE FROM classify_queue WHERE org_id = 'acme' AND device_id = $1 AND user_edit`, id)
		if err != nil || tag.RowsAffected() != 1 {
			f.t.Errorf("no immediate classification for %s: %v", id, err)
		}
	}
}

func TestIntegrationMergeByHand(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.viewer()
	cable, radio := f.laptop("acme")
	b := f.as("acme-member")
	dev, same := b.devices(), b.same()
	call(t, dev.UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: cable, Name: proto.String("Dana's laptop"), Tags: &apiv1.UpdateDeviceRequest_Tags{Tags: []string{"den", "loan"}}, Notes: proto.String("bought in May")})
	f.expectUserEdit(cable)
	call(t, dev.UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: radio, Known: proto.Bool(true), Tags: &apiv1.UpdateDeviceRequest_Tags{Tags: []string{"wifi", "den"}}, Notes: proto.String("on the guest network"), Type: proto.String("general purpose")})
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, product, version, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', b.ip, 'tcp', 22, b.generation, b.device_id, 'OpenSSH', '9.6', '', 'w', $1, $1, $1 FROM bindings b`, f.clock.now())
	wasCable, wasRadio := f.told(cable), f.told(radio)
	everything := (&stage{fixture: f}).everything
	f.logOf("acme")
	before := everything()

	// A preview says what would come of it, and leaves no trace.
	p := call(t, same.PreviewMerge, &apiv1.PreviewMergeRequest{DeviceId: cable, OtherDeviceId: radio})
	if p.GetDevice().GetDevice().GetId() != cable || p.GetOther().GetDevice().GetId() != radio || p.GetSwapped() || !p.GetBothAtOnce() || len(p.GetMerged().GetMacAddresses()) != 2 ||
		!slices.Equal(p.GetMerged().GetTags(), []string{"den", "loan", "wifi"}) {
		t.Errorf("the preview says %v", p)
	}
	if diff := cmp.Diff(before, everything()); diff != "" {
		t.Errorf("a preview has changed something:\n%s", diff)
	}

	f.clock.advance(time.Minute)
	f.giveReading(cable)
	m := call(t, same.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: radio})
	f.noReading()
	f.expectUserEdit(cable)
	if m.GetDeviceId() != cable {
		t.Errorf("%s stayed, want %s", m.GetDeviceId(), cable)
	}
	merged := `Dana's laptop: STATUS_ACTIVE, names [Dana's laptop den-laptop Den-Laptop.local], [` + wired + ` ` + wireless + `] at [` + wiredIP + ` ` + wirelessIP + `], tags [den loan wifi], notes "bought in May\n\non the guest network", known true, type "general purpose"`
	if got := f.told(cable); got != merged {
		t.Errorf("merged, it's\n%s\nwant\n%s", got, merged)
	}
	for _, id := range []string{cable, radio} { // links to either lead there
		if d, err := b.device(id); err != nil || d.GetDeviceId() != cable {
			t.Errorf("%s leads to %v (%v)", id, d.GetDeviceId(), err)
		}
	}
	list := call(t, same.ListDecisions, &apiv1.ListDecisionsRequest{DeviceId: radio}).GetDecisions()
	if len(list) != 1 || list[0].GetMerged().GetName() != "Den-Laptop.local" || list[0].GetDecidedBy() != "acme-member" || !list[0].GetCanUndo() || !slices.Equal(list[0].GetMacs(), []string{wireless}) {
		t.Errorf("the decisions are %v", list)
	}

	// What's seen of either is the same device's, and that's no news.
	f.clock.advance(20 * time.Minute)
	f.sees("acme", f.clock.now(), host{mac: wired, ip: wiredIP}, host{mac: wireless, ip: "10.0.0.23", name: "Den-Laptop.local", says: identity.NameMDNS})
	if f.having("acme", wireless) != cable || f.having("acme", "10.0.0.23") != cable {
		t.Error("the next evidence has undone it")
	}

	// Somebody edits it meanwhile. That stays, and the rest goes back to whom it was about.
	call(t, dev.UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: cable, Tags: &apiv1.UpdateDeviceRequest_Tags{Tags: []string{"den", "loan", "wifi", "new"}}, Notes: proto.String("bought in May, for Dana")})
	f.giveReading(cable)
	u := call(t, same.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: m.GetDecisionId()})
	f.noReading()
	f.expectUserEdit(cable, radio)
	if !slices.Equal(u.GetDeviceIds(), []string{cable, radio}) {
		t.Errorf("undoing it leaves %q", u.GetDeviceIds())
	}
	if want := strings.NewReplacer("[den loan]", "[den loan new]", "in May", "in May, for Dana").Replace(wasCable); f.told(cable) != want {
		t.Errorf("after it's undone, the first is\n%s\nwant\n%s", f.told(cable), want)
	}
	if want := strings.Replace(wasRadio, wirelessIP, wirelessIP+" 10.0.0.23", 1); f.told(radio) != want {
		t.Errorf("after it's undone, the second is\n%s\nwant\n%s", f.told(radio), want)
	}
	var services string
	if err := f.pool.QueryRow(t.Context(), `SELECT string_agg(host(ip) || ' ' || (device_id = $1), ', ' ORDER BY ip) FROM active_services`, cable).Scan(&services); err != nil || services != wiredIP+" true, "+wirelessIP+" false" {
		t.Errorf("the services are %s (%v)", services, err)
	}
	if list := call(t, same.ListDecisions, &apiv1.ListDecisionsRequest{DeviceId: cable}).GetDecisions(); len(list) != 0 {
		t.Errorf("after that, there are the decisions %v", list)
	}
	refused(t, "undoing it twice", same.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: m.GetDecisionId()}, connect.CodeFailedPrecondition, "undone already")
	var marked int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM device_macs WHERE by_hand`).Scan(&marked); err != nil || marked != 0 {
		t.Errorf("%d addresses are still marked (%v), though nobody has decided anything", marked, err)
	}
	log := f.logOf("acme")
	want := []string{
		`user acme-member 127.0.0.1 device.merged ` + cable + ` Dana's laptop {"other": "Den-Laptop.local", "addresses": "` + wireless + `"}`,
		`user acme-member 127.0.0.1 device.decision_undone ` + cable + ` Dana's laptop {"was": "merge", "other": "Den-Laptop.local", "addresses": "` + wireless + `"}`,
	}
	log = slices.DeleteFunc(log, func(line string) bool {
		return !strings.Contains(line, "device.merged") && !strings.Contains(line, "undone")
	})
	if !slices.Equal(log, want) {
		t.Errorf("the log says\n%s\nwant\n%s", strings.Join(log, "\n"), strings.Join(want, "\n"))
	}
}

func TestIntegrationSplitByHand(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	cable, radio := f.laptop("acme")
	f.sees("acme", f.clock.now().Add(-time.Hour), host{ip: "10.0.0.30"})
	quiet := f.having("acme", "10.0.0.30")
	same := f.as("acme-admin").same()
	call(t, same.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: radio})
	f.clock.advance(time.Second)
	// Nobody knows a MAC address of the third, so only the other way round is possible.
	q := &apiv1.PreviewMergeRequest{DeviceId: quiet, OtherDeviceId: cable}
	if p := call(t, same.PreviewMerge, q); !p.GetSwapped() || p.GetDevice().GetDevice().GetId() != cable || p.GetMerged().GetDevice().GetId() != cable {
		t.Errorf("merging a device into an address gives %v", p)
	}
	if got := call(t, same.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: quiet, OtherDeviceId: cable}).GetDeviceId(); got != cable {
		t.Errorf("%s stayed, want %s", got, cable)
	}
	f.clock.advance(time.Second)
	part := "nobody yet" // what's split off below
	// says is what people decided about a device, as its timeline has it, the oldest first.
	says := func(id string) (list []string) {
		names := strings.NewReplacer(cable, "cable", radio, "radio", quiet, "quiet", part, "part")
		for _, e := range call(t, f.as("acme-admin").devices().ListTimeline, &apiv1.ListTimelineRequest{DeviceId: id}).GetEntries() {
			if e.GetMerged() != nil {
				t.Errorf("the timeline of %s says twice that %s was merged", names.Replace(id), names.Replace(e.GetMerged().GetDeviceId()))
			}
			if d := e.GetDecided(); d != nil {
				m := d.ProtoReflect()
				what := m.WhichOneof(m.Descriptor().Oneofs().ByName("what"))
				other := m.Get(what).Message().Interface().(*apiv1.Named)
				line := fmt.Sprintf("%s %s %s (%s)", d.GetBy(), what.Name(), names.Replace(other.GetId()), other.GetName())
				if d.GetUndone() {
					line += " undone"
				}
				list = append(list, line)
			}
		}
		slices.Reverse(list)
		return list
	}
	told := func(when, id string, want ...string) {
		t.Helper()
		if got := says(id); !slices.Equal(got, want) {
			t.Errorf("%s, the timeline says\n  %s\nwant\n  %s", when, strings.Join(got, "\n  "), strings.Join(want, "\n  "))
		}
	}
	told("merged", quiet, "acme-admin merged  (Den-Laptop.local)", "acme-admin merged  (10.0.0.30)")

	mac := func(list ...string) (off *apiv1.SplitOff) {
		off = &apiv1.SplitOff{}
		for _, m := range list {
			off.Macs = append(off.Macs, &apiv1.SplitOff_Mac{Mac: m})
		}
		return off
	}
	at := func(list ...string) (off *apiv1.SplitOff) {
		off = &apiv1.SplitOff{}
		for _, ip := range list {
			off.Addresses = append(off.Addresses, &apiv1.SplitOff_Address{Ip: ip, AddressSpaceId: "lan"})
		}
		return off
	}
	for _, c := range []struct {
		what, says string
		off        *apiv1.SplitOff
		code       connect.Code
	}{
		{"nothing", "say what", nil, connect.CodeInvalidArgument},
		{"nonsense", "isn't a MAC address", mac("x"), connect.CodeInvalidArgument},
		{"nonsense", "isn't an IP address", at("10.0.0.300"), connect.CodeInvalidArgument},
		{"everything", "nothing would be left", mac(wired, wireless), connect.CodeFailedPrecondition},
		{"somebody else's", "doesn't have all of that", mac("00:00:5e:00:53:99"), connect.CodeFailedPrecondition},
		{"an address with a MAC address", "doesn't have all of that", at(wirelessIP), connect.CodeFailedPrecondition},
	} {
		refused(t, "previewing a split of "+c.what, same.PreviewSplit, &apiv1.PreviewSplitRequest{DeviceId: cable, Off: c.off}, c.code, c.says)
		refused(t, "splitting off "+c.what, same.SplitDevice, &apiv1.SplitDeviceRequest{DeviceId: cable, Off: c.off}, c.code, c.says)
	}

	p := call(t, same.PreviewSplit, &apiv1.PreviewSplitRequest{DeviceId: cable, Off: mac(wireless)})
	if len(p.GetLeft().GetMacAddresses()) != 1 || p.GetOff().GetDevice().GetId() != "" || p.GetOff().GetIpAddresses()[0].GetIp() != wirelessIP || len(p.GetLeft().GetIpAddresses()) != 2 {
		t.Errorf("the preview says %v", p)
	}
	f.giveReading(cable)
	x := call(t, same.SplitDevice, &apiv1.SplitDeviceRequest{DeviceId: cable, Off: mac(wireless)})
	f.noReading()
	f.expectUserEdit(cable, x.GetNewDeviceId())
	if id := f.having("acme", wireless); id != x.GetNewDeviceId() || id == radio || id == cable {
		t.Errorf("%s has the wireless card, want the new one %s", id, x.GetNewDeviceId())
	}
	// The next evidence doesn't put them together, and nobody is asked whether they're one.
	f.clock.advance(time.Minute)
	f.sees("acme", f.clock.now(), host{mac: wired, ip: wiredIP, name: "den-laptop"}, host{mac: wireless, ip: wirelessIP, name: "den-laptop"})
	if f.having("acme", wireless) != x.GetNewDeviceId() {
		t.Error("the next evidence has undone it")
	}
	if pairs := call(t, same.ListLikelySame, &apiv1.ListLikelySameRequest{DeviceIds: []string{cable}}).GetPairs(); len(pairs) != 0 {
		t.Errorf("they were just split, and it suggests %v", pairs)
	}

	// The newest comes first, and has to be undone first.
	all := call(t, same.ListDecisions, &apiv1.ListDecisionsRequest{DeviceId: cable})
	if o := all.GetDevice(); len(o.GetMacAddresses()) != 1 || len(o.GetIpAddresses()) != 2 || o.GetIpAddresses()[0].GetMac() != wired || o.GetIpAddresses()[1].GetMac() != "" {
		t.Errorf("the device is %v, with a MAC address, and another address without one", o)
	}
	list := all.GetDecisions()
	var got []string
	for _, d := range list {
		got = append(got, fmt.Sprintf("%T of %q %q, undo %v", d.GetWhat(), d.GetMacs(), d.GetIps(), d.GetCanUndo()))
	}
	want := []string{
		`*apiv1.Decision_SplitOff of ["` + wireless + `"] [], undo true`,
		`*apiv1.Decision_Merged of [] ["10.0.0.30"], undo false`,
		`*apiv1.Decision_Merged of ["` + wireless + `"] [], undo false`,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("the decisions are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if d := call(t, same.ListDecisions, &apiv1.ListDecisionsRequest{DeviceId: x.GetNewDeviceId()}).GetDecisions(); len(d) != 1 || d[0].GetSplitFrom().GetId() != cable {
		t.Errorf("the new one's decisions are %v", d)
	}
	part = x.GetNewDeviceId()
	told("split off", part, "acme-admin split_from cable (den-laptop)")
	refused(t, "undoing the oldest first", same.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: list[2].GetDecisionId()}, connect.CodeFailedPrecondition, "undo that first")
	for i, after := range [][]string{{cable, cable, cable}, {cable, cable, quiet}, {cable, radio, quiet}} {
		f.clock.advance(time.Second)
		f.giveReading(cable)
		call(t, same.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: list[i].GetDecisionId()})
		f.noReading()
		if now := []string{f.having("acme", wired), f.having("acme", wireless), f.having("acme", "10.0.0.30")}; !slices.Equal(now, after) {
			t.Errorf("after %d were undone, they're %q, want %q", i+1, now, after)
		}
	}
	told("in the end", cable, "acme-admin merged radio (den-laptop)", "acme-admin merged quiet (10.0.0.30)", "acme-admin split_off part (den-laptop)",
		"acme-admin split_off part (den-laptop) undone", "acme-admin merged quiet (10.0.0.30) undone", "acme-admin merged radio (den-laptop) undone")
	// The part that had been split off and put back meanwhile was the radio's, so it's a part of that now.
	told("in the end", radio, "acme-admin merged_into cable (den-laptop)", "acme-admin split_from cable (den-laptop)", "acme-admin split_from cable (den-laptop) undone", "acme-admin merged_into cable (den-laptop) undone")
	call(t, same.KeepApart, &apiv1.KeepApartRequest{DeviceId: quiet, OtherDeviceId: radio})
	told("kept apart", quiet, "acme-admin merged_into cable (den-laptop)", "acme-admin merged_into cable (den-laptop) undone", "acme-admin kept_apart radio (den-laptop)")
}

func TestIntegrationLikelySame(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.viewer()
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'mill', 'Mill', 'lab')`)
	cable, radio := f.laptop("acme")
	f.laptop("other")
	now := f.clock.now()
	f.sees("acme", now.Add(-time.Hour),
		host{mac: "00:00:5e:00:53:b1", ip: "10.0.0.31", name: "iPhone"}, host{mac: "00:00:5e:00:53:b2", ip: "10.0.0.32", name: "iphone"}, // what each of them is called
		host{mac: "00:00:5e:00:53:c1", ip: "10.0.0.41", name: "till"}, host{mac: "00:00:5e:00:53:c2", ip: "10.0.0.42", name: "till", site: "mill"},
		host{mac: "00:00:5e:00:53:d1", ip: "10.0.0.51", name: "kitchen"}, host{mac: "00:00:5e:00:53:d2", ip: "10.0.0.52", name: "kitchen-2"},
	)
	// Seven of a kind say nothing about any of them.
	for i := range 7 {
		f.sees("acme", now.Add(-time.Hour), host{mac: fmt.Sprintf("00:00:5e:00:53:e%d", i), ip: fmt.Sprintf("10.0.0.6%d", i), name: "printer"})
	}
	// A phone that has made up another address for itself is never there twice.
	f.sees("acme", now.Add(-5*time.Hour), host{mac: "00:00:5e:00:53:f1", ip: "10.0.0.71", name: "pocket"})
	f.sees("acme", now, host{mac: "00:00:5e:00:53:f2", ip: "10.0.0.72", name: "pocket"})
	b := f.as("acme-member")
	same := b.same()
	hints := func(ids ...string) (out []string) {
		t.Helper()
		for _, p := range call(t, same.ListLikelySame, &apiv1.ListLikelySameRequest{DeviceIds: ids}).GetPairs() {
			out = append(out, fmt.Sprintf("%s is %s (%s), both %s by %v, at once %v", p.GetDeviceId(), p.GetOther().GetId(), p.GetOther().GetName(), p.GetName(), p.GetSources(), p.GetBothAtOnce()))
		}
		return out
	}
	want := func(what string, got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s: it says\n%s\nwant\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	laptop := []string{cable + " is " + radio + " (Den-Laptop.local), both Den-Laptop by [mdns], at once true", radio + " is " + cable + " (den-laptop), both den-laptop by [dhcp], at once true"}
	want("the laptop", hints(cable, radio), laptop...)
	if p := call(t, same.ListLikelySame, &apiv1.ListLikelySameRequest{DeviceIds: []string{cable}}).GetPairs()[0]; p.GetOtherIp() != wirelessIP || p.GetOtherMac() != wireless {
		t.Errorf("the other one is at %q with %q", p.GetOtherIp(), p.GetOtherMac())
	}
	var others []string
	for _, mac := range []string{"00:00:5e:00:53:b1", "00:00:5e:00:53:c1", "00:00:5e:00:53:c2", "00:00:5e:00:53:d1", "00:00:5e:00:53:e1"} {
		others = append(others, f.having("acme", mac))
	}
	want("the ones that aren't alike", hints(others...))
	old, new := f.having("acme", "00:00:5e:00:53:f1"), f.having("acme", "00:00:5e:00:53:f2")
	want("the phone", hints(old), old+" is "+new+" (pocket), both pocket by [dhcp], at once false")

	// A name from a person, or from the DNS server, is no reason.
	call(t, b.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: others[3], Name: proto.String("pocket")})
	want("one that a person has named", hints(others[3]))

	// Nothing is merged by itself, whatever they call themselves.
	f.clock.advance(time.Hour)
	f.sees("acme", f.clock.now(), host{mac: wired, ip: wiredIP, name: "den-laptop"}, host{mac: wireless, ip: wirelessIP, name: "den-laptop"})
	if f.having("acme", wired) != cable || f.having("acme", wireless) != radio {
		t.Error("they were merged without a person")
	}

	// Somebody says that they're two. That's remembered, for both, until they take it back, and only for these two.
	k := call(t, same.KeepApart, &apiv1.KeepApartRequest{DeviceId: radio, OtherDeviceId: cable})
	want("the laptop, once somebody has said no", hints(cable, radio))
	if again := call(t, same.KeepApart, &apiv1.KeepApartRequest{DeviceId: cable, OtherDeviceId: radio}); again.GetDecisionId() != k.GetDecisionId() {
		t.Errorf("saying it again makes another decision")
	}
	f.sees("acme", f.clock.now(), host{mac: "00:00:5e:00:53:a3", ip: "10.0.0.24", name: "den-laptop"})
	third := f.having("acme", "00:00:5e:00:53:a3")
	if got := hints(cable); len(got) != 1 || !strings.Contains(got[0], third) {
		t.Errorf("a third one of that name: %q", got)
	}
	for id, other := range map[string]string{cable: radio, radio: cable} {
		d := call(t, same.ListDecisions, &apiv1.ListDecisionsRequest{DeviceId: id}).GetDecisions()
		if len(d) != 1 || d[0].GetKeptApart().GetId() != other || !d[0].GetCanUndo() {
			t.Errorf("the decisions about %s are %v", id, d)
		}
	}
	// It goes for what either becomes a part of, too.
	m := call(t, same.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: third, OtherDeviceId: radio})
	want("the laptop, after its wireless card became part of a third", hints(cable))
	call(t, same.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: m.GetDecisionId()})
	call(t, same.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: third, OtherDeviceId: cable})
	if got := hints(third); len(got) != 0 {
		t.Errorf("the wireless card is suggested again, by way of the third: %q", got)
	}

	refused(t, "asking about none", same.ListLikelySame, &apiv1.ListLikelySameRequest{}, connect.CodeInvalidArgument, "1 to 100")
	refused(t, "asking about too many", same.ListLikelySame, &apiv1.ListLikelySameRequest{DeviceIds: slices.Repeat([]string{cable}, 101)}, connect.CodeInvalidArgument, "1 to 100")
	want("one that isn't there", hints("nobody"))
}

// Somebody who says that two devices are one, after somebody said that they're two, has the last word.
// Two phones aren't one because of a name, and neither are two devices that both made up their MAC addresses. A
// computer's cable and its Wi-Fi are.
func TestIntegrationSameByNameOnly(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	const real, madeUp = "00:00:5e:00:54:%02x", "da:a1:19:00:54:%02x"
	const computer, phone, tablet = "general purpose", "phone", "PDA"
	n := 0
	for what, tt := range map[string]struct {
		macs  [2]string
		types [2]string
		name  string
		same  bool
	}{
		"a computer with a cable and Wi-Fi":     {[2]string{real, madeUp}, [2]string{computer, computer}, "studio-one", true},
		"two cards that somebody made":          {[2]string{real, real}, [2]string{"", ""}, "studio-two", true},
		"two computers' made-up addresses":      {[2]string{madeUp, madeUp}, [2]string{computer, computer}, "studio-three", false},
		"a made-up address of who knows what":   {[2]string{real, madeUp}, [2]string{computer, ""}, "studio-four", false},
		"a phone and a computer":                {[2]string{real, madeUp}, [2]string{computer, phone}, "studio-five", false},
		"two phones":                            {[2]string{madeUp, madeUp}, [2]string{phone, phone}, "pocket", false},
		"two phones with addresses of a maker":  {[2]string{real, real}, [2]string{phone, phone}, "pocket-two", false},
		"two tablets with addresses of a maker": {[2]string{real, real}, [2]string{tablet, tablet}, "sofa", false},
		"two of a kind":                         {[2]string{real, real}, [2]string{computer, computer}, "MacBook-Pro", false},
		"two in another language":               {[2]string{real, real}, [2]string{computer, computer}, "ordinateur", false},
		"two visitors' phones":                  {[2]string{real, real}, [2]string{"", ""}, "Galaxy-S24", false},
	} {
		var ids []string
		for i, mac := range tt.macs {
			n++
			mac = fmt.Sprintf(mac, n)
			f.sees("acme", f.clock.now().Add(-time.Hour), host{mac: mac, ip: fmt.Sprintf("10.0.1.%d", n), name: tt.name})
			ids = append(ids, f.having("acme", mac))
			if tt.types[i] != "" {
				f.exec(`INSERT INTO device_type_choices (org_id, device_id, type, chosen_by, chosen_at) VALUES ('acme', $1, $2, 'acme-admin', now())`, ids[i], tt.types[i])
			}
		}
		pairs := call(t, f.as("acme-member").same().ListLikelySame, &apiv1.ListLikelySameRequest{DeviceIds: ids}).GetPairs()
		if want := map[bool]int{true: 2}[tt.same]; len(pairs) != want {
			t.Errorf("%s: %d hints, want %d", what, len(pairs), want)
		}
	}
}

func TestIntegrationMergeEndsKeepApart(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	cable, radio := f.laptop("acme")
	same := f.as("acme-member").same()
	f.giveReading(cable)
	call(t, same.KeepApart, &apiv1.KeepApartRequest{DeviceId: cable, OtherDeviceId: radio})
	var n int
	if err := f.pool.QueryRow(t.Context(), "SELECT count(*) FROM single_approvals").Scan(&n); err != nil || n != 1 {
		t.Fatalf("keep apart removed approval: %d %v", n, err)
	}
	m := call(t, same.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: radio, OtherDeviceId: cable})
	f.noReading()
	if list := call(t, same.ListDecisions, &apiv1.ListDecisionsRequest{DeviceId: radio}).GetDecisions(); len(list) != 1 || list[0].GetMerged() == nil {
		t.Errorf("the decisions are %v", list)
	}
	call(t, same.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: m.GetDecisionId()})
	if got := call(t, same.ListLikelySame, &apiv1.ListLikelySameRequest{DeviceIds: []string{cable}}).GetPairs(); len(got) != 1 {
		t.Errorf("after that's undone, it suggests %v", got)
	}
}

func TestIntegrationWhatCantBeMerged(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.viewer()
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'mill', 'Mill', 'lab')`)
	cable, radio := f.laptop("acme")
	theirs, _ := f.laptop("other")
	f.sees("acme", f.clock.now().Add(-time.Hour), host{mac: "00:00:5e:00:53:c2", ip: "10.0.0.42", site: "mill"}, host{ip: "10.0.0.30"}, host{ip: "10.0.0.31"},
		host{mac: "00:00:5e:00:53:01", ip: "10.0.0.1"}, host{mac: "00:00:5e:00:53:02", ip: "10.0.0.2"})
	core, attic := f.having("acme", "10.0.0.1"), f.having("acme", "10.0.0.2")
	f.exec(`UPDATE devices SET kind = 'infrastructure' WHERE org_id = 'acme' AND device_id IN ($1, $2)`, core, attic)
	everything := (&stage{fixture: f}).everything
	b, v, o := f.as("acme-member").same(), f.as("acme-viewer").same(), f.as("other-admin").same()
	f.logOf("acme")
	before := everything()
	for _, c := range []struct {
		what, a, b, says string
		code             connect.Code
	}{
		{"itself", cable, cable, "one device already", connect.CodeFailedPrecondition},
		{"one at another site", cable, f.having("acme", "00:00:5e:00:53:c2"), "one is at acme HQ and the other at Mill", connect.CodeFailedPrecondition},
		{"two without a MAC address", f.having("acme", "10.0.0.30"), f.having("acme", "10.0.0.31"), "nobody knows a MAC address", connect.CodeFailedPrecondition},
		{"two that are read", core, attic, "that Panoptes reads", connect.CodeFailedPrecondition},
		{"one of another organization", cable, theirs, "", connect.CodeNotFound},
		{"one that isn't there", "nobody", cable, "", connect.CodeNotFound},
	} {
		refused(t, "previewing a merge with "+c.what, b.PreviewMerge, &apiv1.PreviewMergeRequest{DeviceId: c.a, OtherDeviceId: c.b}, c.code, c.says)
		refused(t, "merging with "+c.what, b.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: c.a, OtherDeviceId: c.b}, c.code, c.says)
	}
	// The lab is there, but nobody has seen the laptop in it. It would be a device that nobody has ever seen.
	lab := &apiv1.SplitOff{Macs: []*apiv1.SplitOff_Mac{{Mac: wired, AddressSpaceId: "lab"}}}
	refused(t, "previewing a split where it was never seen", b.PreviewSplit, &apiv1.PreviewSplitRequest{DeviceId: cable, Off: lab}, connect.CodeFailedPrecondition, "nobody has seen")
	refused(t, "splitting it off where it was never seen", b.SplitDevice, &apiv1.SplitDeviceRequest{DeviceId: cable, Off: lab}, connect.CodeFailedPrecondition, "nobody has seen")
	refused(t, "keeping one of another organization apart", b.KeepApart, &apiv1.KeepApartRequest{DeviceId: cable, OtherDeviceId: theirs}, connect.CodeNotFound, "")
	refused(t, "merging as a viewer", v.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: radio}, connect.CodePermissionDenied, "")
	refused(t, "previewing as a viewer", v.PreviewMerge, &apiv1.PreviewMergeRequest{DeviceId: cable, OtherDeviceId: radio}, connect.CodePermissionDenied, "")
	refused(t, "saying no as a viewer", v.KeepApart, &apiv1.KeepApartRequest{DeviceId: cable, OtherDeviceId: radio}, connect.CodePermissionDenied, "")
	refused(t, "splitting as a viewer", v.SplitDevice, &apiv1.SplitDeviceRequest{DeviceId: cable}, connect.CodePermissionDenied, "")
	refused(t, "merging somebody else's", o.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: radio}, connect.CodeNotFound, "")
	refused(t, "undoing what there isn't", b.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: "x"}, connect.CodeNotFound, "no decision")
	if diff := cmp.Diff(before, everything()); diff != "" {
		t.Errorf("something has changed, though all of it was refused:\n%s", diff)
	}

	m := call(t, b.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: core}) // the one that's read stays
	if m.GetDeviceId() != core {
		t.Errorf("%s stayed, want the switch %s", m.GetDeviceId(), core)
	}
	refused(t, "undoing it as a viewer", v.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: m.GetDecisionId()}, connect.CodePermissionDenied, "")
	refused(t, "undoing somebody else's", o.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: m.GetDecisionId()}, connect.CodeNotFound, "")
	call(t, b.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: m.GetDecisionId()})
	if f.having("acme", wired) != cable || f.having("acme", "10.0.0.1") != core {
		t.Error("undoing it hasn't given both back")
	}
}

// Undoing a merge calls nobody gone who wasn't: that's for the absence rules, which know who has been listening. A
// device that they had found gone before is gone again.
func TestIntegrationUndoneMergeKeepsWhoIsGone(t *testing.T) {
	t.Parallel()
	for _, gone := range []bool{true, false} {
		f := newFixture(t)
		f.networks()
		cable, radio := f.laptop("acme")
		same, at := f.as("acme-member").same(), f.clock.now()
		leaves := func() {
			f.exec(`UPDATE bindings SET closed_at = $1, close_reason = 'absent', relevant_until = $1 WHERE org_id = 'acme' AND ip = $2::text::inet AND closed_at IS NULL`, at, wirelessIP)
		}
		if gone {
			leaves()
			f.exec(`UPDATE devices SET status = 'stale', status_at = $1 WHERE org_id = 'acme' AND device_id = $2`, at, radio)
		}
		f.clock.advance(time.Minute)
		m := call(t, same.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: radio})
		if !gone {
			leaves()
		}
		f.clock.advance(time.Minute)
		call(t, same.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: m.GetDecisionId()})
		want := map[bool]string{true: "STATUS_STALE", false: "STATUS_ACTIVE"}[gone]
		if got := f.told(radio); !strings.Contains(got, want) {
			t.Errorf("gone before: %v. It's %s, want %s", gone, got, want)
		}
		if got := f.told(cable); !strings.Contains(got, "STATUS_ACTIVE") {
			t.Errorf("gone before: %v. The other one is %s", gone, got)
		}
	}
}

// Splitting off just what a merge brought is the same as undoing it: the device gets its ID back, with all that was known
// and said about it. That can be undone in turn, and the merge after that.
func TestIntegrationSplitOffWhatAMergeBrought(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	cable, radio := f.laptop("acme")
	b := f.as("acme-member")
	same := b.same()
	call(t, b.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: cable, Name: proto.String("Dana's laptop"), Tags: &apiv1.UpdateDeviceRequest_Tags{Tags: []string{"den"}}})
	call(t, b.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: radio, Known: proto.Bool(true), Tags: &apiv1.UpdateDeviceRequest_Tags{Tags: []string{"wifi"}}, Notes: proto.String("on the guest network")})
	wasCable, wasRadio := f.told(cable), f.told(radio)
	m := call(t, same.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: radio})
	merged := f.told(cable)
	off := &apiv1.SplitOff{Macs: []*apiv1.SplitOff_Mac{{Mac: wireless}}}
	is := func(when, wantCable, wantRadio string) {
		t.Helper()
		if gotCable, gotRadio := f.told(cable), f.told(radio); gotCable != wantCable || wantRadio != "" && gotRadio != wantRadio {
			t.Errorf("%s, they're\n%s\n%s\nwant\n%s\n%s", when, gotCable, gotRadio, wantCable, wantRadio)
		}
	}
	p := call(t, same.PreviewSplit, &apiv1.PreviewSplitRequest{DeviceId: cable, Off: off})
	if !p.GetOff().GetKnown() || !slices.Equal(p.GetLeft().GetTags(), []string{"den"}) || !slices.Equal(p.GetOff().GetTags(), []string{"wifi"}) {
		t.Errorf("the preview says %v", p)
	}
	is("after a preview", merged, "")
	f.clock.advance(time.Minute)
	x := call(t, same.SplitDevice, &apiv1.SplitDeviceRequest{DeviceId: cable, Off: off})
	if x.GetNewDeviceId() != radio {
		t.Errorf("the device is %s, want %s as before", x.GetNewDeviceId(), radio)
	}
	is("once it's split off", wasCable, wasRadio)
	if got := call(t, same.ListLikelySame, &apiv1.ListLikelySameRequest{DeviceIds: []string{cable}}).GetPairs(); len(got) != 0 {
		t.Errorf("though somebody has split them, it asks about %v", got)
	}
	if list := call(t, same.ListDecisions, &apiv1.ListDecisionsRequest{DeviceId: cable}).GetDecisions(); len(list) != 1 || list[0].GetSplitOff().GetId() != radio || !list[0].GetCanUndo() || !slices.Equal(list[0].GetMacs(), []string{wireless}) {
		t.Errorf("the decisions are %v", list)
	}
	refused(t, "undoing the merge as well", same.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: m.GetDecisionId()}, connect.CodeFailedPrecondition, "undone already")
	// What somebody writes about one of them meanwhile is about that one, also once they're one and two again.
	f.clock.advance(time.Minute)
	call(t, b.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: radio, Notes: proto.String("Dana's phone")})
	wasRadio = f.told(radio)
	u := call(t, same.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: x.GetDecisionId()})
	is("once the split is undone", strings.Replace(merged, "on the guest network", "Dana's phone", 1), "")
	if u.GetDecisionId() == "" || !slices.Equal(u.GetDeviceIds(), []string{cable}) {
		t.Errorf("undoing the split says %v", u)
	}
	call(t, same.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: u.GetDecisionId()})
	is("once that merge is undone too", wasCable, wasRadio)

	// What several merges brought together is a new device.
	call(t, same.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: radio})
	f.sees("acme", f.clock.now(), host{mac: "00:00:5e:00:53:a3", ip: "10.0.0.24"})
	dock := f.having("acme", "00:00:5e:00:53:a3")
	f.clock.advance(time.Minute)
	call(t, same.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: dock})
	f.clock.advance(time.Minute)
	x = call(t, same.SplitDevice, &apiv1.SplitDeviceRequest{DeviceId: cable, Off: &apiv1.SplitOff{Macs: []*apiv1.SplitOff_Mac{{Mac: wireless}, {Mac: "00:00:5e:00:53:a3"}}}})
	if id := x.GetNewDeviceId(); id == radio || id == dock || id == cable {
		t.Errorf("the two together are %s, one of those before", id)
	}
}

// Whether a split undoes a merge can change until the devices are locked: somebody else can merge something else into
// it. Then the older merge can't be undone any more, and what's split off is a new device.
func TestIntegrationSplitWhileSomebodyMerges(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	cable, radio := f.laptop("acme")
	f.sees("acme", f.clock.now(), host{mac: "00:00:5e:00:53:a3", ip: "10.0.0.24"})
	dock := f.having("acme", "00:00:5e:00:53:a3")
	same := f.as("acme-member").same()
	m := call(t, same.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: radio})
	f.clock.advance(time.Minute)

	var made string
	err := f.meanwhile(`WITH held AS MATERIALIZED (SELECT FROM devices WHERE org_id = 'acme' AND device_id = $3 FOR UPDATE)
		INSERT INTO device_decisions (org_id, decision_id, kind, device_id, other_device_id, had, past, said, decided_by, decided_at)
		SELECT org_id, 'newer', kind, device_id, $2, had, past, said, decided_by, decided_at + interval '1 second' FROM device_decisions, (SELECT count(*) FROM held) h WHERE org_id = 'acme' AND decision_id = $1`,
		[]any{m.GetDecisionId(), dock, cable}, func() error {
			x, err := same.SplitDevice(t.Context(), connect.NewRequest(&apiv1.SplitDeviceRequest{DeviceId: cable, Off: &apiv1.SplitOff{Macs: []*apiv1.SplitOff_Mac{{Mac: wireless}}}}))
			if err == nil {
				made = x.Msg.GetNewDeviceId()
			}
			return err
		})
	if err != nil || made == radio || f.having("acme", wireless) != made {
		t.Errorf("splitting it gives %q (%v), and the wireless card is %q's. The merge of %s wasn't the newest any more", made, err, f.having("acme", wireless), radio)
	}
}

// A MAC address that two machines have, one in each network, is there once on a device again after a merge.
func TestIntegrationMergedClones(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	cable, _ := f.laptop("acme")
	f.exec(`UPDATE device_macs SET presence = presence || jsonb_build_array(jsonb_set(presence -> 0, '{space}', '"lab"')) WHERE org_id = 'acme' AND device_id = $1`, cable)
	same := f.as("acme-member").same()
	was := f.told(cable)
	x := call(t, same.SplitDevice, &apiv1.SplitDeviceRequest{DeviceId: cable, Off: &apiv1.SplitOff{Macs: []*apiv1.SplitOff_Mac{{Mac: wired, AddressSpaceId: "lab"}}}})
	call(t, same.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: x.GetDecisionId()})
	if got := f.told(cable); got != was {
		t.Errorf("after undoing the split, it's\n%s\nwant\n%s", got, was)
	}
	// Nobody has seen it anywhere else, so what would stay is one that nobody could miss.
	both := &apiv1.SplitOff{Macs: []*apiv1.SplitOff_Mac{{Mac: wired, AddressSpaceId: "lan"}, {Mac: wired, AddressSpaceId: "lab"}}}
	refused(t, "previewing a split of all address spaces", same.PreviewSplit, &apiv1.PreviewSplitRequest{DeviceId: cable, Off: both}, connect.CodeFailedPrecondition, "nobody has seen what would be left")
	refused(t, "splitting off all address spaces", same.SplitDevice, &apiv1.SplitDeviceRequest{DeviceId: cable, Off: both}, connect.CodeFailedPrecondition, "nobody has seen what would be left")
	if got := f.told(cable); got != was {
		t.Errorf("after that was refused, it's\n%s\nwant\n%s", got, was)
	}
	refused(t, "splitting off all of it", same.SplitDevice, &apiv1.SplitDeviceRequest{DeviceId: cable, Off: &apiv1.SplitOff{Macs: []*apiv1.SplitOff_Mac{{Mac: wired}}}}, connect.CodeFailedPrecondition, "nothing would be left")
}

// Two people who press the button at the same time get one merge, and the second one hears that it's done.
func TestIntegrationMergedAtTheSameTime(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	cable, radio := f.laptop("acme")
	a, b := f.as("acme-member").same(), f.as("acme-admin").same()
	errs := make(chan error, 2)
	for i, s := range []apiv1connect.SameDeviceServiceClient{a, b} {
		go func() {
			req := &apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: radio}
			if i == 1 {
				req = &apiv1.MergeDevicesRequest{DeviceId: radio, OtherDeviceId: cable}
			}
			_, err := s.MergeDevices(t.Context(), connect.NewRequest(req))
			errs <- err
		}()
	}
	var failed []error
	for range 2 {
		if err := <-errs; err != nil {
			failed = append(failed, err)
		}
	}
	if len(failed) != 1 || connect.CodeOf(failed[0]) != connect.CodeFailedPrecondition || !strings.Contains(failed[0].Error(), "one device already") {
		t.Errorf("the errors are %v, want one that says that it's one device already", failed)
	}
	if n := len(call(t, a.ListDecisions, &apiv1.ListDecisionsRequest{DeviceId: cable}).GetDecisions()); n != 1 {
		t.Errorf("there are %d decisions, want 1", n)
	}
}

// A name that half of the devices have costs no more than any other, with statistics and without.
func TestIntegrationLikelySameAmongMany(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App)
	f.networks()
	const devices, asked = 20000, maxAsked
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'd' || i, 1, 'mac', 'active', $2, false, 'hq', $2, $2, $2, $2 FROM generate_series(0, $1::integer - 1) i`, devices, noon)
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id, presence) SELECT 'acme', ('02:00:00:' || to_hex(i / 65536) || ':' || to_hex(i / 256 % 256) || ':' || to_hex(i % 256))::macaddr, 'd' || i,
		jsonb_build_array(jsonb_build_object('space', 'lan', 'spans', jsonb_build_array(jsonb_build_object('from', $2::timestamptz - interval '1 hour', 'until', $2::timestamptz)))) FROM generate_series(0, $1::integer - 1) i`, devices, noon)
	// Every other one is a printer. The others are pairs.
	f.exec(`INSERT INTO device_names (org_id, device_id, source, mac, address_space_id, name, first_seen, last_seen)
		SELECT 'acme', m.device_id, 'dhcp', m.mac, '', CASE i % 2 WHEN 0 THEN 'Printer' ELSE 'host-' || i / 4 END, $2, $2 FROM generate_series(0, $1::integer - 1) i JOIN device_macs m ON m.device_id = 'd' || i`, devices, noon)
	// Somebody has gone through a lot of them already.
	f.exec(`INSERT INTO device_decisions (org_id, decision_id, kind, device_id, other_device_id, decided_by, decided_at)
		SELECT 'acme', 'x' || i, 'apart', 'd' || i, 'd' || i + 2, 'acme-member', $2 FROM generate_series(1001, $1::integer / 4) i`, devices, noon)
	var ids []string
	for i := range asked {
		ids = append(ids, fmt.Sprintf("d%d", i))
	}
	for _, statistics := range []string{"without statistics", "with statistics"} {
		if statistics == "with statistics" {
			analyze(t, d)
		}
		if n := work(t, f.pool, likelySameSQL(), "acme", ids, maxLikelySame); n > 2000*asked {
			t.Errorf("%s, Postgres looks at %d rows for %d devices", statistics, n, asked)
		}
	}
	if pairs := call(t, f.as("acme-member").same().ListLikelySame, &apiv1.ListLikelySameRequest{DeviceIds: ids}).GetPairs(); len(pairs) != asked/2 || !pairs[0].GetBothAtOnce() {
		t.Errorf("there are %d pairs, want %d", len(pairs), asked/2)
	}
}

// Whatever was known about a device goes along with a part of it: nobody is told again what they know, and
// what somebody has said to leave alone isn't scanned.
func TestIntegrationWhatFollowsASplit(t *testing.T) {
	t.Parallel()
	s := newStage(t)
	double := s.ids["double"]
	s.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, product, version, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', b.ip, 'tcp', 22, b.generation, b.device_id, 'OpenSSH', '9.6', '', 'w-lan', $2, $2, $2 FROM bindings b WHERE b.org_id = 'acme' AND b.device_id = $1`, double, noon)
	s.exec(`INSERT INTO active_service_history (org_id, address_space_id, ip, transport, port, device_id, protocol, product, version, data, service, worker_id, since, last_seen, ended_at, end_reason)
		SELECT 'acme', 'lan', b.ip, 'tcp', 23, b.device_id, '', '', '', '', '', 'w-lan', $2, $2, $2, 'closed' FROM bindings b WHERE b.org_id = 'acme' AND b.device_id = $1`, double, noon)
	s.exec(`INSERT INTO vuln_device_cves (org_id, device_id, cve_id, first_seen, told_new, told_kev) VALUES ('acme', $1, 'CVE-2024-0001', $2, true, true)`, double, noon)
	if err := s.srv.inventory.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		return resultsdb.Configure(ctx, tx, "acme", identity.DeviceID(double), resultsdb.Settings{Off: true, Full: true}, noon)
	}); err != nil {
		t.Fatal(err)
	}
	s.exec(`INSERT INTO alert_rule_matches (org_id, rule_id, device_id, place, told_at) VALUES ('acme', $1, $2, '', $3)`, s.ids["rule"], double, noon)
	known := func(id string) (all string) {
		t.Helper()
		if err := s.pool.QueryRow(t.Context(), `SELECT concat_ws('; ',
			(SELECT string_agg(host(s.ip) || ' ' || (s.generation = b.generation), ', ' ORDER BY s.ip) FROM active_services s JOIN bindings b USING (org_id, address_space_id, ip)
				LEFT JOIN device_aliases a ON a.org_id = 'acme' AND a.old_device_id = s.device_id WHERE s.org_id = 'acme' AND coalesce(a.new_device_id, s.device_id) = $1 AND b.closed_at IS NULL),
			(SELECT string_agg('no more ' || host(h.ip), ', ' ORDER BY h.ip) FROM active_service_history h LEFT JOIN device_aliases a ON a.org_id = 'acme' AND a.old_device_id = h.device_id
				WHERE h.org_id = 'acme' AND coalesce(a.new_device_id, h.device_id) = $1),
			(SELECT string_agg(concat_ws(' ', cve_id, told_new, told_kev, first_seen = $2), ', ') FROM vuln_device_cves WHERE org_id = 'acme' AND device_id = $1),
			(SELECT concat_ws(' ', off, profile) FROM enrichment_choices WHERE org_id = 'acme' AND device_id = $1),
			(SELECT string_agg(concat_ws(' ', told_at = $2, gone_at IS NULL), ', ') FROM alert_rule_matches WHERE org_id = 'acme' AND device_id = $1))`, id, noon).Scan(&all); err != nil {
			t.Fatal(err)
		}
		return all
	}
	const rest = "; CVE-2024-0001 t t t; t full; t t"
	if got, want := known(double), "10.0.0.25 true, 10.0.0.26 true; no more 10.0.0.25, no more 10.0.0.26"+rest; got != want {
		t.Fatalf("before, it's %q, want %q", got, want)
	}
	x := call(t, s.admin.same().SplitDevice, &apiv1.SplitDeviceRequest{DeviceId: double, Off: &apiv1.SplitOff{Macs: []*apiv1.SplitOff_Mac{{Mac: "00:00:5e:00:53:a6"}}}})
	if got, want := known(double), "10.0.0.25 true; no more 10.0.0.25"+rest; got != want {
		t.Errorf("what's left is %q, want %q", got, want)
	}
	// The two were merged once, and nobody had chosen anything for this one before that. Only that it isn't scanned was about both.
	if got, want := known(x.GetNewDeviceId()), "10.0.0.26 true; no more 10.0.0.26"+strings.Replace(rest, "full", "default", 1); got != want {
		t.Errorf("the new one is %q, want %q", got, want)
	}
	call(t, s.admin.same().UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: x.GetDecisionId()})
	if got, want := known(double), "10.0.0.25 true, 10.0.0.26 true; no more 10.0.0.25, no more 10.0.0.26"+rest; got != want {
		t.Errorf("once that's undone, it's %q, want %q", got, want)
	}
}

// A switch's login is kept back while two have its address. Somebody with a stolen session says that they're one, and it
// would go out again, to the wrong one of them.
func TestIntegrationMergingFreesALogin(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.enrolled("acme", "east")
	call(t, f.as("acme-admin").infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", wiredIP), Access: v2c("a community", nil)})
	cable, radio := f.laptop("acme")
	f.exec(`INSERT INTO arp_coverage (org_id, range_id, covered_from, address_space_id, cidr, sweep_interval) VALUES ('acme', 'swept', $1, 'lan', '10.0.0.0/24', '30 minutes')`, f.clock.now().Add(-2*time.Hour))
	for _, ago := range []time.Duration{50, 40, 30, 20} {
		at := f.clock.now().Add(-ago * time.Minute)
		f.sees("acme", at, host{mac: wired, ip: wiredIP}, host{mac: wireless, ip: wiredIP})
	}
	keptBack := func() mayuse.Reason {
		t.Helper()
		all, err := mayuse.Facts(t.Context(), f.pool, "acme", "east")
		if err != nil || len(all) != 1 {
			t.Fatal(all, err)
		}
		return mayuse.May(all[0].Asked)
	}
	if why := keptBack(); why != mayuse.Contested {
		t.Fatalf("the login is kept back because of %q, want the two at its address", why)
	}
	editor := f.as("acme-member")
	b := f.as("acme-admin")
	f.clock.advance(confirmedFor)
	merge := &apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: radio}
	call(t, editor.same().PreviewMerge, &apiv1.PreviewMergeRequest{DeviceId: cable, OtherDeviceId: radio}) // that doesn't change anything
	// Only an administrator may settle something that lets a switch's login go out, even if an editor confirms their password.
	call(t, editor.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
	refused(t, "an editor settling a contested switch", editor.same().MergeDevices, merge, connect.CodePermissionDenied, "administrator")
	if why := keptBack(); why != mayuse.Contested {
		t.Errorf("editor call changed contest state: %q", why)
	}
	_, err := b.same().MergeDevices(t.Context(), connect.NewRequest(merge))
	if with, _ := asked(err); with != apiv1.ConfirmationNeeded_WITH_PASSWORD {
		t.Errorf("merging the two as admin takes no password: %v", err)
	}
	if why := keptBack(); why != mayuse.Contested {
		t.Errorf("without the password, the login goes out again: %q", why)
	}
	call(t, b.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
	call(t, b.same().MergeDevices, merge)
	f.sees("acme", f.clock.now(), host{mac: wired, ip: wiredIP}) // the engine looks at the address again with what's seen next
	if why := keptBack(); why == mayuse.Contested {
		t.Error("they're one device, and the login is still kept back because they're two")
	}
}

// While several have a switch's address, its login is kept back until sweeps have found only one of them. If nobody looks
// any more, or somebody looks from elsewhere, that's over too. Whoever brings that about has to confirm who they are.
func TestIntegrationEndingTheSweepsFreesALogin(t *testing.T) {
	t.Parallel()
	at := func(eye, iface, cidr string, minutes uint32) *apiv1.RangeSettings {
		return &apiv1.RangeSettings{EyeId: eye, SiteId: "hq", AddressSpaceId: "lan", Cidr: cidr, Reach: &apiv1.RangeSettings_Attached_{Attached: &apiv1.RangeSettings_Attached{Interface: iface, SweepMinutes: minutes}}}
	}
	type world struct {
		*fixture
		b            *browser
		swept, other string
	}
	change := func(set *apiv1.RangeSettings) func(world) error {
		return func(w world) error {
			_, err := w.b.settings().UpdateRange(t.Context(), connect.NewRequest(&apiv1.UpdateRangeRequest{RangeId: w.swept, Settings: set}))
			return err
		}
	}
	remove := func(id func(world) string) func(world) error {
		return func(w world) error {
			_, err := w.b.settings().DeleteRange(t.Context(), connect.NewRequest(&apiv1.DeleteRangeRequest{RangeId: id(w)}))
			return err
		}
	}
	create := func(set *apiv1.RangeSettings) func(world) error {
		return func(w world) error {
			_, err := w.b.settings().CreateRange(t.Context(), connect.NewRequest(&apiv1.CreateRangeRequest{Settings: set}))
			return err
		}
	}
	revoke := func(eye string) func(world) error {
		return func(w world) error {
			_, err := w.b.eyes().RevokeEye(t.Context(), connect.NewRequest(&apiv1.RevokeEyeRequest{EyeId: eye}))
			return err
		}
	}
	for name, c := range map[string]struct {
		do   func(world) error
		asks bool
	}{
		"the range is deleted":                        {remove(func(w world) string { return w.swept }), true},
		"it isn't swept any more":                     {change(at("east", "eth0", "10.0.0.0/24", 0)), true},
		"it's smaller":                                {change(at("east", "eth0", "10.0.0.128/25", 30)), true},
		"it's larger":                                 {change(at("east", "eth0", "10.0.0.0/23", 30)), true},
		"another eye sweeps it":                       {change(at("west", "eth0", "10.0.0.0/24", 30)), true},
		"it's swept on another interface":             {change(at("east", "eth9", "10.0.0.0/24", 30)), true},
		"another eye sweeps it as well":               {create(at("west", "eth3", "10.0.0.0/24", 30)), true},
		"its eye is shut out":                         {revoke("east"), true},
		"the eye that would get the login is as well": {revoke("west"), false},
		"it's only swept less often":                  {change(at("east", "eth0", "10.0.0.0/24", 60)), false},
		"another range is deleted":                    {remove(func(w world) string { return w.other }), false},
		"a range somewhere else":                      {create(at("west", "eth3", "10.0.9.0/24", 30)), false},
		"it's excluded, and then it isn't any more": {func(w world) error {
			if _, err := w.b.settings().CreateExclusion(t.Context(), connect.NewRequest(&apiv1.CreateExclusionRequest{Cidr: wiredIP})); err != nil && connect.CodeOf(err) != connect.CodeAlreadyExists {
				t.Fatal(err)
			}
			var id string
			if err := w.pool.QueryRow(t.Context(), `SELECT exclusion_id FROM exclusions`).Scan(&id); err != nil {
				t.Fatal(err)
			}
			_, err := w.b.settings().DeleteExclusion(t.Context(), connect.NewRequest(&apiv1.DeleteExclusionRequest{ExclusionId: id}))
			return err
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, withKey(t), keepsSecrets(t))
			f.networks()
			f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
			f.enrolled("acme", "east")
			f.enrolled("acme", "west")
			w := world{fixture: f, b: f.as("acme-admin")}
			w.swept = call(t, w.b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: at("east", "eth0", "10.0.0.0/24", 30)}).GetRange().GetRangeId()
			w.other = call(t, w.b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: at("east", "eth1", "10.0.7.0/24", 30)}).GetRange().GetRangeId()
			call(t, w.b.infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("west", "Core", wiredIP), Access: v2c("a community", nil)})
			// Fine uses SNMPv3 so deleting w.other tests contest-ending alone without dropping an attached v2c MAC guard.
			call(t, w.b.infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("west", "Fine", "10.0.7.1"), Access: v3("fine")})
			f.exec(`INSERT INTO arp_coverage (org_id, range_id, covered_from, address_space_id, cidr, sweep_interval) VALUES ('acme', $1, $2, 'lan', '10.0.0.0/24', '30 minutes')`, w.swept, f.clock.now().Add(-2*time.Hour))
			for _, ago := range []time.Duration{50, 40, 30, 20} {
				f.sees("acme", f.clock.now().Add(-ago*time.Minute), host{mac: wired, ip: wiredIP}, host{mac: wireless, ip: wiredIP})
			}
			keptBack := func() bool {
				t.Helper()
				all, err := mayuse.Facts(t.Context(), f.pool, "acme", "west")
				if err != nil || len(all) != 2 {
					t.Fatal(all, err)
				}
				return slices.ContainsFunc(all, func(d mayuse.Device) bool { return mayuse.May(d.Asked) == mayuse.Contested })
			}
			if !keptBack() {
				t.Fatal("the login isn't kept back to begin with")
			}
			f.clock.advance(confirmedFor)
			err := c.do(w)
			with, _ := asked(err)
			if asks := with == apiv1.ConfirmationNeeded_WITH_PASSWORD; asks != c.asks || !asks && err != nil {
				t.Fatalf("it takes the password: %v, want %v: %v", asks, c.asks, err)
			}
			if !c.asks {
				return
			}
			call(t, w.b.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
			if err := c.do(w); err != nil {
				t.Fatalf("with the password: %v", err)
			}
			// What ingest does once nobody sweeps the address: that's why it matters.
			f.exec(`UPDATE arp_coverage SET covered_until = $1`, f.clock.now().Add(-10*time.Minute))
			f.sees("acme", f.clock.now(), host{mac: wireless, ip: wiredIP})
			if keptBack() {
				t.Error("without sweeps, the login is still kept back, so nothing needed the password")
			}
		})
	}
}

// An eye that goes silent for very long ends its ARP coverage without anyone's password. That must not
// free a login that was withheld for a contested address until either 3 ARP sweeps see it settled or an
// administrator confirms with the password.
func TestIntegrationSilentEyeKeepsWithheldLogin(t *testing.T) {
	t.Parallel()
	at := func(eye, iface, cidr string, minutes uint32) *apiv1.RangeSettings {
		return &apiv1.RangeSettings{EyeId: eye, SiteId: "hq", AddressSpaceId: "lan", Cidr: cidr, Reach: &apiv1.RangeSettings_Attached_{Attached: &apiv1.RangeSettings_Attached{Interface: iface, SweepMinutes: minutes}}}
	}
	setup := func(t *testing.T) (f *fixture, b *browser, swept string, endedAt time.Time, keptBack func() bool) {
		t.Helper()
		f = newFixture(t, withKey(t), keepsSecrets(t))
		f.networks()
		f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
		f.enrolled("acme", "east")
		f.enrolled("acme", "west")
		b = f.as("acme-admin")
		swept = call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: at("east", "eth0", "10.0.0.0/24", 30)}).GetRange().GetRangeId()
		call(t, b.infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("west", "Core", wiredIP), Access: v2c("a community", nil)})
		f.exec(`INSERT INTO arp_coverage (org_id, range_id, covered_from, address_space_id, cidr, sweep_interval) VALUES ('acme', $1, $2, 'lan', '10.0.0.0/24', '30 minutes')`, swept, f.clock.now().Add(-2*time.Hour))
		for _, ago := range []time.Duration{50, 40, 30, 20} {
			f.sees("acme", f.clock.now().Add(-ago*time.Minute), host{mac: wired, ip: wiredIP}, host{mac: wireless, ip: wiredIP})
		}
		keptBack = func() bool {
			t.Helper()
			all, err := mayuse.Facts(t.Context(), f.pool, "acme", "west")
			if err != nil || len(all) != 1 {
				t.Fatal(all, err)
			}
			why := mayuse.May(all[0].Asked)
			return why == mayuse.Contested || why == mayuse.ContestedSilent
		}
		if !keptBack() {
			t.Fatal("the login isn't kept back to begin with")
		}
		// Record that the switch's login was withheld for the contest, as noteTold does.
		f.exec(`UPDATE infrastructure_snmp SET withheld = 'contested_address', withheld_since = $1, contest_held_at = $1`, f.clock.now().Add(-15*time.Minute))
		// The sweeping eye goes silent: coverage ends with ended_silent = true, and identity ends the contest.
		endedAt = f.clock.now().Add(-10 * time.Minute)
		f.exec(`UPDATE arp_coverage SET covered_until = $1, ended_silent = true`, endedAt)
		f.sees("acme", f.clock.now(), host{mac: wireless, ip: wiredIP})
		if !keptBack() {
			t.Fatal("silent eye ending ARP coverage freed a withheld login")
		}
		return f, b, swept, endedAt, keptBack
	}

	t.Run("stays withheld past contest_until pruning until 3 ARP sweeps settle it", func(t *testing.T) {
		t.Parallel()
		f, _, swept, endedAt, keptBack := setup(t)
		// Even after addresses.contest_until ages out past Horizon, contest_held_at keeps the login withheld.
		f.exec(`UPDATE addresses SET contests = '[]', contest_until = NULL WHERE org_id = 'acme' AND ip = $1`, wiredIP)
		if !keptBack() {
			t.Fatal("login was freed once addresses.contest_until aged out")
		}
		// 2 ARP sweeps are not enough to settle it.
		for i := 1; i <= 2; i++ {
			at := endedAt.Add(time.Duration(i) * time.Hour)
			f.exec(`INSERT INTO arp_sweeps (org_id, snapshot_id, range_id, address_space_id, cidr, started_at, finished_at)
				VALUES ('acme', $1, $2, 'lan', '10.0.0.0/24', $3, $4)`, fmt.Sprintf("sw%d", i), swept, at, at.Add(time.Minute))
		}
		if !keptBack() {
			t.Fatal("2 ARP sweeps freed the withheld login before 3 sweeps saw it settled")
		}
		// A 3rd ARP sweep after the silent ending settles it and frees the login.
		at3 := endedAt.Add(3 * time.Hour)
		f.exec(`INSERT INTO arp_sweeps (org_id, snapshot_id, range_id, address_space_id, cidr, started_at, finished_at)
			VALUES ('acme', 'sw3', $1, 'lan', '10.0.0.0/24', $2, $3)`, swept, at3, at3.Add(time.Minute))
		if keptBack() {
			t.Error("after 3 ARP sweeps saw the address settled, the login is still withheld")
		}
	})

	t.Run("revoking the silent eye requires the password and frees the login", func(t *testing.T) {
		t.Parallel()
		f, b, _, _, keptBack := setup(t)
		f.exec(`UPDATE addresses SET contests = '[]', contest_until = NULL WHERE org_id = 'acme' AND ip = $1`, wiredIP)
		f.clock.advance(confirmedFor)
		_, err := b.eyes().RevokeEye(t.Context(), connect.NewRequest(&apiv1.RevokeEyeRequest{EyeId: "east"}))
		if with, _ := asked(err); with != apiv1.ConfirmationNeeded_WITH_PASSWORD {
			t.Fatalf("revoking the silent eye took no password: %v", err)
		}
		if !keptBack() {
			t.Fatal("without the password, the login was freed")
		}
		call(t, b.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
		call(t, b.eyes().RevokeEye, &apiv1.RevokeEyeRequest{EyeId: "east"})
		if keptBack() {
			t.Error("after password-confirmed revocation of the silent eye, the login is still withheld")
		}
	})

	t.Run("deleting the silent eye's range requires the password and frees the login", func(t *testing.T) {
		t.Parallel()
		f, b, swept, _, keptBack := setup(t)
		f.clock.advance(confirmedFor)
		_, err := b.settings().DeleteRange(t.Context(), connect.NewRequest(&apiv1.DeleteRangeRequest{RangeId: swept}))
		if with, _ := asked(err); with != apiv1.ConfirmationNeeded_WITH_PASSWORD {
			t.Fatalf("deleting the silent eye's range took no password: %v", err)
		}
		call(t, b.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
		call(t, b.settings().DeleteRange, &apiv1.DeleteRangeRequest{RangeId: swept})
		if keptBack() {
			t.Error("after password-confirmed deletion of the silent eye's range, the login is still withheld")
		}
	})
}

// Orders of events while an eye is silent:
// Password-confirmed MergeDevices AND UndoDecision(split) while eye is silent must free the login
//
//	and NOT let noteTold re-set contest_held_at from stale addresses.contest_until.
//
// Moving a silent-held switch to a clean IP in the same subnet must clear contest_held_at and free the login.
// The switch page must explain that the sweeping eye went silent and how to recover, not claim it frees "by itself".
func TestIntegrationSilentEyeOrdersOfEvents(t *testing.T) {
	t.Parallel()
	at := func(eye, iface, cidr string, minutes uint32) *apiv1.RangeSettings {
		return &apiv1.RangeSettings{EyeId: eye, SiteId: "hq", AddressSpaceId: "lan", Cidr: cidr, Reach: &apiv1.RangeSettings_Attached_{Attached: &apiv1.RangeSettings_Attached{Interface: iface, SweepMinutes: minutes}}}
	}
	setup := func(t *testing.T) (*fixture, *browser, string, string, string, string) {
		t.Helper()
		f := newFixture(t, withKey(t), keepsSecrets(t))
		f.networks()
		f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
		f.enrolled("acme", "east")
		f.enrolled("acme", "west")
		f.exec(`UPDATE eye_keys SET approved = true`)
		b := f.as("acme-admin")
		swept := call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: at("east", "eth0", "10.0.0.0/24", 30)}).GetRange().GetRangeId()
		sw := call(t, b.infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
			Settings: readBy("west", "Core", wiredIP), Access: v3("reader"),
		}).GetDevice().GetInfrastructureDeviceId()
		cable, radio := f.laptop("acme")
		f.exec(`INSERT INTO arp_coverage (org_id, range_id, covered_from, address_space_id, cidr, sweep_interval) VALUES ('acme', $1, $2, 'lan', '10.0.0.0/24', '30 minutes')`, swept, f.clock.now().Add(-2*time.Hour))
		for _, ago := range []time.Duration{50, 40, 30, 20} {
			f.sees("acme", f.clock.now().Add(-ago*time.Minute), host{mac: wired, ip: wiredIP}, host{mac: wireless, ip: wiredIP})
		}
		f.exec(`UPDATE infrastructure_snmp SET withheld = 'contested_address', withheld_since = $1, contest_held_at = $1 WHERE infrastructure_device_id = $2`, f.clock.now().Add(-15*time.Minute), sw)
		endedAt := f.clock.now().Add(-10 * time.Minute)
		f.exec(`UPDATE arp_coverage SET covered_until = $1, ended_silent = true WHERE range_id = $2`, endedAt, swept)
		f.sees("acme", f.clock.now(), host{mac: wireless, ip: wiredIP})
		return f, b, sw, swept, cable, radio
	}

	t.Run("5a merge clears silent hold and contest_until so it does not re-wedge", func(t *testing.T) {
		t.Parallel()
		f, b, sw, _, cable, radio := setup(t)
		f.clock.advance(confirmedFor)
		call(t, b.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
		call(t, b.same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: radio})
		// The sweeping eye is silent, so no new observation arrives: merge alone must free the login.
		all, err := mayuse.Facts(t.Context(), f.pool, "acme", "west")
		if err != nil || len(all) != 1 {
			t.Fatal(all, err)
		}
		if why := mayuse.May(all[0].Asked); why != mayuse.Yes {
			t.Errorf("after password-confirmed merge while eye is silent, login is still withheld: %q (Contested=%v)", why, all[0].Contested)
		}
		var held bool
		if err := f.pool.QueryRow(t.Context(), `SELECT contest_held_at IS NOT NULL FROM infrastructure_snmp WHERE infrastructure_device_id = $1`, sw).Scan(&held); err != nil {
			t.Fatal(err)
		}
		if held {
			t.Errorf("contest_held_at still set after merge")
		}
	})

	t.Run("5a undo split clears silent hold", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, withKey(t), keepsSecrets(t))
		f.networks()
		f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
		f.enrolled("acme", "east")
		f.enrolled("acme", "west")
		f.exec(`UPDATE eye_keys SET approved = true`)
		b := f.as("acme-admin")
		swept := call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: at("east", "eth0", "10.0.0.0/24", 30)}).GetRange().GetRangeId()
		sw := call(t, b.infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
			Settings: readBy("west", "Core", wiredIP), Access: v3("reader"),
		}).GetDevice().GetInfrastructureDeviceId()
		// Create a single device that natively has two MACs (no prior merge decision), then split it -> pure d.Kind == "split" (d.Instead == "").
		f.sees("acme", f.clock.now().Add(-2*time.Hour), host{mac: wired, ip: wiredIP})
		dual := f.having("acme", wired)
		f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, wireless, dual)
		f.sees("acme", f.clock.now().Add(-90*time.Minute), host{mac: wireless, ip: "10.0.0.11"})
		splitDec := call(t, b.same().SplitDevice, &apiv1.SplitDeviceRequest{
			DeviceId: dual, Off: &apiv1.SplitOff{Macs: []*apiv1.SplitOff_Mac{{Mac: wireless}}},
		}).GetDecisionId()
		// Now contest the two split devices and make the eye go silent.
		f.exec(`INSERT INTO arp_coverage (org_id, range_id, covered_from, address_space_id, cidr, sweep_interval) VALUES ('acme', $1, $2, 'lan', '10.0.0.0/24', '30 minutes')`, swept, f.clock.now().Add(-2*time.Hour))
		for _, ago := range []time.Duration{50, 40, 30, 20} {
			f.sees("acme", f.clock.now().Add(-ago*time.Minute), host{mac: wired, ip: wiredIP}, host{mac: wireless, ip: wiredIP})
		}
		f.exec(`UPDATE infrastructure_snmp SET withheld = 'contested_address', withheld_since = $1, contest_held_at = $1 WHERE infrastructure_device_id = $2`, f.clock.now().Add(-15*time.Minute), sw)
		f.exec(`UPDATE arp_coverage SET covered_until = $1, ended_silent = true WHERE range_id = $2`, f.clock.now().Add(-10*time.Minute), swept)
		f.sees("acme", f.clock.now(), host{mac: wireless, ip: wiredIP})

		f.clock.advance(confirmedFor)
		editor := f.as("acme-member")
		call(t, editor.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
		refused(t, "an editor undoing a split on a contested switch", editor.same().UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: splitDec}, connect.CodePermissionDenied, "administrator")
		call(t, b.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
		call(t, b.same().UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: splitDec})
		// The sweeping eye is silent, so no new observation arrives: undo split alone must free the login.
		all, err := mayuse.Facts(t.Context(), f.pool, "acme", "west")
		if err != nil || len(all) != 1 {
			t.Fatal(all, err)
		}
		if why := mayuse.May(all[0].Asked); why != mayuse.Yes {
			t.Errorf("after password-confirmed UndoDecision(split) while eye is silent, login is still withheld: %q", why)
		}
		var held bool
		if err := f.pool.QueryRow(t.Context(), `SELECT contest_held_at IS NOT NULL FROM infrastructure_snmp WHERE infrastructure_device_id = $1`, sw).Scan(&held); err != nil {
			t.Fatal(err)
		}
		if held {
			t.Errorf("contest_held_at still set after UndoDecision(split)")
		}
	})

	t.Run("5b moving switch to a clean IP in the same subnet clears silent hold", func(t *testing.T) {
		t.Parallel()
		f, b, sw, _, _, _ := setup(t)
		f.exec(`UPDATE addresses SET contest_until = NULL, contests = '[]' WHERE ip = $1`, wiredIP)
		call(t, b.infrastructure().UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
			InfrastructureDeviceId: sw,
			Settings:               readBy("west", "Core", "10.0.0.50"),
			Access:                 v3("reader"),
		})
		all, err := mayuse.Facts(t.Context(), f.pool, "acme", "west")
		if err != nil || len(all) != 1 {
			t.Fatal(all, err)
		}
		if why := mayuse.May(all[0].Asked); why != mayuse.Yes {
			t.Errorf("moving switch to clean IP 10.0.0.50 left login withheld: %q", why)
		}
	})

	t.Run("5d switch page gives distinct silent-eye explanation and recovery steps", func(t *testing.T) {
		t.Parallel()
		f, b, sw, _, _, _ := setup(t)
		// Age out active contest_until so the hold is purely due to the silent eye.
		f.exec(`UPDATE addresses SET contest_until = NULL, contests = '[]' WHERE ip = $1`, wiredIP)
		// Sync withheld via facts+update as enroll server does.
		all, err := mayuse.Facts(t.Context(), f.pool, "acme", "west")
		if err != nil || len(all) != 1 {
			t.Fatal(all, err)
		}
		why := mayuse.May(all[0].Asked)
		f.exec(`UPDATE infrastructure_snmp SET withheld = $2 WHERE infrastructure_device_id = $1`, sw, string(why))
		devs := call(t, b.infrastructure().ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()
		var msg string
		for _, d := range devs {
			if d.GetInfrastructureDeviceId() == sw {
				msg = d.GetMessage()
			}
		}
		if strings.Contains(msg, "by itself") || !strings.Contains(strings.ToLower(msg), "silent") {
			t.Errorf("silent-eye switch message misleads or omits silent eye: %q (reason=%q)", msg, why)
		}
	})

	t.Run("r2-1 silent hold stays until last 3 sweeps see at most one device", func(t *testing.T) {
		t.Parallel()
		f, _, _, swept, _, _ := setup(t)
		var endedAt time.Time
		if err := f.pool.QueryRow(t.Context(), `SELECT covered_until FROM arp_coverage WHERE range_id = $1`, swept).Scan(&endedAt); err != nil {
			t.Fatal(err)
		}
		sweep := func(n int, mac string) {
			at := endedAt.Add(time.Duration(n) * time.Hour)
			f.exec(`INSERT INTO arp_sweeps (org_id, snapshot_id, range_id, address_space_id, cidr, started_at, finished_at)
				VALUES ('acme', $1, $2, 'lan', '10.0.0.0/24', $3, $4)`, fmt.Sprintf("r2sw%d", n), swept, at, at.Add(time.Minute))
			f.exec(`INSERT INTO sightings (org_id, address_space_id, ip, seen_at, mac)
				VALUES ('acme', 'lan', $1, $2, $3::text::macaddr)`, wiredIP, at.Add(30*time.Second), mac)
		}
		sweep(1, wired)
		sweep(2, wireless)
		sweep(3, wireless)
		all, err := mayuse.Facts(t.Context(), f.pool, "acme", "west")
		if err != nil || len(all) != 1 {
			t.Fatal(all, err)
		}
		if why := mayuse.May(all[0].Asked); why != mayuse.ContestedSilent {
			t.Errorf("r2-1) 3 sweeps seeing M1 then M2 then M2 freed login: got %q, want ContestedSilent", why)
		}
		sweep(4, wireless)
		all, err = mayuse.Facts(t.Context(), f.pool, "acme", "west")
		if err != nil || len(all) != 1 {
			t.Fatal(all, err)
		}
		if why := mayuse.May(all[0].Asked); why != mayuse.Yes {
			t.Errorf("r2-1) after 4th sweep settles last 3 on M2, login still withheld: %q", why)
		}
	})

	t.Run("r2-2 revoking an eye that also polls the contested switch requires the password", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, withKey(t), keepsSecrets(t))
		f.networks()
		f.enrolled("acme", "east")
		f.exec(`UPDATE eye_keys SET approved = true`)
		b := f.as("acme-admin")
		swept := call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: at("east", "eth0", "10.0.0.0/24", 30)}).GetRange().GetRangeId()
		sw := call(t, b.infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
			Settings: readBy("east", "SelfPolled", wiredIP), Access: v3("reader"),
		}).GetDevice().GetInfrastructureDeviceId()
		f.exec(`INSERT INTO arp_coverage (org_id, range_id, covered_from, address_space_id, cidr, sweep_interval) VALUES ('acme', $1, $2, 'lan', '10.0.0.0/24', '30 minutes')`, swept, f.clock.now().Add(-2*time.Hour))
		for _, ago := range []time.Duration{50, 40, 30, 20} {
			f.sees("acme", f.clock.now().Add(-ago*time.Minute), host{mac: wired, ip: wiredIP}, host{mac: wireless, ip: wiredIP})
		}
		f.exec(`UPDATE infrastructure_snmp SET withheld = 'contested_address', withheld_since = $1, contest_held_at = $1 WHERE infrastructure_device_id = $2`, f.clock.now().Add(-15*time.Minute), sw)
		f.exec(`UPDATE arp_coverage SET covered_until = $1, ended_silent = true WHERE range_id = $2`, f.clock.now().Add(-10*time.Minute), swept)
		f.sees("acme", f.clock.now(), host{mac: wireless, ip: wiredIP})

		f.clock.advance(confirmedFor)
		_, err := b.eyes().RevokeEye(t.Context(), connect.NewRequest(&apiv1.RevokeEyeRequest{EyeId: "east"}))
		if with, _ := asked(err); with != apiv1.ConfirmationNeeded_WITH_PASSWORD {
			t.Fatalf("r2-2) revoking eye that polls contested switch took no password: %v", err)
		}
		var stillSilent bool
		if err := f.pool.QueryRow(t.Context(), `SELECT ended_silent FROM arp_coverage WHERE range_id = $1`, swept).Scan(&stillSilent); err != nil {
			t.Fatal(err)
		}
		if !stillSilent {
			t.Errorf("r2-2) ended_silent was cleared despite refused RevokeEye")
		}
	})

	t.Run("r2-3 saving or moving v2c switch onto silent-eye contested IP must not auto-approve MAC", func(t *testing.T) {
		t.Parallel()
		_, b, sw, _, _, _ := setup(t)
		// wiredIP now has bindings.contested = false (open wireless binding) while silentContested = true.
		// Remove the fixture's switch so we can create and move v2c switches onto wiredIP.
		call(t, b.infrastructure().DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: sw})
		created := call(t, b.infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
			Settings: readBy("east", "NewV2C", wiredIP), Access: v2c("secret-v2c", nil),
		}).GetDevice()
		if len(created.GetApprovedMacs()) != 0 {
			t.Errorf("r2-3) saving v2c switch on silent-contested IP auto-approved %v", created.GetApprovedMacs())
		}
		// Moving an existing v2c switch onto the silent-contested IP must also leave approved_macs empty.
		call(t, b.infrastructure().DeleteInfrastructureDevice, &apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: created.GetInfrastructureDeviceId()})
		other := call(t, b.infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
			Settings: readBy("east", "MoveV2C", "10.0.0.60"), Access: v2c("secret-v2c-2", nil),
		}).GetDevice()
		moved := call(t, b.infrastructure().UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{
			InfrastructureDeviceId: other.GetInfrastructureDeviceId(),
			Settings:               readBy("east", "MoveV2C", wiredIP),
			Access:                 v2c("secret-v2c-2", nil),
		}).GetDevice()
		if len(moved.GetApprovedMacs()) != 0 {
			t.Errorf("r2-3) moving v2c switch onto silent-contested IP auto-approved %v", moved.GetApprovedMacs())
		}
	})

	t.Run("r2-5 cross-space locally administered MAC does not wedge clearSilentContestHold", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, withKey(t), keepsSecrets(t))
		f.networks()
		f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
		f.enrolled("acme", "east")
		f.enrolled("acme", "west")
		f.exec(`UPDATE eye_keys SET approved = true`)
		b := f.as("acme-admin")
		swept := call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: at("east", "eth0", "10.0.0.0/24", 30)}).GetRange().GetRangeId()
		sw := call(t, b.infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
			Settings: readBy("west", "LocalMAC-SW", "10.0.0.15"), Access: v3("reader"),
		}).GetDevice().GetInfrastructureDeviceId()
		const la1, la2 = "02:00:5e:00:53:01", "02:00:5e:00:53:02"
		f.exec(`INSERT INTO arp_coverage (org_id, range_id, covered_from, address_space_id, cidr, sweep_interval) VALUES ('acme', $1, $2, 'lan', '10.0.0.0/24', '30 minutes')`, swept, f.clock.now().Add(-2*time.Hour))
		for _, ago := range []time.Duration{50, 40, 30, 20} {
			f.sees("acme", f.clock.now().Add(-ago*time.Minute), host{mac: la1, ip: "10.0.0.15"}, host{mac: la2, ip: "10.0.0.15"})
		}
		d1, d2 := f.having("acme", la1), f.having("acme", la2)
		// Another unrelated device in the 'lab' address space uses the same locally administered MAC la2.
		f.device("acme", "lab-dev", "active")
		f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ('acme', $1::text::macaddr, 'lab', 'lab-dev')`, la2)
		f.exec(`UPDATE infrastructure_snmp SET withheld = 'contested_address', withheld_since = $1, contest_held_at = $1 WHERE infrastructure_device_id = $2`, f.clock.now().Add(-15*time.Minute), sw)
		f.exec(`UPDATE arp_coverage SET covered_until = $1, ended_silent = true WHERE range_id = $2`, f.clock.now().Add(-10*time.Minute), swept)
		f.sees("acme", f.clock.now(), host{mac: la2, ip: "10.0.0.15"})

		f.clock.advance(confirmedFor)
		call(t, b.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
		call(t, b.same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: d1, OtherDeviceId: d2})

		all, err := mayuse.Facts(t.Context(), f.pool, "acme", "west")
		if err != nil || len(all) != 1 {
			t.Fatal(all, err)
		}
		if why := mayuse.May(all[0].Asked); why != mayuse.Yes {
			t.Errorf("r2-5) cross-space MAC in lab wedged silent-hold clear: got %q, want Yes", why)
		}
	})

	t.Run("c2-6 merging with an unrelated device must not clear an aged silent-eye hold", func(t *testing.T) {
		t.Parallel()
		f, b, sw, _, cable, _ := setup(t)
		// Age out addresses.contests (only contest_held_at and ended_silent remain).
		f.exec(`DELETE FROM addresses WHERE ip = $1`, wiredIP)
		// Create an unrelated device X that was NEVER at wiredIP (it was only at 10.0.0.99).
		f.sees("acme", f.clock.now(), host{mac: "00:00:5e:00:53:ee", ip: "10.0.0.99"})
		unrelated := f.having("acme", "00:00:5e:00:53:ee")

		f.clock.advance(confirmedFor)
		call(t, b.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
		call(t, b.same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: unrelated})

		var held bool
		if err := f.pool.QueryRow(t.Context(), `SELECT contest_held_at IS NOT NULL FROM infrastructure_snmp WHERE infrastructure_device_id = $1`, sw).Scan(&held); err != nil {
			t.Fatal(err)
		}
		if !held {
			t.Errorf("c2-6) merging M1 with unrelated device X cleared contest_held_at")
		}
		all, err := mayuse.Facts(t.Context(), f.pool, "acme", "west")
		if err != nil || len(all) != 1 {
			t.Fatal(all, err)
		}
		if why := mayuse.May(all[0].Asked); why != mayuse.ContestedSilent {
			t.Errorf("c2-6) merging M1 with unrelated device X freed silent hold: got %q, want ContestedSilent", why)
		}
	})
}

func (f *fixture) giveReading(device string) {
	f.t.Helper()
	f.exec(`INSERT INTO single_approvals(org_id,device_id,generation,address_space_id,ip,port,eye_id,login_id,kind,v3)
 VALUES('acme',$1,'temporary','lan','192.0.2.6',161,'east','meter',2,true)`, device)
}
func (f *fixture) noReading() {
	f.t.Helper()
	var n int
	if err := f.pool.QueryRow(f.t.Context(), "SELECT count(*) FROM single_approvals").Scan(&n); err != nil || n != 0 {
		f.t.Fatalf("approval left after identity change: %d, %v", n, err)
	}
}

func TestIntegrationCameraStopWhileUndoingMerge(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	cable, radio := f.laptop("acme")
	same := f.as("acme-member").same()
	call(t, f.as("acme-admin").scans().UpdatePictureSettings, &apiv1.UpdatePictureSettingsRequest{CamerasAllowed: true})
	m := call(t, same.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: radio})
	ctx := t.Context()
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, _, err := resultsdb.AllowAllCameras(ctx, tx, "acme", false, "acme-admin", f.clock.now()); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := same.UndoDecision(ctx, connect.NewRequest(&apiv1.UndoDecisionRequest{DecisionId: m.GetDecisionId()}))
		done <- err
	}()
	for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
		select {
		case err := <-done:
			t.Fatalf("undo passed the uncommitted stop: %v", err)
		default:
		}
		var waiting bool
		if err := f.pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname = current_database()
			AND $1 = ANY(pg_blocking_pids(pid)))`, int32(tx.Conn().PgConn().PID())).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Since(start) > 15*time.Second {
			t.Fatal("undo never waited for the camera switch")
		}
	}
	if _, err := tx.Exec(ctx, `SELECT FROM devices WHERE org_id = 'acme' AND device_id IN ($1, $2) FOR UPDATE NOWAIT`, cable, radio); err != nil {
		t.Fatalf("undo locked a device before the organization: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestIntegrationSplitAndDeleteWebPage(t *testing.T) {
	t.Parallel()
	s := newStage(t)
	double := s.ids["double"]
	s.exec(`INSERT INTO web_pages(org_id,address_space_id,ip,port,device_id,page,since,last_seen,before_shot_id,other,other_shot_id,other_at,other_job_id)
		SELECT org_id,address_space_id,ip,443,device_id,'{}',$2,$2,'before-'||host(ip),'{}','pending-'||host(ip),$2,'job' FROM bindings WHERE org_id='acme' AND device_id=$1`, double, noon)
	x := call(t, s.admin.same().SplitDevice, &apiv1.SplitDeviceRequest{DeviceId: double, Off: &apiv1.SplitOff{Macs: []*apiv1.SplitOff_Mac{{Mac: "00:00:5e:00:53:a6"}}}})
	check := func(ip, id string) {
		t.Helper()
		var got string
		if err := s.pool.QueryRow(t.Context(), `SELECT coalesce((SELECT device_id FROM web_pages WHERE ip=$1 AND before_shot_id='before-'||host(ip) AND other_shot_id='pending-'||host(ip)),'')`, ip).Scan(&got); err != nil || got != id {
			t.Fatalf("page at %s belongs to %q, want %q: %v", ip, got, id, err)
		}
	}
	check("10.0.0.26", x.GetNewDeviceId())
	s.exec(`UPDATE deletion_settings SET by_hand=true, set_at=$1 WHERE org_id='acme'`, noon)
	call(t, s.admin.devices().DeleteDevice, confirmedDeletion(t, s.admin.devices(), x.GetNewDeviceId()))
	check("10.0.0.26", "")
	check("10.0.0.25", double)
}

func TestIntegrationMergePendingReading(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	cable, radio := f.laptop("acme")
	f.giveReading(cable)
	f.exec(`INSERT INTO saved_searches(org_id,search_id,name,query,normalized,shared) VALUES('acme','power','Battery','power:battery','power:battery',true)`)
	f.exec(`INSERT INTO alert_rules(org_id,rule_id,name,search_id,mode,enabled) VALUES('acme','power','Battery','power','new',true)`)
	f.exec(`INSERT INTO single_alerts(org_id,device_id,generation,rule_id,states) VALUES('acme',$1,'temporary','power','{"[]":{"Pending":true}}')`, cable)
	same := f.as("acme-member").same()
	check := func(want int) {
		t.Helper()
		var n int
		if err := f.pool.QueryRow(t.Context(), "SELECT count(*) FROM single_alerts WHERE generation='temporary'").Scan(&n); err != nil || n != want {
			t.Fatalf("pending after identity decision: %d, want %d, %v", n, want, err)
		}
	}
	call(t, same.PreviewMerge, &apiv1.PreviewMergeRequest{DeviceId: cable, OtherDeviceId: radio})
	check(1)
	call(t, same.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: radio})
	check(0)
}

func TestIntegrationMergeLocksCallerFirst(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newFixture(t)
	f.networks()
	cable, radio := f.laptop("acme")
	same := f.as("acme-member").same()
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('settings acme',0))"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := same.MergeDevices(ctx, connect.NewRequest(&apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: radio}))
		done <- err
	}()
	for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
		select {
		case err := <-done:
			t.Fatalf("merge returned before waiting: %v", err)
		default:
		}
		var waiting bool
		if err := f.pool.QueryRow(ctx, "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))", int32(tx.Conn().PgConn().PID())).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Since(start) > 10*time.Second {
			t.Fatal("merge didn't wait for settings")
		}
	}
	// A concurrent user change must already be excluded.
	var available bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM users WHERE user_id='acme-member' FOR UPDATE SKIP LOCKED)").Scan(&available); err != nil {
		t.Fatal(err)
	}
	if available {
		t.Error("merge waited for settings before locking the caller")
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
