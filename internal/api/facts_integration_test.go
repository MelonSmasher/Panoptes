//go:build integration

package api

import (
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
)

func TestIntegrationWhatADeviceSaysOfItself(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	for _, org := range []string{"other", "acme"} {
		f.device(org, "rack", "active")
		f.device(org, "quiet", "active")
		f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ($1, 'i-rack', 'Rack', '192.0.2.9', 'hq', 'lan', 'rack')`, org)
		f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, system_at, units_at) VALUES ($1, 'i-rack', $2, $2, $3)`, org, noon, noon.Add(-5*time.Hour))
		f.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, several, confidence, probably, built_on, built_on_version, clue, rule, reasons) VALUES
			($1, 'rack', 'maker', $1, '{}', 0.7, true, '', '', 'snmp', '', '[{"says": "x", "strength": 0.7, "because": ["y"]}]'),
			($1, 'rack', 'model', '', '{EX-24,EX-48}', 0.95, false, '', '', 'units', '', '[]'),
			($1, 'rack', 'os', 'unifi', '{}', 0.95, false, 'linux', '1.2.3', 'snmp', 'unifi-switch-runs', '[{"rule": "unifi-switch-runs", "says": "unifi", "strength": 0.95, "because": ["z"]}]')`, org)
	}
	b := f.as("acme-member")
	want := &apiv1.Device_Facts{
		Maker: &apiv1.Device_Fact{Value: "acme", Probably: true, ReadAt: at(0), Source: "snmp", Reasons: []*apiv1.Device_Reason{{Type: "x", Because: []string{"y"}}}},
		Model: &apiv1.Device_Fact{Several: []string{"EX-24", "EX-48"}, ReadAt: at(5 * time.Hour), Source: "units"},
		System: &apiv1.Device_Fact{
			Value: "UniFi", Key: "unifi", BuiltOn: "Linux", BuiltOnVersion: "1.2.3", Product: true, ReadAt: at(0), Source: "snmp",
			Reasons: []*apiv1.Device_Reason{{Rule: "unifi-switch-runs", Type: "UniFi", Because: []string{"z"}, Why: whyRules()["unifi-switch-runs"]}},
		},
	}
	d, err := b.device("rack")
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want, d.GetFacts(), protocmp.Transform()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	if d, err := b.device("quiet"); err != nil || d.GetFacts() != nil {
		t.Errorf("a device that says nothing has %v, %v", d.GetFacts(), err)
	}
}

// How old a fact is by now is asked of where it came from. Nobody writes it again if the same is only seen once more.
func TestIntegrationHowOldAFactIs(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	for i, org := range []string{"other", "acme"} {
		seen := noon.Add(-time.Duration(3-i) * time.Hour)
		f.device(org, "pc", "active")
		f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, service, worker_id, first_seen, since, last_seen) VALUES ($1, 'lan', '192.0.2.7', 'tcp', 445, 1, 'pc', '', 'w', $2, $2, $2)`, org, seen)
		f.exec(`INSERT INTO device_announcements (org_id, mac, address_space_id, kind, name, said, heard_at) VALUES ($1, '00:00:5e:00:53:07', 'lan', 'dhcp', 'x 1,3', '{}', $2), ($1, '00:00:5e:00:53:07', 'lan', 'netbios', '', '{}', $2)`, org, seen.Add(-time.Hour))
		f.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, several, confidence, probably, version, clue, place, rule, reasons) VALUES
			($1, 'pc', 'os', '', '{macos,windows}', 0.7, false, '', 'port', '{"space": "lan", "ip": "192.0.2.7", "transport": "tcp", "port": 445}', '', '[]'),
			($1, 'pc', 'maker', 'Example', '{}', 0.7, true, '', 'announcement', '{"space": "lan", "mac": "00:00:5e:00:53:07", "kind": "dhcp", "name": "x 1,3"}', '', '[]'),
			($1, 'pc', 'model', 'EX-1', '{}', 0.7, true, '', 'announcement', '{"space": "lan", "mac": "00:00:5e:00:53:07", "kind": "netbios"}', '', '[]'),
			($1, 'pc', 'firmware', '1.2', '{}', 0.7, true, '', 'port', '{"space": "lan", "ip": "192.0.2.7", "transport": "tcp", "port": 446}', '', '[]')`, org)
	}
	d, err := f.as("acme-member").device("pc")
	if err != nil {
		t.Fatal(err)
	}
	want := &apiv1.Device_Facts{
		System:   &apiv1.Device_Fact{Several: []string{"macOS", "Windows"}, ReadAt: at(2 * time.Hour), Source: "port"},
		Maker:    &apiv1.Device_Fact{Value: "Example", Probably: true, ReadAt: at(3 * time.Hour), Source: "announcement"},
		Model:    &apiv1.Device_Fact{Value: "EX-1", Probably: true, ReadAt: at(3 * time.Hour), Source: "announcement"},
		Firmware: &apiv1.Device_Fact{Value: "1.2", Probably: true, Source: "port"}, // the port is gone
	}
	if diff := cmp.Diff(want, d.GetFacts(), protocmp.Transform()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func TestIntegrationFactsInResults(t *testing.T) {
	t.Parallel()
	got := hit(indexer.Document{DeviceID: "rack", Facts: []indexer.Fact{
		{Fact: "firmware", Value: "1.2.3"}, {Fact: "maker", Value: "Example", Probably: true}, {Fact: "model", Several: []string{"EX-24", "EX-48"}}, {Fact: "os", Value: "cisco-ios"},
	}}, nil, nil, noon)
	want := &apiv1.Hit{
		Maker: &apiv1.HitFact{Value: "Example", Probably: true}, Model: &apiv1.HitFact{Several: []string{"EX-24", "EX-48"}},
		System: &apiv1.HitFact{Value: "Cisco IOS", Key: "cisco-ios"},
	}
	virtual := func(value string) *apiv1.HitFact {
		return hit(indexer.Document{Facts: []indexer.Fact{{Fact: "virtual", Value: value, Probably: true}}}, nil, nil, noon).GetVirtual()
	}
	if on, other, none := virtual("vmware"), virtual("other"), virtual("no"); on.GetValue() != "VMware" || on.GetKey() != "vmware" || !on.GetProbably() || other.GetKey() != "other" || other.GetValue() != "" || none != nil {
		t.Errorf("virtual machines: %v, %v, %v", on, other, none)
	}
	moved := hit(indexer.Document{Facts: []indexer.Fact{{Fact: "virtual", Value: "vmware", Version: classify.HypervisorProbably}}}, nil, nil, noon).GetVirtual()
	if !moved.GetValueProbably() || moved.GetProbably() || moved.GetVersion() != "" {
		t.Errorf("one that's only probably on that is %v", moved)
	}
	both := hit(indexer.Document{Facts: []indexer.Fact{{Fact: "os", Value: "windows", Version: "11 24H2 or Server 2025"}}}, nil, nil, noon).GetSystem()
	if two := hit(indexer.Document{Facts: []indexer.Fact{{Fact: "os", Several: []string{"macos", "windows"}}}}, nil, nil, noon).GetSystem(); two != nil || both.GetVersion() != "" || both.GetValue() != "Windows" {
		t.Errorf("a result has no room for two systems or versions: %v, %v", two, both)
	}
	if diff := cmp.Diff(want, &apiv1.Hit{Maker: got.GetMaker(), Model: got.GetModel(), System: got.GetSystem()}, protocmp.Transform()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func TestIntegrationCorrectingFacts(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "box", "active")
	b := f.as("acme-member")
	update := func(r *apiv1.UpdateDeviceRequest) *apiv1.Device {
		t.Helper()
		r.DeviceId = "box"
		resp, err := b.devices().UpdateDevice(t.Context(), connect.NewRequest(r))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg.GetDevice()
	}
	d := update(&apiv1.UpdateDeviceRequest{Maker: proto.String(" hewlett-packard "), Model: proto.String("Elite 8"), System: proto.String("debian")})
	if e := d.GetEdits(); e.GetMaker() != "HP" || e.GetModel() != "Elite 8" || e.GetSystem() != "debian" {
		t.Errorf("the edits are %v", e)
	}
	if x := d.GetFacts(); x.GetMaker().GetValue() != "HP" || x.GetMaker().GetSource() != "user" || x.GetMaker().GetProbably() || x.GetSystem().GetValue() != "Debian" || x.GetSystem().GetKey() != "debian" {
		t.Errorf("the facts are %v", x)
	}
	d = update(&apiv1.UpdateDeviceRequest{Maker: proto.String(""), System: proto.String("debian")})
	if d.GetEdits().GetMaker() != "" || d.GetFacts().GetMaker() != nil || d.GetEdits().GetModel() != "Elite 8" {
		t.Errorf("after it was taken back: %v, %v", d.GetEdits(), d.GetFacts())
	}
	var fields [][]string
	rows, _ := f.pool.Query(t.Context(), `SELECT fields FROM device_edits WHERE device_id = 'box' ORDER BY edited_at, event_id`)
	fields, err := pgx.CollectRows(rows, pgx.RowTo[[]string])
	if err != nil || len(fields) != 2 || !slices.Equal(fields[0], []string{"maker", "model", "system"}) || !slices.Equal(fields[1], []string{"maker"}) {
		t.Errorf("the edits say %v changed: %v", fields, err)
	}
	// The log has what it said before, whoever said that.
	f.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', 'box', 'maker', 'Signify', 0.7, true, 'port', '', '[]')`)
	update(&apiv1.UpdateDeviceRequest{Maker: proto.String("Philips"), System: proto.String("")})
	var log string
	if err := f.pool.QueryRow(t.Context(), `SELECT details::text FROM audit_log WHERE action = 'device.changed' ORDER BY at DESC, entry_id DESC LIMIT 1`).Scan(&log); err != nil || log != `{"maker": ["Signify", "Philips"], "system": ["Debian", ""]}` {
		t.Errorf("the log says %s, %v", log, err)
	}
	// Whether it's a virtual machine can be corrected like the rest. The log says it in words.
	f.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', 'box', 'virtual', 'vmware', 0.7, true, '', '', '[]')`)
	if d, err := b.device("box"); err != nil || d.GetFacts().GetVirtual().GetValue() != "VMware" || d.GetFacts().GetVirtual().GetKey() != "vmware" || !d.GetFacts().GetVirtual().GetProbably() {
		t.Errorf("it's %v, %v", d.GetFacts().GetVirtual(), err)
	}
	d = update(&apiv1.UpdateDeviceRequest{Virtual: proto.String("no")})
	if v := d.GetFacts().GetVirtual(); v.GetKey() != "no" || v.GetValue() != "" || v.GetSource() != "user" || d.GetEdits().GetVirtual() != "no" {
		t.Errorf("somebody says that it's none, and it's %v", v)
	}
	if err := f.pool.QueryRow(t.Context(), `SELECT details::text FROM audit_log WHERE action = 'device.changed' ORDER BY at DESC, entry_id DESC LIMIT 1`).Scan(&log); err != nil || log != `{"virtual": ["virtual machine on VMware", "no virtual machine"]}` {
		t.Errorf("the log says %s, %v", log, err)
	}
	// And so can what it answers for others with. If the rules find several, all of them have a name.
	f.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, several, confidence, probably, clue, rule, reasons) VALUES ('acme', 'box', 'reverse_proxy', '', '{haproxy,traefik}', 0.95, false, '', 'traefik-certificate',
		'[{"rule": "traefik-certificate", "says": "Traefik", "strength": 0.95, "because": ["x"]}]')`)
	if d, err := b.device("box"); err != nil || !slices.Equal(d.GetFacts().GetReverseProxy().GetSeveral(), []string{"HAProxy", "Traefik"}) || d.GetFacts().GetReverseProxy().GetReasons()[0].GetWhy() == "" {
		t.Errorf("it's %v, %v", d.GetFacts().GetReverseProxy(), err)
	}
	d = update(&apiv1.UpdateDeviceRequest{ReverseProxy: proto.String("caddy")})
	if p := d.GetFacts().GetReverseProxy(); p.GetKey() != "caddy" || p.GetValue() != "Caddy" || len(p.GetSeveral()) > 0 || p.GetSource() != "user" || d.GetEdits().GetReverseProxy() != "caddy" {
		t.Errorf("somebody says that it's Caddy, and it's %v", p)
	}
	if err := f.pool.QueryRow(t.Context(), `SELECT details::text FROM audit_log WHERE action = 'device.changed' ORDER BY at DESC, entry_id DESC LIMIT 1`).Scan(&log); err != nil ||
		log != `{"reverse_proxy": ["reverse proxy with HAProxy, reverse proxy with Traefik", "reverse proxy with Caddy"]}` {
		t.Errorf("the log says %s, %v", log, err)
	}
	d = update(&apiv1.UpdateDeviceRequest{ReverseProxy: proto.String("no")})
	if p := d.GetFacts().GetReverseProxy(); p.GetKey() != "no" || p.GetSource() != "user" || d.GetEdits().GetReverseProxy() != "no" {
		t.Errorf("the correction is %v", p)
	}
	const latest = `SELECT details::text FROM audit_log WHERE action = 'device.changed' ORDER BY at DESC, entry_id DESC LIMIT 1`
	if err := f.pool.QueryRow(t.Context(), latest).Scan(&log); err != nil || log != `{"reverse_proxy": ["reverse proxy with Caddy", "no reverse proxy"]}` {
		t.Errorf("the correction says %s, %v", log, err)
	}
	update(&apiv1.UpdateDeviceRequest{ReverseProxy: proto.String("")})
	f.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', 'box', 'reverse_proxy', 'traefik', 0.7, true, '', 'traefik-by-two-ports', '[]')`)
	update(&apiv1.UpdateDeviceRequest{ReverseProxy: proto.String("traefik")})
	if err := f.pool.QueryRow(t.Context(), latest).Scan(&log); err != nil || log != `{"reverse_proxy": ["Panoptes found a reverse proxy with Traefik", "reverse proxy with Traefik"]}` {
		t.Errorf("the confirmation says %s, %v", log, err)
	}
	for _, r := range []*apiv1.UpdateDeviceRequest{{Virtual: proto.String("yes")}, {ReverseProxy: proto.String("envoy")}, {System: proto.String("toaster")}, {Maker: proto.String("a\nb")}, {Model: proto.String(strings.Repeat("x", 65))}} {
		r.DeviceId = "box"
		if _, err := b.devices().UpdateDevice(t.Context(), connect.NewRequest(r)); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("%v: %v", r, err)
		}
	}
	list, err := b.devices().ListSystems(t.Context(), connect.NewRequest(&apiv1.ListSystemsRequest{}))
	if err != nil || len(list.Msg.GetSystems()) < 40 || list.Msg.GetSystems()[0].GetName() == "" {
		t.Errorf("%d systems, %v", len(list.Msg.GetSystems()), err)
	}
}

// The page says how old the directory's word is: as old as the last time that it could be read.
func TestIntegrationWhatADirectorySaysHasATime(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	mac, read := f.at("files", "192.0.2.10"), noon.Add(-3*time.Hour)
	f.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, version, clue, rule, reasons)
		VALUES ('acme', 'files', 'os', 'windows', 0.95, false, 'Server 2016 Standard', 'directory', 'windows-by-directory', '[{"rule": "windows-by-directory", "says": "windows", "strength": 0.95, "because": ["active directory"]}]')`)
	f.exec(`INSERT INTO directory_computer_sources (org_id, source_id, name, config, secret, enabled, last_read_at, last_good_at) VALUES ('acme', 'ad', 'Office AD', '{}', '\x00', true, $1, $2)`, noon, read)
	f.exec(`INSERT INTO directory_computers (org_id, source_id, object_id, dn, os, first_read_at, last_read_at) VALUES ('acme', 'ad', 'c1', 'CN=FILES,DC=example,DC=test', 'Windows Server 2016 Standard', $1, $1)`, read)
	f.exec(`INSERT INTO directory_computer_places (org_id, object_id, mac, first_at, last_at) VALUES ('acme', 'c1', $1::text::macaddr, $2, $2)`, mac, read)
	d, err := f.as("acme-member").device("files")
	if err != nil {
		t.Fatal(err)
	}
	s := d.GetFacts().GetSystem()
	if s.GetSource() != "directory" || !s.GetReadAt().AsTime().Equal(read) || s.GetVersion() != "Server 2016 Standard" || len(s.GetReasons()) != 1 || s.GetReasons()[0].GetWhy() == "" {
		t.Errorf("the system is %v, want it as read at %v", s, read)
	}
	// The same if it's known by the computer's sign-in, wherever DNS leads.
	f.exec(`DELETE FROM directory_computer_places`)
	f.exec(`UPDATE directory_computers SET object_sid = 'S-1-5-21-1-2-3-1104'`)
	f.exec(`UPDATE device_facts SET rule = $1, reasons = jsonb_set(reasons, '{0,rule}', to_jsonb($1::text)) WHERE device_id = 'files' AND fact = 'os'`, classify.BySignIn)
	f.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'east', 'East', 'east')`)
	f.exec(`INSERT INTO signin_seen (org_id, server_id, mac, kind, identity_key, account, first_at, last_at, whole, policies) VALUES ('acme', 'east', $1::text::macaddr, 'computer', 'S-1-5-21-1-2-3-1104', 'FILES$', $2, $2, true, '{}')`, mac, read)
	if d, err = f.as("acme-member").device("files"); err != nil {
		t.Fatal(err)
	}
	if s := d.GetFacts().GetSystem(); !s.GetReadAt().AsTime().Equal(read) || len(s.GetReasons()) != 1 || s.GetReasons()[0].GetWhy() != classify.WhyBySignIn {
		t.Errorf("by its sign-in, the system is %v, want it as read at %v", s, read)
	}
}

func TestIntegrationSupportDates(t *testing.T) {
	f, public := vulnerable(t)
	f.device("acme", "desk", "stale")
	f.exec("UPDATE devices SET first_seen=$1, last_seen=$1, indexed_last_seen=$1 WHERE device_id='desk'", noon.AddDate(0, -3, 0))
	f.exec(`INSERT INTO device_facts(org_id,device_id,fact,value,confidence,probably,version,clue,rule,reasons) VALUES ('acme','desk','os','windows',1,false,'10 22H2','snmp','sample','[]')`)
	b := f.as("acme-member")
	for _, x := range []struct {
		regular, paid    int
		probable, chosen bool
		state            string
	}{
		{-100, -1, false, false, "ended"}, {-1, 0, false, false, "paid"}, {0, 365, false, false, "ending"}, {182, 365, false, false, "ending"}, {183, 365, false, false, ""}, {-1, 1, true, false, "paid"}, {-1, 1, true, true, ""},
	} {
		regular := noon.AddDate(0, 0, x.regular).Format(time.DateOnly)
		end := noon.AddDate(0, 0, x.paid).Format(time.DateOnly)
		f.exec("UPDATE device_facts SET probably=$1 WHERE device_id='desk'", x.probable)
		if x.chosen {
			f.exec(`INSERT INTO device_fact_choices(org_id,device_id,fact,value,chosen_by,chosen_at) VALUES('acme','desk','os','windows','acme-member',$1)`, noon)
		}
		if _, err := public.Exec(t.Context(), `INSERT INTO vuln_support VALUES ('windows','10-22h2',jsonb_build_object('EOL',$1::text,'Extended',$2::text)) ON CONFLICT(product,cycle) DO UPDATE SET data=excluded.data`, regular, end); err != nil {
			t.Fatal(err)
		}
		d, err := b.device("desk")
		if err != nil {
			t.Fatal(err)
		}
		s := d.GetFacts().GetSystem()
		want, paid := regular, end
		if x.state == "" {
			want, paid = "", ""
		}
		if s.GetRegularEnded() != (x.state == "ended" || x.state == "paid") || s.GetSupportEnd() != want || s.GetPaidUntil() != paid || s.GetSupportEnded() != (x.state == "ended") || s.GetSupportProbable() != (x.probable && !x.chosen) {
			t.Errorf("%v got %v", x, s)
		}
		devices, err := indexer.NewPostgres(f.pool).Devices(t.Context(), []indexer.Key{{OrgID: "acme", DeviceID: "desk"}})
		if err != nil || len(devices) != 1 {
			t.Fatalf("reading device for search: %v, %d devices", err, len(devices))
		}
		indexed := indexer.Project(devices[0])
		if x.probable {
			end, regular = "", ""
		}
		if indexed.SupportEnd != end || indexed.SupportRegular != regular {
			t.Errorf("%v indexed %q %q", x, indexed.SupportEnd, indexed.SupportRegular)
		}
		r, err := b.vulnerabilities().GetVulnerabilityOverview(t.Context(), connect.NewRequest(&apiv1.GetVulnerabilityOverviewRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		for state, n := range map[string]uint32{"ended": r.Msg.DevicesSupportEnded, "ending": r.Msg.DevicesSupportEnding, "paid": r.Msg.DevicesSupportPaid} {
			var want uint32
			if x.state == state && !x.probable {
				want = 1
			}
			if n != want {
				t.Errorf("%v %s count %d", x, state, n)
			}
		}
	}
}

func TestIntegrationSupportEditOrder(t *testing.T) {
	f := newFixture(t)
	f.networks()
	f.device("acme", "desk", "active")
	b := f.as("acme-member").devices()
	ctx := t.Context()
	snapshot, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = snapshot.Rollback(ctx) }()
	if err = catalog.LockSupport(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := b.UpdateDevice(ctx, connect.NewRequest(&apiv1.UpdateDeviceRequest{DeviceId: "desk", System: proto.String("windows")}))
		done <- err
	}()
	limit := time.After(5 * time.Second)
	for {
		var waiting bool
		if err = snapshot.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_locks WHERE locktype='advisory' AND NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("edit finished during replacement: %v", err)
		case <-limit:
			t.Fatal("edit didn't wait for replacement")
		case <-time.After(time.Millisecond):
		}
	}
	// The snapshot must still be able to queue the device while the edit waits.
	_, err = snapshot.Exec(ctx, `SELECT device_id FROM devices WHERE device_id='desk' FOR KEY SHARE NOWAIT`)
	if err != nil {
		_ = snapshot.Rollback(ctx)
		t.Fatalf("edit already has the device: %v (edit returned %v)", err, <-done)
	}
	if err = snapshot.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

// An address of a company that builds for others doesn't say who made the device.
func TestIntegrationPartBy(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "box", "active")
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ('acme', '00:00:5e:00:53:71', 'box', 'Murata Manufacturing'), ('acme', '00:00:5e:00:53:72', 'box', 'Example Networks')`)
	d, err := f.as("acme-member").device("box")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, m := range d.GetMacs() {
		got[m.GetVendor()] = m.GetPartBy()
	}
	if got["Murata Manufacturing"] != "Murata" || got["Example Networks"] != "" {
		t.Errorf("the parts are by %v", got)
	}
}
