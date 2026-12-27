//go:build integration

package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/nps"
)

func (b *browser) networkSignIns() apiv1connect.NetworkSignInServiceClient {
	return apiv1connect.NewNetworkSignInServiceClient(b, b.f.web.URL)
}

func TestIntegrationNetworkSignInKey(t *testing.T) {
	f := newFixture(t)
	f.networks()
	client := f.as("acme-admin").networkSignIns()
	made := call(t, client.CreateSignInServer, &apiv1.CreateSignInServerRequest{Name: "Example"})
	send := func(token string, status int) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), "POST", f.web.URL+strings.TrimPrefix(networkPostPattern, "POST "), strings.NewReader(`{"oldest":"`+time.Now().UTC().Format(time.RFC3339)+`","records":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := f.web.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("got %d, want %d", res.StatusCode, status)
		}
	}
	send("panoptes_script_example", 401)
	_, lookup := f.key("acme", 60, "lan")
	send(lookup, 401)
	if f.ask(made.GetSecret(), "/192.0.2.1", "", nil).status != 401 || f.script(made.GetSecret(), "search", nil).status != 401 {
		t.Fatal("a server key can read inventory")
	}
	for _, path := range []string{"/panoptes.api.v1.DeviceService/GetDevice", "/panoptes.api.v1.NetworkSignInService/ListSignInServers"} {
		if status, _ := f.browser().post(path, "{}", http.Header{"Authorization": {"Bearer " + made.GetSecret()}}); status != 401 {
			t.Fatal(path, status)
		}
	}
	send(made.GetSecret(), 200)
	servers := call(t, client.ListSignInServers, &apiv1.ListSignInServersRequest{}).GetServers()
	if len(servers) != 1 || servers[0].GetHeard() == nil {
		t.Fatal(servers)
	}
	call(t, client.RevokeSignInServer, &apiv1.RevokeSignInServerRequest{ServerId: made.GetServerId()})
	send(made.GetSecret(), 401)
	if len(call(t, client.ListSignInServers, &apiv1.ListSignInServersRequest{}).GetServers()) != 1 {
		t.Error("revoking the key destroyed the record")
	}
	for range 30 {
		send("nps_invalid", 401)
	}
	send("nps_invalid", 429)
}

func TestIntegrationNetworkSignInLifecycle(t *testing.T) {
	f := newFixture(t)
	f.networks()
	cable, radio := f.laptop("acme")
	b := f.as("acme-admin")
	client := b.networkSignIns()
	now := time.Now().UTC()
	encode := func(number int64, mac, name, sid string) json.RawMessage {
		raw, err := json.Marshal(nps.Record{Event: 6272, Number: number, At: now, MAC: mac, Port: "Ethernet", Account: name, SID: sid})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	a := encode(1, wired, `EXAMPLE\sam`, "S-1-5-21-1-2-3-4")
	z := encode(2, wireless, `EXAMPLE\lee`, "S-1-5-21-1-2-3-5")
	start := make(chan struct{})
	done := make(chan error, 2)
	for name, records := range map[string][]json.RawMessage{"East": {a, z}, "West": {z, a}} {
		key := call(t, client.CreateSignInServer, &apiv1.CreateSignInServerRequest{Name: name})
		go func() {
			<-start
			_, err := nps.NewImporter(f.pool).Import(t.Context(), nps.Hash(key.GetSecret()), nps.Post{Oldest: now, Records: records}, now)
			done <- err
		}()
	}
	close(start)
	same := b.same()
	merged := call(t, same.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: radio})
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	check := func(id string, n int) {
		t.Helper()
		got := call(t, client.ListDeviceSignIns, &apiv1.ListDeviceSignInsRequest{DeviceId: id}).GetEntries()
		if len(got) != n {
			t.Fatal(id, got, n)
		}
	}
	check(cable, 2)
	call(t, same.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: merged.GetDecisionId()})
	check(cable, 1)
	check(radio, 1)
	// The page says that something may be missing, and since when.
	f.exec(`INSERT INTO signin_gaps SELECT org_id,server_id,$1::timestamptz-n*interval '1 day',$1::timestamptz-n*interval '1 day'+interval '1 hour' FROM signin_servers,generate_series(1,2) n`, now)
	if gap := call(t, client.ListDeviceSignIns, &apiv1.ListDeviceSignInsRequest{DeviceId: cable}).GetGap(); !gap.GetUntil().AsTime().Equal(now.Truncate(time.Microsecond).Add(-23 * time.Hour)) {
		t.Errorf("the gap is %v", gap)
	}
	f.exec(`INSERT INTO device_macs(org_id,mac,device_id,address_space_id) VALUES('acme',$1,$2,'lab')`, wired, radio)
	check(cable, 0)
	if gap := call(t, client.ListDeviceSignIns, &apiv1.ListDeviceSignInsRequest{DeviceId: cable}).GetGap(); gap != nil {
		t.Errorf("a device without sign-ins has the gap %v", gap)
	}
	check(radio, 1)
	f.exec(`DELETE FROM device_macs WHERE org_id='acme' AND address_space_id='lab' AND mac=$1`, wired)
	f.clock.advance(time.Second)
	call(t, same.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: cable, OtherDeviceId: radio})
	f.clock.advance(time.Second)
	split := call(t, same.SplitDevice, &apiv1.SplitDeviceRequest{DeviceId: cable, Off: &apiv1.SplitOff{Macs: []*apiv1.SplitOff_Mac{{Mac: wireless}}}})
	check(cable, 1)
	check(split.GetNewDeviceId(), 1)
	call(t, same.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: split.GetDecisionId()})
	check(cable, 2)
	f.clock.advance(time.Second)
	again := call(t, same.SplitDevice, &apiv1.SplitDeviceRequest{DeviceId: cable, Off: &apiv1.SplitOff{Macs: []*apiv1.SplitOff_Mac{{Mac: wireless}}}})
	radio = again.GetNewDeviceId()
	f.exec(`INSERT INTO deletion_settings(org_id,by_hand,set_at) VALUES('acme',true,now())`)
	preview := call(t, b.devices().PreviewDeletion, &apiv1.PreviewDeletionRequest{DeviceId: cable})
	call(t, b.devices().DeleteDevice, &apiv1.DeleteDeviceRequest{DeviceId: cable, PartIds: preview.GetPartIds(), OwnershipRevision: preview.GetOwnershipRevision()})
	check(radio, 1)
	var n int
	if err := f.pool.QueryRow(t.Context(), "SELECT count(*) FROM signin_days WHERE mac=$1", wired).Scan(&n); err != nil || n != 0 {
		t.Fatal(n, err)
	}
}

func TestIntegrationNetworkSignInRevocationRetry(t *testing.T) {
	database := dbtest.New(t)
	f := newFixtureOn(t, database.App)
	f.networks()
	client := f.as("acme-admin").networkSignIns()
	made := call(t, client.CreateSignInServer, &apiv1.CreateSignInServerRequest{Name: "East"})
	// Sequence changes survive rollback. Make the database cancel exactly
	// the first delete as the victim of a deadlock with device removal.
	_, err := database.Owner(t).Exec(t.Context(), `
 CREATE SEQUENCE public.signin_attempt;
 GRANT USAGE ON SEQUENCE public.signin_attempt TO panoptes_app;
 CREATE FUNCTION public.fail_once() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
 IF nextval('public.signin_attempt')=1 THEN RAISE EXCEPTION 'retry' USING ERRCODE='40P01'; END IF;
 RETURN OLD;
 END $$;
 CREATE TRIGGER fail_once BEFORE DELETE ON public.signin_servers FOR EACH ROW EXECUTE FUNCTION public.fail_once()`)
	if err != nil {
		t.Fatal(err)
	}
	call(t, client.DeleteSignInServer, &apiv1.DeleteSignInServerRequest{ServerId: made.GetServerId()})
	if len(call(t, client.ListSignInServers, &apiv1.ListSignInServersRequest{}).GetServers()) != 0 {
		t.Fatal("key survived")
	}
}

func TestIntegrationNetworkSignInSilence(t *testing.T) {
	f := newFixture(t)
	f.networks()
	id, _ := f.laptop("acme")
	client := f.as("acme-admin").networkSignIns()
	call(t, client.CreateSignInServer, &apiv1.CreateSignInServerRequest{Name: "East"})
	for _, silent := range []bool{true, false} {
		if silent {
			f.exec("UPDATE signin_servers SET heard=now()-interval '10 minutes'")
		} else {
			f.exec("UPDATE signin_servers SET heard=now()")
		}
		servers := call(t, client.ListSignInServers, &apiv1.ListSignInServersRequest{}).GetServers()
		device := call(t, client.ListDeviceSignIns, &apiv1.ListDeviceSignInsRequest{DeviceId: id})
		if len(servers) != 1 || servers[0].GetSilent() != silent || device.GetReportsMissing() != silent {
			t.Fatal(servers, device, silent)
		}
	}
}

// As the doctor does, the page says for a day that a limit was reached.
func TestIntegrationNetworkSignInLimit(t *testing.T) {
	f := newFixture(t)
	f.networks()
	client := f.as("acme-admin").networkSignIns()
	call(t, client.CreateSignInServer, &apiv1.CreateSignInServerRequest{Name: "East"})
	for ago, says := range map[string]bool{"23 hours": true, "25 hours": false} {
		f.exec("UPDATE signin_servers SET limited_at=now()-$1::interval", ago)
		if servers := call(t, client.ListSignInServers, &apiv1.ListSignInServersRequest{}).GetServers(); len(servers) != 1 || (servers[0].GetLimitedAt() != nil) != says {
			t.Errorf("%s later: %v", ago, servers)
		}
	}
}

// A row that waits for a device can stand for several sign-ins, and people hear how many sign-ins wait. One that's over doesn't count.
func TestIntegrationNetworkSignInsThatWait(t *testing.T) {
	f := newFixture(t)
	f.networks()
	client := f.as("acme-admin").networkSignIns()
	call(t, client.CreateSignInServer, &apiv1.CreateSignInServerRequest{Name: "East"})
	waiting := func(what string, want int64) {
		t.Helper()
		if servers := call(t, client.ListSignInServers, &apiv1.ListSignInServersRequest{}).GetServers(); len(servers) != 1 || servers[0].GetWaiting() != want {
			t.Errorf("%s: %v, want %d that wait", what, servers, want)
		}
	}
	waiting("nobody", 0)
	f.exec(`INSERT INTO signin_waiting (org_id, server_id, mac, expires, number, ticks, record) SELECT org_id, server_id, '00:00:5e:00:53:71', now() + x.until, x.n, x.n, x.record::jsonb
		FROM signin_servers, (VALUES (1, interval '1 hour', '{"Event": 6272, "Times": 3}'), (2, interval '1 hour', '{"Event": 6272}'), (3, interval '-1 hour', '{"Event": 6272, "Times": 7}')) x (n, until, record)`)
	waiting("three in a row, and one by itself", 4)
}

// Why somebody can't get on: for administrators, on every page that they'd look at, and also for whoever was never let in.
func TestIntegrationRefusals(t *testing.T) {
	f := newFixture(t)
	f.networks()
	cable, radio := f.laptop("acme")
	b := f.as("acme-admin")
	client := b.networkSignIns()
	key := call(t, client.CreateSignInServer, &apiv1.CreateSignInServerRequest{Name: "East"})
	now := time.Now().UTC().Truncate(time.Second)
	im := nps.NewImporter(f.pool)
	number := int64(0)
	post := func(records ...nps.Record) {
		t.Helper()
		p := nps.Post{Oldest: now.Add(-time.Hour)}
		for _, r := range records {
			number++
			r.Event, r.Number, r.Port, r.NAS, r.CalledStationID = 6273, number, "Wi-Fi", "ap-lobby", "02-00-5E-00-53-10:Staff"
			raw, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			p.Records = append(p.Records, raw)
		}
		if a, err := im.Import(t.Context(), nps.Hash(key.GetSecret()), p, now); err != nil || a.Refused != 0 {
			t.Fatalf("%+v %v", a, err)
		}
	}
	const stranger, kim = "00:00:5e:00:53:99", "S-1-5-21-1-2-3-9"
	post(nps.Record{At: now.Add(-5 * time.Minute), MAC: wired, Name: "kim", Account: `EXAMPLE\kim`, SID: kim, Reason: 33},
		nps.Record{At: now.Add(-4 * time.Minute), MAC: stranger, Name: "kim", Account: `EXAMPLE\kim`, SID: kim, Reason: 36},
		nps.Record{At: now.Add(-3 * time.Minute), MAC: wireless, Name: "Correct-Horse", Account: `EXAMPLE\Correct-Horse`, SID: "S-1-0-0", Reason: 16},
		nps.Record{At: now.Add(-2 * time.Minute), MAC: wired, Host: "host/PC-042.example.net", Reason: 48, Policy: "Staff on Wi-Fi"},
		nps.Record{At: now.Add(-time.Minute), MAC: stranger, Name: "Correct-Horse", Account: `EXAMPLE\Correct-Horse`, SID: "S-1-0-0", Reason: 23})
	list := func(req *apiv1.ListRefusalsRequest) string {
		t.Helper()
		var all []string
		for _, r := range call(t, client.ListRefusals, req).GetRefusals() {
			who := r.GetKind()
			if r.GetAccount() != "" {
				who += " " + r.GetAccount()
			}
			on := r.GetMac()
			if r.GetDevice() != nil {
				on = r.GetDevice().GetId()
			}
			if r.GetServer() != "East" || r.GetNas() != "ap-lobby" || r.GetWifi() != "Staff" || r.GetTimes() != 1 || r.GetLast() == nil || r.GetFirst() == nil || (r.GetPolicy() == "Staff on Wi-Fi") != (r.GetAccount() == "PC-042") {
				t.Errorf("a refusal: %v", r)
			}
			all = append(all, strings.TrimSuffix(who+", "+on+", "+r.GetReason()+" "+strconv.Itoa(int(r.GetCode())), " 0"))
		}
		return strings.Join(all, "; ")
	}
	expired, locked := `person EXAMPLE\kim, `+cable+`, password expired`, `person EXAMPLE\kim, `+stranger+`, account locked`
	typed, other, computer := "unknown, "+radio+", wrong password", "unknown, "+stranger+", other 23", "computer PC-042, "+cable+", no policy fits"
	for _, c := range []struct {
		what string
		req  *apiv1.ListRefusalsRequest
		want []string
	}{
		{"everybody", &apiv1.ListRefusalsRequest{}, []string{other, typed, locked, expired}},
		{"computers too", &apiv1.ListRefusalsRequest{Computers: true}, []string{other, computer, typed, locked, expired}},
		{"a device", &apiv1.ListRefusalsRequest{DeviceId: cable}, []string{expired}},
		{"an address that no device has", &apiv1.ListRefusalsRequest{Mac: "00-00-5E-00-53-99"}, []string{other, locked}},
		{"a person", &apiv1.ListRefusalsRequest{AccountId: kim}, []string{locked, expired}},
		{"two reasons", &apiv1.ListRefusalsRequest{Reasons: []string{"account locked", "wrong password"}}, []string{typed, locked}},
		{"a part of the access point", &apiv1.ListRefusalsRequest{Place: "LOB"}, []string{other, typed, locked, expired}},
		{"a part of the Wi-Fi", &apiv1.ListRefusalsRequest{Place: "staf", Reasons: []string{"other"}}, []string{other}},
		{"another place", &apiv1.ListRefusalsRequest{Place: "attic"}, nil},
		{"a part of a person's name", &apiv1.ListRefusalsRequest{Who: "KI"}, []string{locked, expired}},
		{"a part of a device's name", &apiv1.ListRefusalsRequest{Who: "den-lap"}, []string{computer, typed, expired}},
		{"a computer's name", &apiv1.ListRefusalsRequest{Who: "pc-042"}, []string{computer}},
		{"the end of an address", &apiv1.ListRefusalsRequest{Who: "00-53-99"}, []string{other, locked}},
		{"a name and a reason", &apiv1.ListRefusalsRequest{Who: "kim", Reasons: []string{"password expired"}}, []string{expired}},
		{"what somebody typed", &apiv1.ListRefusalsRequest{Who: "Correct-Horse"}, nil},
	} {
		if got := list(c.req); got != strings.Join(c.want, "; ") {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
	// Page by page, it's the same.
	var pages []string
	for cursor := ""; ; {
		resp := call(t, client.ListRefusals, &apiv1.ListRefusalsRequest{PageSize: 1, Cursor: cursor})
		pages = append(pages, resp.GetRefusals()[0].GetReason())
		if cursor = resp.GetNextCursor(); cursor == "" {
			break
		}
	}
	if got := strings.Join(pages, ", "); got != "other, wrong password, account locked, password expired" {
		t.Errorf("page by page: %s", got)
	}
	refused(t, "a reason that there isn't", client.ListRefusals, &apiv1.ListRefusalsRequest{Reasons: []string{"bad luck"}}, connect.CodeInvalidArgument, "isn't a reason")
	refused(t, "half an address", client.ListRefusals, &apiv1.ListRefusalsRequest{Mac: "00:00:5e"}, connect.CodeInvalidArgument, "isn't a MAC address")
	member := f.as("acme-member")
	refused(t, "a member", member.networkSignIns().ListRefusals, &apiv1.ListRefusalsRequest{}, connect.CodePermissionDenied, "")
	if got := call(t, f.as("other-admin").networkSignIns().ListRefusals, &apiv1.ListRefusalsRequest{Computers: true}).GetRefusals(); len(got) != 0 {
		t.Errorf("another organization sees %v", got)
	}

	// Somebody who was never let in has a page, without any device: a refusal says nothing about whose one is.
	person := call(t, b.whose().GetPerson, &apiv1.GetPersonRequest{Name: `example\KIM`})
	if person.GetName() != `EXAMPLE\kim` || person.GetAccountId() != kim || len(person.GetDevices()) != 0 {
		t.Errorf("the page: %v", person)
	}
	if got := call(t, b.whose().ListPeople, &apiv1.ListPeopleRequest{Search: "ki"}).GetAccounts(); len(got) != 1 || got[0] != `EXAMPLE\kim` {
		t.Errorf("looking for them: %q", got)
	}
	f.exec(`INSERT INTO signin_refused_days VALUES ('acme', $1, current_date - 1, 'unknown', 2000, 41312), ('acme', $1, current_date - 1, 'computer', 5000, 7)`, key.GetServerId())
	if n := call(t, client.ListRefusals, &apiv1.ListRefusalsRequest{}).GetOnlyCounted(); n != 41312 {
		t.Errorf("%d were only counted", n)
	}

	// Two devices with one address: nobody can tell which it was.
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id, address_space_id) VALUES ('acme', $1, $2, 'lab')`, wired, radio)
	if got := list(&apiv1.ListRefusalsRequest{DeviceId: cable}); got != "" {
		t.Errorf("of a device whose address another one has: %q", got)
	}

	// That somebody is guessing is for administrators, too.
	var guesses []nps.Record
	for i := range 30 {
		guesses = append(guesses, nps.Record{At: now, MAC: stranger, Name: "word" + strconv.Itoa(i), Reason: 8})
	}
	post(guesses...)
	for who, c := range map[string]*browser{"a member": member, "an administrator": b} {
		log := call(t, c.events().ListEvents, &apiv1.ListEventsRequest{})
		var told []*apiv1.Event_SigninGuessing
		for _, e := range log.GetEvents() {
			if e.GetType() == guessing {
				told = append(told, e.GetSigninGuessing())
			}
		}
		if slices.Contains(log.GetTypes(), guessing) != (c == b) || (len(told) == 1) != (c == b) {
			t.Errorf("%s sees %v, and is offered %q", who, told, log.GetTypes())
		}
		if c == b && (told[0].GetMac() != stranger || told[0].GetNames() < 10 || told[0].GetWifi() != "Staff" || strings.Contains(told[0].String(), "word")) {
			t.Errorf("the event says %v", told[0])
		}
	}
}
