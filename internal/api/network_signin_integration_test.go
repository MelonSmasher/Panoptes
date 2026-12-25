//go:build integration

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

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
			_, err := nps.Import(t.Context(), f.pool, nps.Hash(key.GetSecret()), nps.Post{Oldest: now, Records: records}, now)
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
