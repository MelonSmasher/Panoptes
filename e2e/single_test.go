//go:build e2e

package e2e

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Made-up credentials matching e2e/lab/single.go. Searched across eye logs, DB, and API responses.
const (
	singleV3User      = "single-lab-ro"
	singleV3Auth      = "single-lab-auth-pass-9482"
	singleV3Priv      = "single-lab-priv-pass-7391"
	singleV2Community = "single-lab-v2c-comm-6149"
)

func snmpHits(t *testing.T, host string) int64 {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+host+":8099/snmp-hits", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%s /snmp-hits: %s %v %q", host, resp.Status, err, body)
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(body)), 10, 64)
	if err != nil {
		t.Fatalf("%s /snmp-hits %q: %v", host, body, err)
	}
	return n
}

func supervisorPost(t *testing.T, order string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://single-eye-control:8098/"+order, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("single-eye supervisor %s: %s: %s", order, resp.Status, body)
	}
}

func supervisorLogs(t *testing.T) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://single-eye-control:8098/logs", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("single-eye supervisor /logs: %s %v", resp.Status, err)
	}
	return string(body)
}

func readingsSummary(list []*apiv1.Device_Reading) string {
	var parts []string
	for _, r := range list {
		parts = append(parts, fmt.Sprintf("%s=%q (on_battery=%t, seq=%d)", r.GetLabel(), r.GetValue(), r.GetOnBattery(), r.GetSequence()))
	}
	return strings.Join(parts, "; ")
}

func hasReading(list []*apiv1.Device_Reading, labelSub, valueSub string) bool {
	for _, r := range list {
		if strings.Contains(r.GetLabel(), labelSub) && strings.Contains(r.GetValue(), valueSub) {
			return true
		}
	}
	return false
}

// End-to-end single-device SNMP polling across a made-up printer (v3), battery backup (v3), and
// storage box (v2c) on an isolated VLAN (vlan40, 203.0.113.0/24) with its own eye:
//   - creates named logins, tests them over cmd.<org>.<eye>, saves approvals, and verifies first readings;
//   - switches the UPS to battery and back to mains on its live polling schedule;
//   - moves the printer to a new IP while another host takes the old IP, proving zero further packets go
//     to the old IP and nothing goes to the new IP until confirmed;
//   - restarts the eye and confirms sequence continuity with a fresh reading;
//   - revokes (shuts out) the eye and confirms approvals vanish and polling stops completely;
//   - verifies the login secrets never appear in eye logs, DB tables, or API responses.
func TestSingleDevices(t *testing.T) {
	t.Parallel()
	i := installed(t)
	if !slow {
		t.Skip("takes ~2 minutes for scheduled UPS polling, address move, eye restart, and revocation")
	}

	// 1. Set up a dedicated address space, site, eye, and attached range on vlan40 (203.0.113.0/24).
	spaceID := call(t, i.settings.CreateAddressSpace, &apiv1.CreateAddressSpaceRequest{Name: "Single Lab"}).GetAddressSpace().GetAddressSpaceId()
	siteID := call(t, i.settings.CreateSite, &apiv1.CreateSiteRequest{Name: "Single Lab", AddressSpaceId: spaceID}).GetSite().GetSiteId()
	singleEye := i.enroll(t, "single-eye", siteID, "/var/lib/panoptes-single")

	defaults := call(t, i.settings.GetSettings, &apiv1.GetSettingsRequest{}).GetAttachedDefaults()
	defaults.EyeId, defaults.SiteId, defaults.AddressSpaceId, defaults.Cidr = singleEye, siteID, spaceID, "203.0.113.0/24"
	attached := defaults.GetAttached()
	attached.Interface, attached.SweepMinutes, attached.RefreshMinutes, attached.AskMinutes, attached.NeighborTableMinutes = "vlan40", 1, 1, 1, 1
	call(t, i.settings.CreateRange, &apiv1.CreateRangeRequest{Settings: defaults})

	collectSingle := func() {
		_, _ = i.eyes.CollectNow(t.Context(), connect.NewRequest(&apiv1.CollectNowRequest{EyeId: singleEye}))
	}
	eventually(t, "single-eye applies its range config and comes online", time.Minute, func() error {
		eye := call(t, i.eyes.GetEye, &apiv1.GetEyeRequest{EyeId: singleEye}).GetEye()
		if eye.GetState() != apiv1.EyeState_EYE_STATE_ONLINE || eye.GetNewestConfigVersion() == 0 || eye.GetAppliedConfigVersion() != eye.GetNewestConfigVersion() {
			return fmt.Errorf("state=%s applied=%d newest=%d", eye.GetState(), eye.GetAppliedConfigVersion(), eye.GetNewestConfigVersion())
		}
		return nil
	})

	// Wait for the printer, UPS, and storage box to be discovered on vlan40.
	collectSingle()
	findByMAC := func(name, mac, ip string) string {
		t.Helper()
		var id string
		eventually(t, name+" is discovered at "+ip, 90*time.Second, func() error {
			hit, err := i.find(t, fmt.Sprintf("mac:%q ip:%s", mac, ip))
			if err != nil {
				collectSingle()
				return err
			}
			id = hit.GetDeviceId()
			return nil
		})
		return id
	}
	printerID := findByMAC("label-printer", "00:00:5e:00:53:60", "203.0.113.10")
	upsID := findByMAC("ups", "00:00:5e:00:53:61", "203.0.113.11")
	storageID := findByMAC("storage-box", "00:00:5e:00:53:62", "203.0.113.12")

	// 2. Create named single-device logins (SNMPv3 and SNMPv2c) via the API.
	v3Login := call(t, i.infrastructure.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{
		Name: "Lab Single V3",
		Access: &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_User_{User: &apiv1.SnmpAccess_User{
			Name:           singleV3User,
			AuthProtocol:   "sha256",
			AuthPassphrase: singleV3Auth,
			PrivProtocol:   "aes128",
			PrivPassphrase: singleV3Priv,
		}}},
	}).GetLogin().GetLoginId()
	v2Login := call(t, i.infrastructure.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{
		Name: "Lab Single V2C",
		Access: &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_Community_{Community: &apiv1.SnmpAccess_Community{
			Community: singleV2Community,
		}}},
	}).GetLogin().GetLoginId()

	printerTarget := &apiv1.SingleSnmpTarget{
		DeviceId: printerID, Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_PRINTER,
		AddressSpaceId: spaceID, Address: "203.0.113.10", Port: 161, EyeId: singleEye, LoginId: v3Login,
	}
	upsTarget := &apiv1.SingleSnmpTarget{
		DeviceId: upsID, Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_UPS,
		AddressSpaceId: spaceID, Address: "203.0.113.11", Port: 161, EyeId: singleEye, LoginId: v3Login,
	}
	storageTarget := &apiv1.SingleSnmpTarget{
		DeviceId: storageID, Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_STORAGE,
		AddressSpaceId: spaceID, Address: "203.0.113.12", Port: 161, EyeId: singleEye, LoginId: v2Login,
	}

	// 3. One-shot TestSingleSnmp for all three (through real cmd.<org>.<eye> + double-sealing).
	prtTest := sure(t, i, i.infrastructure.TestSingleSnmp, &apiv1.TestSingleSnmpRequest{Target: printerTarget})
	if !prtTest.GetOk() || !strings.Contains(says(prtTest), "42%") {
		t.Fatalf("printer TestSingleSnmp = ok:%t lines:%v err:%s/%s",
			prtTest.GetOk(), says(prtTest), prtTest.GetFailureCode(), prtTest.GetFailureMessage())
	}
	upsTest := sure(t, i, i.infrastructure.TestSingleSnmp, &apiv1.TestSingleSnmpRequest{Target: upsTarget})
	if !upsTest.GetOk() || !strings.Contains(says(upsTest), "On mains") {
		t.Fatalf("ups TestSingleSnmp = ok:%t lines:%v err:%s/%s",
			upsTest.GetOk(), says(upsTest), upsTest.GetFailureCode(), upsTest.GetFailureMessage())
	}
	stoTest := sure(t, i, i.infrastructure.TestSingleSnmp, &apiv1.TestSingleSnmpRequest{Target: storageTarget})
	if !stoTest.GetOk() || !strings.Contains(says(stoTest), "/volume1") ||
		!strings.Contains(strings.Join(stoTest.GetWarnings(), "\n"), "clear text") {
		t.Fatalf("storage TestSingleSnmp = ok:%t lines:%v warnings:%v err:%s/%s",
			stoTest.GetOk(), says(stoTest), stoTest.GetWarnings(), stoTest.GetFailureCode(), stoTest.GetFailureMessage())
	}

	// 4. Save approvals for all three and verify first readings appear on each device.
	sure(t, i, i.infrastructure.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{Target: printerTarget})
	sure(t, i, i.infrastructure.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{Target: upsTarget})
	sure(t, i, i.infrastructure.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{Target: storageTarget})

	waitReadings := func(what, devID string, within time.Duration, check func([]*apiv1.Device_Reading) bool) {
		t.Helper()
		eventually(t, what, within, func() error {
			got := call(t, i.devices.GetDevice, &apiv1.GetDeviceRequest{DeviceId: devID}).GetDevice().GetReadings()
			if !check(got) {
				return fmt.Errorf("readings are: %s", readingsSummary(got))
			}
			return nil
		})
	}
	waitReadings("printer first reading appears", printerID, 45*time.Second, func(rs []*apiv1.Device_Reading) bool {
		return hasReading(rs, "Black Toner", "42%") && hasReading(rs, "Impressions", "12,345") && hasReading(rs, "Serial number", "LAB-PRT-001")
	})
	waitReadings("ups first reading appears", upsID, 45*time.Second, func(rs []*apiv1.Device_Reading) bool {
		return hasReading(rs, "Power", "On mains") && hasReading(rs, "Charge", "100%")
	})
	waitReadings("storage first reading appears (v2c)", storageID, 45*time.Second, func(rs []*apiv1.Device_Reading) bool {
		return hasReading(rs, "/volume1", "45% full") && hasReading(rs, "Memory", "62% used")
	})
	// Verify v3 engine was pinned on printer & UPS approvals.
	if a := call(t, i.infrastructure.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: printerID}).GetApproval(); !a.GetEnginePinned() {
		t.Errorf("printer v3 engine was not pinned after first reading: %v", a)
	}
	if a := call(t, i.infrastructure.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: upsID}).GetApproval(); !a.GetEnginePinned() {
		t.Errorf("ups v3 engine was not pinned after first reading: %v", a)
	}

	// 5. Battery backup goes on battery (observed on its natural 60s schedule!) and returns to mains.
	tell(t, "ups", "single?mode=battery")
	waitReadings("ups goes on battery on schedule", upsID, 95*time.Second, func(rs []*apiv1.Device_Reading) bool {
		onBat := false
		for _, r := range rs {
			if r.GetOnBattery() {
				onBat = true
			}
		}
		return onBat && hasReading(rs, "Power", "On battery") && hasReading(rs, "Charge", "74%")
	})
	tell(t, "ups", "single?mode=mains")
	collectSingle() // wake immediately after already verifying the natural 60s schedule above
	waitReadings("ups returns to mains", upsID, 30*time.Second, func(rs []*apiv1.Device_Reading) bool {
		for _, r := range rs {
			if r.GetOnBattery() {
				return false
			}
		}
		return hasReading(rs, "Power", "On mains") && hasReading(rs, "Charge", "100%")
	})

	// 6. Printer moves to 203.0.113.13 while another host takes 203.0.113.10.
	//    Approval ends automatically; Finisher writes a newer config without 203.0.113.10;
	//    ZERO further packets are sent to 203.0.113.10 (the old address), and nothing is sent to
	//    203.0.113.13 until the administrator confirms and saves the new address.
	cfgBeforeMove := call(t, i.eyes.GetEye, &apiv1.GetEyeRequest{EyeId: singleEye}).GetEye().GetNewestConfigVersion()
	tell(t, "label-printer", "readdress?old=203.0.113.10/24&new=203.0.113.13/24")
	tell(t, "printer-replacement", "up")
	var lastSweep time.Time
	eventually(t, "address move revokes old printer approval and eye applies updated config", 2*time.Minute, func() error {
		if time.Since(lastSweep) > 5*time.Second {
			collectSingle()
			lastSweep = time.Now()
		}
		if !i.holds(t, printerID, "203.0.113.13") {
			return errors.New("label-printer doesn't hold 203.0.113.13 yet")
		}
		if a := call(t, i.infrastructure.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: printerID}).GetApproval(); a != nil {
			return fmt.Errorf("old approval still active: %v", a)
		}
		eye := call(t, i.eyes.GetEye, &apiv1.GetEyeRequest{EyeId: singleEye}).GetEye()
		if eye.GetNewestConfigVersion() <= cfgBeforeMove || eye.GetAppliedConfigVersion() != eye.GetNewestConfigVersion() {
			return fmt.Errorf("eye applied=%d newest=%d (want > %d)", eye.GetAppliedConfigVersion(), eye.GetNewestConfigVersion(), cfgBeforeMove)
		}
		return nil
	})

	oldHits := snmpHits(t, "printer-replacement")
	newHits := snmpHits(t, "label-printer")
	collectSingle()
	time.Sleep(5 * time.Second)
	if got := snmpHits(t, "printer-replacement"); got != oldHits {
		t.Errorf("eye still sent %d SNMP packet(s) to old address 203.0.113.10 after move", got-oldHits)
	}
	if got := snmpHits(t, "label-printer"); got != newHits {
		t.Errorf("eye sent %d SNMP packet(s) to new address 203.0.113.13 before confirmation", got-newHits)
	}

	// Confirm and approve the new printer address 203.0.113.13; verify fresh reading and still 0 hits on old IP.
	tell(t, "label-printer", "single?mode=refilled")
	movedTarget := &apiv1.SingleSnmpTarget{
		DeviceId: printerID, Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_PRINTER,
		AddressSpaceId: spaceID, Address: "203.0.113.13", Port: 161, EyeId: singleEye, LoginId: v3Login,
	}
	sure(t, i, i.infrastructure.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{Target: movedTarget})
	waitReadings("printer reading from new address 203.0.113.13", printerID, 45*time.Second, func(rs []*apiv1.Device_Reading) bool {
		return hasReading(rs, "Black Toner", "95%") && hasReading(rs, "Impressions", "12,400")
	})
	if got := snmpHits(t, "printer-replacement"); got != oldHits {
		t.Errorf("after confirming new address, %d SNMP packet(s) still went to old address 203.0.113.10", got-oldHits)
	}

	// 7. Restart single-eye and verify sequence state in /var/lib/panoptes/single.json survives cleanly.
	tell(t, "label-printer", "single?mode=after-restart")
	restartAt := time.Now()
	supervisorPost(t, "restart")
	eventually(t, "single-eye is back online and collecting after restart", time.Minute, func() error {
		eye := call(t, i.eyes.GetEye, &apiv1.GetEyeRequest{EyeId: singleEye}).GetEye()
		if eye.GetState() != apiv1.EyeState_EYE_STATE_ONLINE || !eye.GetLastHeardAt().AsTime().After(restartAt) ||
			eye.GetNewestConfigVersion() == 0 || eye.GetAppliedConfigVersion() != eye.GetNewestConfigVersion() {
			return fmt.Errorf("state=%s lastHeard=%v applied=%d newest=%d", eye.GetState(), eye.GetLastHeardAt().AsTime(), eye.GetAppliedConfigVersion(), eye.GetNewestConfigVersion())
		}
		resp, err := i.eyes.CollectNow(t.Context(), connect.NewRequest(&apiv1.CollectNowRequest{EyeId: singleEye}))
		if err != nil {
			return err
		}
		if resp.Msg.GetStarted()+resp.Msg.GetAlreadyRunning() == 0 {
			return errors.New("eye has not loaded its tasks yet")
		}
		return nil
	})
	waitReadings("printer reading continues after eye restart", printerID, 45*time.Second, func(rs []*apiv1.Device_Reading) bool {
		return hasReading(rs, "Black Toner", "88%") && hasReading(rs, "Impressions", "12,500")
	})

	// 8. Shut out (revoke) single-eye: approvals disappear, new Test/Save fail, and eye stops polling.
	sure(t, i, i.eyes.RevokeEye, &apiv1.RevokeEyeRequest{EyeId: singleEye})
	for name, devID := range map[string]string{"printer": printerID, "ups": upsID, "storage": storageID} {
		if a := call(t, i.infrastructure.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: devID}).GetApproval(); a != nil {
			t.Errorf("after RevokeEye, %s still has approval: %v", name, a)
		}
	}
	call(t, i.session.Confirm, &apiv1.ConfirmRequest{CurrentPassword: "a long enough password"})
	if _, err := i.infrastructure.TestSingleSnmp(t.Context(), connect.NewRequest(&apiv1.TestSingleSnmpRequest{Target: movedTarget})); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "approved, active key") {
		t.Errorf("TestSingleSnmp on revoked eye: got %v, want FailedPrecondition (approved, active key)", err)
	}
	if _, err := i.infrastructure.SaveSingleSnmp(t.Context(), connect.NewRequest(&apiv1.SaveSingleSnmpRequest{Target: movedTarget})); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "approved, active key") {
		t.Errorf("SaveSingleSnmp on revoked eye: got %v, want FailedPrecondition (approved, active key)", err)
	}
	eventually(t, "single-eye notices it was revoked and stops collecting", 90*time.Second, func() error {
		if !strings.Contains(supervisorLogs(t), "this eye has been revoked, so it collects nothing") {
			return errors.New("revocation message not yet in single-eye logs")
		}
		return nil
	})
	hitsPrt := snmpHits(t, "label-printer")
	hitsUPS := snmpHits(t, "ups")
	hitsSto := snmpHits(t, "storage-box")
	// Restart once more while revoked to confirm startup Asked() also blocks any single-device polling.
	supervisorPost(t, "restart")
	time.Sleep(5 * time.Second)
	if got := snmpHits(t, "label-printer"); got != hitsPrt {
		t.Errorf("revoked eye sent %d SNMP packet(s) to label-printer", got-hitsPrt)
	}
	if got := snmpHits(t, "ups"); got != hitsUPS {
		t.Errorf("revoked eye sent %d SNMP packet(s) to ups", got-hitsUPS)
	}
	if got := snmpHits(t, "storage-box"); got != hitsSto {
		t.Errorf("revoked eye sent %d SNMP packet(s) to storage-box", got-hitsSto)
	}

	// 9. Verify credentials never appear in single-eye logs, database tables, or API responses.
	secrets := []string{singleV3Auth, singleV3Priv, singleV2Community}
	checkNoSecrets := func(where, text string) {
		t.Helper()
		for _, sec := range secrets {
			if strings.Contains(text, sec) || strings.Contains(strings.ToLower(text), hex.EncodeToString([]byte(sec))) {
				t.Errorf("secret %q leaked in %s", sec, where)
			}
		}
	}
	eyeLogs := supervisorLogs(t)
	if !strings.Contains(eyeLogs, "test_single_device") {
		t.Errorf("single-eye logs did not record safe command kind test_single_device (%d bytes)", len(eyeLogs))
	}
	checkNoSecrets("single-eye logs", eyeLogs)

	loginsResp := call(t, i.infrastructure.ListSingleSnmpLogins, &apiv1.ListSingleSnmpLoginsRequest{})
	rawLogins, _ := protojson.Marshal(loginsResp)
	checkNoSecrets("ListSingleSnmpLogins", string(rawLogins))
	for _, devID := range []string{printerID, upsID, storageID} {
		rawDev, _ := protojson.Marshal(call(t, i.devices.GetDevice, &apiv1.GetDeviceRequest{DeviceId: devID}))
		checkNoSecrets("GetDevice("+devID+")", string(rawDev))
	}
	db := connectToDatabase(t)
	for _, q := range []struct{ name, sql string }{
		{"audit_log", `SELECT coalesce(string_agg(x::text, ' '), '') FROM audit_log x`},
		{"events", `SELECT coalesce(string_agg(x::text, ' '), '') FROM events x`},
		{"single_snmp_logins", `SELECT coalesce(string_agg(x::text, ' '), '') FROM single_snmp_logins x`},
		{"single_approvals", `SELECT coalesce(string_agg(x::text, ' '), '') FROM single_approvals x`},
		{"single_values", `SELECT coalesce(string_agg(x::text, ' '), '') FROM single_values x`},
		{"eye_configs", `SELECT coalesce(string_agg(x::text, ' '), '') FROM eye_configs x`},
		{"snapshot_chunks", `SELECT coalesce(string_agg(x::text, ' '), '') FROM snapshot_chunks x`},
	} {
		var dump string
		if err := db.QueryRow(t.Context(), q.sql).Scan(&dump); err != nil {
			t.Errorf("scanning %s for secrets: %v", q.name, err)
			continue
		}
		checkNoSecrets("db."+q.name, dump)
	}
}

// says is what the page shows of a test.
func says(r *apiv1.TestSingleSnmpResponse) string {
	var all []string
	for _, one := range r.GetReadings() {
		all = append(all, one.GetLabel()+": "+one.GetValue())
	}
	return strings.Join(all, "\n")
}
