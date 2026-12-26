//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/snmp"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

func seedSingleDevice(t *testing.T, f *fixture, deviceID, space, ip, mac string) {
	t.Helper()
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', $1, 1, 'mac', 'active', now(), false, now(), now(), now()) ON CONFLICT DO NOTHING`, deviceID)
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id, address_space_id)
		VALUES ('acme', $3::macaddr, $1, $2) ON CONFLICT DO NOTHING`, deviceID, space, mac)
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'bind-' || $1 || '-' || $3, $2, $3::inet, $4::macaddr, $1, 1, now(), now(), now(), '1 minute')`, deviceID, space, ip, mac)
}

func TestIntegrationSingleSnmpSecretsAndPickerSeparation(t *testing.T) {
	t.Parallel()
	// Cryptographic separation: DeviceSecrets ("snmp credentials") and SingleSecrets
	// ("single device snmp credentials") MUST NEVER decrypt each other's ciphertexts.
	ringA, err := secrets.Parse(strings.Repeat("11", 32))
	if err != nil {
		t.Fatal(err)
	}
	ringB, err := secrets.Parse(strings.Repeat("22", 32) + "\n" + strings.Repeat("11", 32))
	if err != nil {
		t.Fatal(err)
	}
	swBox := server.NewDeviceSecrets(ringA)
	sgBox := server.NewSingleSecrets(ringA)
	creds := &enrollv1.SnmpCredentials{
		Kind: &enrollv1.SnmpCredentials_Community{Community: &enrollv1.SnmpCommunity{Community: hush + "-single"}},
	}
	sealedSingle, err := sgBox.SealLogin(creds, "acme", "login-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := swBox.OpenLogin(sealedSingle, "acme", "login-1"); err == nil {
		t.Fatal("DeviceSecrets opened a SingleSecrets ciphertext")
	}
	sealedSwitch, err := swBox.SealLogin(creds, "acme", "login-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sgBox.OpenLogin(sealedSwitch, "acme", "login-1"); err == nil {
		t.Fatal("SingleSecrets opened a DeviceSecrets ciphertext")
	}

	// Picker separation & secret scrubbing over the real API.
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	_ = east
	b := f.as("acme-admin")
	s := b.infrastructure()
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")})
	f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since)
		VALUES ('acme', 'east', 'eth0', '10.0.0.2', 24, true, false, now())`)
	seedSingleDevice(t, f, "ups-1", "lan", "10.0.0.50", "00:00:5e:00:53:50")

	switchLogin := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Switches", Access: v3("sw-user")}).GetLogin().GetLoginId()
	singleLogin := call(t, s.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{Name: "UPSes", Access: v3("ups-user")}).GetLogin().GetLoginId()

	// Switch picker MUST reject single-device login IDs.
	refused(t, "switch using single login", s.CreateInfrastructureDevice,
		&apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Sw1", "10.0.0.10"), Access: takes(singleLogin)},
		connect.CodeNotFound, "no such login")

	// Single-device picker MUST reject switch login IDs on Save.
	badTarget := &apiv1.SingleSnmpTarget{
		DeviceId: "ups-1", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_UPS,
		AddressSpaceId: "lan", Address: "10.0.0.50", Port: 161, EyeId: "east", LoginId: switchLogin,
	}
	refused(t, "save single using switch login", s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{Target: badTarget},
		connect.CodeNotFound, "no such device SNMP login")

	// Reseal rotates single_snmp_logins cleanly (with AAD bound to loginID).
	sealedForRow, err := sgBox.SealLogin(creds, "acme", singleLogin)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE single_snmp_logins SET credentials = $2 WHERE org_id = 'acme' AND login_id = $1`, singleLogin, sealedForRow)
	done, lost, err := server.NewSingleSecrets(ringB).Reseal(t.Context(), f.pool)
	if err != nil || done != 1 || lost != 0 {
		t.Fatalf("SingleSecrets.Reseal = (%d, %d, %v), want (1, 0, nil)", done, lost, err)
	}

	// No secret in logs, audit_log, or single_snmp_logins plaintext.
	f.hushed("single logins", call(t, s.ListSingleSnmpLogins, &apiv1.ListSingleSnmpLoginsRequest{}))
	var leaked bool
	if err := f.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM single_snmp_logins x WHERE x::text LIKE '%' || $1 || '%' OR x::text LIKE '%' || $2 || '%')`,
		hush, hex.EncodeToString([]byte(hush))).Scan(&leaked); err != nil || leaked {
		t.Errorf("single_snmp_logins leaked secret: leaked=%t err=%v", leaked, err)
	}
}

func TestIntegrationSingleSnmpMutualExclusionAndHooks(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	set := b.settings()
	rangeID := call(t, set.CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")}).GetRange().GetRangeId()
	f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since)
		VALUES ('acme', 'east', 'eth0', '10.0.0.2', 24, true, false, now())`)

	seedSingleDevice(t, f, "ups-1", "lan", "10.0.0.50", "00:00:5e:00:53:50")
	seedSingleDevice(t, f, "printer-1", "lan", "10.0.0.51", "00:00:5e:00:53:51")
	seedSingleDevice(t, f, "sw-dev", "lan", "10.0.0.60", "00:00:5e:00:53:60")

	singleLogin := call(t, s.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{Name: "SingleRO", Access: v3("single-ro")}).GetLogin().GetLoginId()
	swLogin := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "SwitchRO", Access: v3("sw-ro")}).GetLogin().GetLoginId()

	// 1. Save single-device approval on ups-1 -> published in EyeConfig.SingleDevices.
	saved := call(t, s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{
		Target: &apiv1.SingleSnmpTarget{
			DeviceId: "ups-1", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_UPS,
			AddressSpaceId: "lan", Address: "10.0.0.50", Port: 161, EyeId: "east", LoginId: singleLogin,
		},
	})
	if saved.GetApproval().GetGeneration() == "" {
		t.Fatal("expected approval generation")
	}
	if cfg := east.config(); len(cfg.GetSingleDevices()) != 1 || cfg.GetSingleDevices()[0].GetTarget().GetDeviceId() != "ups-1" {
		t.Fatalf("EyeConfig.SingleDevices = %v, want ups-1", cfg.GetSingleDevices())
	}

	// 2. Mutual exclusion: adding a switch at ups-1's IP MUST be refused.
	refused(t, "switch at single-approved IP", s.CreateInfrastructureDevice,
		&apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "ConflictSw", "10.0.0.50"), Access: v3("sw")},
		connect.CodeFailedPrecondition, "already read as an individual device")

	// 3. Mutual exclusion in reverse: add an unanswered switch at 10.0.0.60 -> SaveSingleSnmp on sw-dev MUST be refused.
	call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "RealSw", "10.0.0.60"), Access: takes(swLogin)})
	refused(t, "single at switch IP", s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{
		Target: &apiv1.SingleSnmpTarget{
			DeviceId: "sw-dev", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_STORAGE,
			AddressSpaceId: "lan", Address: "10.0.0.60", Port: 161, EyeId: "east", LoginId: singleLogin,
		},
	}, connect.CodeFailedPrecondition, "among the network gear")

	// 4. gearIn excludes ups-1 even if classified as a switch in a management network.
	f.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at)
		VALUES ('acme', 'ups-1', 'switch', 0.85, 'r', '{}', 1, $1)`, noon)
	mgmt := call(t, s.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{
		Settings: &apiv1.ManagementNetworkSettings{
			Cidr: "10.0.0.0/24", AddressSpaceId: "lan", LoginIds: []string{swLogin}, EyeIds: []string{"east"},
		},
	}).GetNetwork().GetManagementNetworkId()
	gear := call(t, s.ListGear, &apiv1.ListGearRequest{ManagementNetworkId: mgmt}).GetGear()
	for _, g := range gear {
		if g.GetDevice().GetId() == "ups-1" || slicesContains(g.GetIpAddresses(), "10.0.0.50") {
			t.Errorf("ListGear returned single-approved device ups-1: %v", g)
		}
	}

	// A login says who takes it, and one that's kept back says why.
	if l := call(t, s.ListSingleSnmpLogins, &apiv1.ListSingleSnmpLoginsRequest{}).GetLogins(); len(l) != 1 || len(l[0].GetDevices()) != 1 || l[0].GetDevices()[0].GetDeviceId() != "ups-1" || l[0].GetDevices()[0].GetAddress() != "10.0.0.50" {
		t.Errorf("logins = %v, want one that ups-1 takes", l)
	}
	f.exec(`UPDATE single_approvals SET withheld = 'contested_address' WHERE org_id = 'acme' AND device_id = 'ups-1'`)
	if got := call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "ups-1"}).GetApproval().GetWaits(); !strings.Contains(got, "two devices have its address") {
		t.Errorf("waits = %q", got)
	}

	// 5. auth_failed omits the single device from EyeConfig.SingleDevices.
	f.exec(`UPDATE single_approvals SET auth_failed = true WHERE org_id = 'acme' AND device_id = 'ups-1'`)
	call(t, set.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.250/32", AddressSpaceId: "lan"}) // triggers tellEyes via eyesIn
	if cfg := east.config(); len(cfg.GetSingleDevices()) != 0 {
		t.Errorf("auth_failed single device still published in EyeConfig: %v", cfg.GetSingleDevices())
	}

	// 6. Exclusions hook (eyesIn) and stillRead hook (DeleteRange refused while single device depends on it).
	f.exec(`UPDATE single_approvals SET auth_failed = false WHERE org_id = 'acme' AND device_id = 'ups-1'`)
	excl := call(t, set.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.50/32", AddressSpaceId: "lan"}).GetExclusion().GetExclusionId()
	if cfg := east.config(); len(cfg.GetSingleDevices()) != 0 {
		t.Errorf("excluded single device still published in EyeConfig: %v", cfg.GetSingleDevices())
	}
	call(t, set.DeleteExclusion, &apiv1.DeleteExclusionRequest{ExclusionId: excl})
	if cfg := east.config(); len(cfg.GetSingleDevices()) != 1 {
		t.Fatalf("un-excluded single device not restored in EyeConfig: %v", cfg.GetSingleDevices())
	}
	refused(t, "delete range needed by single device", set.DeleteRange, &apiv1.DeleteRangeRequest{RangeId: rangeID},
		connect.CodeFailedPrecondition, "reads a device at 10.0.0.50")

	// 7. Rename-only keeps approval & generation; credential replacement rotates generation in place!
	genBefore := call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "ups-1"}).GetApproval().GetGeneration()
	call(t, s.UpdateSingleSnmpLogin, &apiv1.UpdateSingleSnmpLoginRequest{LoginId: singleLogin, Name: "SingleRO-Renamed"})
	if got := call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "ups-1"}).GetApproval(); got == nil || got.GetGeneration() != genBefore {
		t.Fatalf("rename-only unexpectedly changed single approval: %v", got)
	}
	call(t, s.UpdateSingleSnmpLogin, &apiv1.UpdateSingleSnmpLoginRequest{LoginId: singleLogin, Name: "SingleRO-Rotated", Access: v3("single-ro-2")})
	if got := call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "ups-1"}).GetApproval(); got == nil || got.GetGeneration() == genBefore {
		t.Errorf("credential change did not rotate approval in place: %v (old gen=%q)", got, genBefore)
	}
	if cfg := east.config(); len(cfg.GetSingleDevices()) != 1 || cfg.GetSingleDevices()[0].GetCredentials().GetUser().GetName() != "single-ro-2" {
		t.Errorf("rotated single approval not updated in EyeConfig: %v", cfg.GetSingleDevices())
	}

	// 8. DeleteSingleSnmpLogin revokes active approvals and updates eye config.
	call(t, s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{
		Target: &apiv1.SingleSnmpTarget{
			DeviceId: "printer-1", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_PRINTER,
			AddressSpaceId: "lan", Address: "10.0.0.51", Port: 161, EyeId: "east", LoginId: singleLogin,
		},
	})
	call(t, s.DeleteSingleSnmpLogin, &apiv1.DeleteSingleSnmpLoginRequest{LoginId: singleLogin})
	if got := call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "printer-1"}).GetApproval(); got != nil {
		t.Errorf("DeleteSingleSnmpLogin did not revoke approval: %v", got)
	}
	if cfg := east.config(); len(cfg.GetSingleDevices()) != 0 {
		t.Errorf("deleted single login approval still in EyeConfig: %v", cfg.GetSingleDevices())
	}
}

func slicesContains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func TestIntegrationSingleSnmpOneShotTestAndV2CWarnings(t *testing.T) {
	t.Parallel()
	inst := enrolltest.Start(t, enrolltest.Options{})
	f := newFixtureOn(t, inst.DB.App, func(c *Config) {
		c.NATS, c.Configs, c.Secrets = inst.API, &server.Configs{Key: inst.Configs.Key}, enrolltest.Secrets(t)
	})
	hash, err := newPasswords(cheap).hash(t.Context(), password)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'admin', 'acme-admin', 'admin', $1)`, hash)
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'home')`)
	east := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	r := onVLAN("east", "eth0", "10.0.0.0/24")
	r.AddressSpaceId = "home"
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: r})
	f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since)
		VALUES ('acme', 'east', 'eth0', '10.0.0.2', 24, true, false, now())`)
	seedSingleDevice(t, f, "ups-2", "home", "10.0.0.55", "00:00:5e:00:53:55")

	switchLogin := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{
		Name: "Switches-V2C", Access: v3("sw-only"),
	}).GetLogin().GetLoginId()
	v2Login := call(t, s.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{
		Name: "UPS-V2C", Access: v2c(hush+"-v2c", nil),
	}).GetLogin().GetLoginId()

	// Single-device TestSingleSnmp MUST reject switch login IDs even when NATS is live.
	refused(t, "test single using switch login", s.TestSingleSnmp, &apiv1.TestSingleSnmpRequest{
		Target: &apiv1.SingleSnmpTarget{
			DeviceId: "ups-2", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_UPS,
			AddressSpaceId: "home", Address: "10.0.0.55", Port: 161, EyeId: "east", LoginId: switchLogin,
		},
	}, connect.CodeNotFound, "no such device SNMP login")

	// Subscribe as east eye to cmd.acme.east, open the double-sealed TestSingleDevice using east's
	// current curve key only, verify OnlyMac + credentials, and reply with UPS groups.
	opener := &enroll.SingleTestOpener{
		OrgID: "acme",
		EyeID: "east",
		Key:   func() (nkeys.KeyPair, error) { return east.opener.Key, nil },
		API:   east.opener.API,
		Now:   f.clock.now,
	}
	nc := inst.NATS.Eye(t, "acme", "hq", "east")
	reader, err := wire.NewConsumer(wire.Commands, "acme", f.srv.log)
	if err != nil {
		t.Fatal(err)
	}
	var natsReceived atomic.Int32
	sub, err := nc.Subscribe(natsauth.EyeSubject(bus.CommandSubject("acme", "east")), func(m *nats.Msg) {
		natsReceived.Add(1)
		got, err := reader.Decode(bus.CommandSubject("acme", "east"), m.Header, m.Data)
		if err != nil {
			t.Errorf("decode command: %v", err)
			return
		}
		ts := got.Body.(*eyev1.Command).GetTestSingleDevice()
		if ts == nil {
			t.Errorf("expected TestSingleDevice, got %v", got.Body)
			return
		}
		payload, err := opener.Open(ts.GetSealed())
		if err != nil {
			t.Errorf("eye couldn't open sealed single test: %v", err)
			return
		}
		if ttl := payload.GetExpiresAt().AsTime().Sub(f.clock.now()); ttl != enroll.SingleTestTTL {
			t.Errorf("sealed test TTL = %v, want %v", ttl, enroll.SingleTestTTL)
		}
		if !bytes.Equal(payload.GetOnlyMac(), []byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x55}) {
			t.Errorf("v2c attached IPv4 OnlyMac = %x, want 00005e005355", payload.GetOnlyMac())
		}
		if payload.GetCredentials().GetCommunity().GetCommunity() != hush+"-v2c" {
			t.Errorf("unexpected credentials inside sealed payload")
		}
		rep := &eyev1.CommandReply{
			Outcome: eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED,
			SingleDeviceTest: &eyev1.SingleDeviceTest{
				Groups: []*envelopev1.Group{{
					MibObject:  "upsEstimatedChargeRemaining",
					Sequence:   1,
					ObservedAt: timestamppb.Now(),
					Complete:   true,
					Cells:      []*envelopev1.Cell{{Column: "upsEstimatedChargeRemaining", Value: &envelopev1.Cell_Number{Number: 98}}},
				}},
			},
		}
		raw, err := bus.Eye{OrgID: "acme", SiteID: "hq", EyeID: "east"}.Wrap(rep, 1)
		if err != nil {
			t.Errorf("wrap reply: %v", err)
			return
		}
		_ = m.Respond(raw)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	if err := nc.Flush(); err != nil {
		t.Fatal(err)
	}

	target := &apiv1.SingleSnmpTarget{
		DeviceId: "ups-2", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_UPS,
		AddressSpaceId: "home", Address: "10.0.0.55", Port: 161, EyeId: "east", LoginId: v2Login,
	}

	// Unheard eye (no heartbeat yet) MUST be refused BEFORE sealing/sending anything over NATS.
	refused(t, "test single on unheard eye", s.TestSingleSnmp, &apiv1.TestSingleSnmpRequest{Target: target},
		connect.CodeFailedPrecondition, "nobody has heard from the eye")
	if natsReceived.Load() != 0 {
		t.Fatalf("sealed test was sent to unheard eye (%d messages)", natsReceived.Load())
	}

	// Old eye (heartbeat without single_devices) MUST be refused on Test AND Save BEFORE sealing/sending.
	f.mustHear("acme", "east", beat(east.applied(), func(h *eyev1.Heartbeat) {
		h.SingleDevices = false
	}))
	refused(t, "test single on old eye", s.TestSingleSnmp, &apiv1.TestSingleSnmpRequest{Target: target},
		connect.CodeFailedPrecondition, "too old")
	refused(t, "save single on old eye", s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{Target: target},
		connect.CodeFailedPrecondition, "too old")
	if natsReceived.Load() != 0 {
		t.Fatalf("sealed test was sent to old eye (%d messages)", natsReceived.Load())
	}

	// Upgraded eye reports single_devices = true -> TestSingleSnmp proceeds cleanly!
	f.clock.advance(time.Minute)
	f.mustHear("acme", "east", beat(east.applied(), func(h *eyev1.Heartbeat) {
		h.SingleDevices = true
	}))

	resp := call(t, s.TestSingleSnmp, &apiv1.TestSingleSnmpRequest{Target: target})
	if !resp.GetOk() {
		t.Fatalf("TestSingleSnmp failed: code=%q msg=%q", resp.GetFailureCode(), resp.GetFailureMessage())
	}
	if r := resp.GetReadings(); len(r) != 1 || r[0].GetLabel() != "Charge" || r[0].GetValue() != "98%" || r[0].GetKind() != "ups" || r[0].GetStale() {
		t.Errorf("Readings = %v, want what the page would say", r)
	}
	if len(resp.GetWarnings()) == 0 || !strings.Contains(resp.GetWarnings()[0], "isn't encrypted") {
		t.Errorf("expected v2c clear-text warning, got %v", resp.GetWarnings())
	}
	f.hushed("one-shot test", resp)
}

func TestIntegrationSingleSnmpPreviewMergeAndDeleteDevice(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")})
	f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since)
		VALUES ('acme', 'east', 'eth0', '10.0.0.2', 24, true, false, now())`)
	seedSingleDevice(t, f, "dev-a", "lan", "10.0.0.70", "00:00:5e:00:53:70")
	seedSingleDevice(t, f, "dev-b", "lan", "10.0.0.71", "00:00:5e:00:53:71")
	seedSingleDevice(t, f, "dev-del", "lan", "10.0.0.72", "00:00:5e:00:53:72")

	singleLogin := call(t, s.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{
		Name: "DelMergeRO", Access: v2c(hush+"-merge", nil),
	}).GetLogin().GetLoginId()

	call(t, s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{
		Target: &apiv1.SingleSnmpTarget{
			DeviceId: "dev-a", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_PRINTER,
			AddressSpaceId: "lan", Address: "10.0.0.70", Port: 161, EyeId: "east", LoginId: singleLogin,
		},
	})
	call(t, s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{
		Target: &apiv1.SingleSnmpTarget{
			DeviceId: "dev-del", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_STORAGE,
			AddressSpaceId: "lan", Address: "10.0.0.72", Port: 161, EyeId: "east", LoginId: singleLogin,
		},
	})
	vBefore := east.config().GetVersion()

	// PreviewMerge MUST roll back and NEVER revoke approval or publish a new EyeConfig!
	call(t, b.same().PreviewMerge, &apiv1.PreviewMergeRequest{DeviceId: "dev-a", OtherDeviceId: "dev-b"})
	if vAfter := east.config().GetVersion(); vAfter != vBefore {
		t.Errorf("PreviewMerge published a new EyeConfig: %d -> %d", vBefore, vAfter)
	}
	if got := call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "dev-a"}).GetApproval(); got == nil {
		t.Fatal("PreviewMerge revoked dev-a approval")
	}

	// Real MergeDevices revokes dev-a's approval atomically and updates EyeConfig!
	call(t, b.same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: "dev-a", OtherDeviceId: "dev-b"})
	if got := call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "dev-a"}).GetApproval(); got != nil {
		t.Errorf("MergeDevices left dev-a approval behind: %v", got)
	}
	// Its eye still has the config from before, and checks who has the address, so the login goes to nobody else meanwhile.
	meanwhile := east.config().GetSingleDevices()
	if len(meanwhile) != 2 || meanwhile[0].GetTarget().GetDeviceId() != "dev-a" || len(meanwhile[0].GetOnlyMac()) != 6 {
		t.Fatalf("right after MergeDevices, the eye has %v", meanwhile)
	}
	impostorGetsNothing(t, hush+"-merge", meanwhile[0].GetOnlyMac())
	// The next one is the Finisher's.
	if err := (&server.Finisher{Configs: *f.srv.cfg.Configs, Pool: f.pool, Log: slog.New(slog.DiscardHandler)}).Finish(t.Context()); err != nil {
		t.Fatal(err)
	}
	if cfg := east.config(); len(cfg.GetSingleDevices()) != 1 || cfg.GetSingleDevices()[0].GetTarget().GetDeviceId() != "dev-del" {
		t.Errorf("after MergeDevices EyeConfig.SingleDevices = %v, want only dev-del", cfg.GetSingleDevices())
	}

	// DeleteDevice removes dev-del's approval and marks eyes.config_incomplete_since for Finisher.
	f.exec(`INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, $1)`, noon)
	preview := call(t, b.devices().PreviewDeletion, &apiv1.PreviewDeletionRequest{DeviceId: "dev-del"})
	call(t, b.devices().DeleteDevice, &apiv1.DeleteDeviceRequest{DeviceId: "dev-del", PartIds: preview.GetPartIds(), OwnershipRevision: preview.GetOwnershipRevision()})
	if got := call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "dev-del"}).GetApproval(); got != nil {
		t.Errorf("DeleteDevice left dev-del approval behind: %v", got)
	}
	var incomplete bool
	if err := f.pool.QueryRow(t.Context(), `SELECT config_incomplete_since IS NOT NULL FROM eyes WHERE org_id = 'acme' AND eye_id = 'east'`).Scan(&incomplete); err != nil || !incomplete {
		t.Errorf("DeleteDevice did not mark east config_incomplete_since: incomplete=%t err=%v", incomplete, err)
	}
}

// TestIntegrationSingleSnmpMacCheckSurvivesInterfaceFlap verifies that whether the v2c MAC check
// applies is settled at Save, stored on the approval, and stays in force even when the eye's
// interface goes away and comes back while another device has the address.
func TestIntegrationSingleSnmpMacCheckSurvivesInterfaceFlap(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")})
	f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since)
		VALUES ('acme', 'east', 'eth0', '10.0.0.2', 24, true, false, now())`)
	seedSingleDevice(t, f, "printer-flap", "lan", "10.0.0.51", "00:00:5e:00:53:51")

	v2Login := call(t, s.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{
		Name: "Printers-V2C", Access: v2c(hush+"-flap", nil),
	}).GetLogin().GetLoginId()
	call(t, s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{
		Target: &apiv1.SingleSnmpTarget{
			DeviceId: "printer-flap", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_PRINTER,
			AddressSpaceId: "lan", Address: "10.0.0.51", Port: 161, EyeId: "east", LoginId: v2Login,
		},
	})
	wantMAC := []byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x51}
	if cfg := east.config(); len(cfg.GetSingleDevices()) != 1 || !bytes.Equal(cfg.GetSingleDevices()[0].GetOnlyMac(), wantMAC) {
		t.Fatalf("initial EyeConfig OnlyMac = %x, want %x", cfg.GetSingleDevices()[0].GetOnlyMac(), wantMAC)
	}

	// Eye's interface goes down / loses its address and Finisher/Configs rewrites the eye's config.
	f.exec(`DELETE FROM eye_addresses WHERE org_id = 'acme' AND eye_id = 'east' AND interface = 'eth0'`)
	// Trigger a config rebuild for east (simulating Finisher.lookAgain or any config update).
	ex := call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.251/32", AddressSpaceId: "lan"}).GetExclusion().GetExclusionId()
	call(t, b.settings().DeleteExclusion, &apiv1.DeleteExclusionRequest{ExclusionId: ex})

	cfgDown := east.config()
	if len(cfgDown.GetSingleDevices()) != 1 {
		t.Fatalf("expected 1 single device after flap, got %d", len(cfgDown.GetSingleDevices()))
	}
	gotMAC := cfgDown.GetSingleDevices()[0].GetOnlyMac()
	if !bytes.Equal(gotMAC, wantMAC) {
		t.Errorf("interface flap cleared OnlyMac in EyeConfig: got %x, want %x", gotMAC, wantMAC)
	}

	// Saving it while the interface is away changes nothing about that: once it's back, somebody else can have the address.
	again := call(t, s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{
		Target: &apiv1.SingleSnmpTarget{
			DeviceId: "printer-flap", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_PRINTER,
			AddressSpaceId: "lan", Address: "10.0.0.51", Port: 161, EyeId: "east", LoginId: v2Login,
		},
	})
	if len(again.GetWarnings()) != 1 {
		t.Errorf("saved while the interface is away: warnings %q, want only the one about SNMPv2c", again.GetWarnings())
	}
	if cfg := east.config(); len(cfg.GetSingleDevices()) != 1 || !bytes.Equal(cfg.GetSingleDevices()[0].GetOnlyMac(), wantMAC) {
		t.Errorf("saved while the interface is away: %v, want the MAC address %x to be checked", cfg.GetSingleDevices(), wantMAC)
	}

	// Interface comes back while ANOTHER device has the address -> eye using cfgDown MUST send 0 SNMP packets!
	impostorGetsNothing(t, hush+"-flap", gotMAC)
}

// impostorGetsNothing has an eye read a device by a MAC address while another one has its address, and would take the login.
func impostorGetsNothing(t *testing.T, community string, only []byte) {
	t.Helper()
	impostor := snmptest.New(t, snmptest.Options{
		Community: community,
		Contexts:  map[string]*snmptest.View{"": snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000))},
	})
	rep, err := snmp.TestSingle(t.Context(), snmp.SingleTestOptions{
		Device: snmp.SingleDevice{
			Kind:        enrollv1.SingleDevice_KIND_PRINTER,
			Address:     impostor.Serve(t),
			Credentials: snmp.Credentials{Community: snmp.NewSecret(community)},
			MAC:         only,
		},
		Guard: func() error { return nil },
		WhoHas: func(context.Context, netip.Addr) ([]net.HardwareAddr, error) {
			return []net.HardwareAddr{{0x00, 0x00, 0x5e, 0x00, 0x53, 0x99}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(impostor.Requests()); n != 0 {
		t.Errorf("another device at the address got %d packets with the community string", n)
	}
	if rep.Failure == nil || rep.Failure.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE {
		t.Errorf("expected OTHER_DEVICE failure against impostor, got %v", rep.Failure)
	}
}

// TestIntegrationSingleSnmpLoginRotation300Approvals verifies changing a login's password keeps
// all 300 approvals with fresh generations, resets counts/auth_failed/values/chunks while preserving
// device/address/eye/MAC/engine, and refuses switching between v2c and v3 while approvals exist.
func TestIntegrationSingleSnmpLoginRotation300Approvals(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/22")})
	f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since)
		VALUES ('acme', 'east', 'eth0', '10.0.0.2', 22, true, false, now())`)

	loginID := call(t, s.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{
		Name: "Printers-300", Access: v3("printers-ro"),
	}).GetLogin().GetLoginId()

	f.exec(`INSERT INTO saved_searches (org_id, search_id, name, query, normalized, shared)
		VALUES ('acme', 'rot-search', 'Low toner', 'toner:<10', 'toner:<10', true)`)
	f.exec(`INSERT INTO alert_rules (org_id, rule_id, name, search_id, mode, enabled)
		VALUES ('acme', 'rot-rule', 'Low toner', 'rot-search', 'new', true)`)

	const total = 300
	oldGens := make(map[string]string, total)
	oldEngines := make(map[string][]byte, total)
	const hiddenDisksJSON = `{"1":{"Identity":"id-1","Token":"tok-1","Hidden":true}}`
	for i := range total {
		devID := fmt.Sprintf("printer-%03d", i)
		ip := fmt.Sprintf("10.0.%d.%d", 1+(i/200), 10+(i%200))
		mac := fmt.Sprintf("00:00:5e:00:%02x:%02x", 0x54+(i/256), i%256)
		gen := fmt.Sprintf("old-gen-%03d", i)
		eng := []byte{0x80, 0x00, 0x13, 0x70, byte(i >> 8), byte(i)}
		oldGens[devID] = gen
		oldEngines[devID] = eng
		seedSingleDevice(t, f, devID, "lan", ip, mac)
		disksVal := `{}`
		forgottenVal := false
		if i < 10 {
			disksVal = hiddenDisksJSON
			forgottenVal = i%2 == 0
		}
		f.exec(`INSERT INTO single_approvals (org_id, device_id, generation, address_space_id, ip, port, eye_id, login_id, kind, v3, approved_mac, engine_id, high_sequence, auth_failed, stamps, disks, disks_forgotten, projection, last_read_at, refresh_after)
			VALUES ('acme', $1, $2, 'lan', $3::inet, 161, 'east', $4, 1, true, $5::macaddr, $6, 420, $7, '{"sysUpTime":{"Sequence":420}}'::jsonb, $8::jsonb, $9, '{"toner":[8]}'::jsonb, now(), now() + interval '1 hour')`,
			devID, gen, ip, loginID, mac, eng, i%10 == 0, disksVal, forgottenVal)
		if i < 10 {
			f.exec(`INSERT INTO single_values (org_id, device_id, boots, readings) VALUES ('acme', $1, 1, '{"prtGeneralTable":"AA=="}'::jsonb)`, devID)
			f.exec(`INSERT INTO snapshot_chunks (org_id, eye_id, snapshot_id, chunk_index, chunk_count, config_version, received_at, chunk, single_generation)
				VALUES ('acme', 'east', $1, 0, 2, 1, now(), '\x00'::bytea, $2)`, "snap-"+devID, gen)
			f.exec(`INSERT INTO single_alerts (org_id, device_id, generation, rule_id, states)
				VALUES ('acme', $1, $2, 'rot-rule', '{"1":{"Active":true}}'::jsonb)`, devID, gen)
		}
	}
	f.exec(`DELETE FROM single_reindex WHERE org_id = 'acme'`)

	// Switching between v3 and v2c while approvals exist MUST be refused with FAILED_PRECONDITION.
	refused(t, "switch v3 to v2c with 300 approvals", s.UpdateSingleSnmpLogin, &apiv1.UpdateSingleSnmpLoginRequest{
		LoginId: loginID, Name: "Printers-300", Access: v2c(hush+"-switch", nil),
	}, connect.CodeFailedPrecondition, "SNMPv2c")

	// Rotating the v3 login keeps all 300 approvals in one transaction!
	rotated := call(t, s.UpdateSingleSnmpLogin, &apiv1.UpdateSingleSnmpLoginRequest{
		LoginId: loginID, Name: "Printers-300", Access: v3("printers-ro-v2"),
	})
	if got := rotated.GetLogin().GetDeviceCount(); got != total {
		t.Fatalf("after rotation DeviceCount = %d, want %d", got, total)
	}

	rows, err := f.pool.Query(t.Context(), `SELECT device_id, generation, eye_id, high_sequence, auth_failed, stamps::text, engine_id, approved_mac::text,
		projection IS NULL, last_read_at IS NULL, refresh_after IS NULL, disks::text, disks_forgotten
		FROM single_approvals WHERE org_id = 'acme' AND login_id = $1 ORDER BY device_id`, loginID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seenGens := map[string]bool{}
	count := 0
	for rows.Next() {
		var devID, gen, eyeID, stamps, mac, disksText string
		var seq int64
		var authFailed, projNull, lastReadNull, refreshNull, disksForgotten bool
		var eng []byte
		if err := rows.Scan(&devID, &gen, &eyeID, &seq, &authFailed, &stamps, &eng, &mac, &projNull, &lastReadNull, &refreshNull, &disksText, &disksForgotten); err != nil {
			t.Fatal(err)
		}
		if gen == oldGens[devID] || seenGens[gen] {
			t.Errorf("%s: generation not freshly rotated: old=%q new=%q", devID, oldGens[devID], gen)
		}
		seenGens[gen] = true
		if seq != 0 || authFailed || stamps != "{}" || !projNull || !lastReadNull || !refreshNull {
			t.Errorf("%s: not reset: seq=%d authFailed=%t stamps=%s projNull=%t lastReadNull=%t refreshNull=%t",
				devID, seq, authFailed, stamps, projNull, lastReadNull, refreshNull)
		}
		if count < 10 {
			if !strings.Contains(disksText, `"Hidden": true`) && !strings.Contains(disksText, `"Hidden":true`) {
				t.Errorf("%s: hidden disk preferences lost on login rotation: %s", devID, disksText)
			}
			if disksForgotten != (count%2 == 0) {
				t.Errorf("%s: disks_forgotten = %t, want %t", devID, disksForgotten, count%2 == 0)
			}
		}
		if eyeID != "east" || !bytes.Equal(eng, oldEngines[devID]) || mac == "" {
			t.Errorf("%s: identity not preserved: eye=%q eng=%x mac=%q", devID, eyeID, eng, mac)
		}
		count++
	}
	if count != total {
		t.Fatalf("surviving approvals = %d, want %d", count, total)
	}

	var valuesLeft, chunksLeft, alertsLeft, reindexed int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM single_values WHERE org_id = 'acme'`).Scan(&valuesLeft); err != nil || valuesLeft != 0 {
		t.Errorf("single_values left = %d (err=%v), want 0", valuesLeft, err)
	}
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM snapshot_chunks WHERE org_id = 'acme' AND single_generation IS NOT NULL`).Scan(&chunksLeft); err != nil || chunksLeft != 0 {
		t.Errorf("snapshot_chunks left = %d (err=%v), want 0", chunksLeft, err)
	}
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM single_alerts WHERE org_id = 'acme'`).Scan(&alertsLeft); err != nil || alertsLeft != 0 {
		t.Errorf("single_alerts left = %d (err=%v), want 0", alertsLeft, err)
	}
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM single_reindex WHERE org_id = 'acme'`).Scan(&reindexed); err != nil || reindexed != total {
		t.Errorf("single_reindex count = %d (err=%v), want %d", reindexed, err, total)
	}
	if cfg := east.config(); len(cfg.GetSingleDevices()) != total {
		t.Fatalf("EyeConfig.SingleDevices after rotation = %d, want %d", len(cfg.GetSingleDevices()), total)
	} else if u := cfg.GetSingleDevices()[0].GetCredentials().GetUser().GetName(); u != "printers-ro-v2" {
		t.Errorf("EyeConfig user after rotation = %q, want printers-ro-v2", u)
	}
}

// TestIntegrationSingleSnmpStoppedFromEyeHeartbeat verifies SingleSnmpApproval.stopped (field 13)
// reports why the eye stopped reading a device from its heartbeat and clears when reading resumes.
func TestIntegrationSingleSnmpStoppedFromEyeHeartbeat(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")})
	f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since)
		VALUES ('acme', 'east', 'eth0', '10.0.0.2', 24, true, false, now())`)
	seedSingleDevice(t, f, "printer-stop", "lan", "10.0.0.59", "00:00:5e:00:53:59")
	loginID := call(t, s.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{
		Name: "Stop-RO", Access: v3("stop-ro"),
	}).GetLogin().GetLoginId()
	call(t, s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{
		Target: &apiv1.SingleSnmpTarget{
			DeviceId: "printer-stop", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_PRINTER,
			AddressSpaceId: "lan", Address: "10.0.0.59", Port: 161, EyeId: "east", LoginId: loginID,
		},
	})

	// While eye reports no problem, stopped is empty.
	f.mustHear("acme", "east", beat(east.applied(), func(h *eyev1.Heartbeat) {
		h.SingleDevices = true
	}))
	if got := call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "printer-stop"}).GetApproval().GetStopped(); got != "" {
		t.Errorf("expected empty stopped while reading, got %q", got)
	}

	// Eye reports hostguard doesn't cover the interface -> stopped reflects it without trailing period.
	f.clock.advance(time.Minute)
	f.mustHear("acme", "east", beat(east.applied(), func(h *eyev1.Heartbeat) {
		h.SingleDevices = true
		h.SingleDeviceProblems = []*eyev1.SingleDeviceProblem{{
			DeviceId: "printer-stop",
			Message:  "hostguard doesn't cover interface eth1.",
		}}
	}))
	got := call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "printer-stop"}).GetApproval()
	if got.GetStopped() != "hostguard doesn't cover interface eth1" || got.GetEyeOfflineSince() != nil {
		t.Errorf("stopped = %q, offline since %v", got.GetStopped(), got.GetEyeOfflineSince())
	}
	// Once nobody hears from the eye any more, that's its last word, and from when.
	heard := f.clock.now()
	f.clock.advance(eyeSilent + time.Second)
	got = call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "printer-stop"}).GetApproval()
	if since := got.GetEyeOfflineSince().AsTime(); got.GetStopped() == "" || got.GetEyeOfflineSince() == nil || since.Sub(heard).Abs() > time.Second {
		t.Errorf("an eye that's offline: stopped = %q, since %v, want %v", got.GetStopped(), since, heard)
	}

	// Eye resumes reading -> stopped clears back to empty.
	f.clock.advance(time.Minute)
	f.mustHear("acme", "east", beat(east.applied(), func(h *eyev1.Heartbeat) {
		h.SingleDevices = true
	}))
	if got := call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "printer-stop"}).GetApproval().GetStopped(); got != "" {
		t.Errorf("expected empty stopped after resume, got %q", got)
	}
}

func TestIntegrationSingleSnmpSaysWhyItEnded(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")})
	seedSingleDevice(t, f, "printer", "lan", "10.0.0.81", "00:00:5e:00:53:81")
	seedSingleDevice(t, f, "laptop", "lan", "10.0.0.82", "00:00:5e:00:53:82")
	login := call(t, s.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{Name: "Printers", Access: v3("ro")}).GetLogin().GetLoginId()
	save := func(ip string) {
		t.Helper()
		call(t, s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{Target: &apiv1.SingleSnmpTarget{
			DeviceId: "printer", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_PRINTER, AddressSpaceId: "lan", Address: ip, Port: 161, EyeId: "east", LoginId: login,
		}})
	}
	ended := func(want string) *apiv1.SingleSnmpEnding {
		t.Helper()
		got := call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "printer"})
		if got.GetEnded().GetWhy() != want || want != "" && got.GetApproval() != nil {
			t.Errorf("ended = %v with the approval %v, want %q", got.GetEnded(), got.GetApproval(), want)
		}
		return got.GetEnded()
	}

	save("10.0.0.81")
	ended("")
	// Without a bus, no test runs, so none is in the log either.
	refused(t, "a test without a bus", s.TestSingleSnmp, &apiv1.TestSingleSnmpRequest{Target: &apiv1.SingleSnmpTarget{
		DeviceId: "printer", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_PRINTER, AddressSpaceId: "lan", Address: "10.0.0.81", Port: 161, EyeId: "east", LoginId: login,
	}}, connect.CodeUnavailable, "message bus")
	var tests int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM audit_log WHERE action = 'single_snmp.tested'`).Scan(&tests); err != nil || tests != 0 {
		t.Errorf("%d tests are in the log, %v", tests, err)
	}
	// The printer goes elsewhere, and the laptop gets its address.
	f.exec(`UPDATE bindings SET closed_at = now(), close_reason = 'absent', relevant_until = now() WHERE org_id = 'acme' AND ip IN ('10.0.0.81', '10.0.0.82')`)
	ended("")
	f.exec(`UPDATE bindings SET ip = '10.0.0.81', closed_at = NULL, close_reason = NULL, relevant_until = NULL WHERE org_id = 'acme' AND device_id = 'laptop'`)
	if e := ended("address_taken"); e.GetAddress() != "10.0.0.81" || e.GetKind() != apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_PRINTER || e.GetEndedAt() == nil {
		t.Errorf("ended = %v", e)
	}
	// Read again at its new address, that's over.
	f.exec(`UPDATE bindings SET ip = '10.0.0.83', closed_at = NULL, close_reason = NULL, relevant_until = NULL WHERE org_id = 'acme' AND device_id = 'printer'`)
	save("10.0.0.83")
	ended("")
	// Whoever stops it knows why.
	call(t, s.StopSingleSnmp, &apiv1.StopSingleSnmpRequest{DeviceId: "printer"})
	ended("")
	// Without its login, it can't be read. And somebody can leave it at that.
	save("10.0.0.83")
	call(t, s.DeleteSingleSnmpLogin, &apiv1.DeleteSingleSnmpLoginRequest{LoginId: login})
	ended("login")
	call(t, s.StopSingleSnmp, &apiv1.StopSingleSnmpRequest{DeviceId: "printer"})
	ended("")
}

// TestIntegrationSingleSnmpRejectsNonsenseEyeReplies verifies TestSingleSnmp refuses nil results,
// bogus/conflicting SnmpEngine values, unknown/duplicate/wrong-kind MIB objects, and has no values from
// incomplete groups.
func TestIntegrationSingleSnmpRejectsNonsenseEyeReplies(t *testing.T) {
	t.Parallel()
	inst := enrolltest.Start(t, enrolltest.Options{})
	f := newFixtureOn(t, inst.DB.App, func(c *Config) {
		c.NATS, c.Configs, c.Secrets = inst.API, &server.Configs{Key: inst.Configs.Key}, enrolltest.Secrets(t)
	})
	hash, err := newPasswords(cheap).hash(t.Context(), password)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'admin', 'acme-admin', 'admin', $1)`, hash)
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'home')`)
	east := f.enrolled("acme", "east")
	f.mustHear("acme", "east", beat(east.applied(), func(h *eyev1.Heartbeat) { h.SingleDevices = true }))
	b := f.as("acme-admin")
	s := b.infrastructure()
	r := onVLAN("east", "eth0", "10.0.0.0/24")
	r.AddressSpaceId = "home"
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: r})
	f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since)
		VALUES ('acme', 'east', 'eth0', '10.0.0.2', 24, true, false, now())`)
	seedSingleDevice(t, f, "ups-bad", "home", "10.0.0.80", "00:00:5e:00:53:80")
	seedSingleDevice(t, f, "nas-big", "home", "10.0.0.81", "00:00:5e:00:53:81")

	v3Login := call(t, s.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{
		Name: "Nonsense-V3", Access: v3("nonsense-v3"),
	}).GetLogin().GetLoginId()
	v2Login := call(t, s.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{
		Name: "Nonsense-V2", Access: v2c(hush+"-non", nil),
	}).GetLogin().GetLoginId()

	// Pin an engine on ups-bad so we can test engine conflict rejection too.
	upsTargetV3 := &apiv1.SingleSnmpTarget{
		DeviceId: "ups-bad", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_UPS,
		AddressSpaceId: "home", Address: "10.0.0.80", Port: 161, EyeId: "east", LoginId: v3Login,
	}
	upsTargetV2 := &apiv1.SingleSnmpTarget{
		DeviceId: "ups-bad", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_UPS,
		AddressSpaceId: "home", Address: "10.0.0.80", Port: 161, EyeId: "east", LoginId: v2Login,
	}
	nasTargetV3 := &apiv1.SingleSnmpTarget{
		DeviceId: "nas-big", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_STORAGE,
		AddressSpaceId: "home", Address: "10.0.0.81", Port: 161, EyeId: "east", LoginId: v3Login,
	}
	call(t, s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{Target: upsTargetV3})
	pinned := []byte{0x80, 0x00, 0x13, 0x70, 0xaa, 0xbb, 0xcc, 0xdd}
	f.exec(`UPDATE single_approvals SET engine_id = $1 WHERE org_id = 'acme' AND device_id = 'ups-bad'`, pinned)

	var nextReply atomic.Pointer[eyev1.CommandReply]
	nc := inst.NATS.Eye(t, "acme", "hq", "east")
	sub, err := nc.Subscribe(natsauth.EyeSubject(bus.CommandSubject("acme", "east")), func(m *nats.Msg) {
		raw, err := bus.Eye{OrgID: "acme", SiteID: "hq", EyeID: "east"}.Wrap(nextReply.Load(), 1)
		if err != nil {
			t.Errorf("wrap reply: %v", err)
			return
		}
		_ = m.Respond(raw)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Unsubscribe() })
	if err := nc.Flush(); err != nil {
		t.Fatal(err)
	}

	accepted := eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED
	goodUPSGroup := &envelopev1.Group{
		MibObject: "upsEstimatedChargeRemaining", Sequence: 1, ObservedAt: timestamppb.Now(), Complete: true,
		Cells: []*envelopev1.Cell{{Column: "upsEstimatedChargeRemaining", Value: &envelopev1.Cell_Number{Number: 90}}},
	}

	for _, tc := range []struct {
		name   string
		target *apiv1.SingleSnmpTarget
		reply  *eyev1.CommandReply
		code   connect.Code
	}{
		{
			name:   "nil SingleDeviceTest",
			target: upsTargetV3,
			reply:  &eyev1.CommandReply{Outcome: accepted},
			code:   connect.CodeFailedPrecondition,
		},
		{
			name:   "v2c with fake engine",
			target: upsTargetV2,
			reply:  &eyev1.CommandReply{Outcome: accepted, SingleDeviceTest: &eyev1.SingleDeviceTest{SnmpEngine: &envelopev1.SnmpEngine{Id: pinned}, Groups: []*envelopev1.Group{goodUPSGroup}}},
			code:   connect.CodeInternal,
		},
		{
			name:   "v3 success with missing engine",
			target: upsTargetV3,
			reply:  &eyev1.CommandReply{Outcome: accepted, SingleDeviceTest: &eyev1.SingleDeviceTest{Groups: []*envelopev1.Group{goodUPSGroup}}},
			code:   connect.CodeInternal,
		},
		{
			name:   "v3 engine longer than 32 bytes",
			target: upsTargetV3,
			reply:  &eyev1.CommandReply{Outcome: accepted, SingleDeviceTest: &eyev1.SingleDeviceTest{SnmpEngine: &envelopev1.SnmpEngine{Id: bytes.Repeat([]byte{0x80}, 33)}, Groups: []*envelopev1.Group{goodUPSGroup}}},
			code:   connect.CodeInternal,
		},
		{
			name:   "v3 engine conflicting with pinned",
			target: upsTargetV3,
			reply:  &eyev1.CommandReply{Outcome: accepted, SingleDeviceTest: &eyev1.SingleDeviceTest{SnmpEngine: &envelopev1.SnmpEngine{Id: []byte{0x80, 0x00, 0x13, 0x70, 0x11, 0x22, 0x33, 0x44}}, Groups: []*envelopev1.Group{goodUPSGroup}}},
			code:   connect.CodeInternal,
		},
		{
			name:   "unknown MIB object",
			target: upsTargetV3,
			reply:  &eyev1.CommandReply{Outcome: accepted, SingleDeviceTest: &eyev1.SingleDeviceTest{SnmpEngine: &envelopev1.SnmpEngine{Id: pinned}, Groups: []*envelopev1.Group{{MibObject: "bogusTable", Complete: true}}}},
			code:   connect.CodeInternal,
		},
		{
			name:   "wrong-kind MIB object",
			target: upsTargetV3,
			reply:  &eyev1.CommandReply{Outcome: accepted, SingleDeviceTest: &eyev1.SingleDeviceTest{SnmpEngine: &envelopev1.SnmpEngine{Id: pinned}, Groups: []*envelopev1.Group{{MibObject: "hrStorageTable", Complete: true}}}},
			code:   connect.CodeInternal,
		},
		{
			name:   "duplicate MIB object",
			target: upsTargetV3,
			reply:  &eyev1.CommandReply{Outcome: accepted, SingleDeviceTest: &eyev1.SingleDeviceTest{SnmpEngine: &envelopev1.SnmpEngine{Id: pinned}, Groups: []*envelopev1.Group{goodUPSGroup, goodUPSGroup}}},
			code:   connect.CodeInternal,
		},
	} {
		nextReply.Store(tc.reply)
		refused(t, tc.name, s.TestSingleSnmp, &apiv1.TestSingleSnmpRequest{Target: tc.target}, tc.code, "")
	}

	// An incomplete group has no value.
	var bigCells []*envelopev1.Cell
	for i := uint32(1); i <= 100; i++ {
		bigCells = append(bigCells,
			&envelopev1.Cell{Index: []uint32{i}, Column: "hrStorageIndex", Value: &envelopev1.Cell_Number{Number: int64(i)}},
			&envelopev1.Cell{Index: []uint32{i}, Column: "hrStorageType", Value: &envelopev1.Cell_Oid{Oid: "1.3.6.1.2.1.25.2.1.4"}},
			&envelopev1.Cell{Index: []uint32{i}, Column: "hrStorageDescr", Value: &envelopev1.Cell_Text{Text: fmt.Sprintf("/vol/%d", i)}},
			&envelopev1.Cell{Index: []uint32{i}, Column: "hrStorageAllocationUnits", Value: &envelopev1.Cell_Number{Number: 4096}},
			&envelopev1.Cell{Index: []uint32{i}, Column: "hrStorageSize", Value: &envelopev1.Cell_Number{Number: 1_000_000}},
			&envelopev1.Cell{Index: []uint32{i}, Column: "hrStorageUsed", Value: &envelopev1.Cell_Number{Number: 500_000}},
		)
	}
	nextReply.Store(&eyev1.CommandReply{
		Outcome: accepted,
		SingleDeviceTest: &eyev1.SingleDeviceTest{
			SnmpEngine: &envelopev1.SnmpEngine{Id: pinned},
			Groups: []*envelopev1.Group{
				{
					MibObject: "sysUpTime", Sequence: 1, ObservedAt: timestamppb.Now(), Complete: false,
					Cells: []*envelopev1.Cell{{Column: "sysUpTime", Value: &envelopev1.Cell_Number{Number: 12345}}},
				},
				{
					MibObject: "hrStorageTable", Sequence: 1, ObservedAt: timestamppb.Now(), Complete: true,
					Cells: bigCells,
				},
			},
		},
	})
	resp := call(t, s.TestSingleSnmp, &apiv1.TestSingleSnmpRequest{Target: nasTargetV3})
	if !resp.GetOk() || len(resp.GetReadings()) == 0 {
		t.Fatalf("expected a valid storage test, got %v", resp)
	}
	for _, r := range resp.GetReadings() {
		if r.GetMibObject() == "sysUpTime" && r.GetValue() != "Couldn’t read" {
			t.Errorf("an incomplete group says %q", r.GetValue())
		}
	}
}

// recorded are answers of this server that the page is tried with, in web/src/pages/settings/data/recorded/single.json. After
// a change of what the page gets: PANOPTES_RECORD=1 go test -tags integration -run TestIntegrationSingleSnmpRecorded ./internal/api
const recorded = "../../web/src/pages/settings/data/recorded/single.json"

func TestIntegrationSingleSnmpRecorded(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")})
	seedSingleDevice(t, f, "printer", "lan", "10.0.0.81", "00:00:5e:00:53:81")
	seedSingleDevice(t, f, "laptop", "lan", "10.0.0.82", "00:00:5e:00:53:82")
	login := call(t, s.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{Name: "Printers", Access: v3("ro")}).GetLogin().GetLoginId()
	answers := map[string]json.RawMessage{}
	keep := func(name string, m proto.Message) {
		t.Helper()
		raw, err := protojson.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ReplaceAll(string(raw), login, "the-login")
		text = regexp.MustCompile(`"generation":\s*"[^"]+"`).ReplaceAllString(text, `"generation":"g"`)
		text = regexp.MustCompile(`"\d{4}-\d\d-\d\dT[\d:.]+Z"`).ReplaceAllString(text, `"2026-03-01T12:00:00Z"`)
		answers[name] = json.RawMessage(text)
	}
	get := func() *apiv1.GetSingleSnmpResponse {
		return call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "printer"})
	}
	hear := func(why string) {
		f.clock.advance(time.Second) // of two at the same moment, only the first counts
		f.mustHear("acme", "east", beat(east.applied(), func(h *eyev1.Heartbeat) {
			h.SingleDevices = true
			if why != "" {
				h.SingleDeviceProblems = []*eyev1.SingleDeviceProblem{{DeviceId: "printer", Message: why}}
			}
		}))
	}

	hear("")
	keep("never", get())
	call(t, s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{Target: &apiv1.SingleSnmpTarget{
		DeviceId: "printer", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_PRINTER, AddressSpaceId: "lan", Address: "10.0.0.81", Port: 161, EyeId: "east", LoginId: login,
	}})
	keep("saved", get())
	hear("hostguard doesn't cover interface eth1.")
	keep("stopped", get())
	f.clock.advance(eyeSilent + time.Second)
	keep("offline", get())
	hear("")
	f.exec(`UPDATE single_approvals SET auth_failed = true WHERE org_id = 'acme'`)
	keep("refused", get())
	keep("logins", call(t, s.ListSingleSnmpLogins, &apiv1.ListSingleSnmpLoginsRequest{}))
	f.exec(`UPDATE bindings SET closed_at = now(), close_reason = 'absent', relevant_until = now() WHERE org_id = 'acme'`)
	f.exec(`UPDATE bindings SET ip = '10.0.0.81', closed_at = NULL, close_reason = NULL, relevant_until = NULL WHERE org_id = 'acme' AND device_id = 'laptop'`)
	keep("ended", get())

	now, err := json.MarshalIndent(answers, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	now = append(now, '\n')
	if os.Getenv("PANOPTES_RECORD") != "" {
		if err := os.WriteFile(recorded, now, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	before, err := os.ReadFile(recorded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, now) {
		t.Errorf("the server answers something else than what the page is tried with. Record it again, and run the web tests:\n%s", now)
	}
}

// TestIntegrationSingleSnmpLocksBeforeTheEye: ingest has the approval of one device, and marks its eye when a first reading
// proves who it is. A person who changes another device of that eye has to wait for the approval without having the eye.
func TestIntegrationSingleSnmpLocksBeforeTheEye(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")})
	target := map[string]*apiv1.SingleSnmpTarget{}
	for device, ip := range map[string]string{"dev-a": "10.0.0.91", "dev-b": "10.0.0.92"} {
		seedSingleDevice(t, f, device, "lan", ip, "00:00:5e:00:53:"+ip[len(ip)-2:])
		login := call(t, s.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{Name: device, Access: v3("ro")}).GetLogin().GetLoginId()
		target[device] = &apiv1.SingleSnmpTarget{DeviceId: device, Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_UPS, AddressSpaceId: "lan", Address: ip, Port: 161, EyeId: "east", LoginId: login}
		call(t, s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{Target: target[device]})
	}
	a := target["dev-a"]
	for _, c := range []struct {
		what string
		do   func(context.Context) error
	}{
		{"saving it again", func(ctx context.Context) error {
			_, err := s.SaveSingleSnmp(ctx, connect.NewRequest(&apiv1.SaveSingleSnmpRequest{Target: a}))
			return err
		}},
		{"another passphrase", func(ctx context.Context) error {
			_, err := s.UpdateSingleSnmpLogin(ctx, connect.NewRequest(&apiv1.UpdateSingleSnmpLoginRequest{LoginId: a.GetLoginId(), Name: "dev-a", Access: v3("ro")}))
			return err
		}},
		{"another rate for the eye", func(ctx context.Context) error {
			_, err := b.eyes().UpdateEye(ctx, connect.NewRequest(&apiv1.UpdateEyeRequest{EyeId: "east", Name: "acme East", SiteId: "hq", RoutedAddressSpaceId: "lan", RoutedPacketsPerSecond: 77}))
			return err
		}},
		{"stopping it", func(ctx context.Context) error {
			_, err := s.StopSingleSnmp(ctx, connect.NewRequest(&apiv1.StopSingleSnmpRequest{DeviceId: "dev-a"}))
			return err
		}},
		{"deleting its login", func(ctx context.Context) error {
			if _, err := s.SaveSingleSnmp(ctx, connect.NewRequest(&apiv1.SaveSingleSnmpRequest{Target: a})); err != nil {
				return err
			}
			_, err := s.DeleteSingleSnmpLogin(ctx, connect.NewRequest(&apiv1.DeleteSingleSnmpLoginRequest{LoginId: a.GetLoginId()}))
			return err
		}},
	} {
		func() {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			f.exec(`UPDATE eyes SET config_incomplete_since = NULL`)
			ingest, err := f.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ingest.Rollback(context.WithoutCancel(ctx)) }()
			if _, err := ingest.Exec(ctx, `SELECT FROM single_approvals WHERE device_id = 'dev-b' FOR UPDATE`); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- c.do(ctx) }()
			for waiting := false; !waiting; time.Sleep(5 * time.Millisecond) {
				select {
				case err := <-done:
					t.Fatalf("%s: it didn't wait: %v", c.what, err)
				default:
				}
				if err := ingest.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND pg_backend_pid() = ANY (pg_blocking_pids(pid)))`).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := ingest.Exec(ctx, `SELECT FROM eyes WHERE org_id = 'acme' AND eye_id = 'east' FOR NO KEY UPDATE NOWAIT`); err != nil {
				t.Errorf("%s: it waits for a reading, and has the eye that the reading needs: %v", c.what, err)
			}
			if err := ingest.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Errorf("%s: %v", c.what, err)
			}
		}()
	}
}

// TestIntegrationSingleSnmpSameLoginAgain: whoever enters the same passphrase again has put it right on the device.
func TestIntegrationSingleSnmpSameLoginAgain(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")})
	seedSingleDevice(t, f, "ups", "lan", "10.0.0.93", "00:00:5e:00:53:93")
	login := call(t, s.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{Name: "UPS", Access: v3("ro")}).GetLogin().GetLoginId()
	call(t, s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{Target: &apiv1.SingleSnmpTarget{
		DeviceId: "ups", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_UPS, AddressSpaceId: "lan", Address: "10.0.0.93", Port: 161, EyeId: "east", LoginId: login,
	}})
	f.exec(`UPDATE single_approvals SET auth_failed = true, auth_refused_since = $1, auth_refusal_count = 3, refused_why = 'the device doesn''t know the user', other_since = $1`, f.clock.now())
	refusing := call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "ups"}).GetApproval()
	if !refusing.GetAuthFailed() || refusing.GetRefusedSince() == nil || refusing.GetRefusedWhy() != "the device doesn't know the user" || refusing.GetOtherIdentitySince() == nil {
		t.Errorf("while it's refused: %v", refusing)
	}
	call(t, s.UpdateSingleSnmpLogin, &apiv1.UpdateSingleSnmpLoginRequest{LoginId: login, Name: "UPS", Access: v3("ro")})
	if got := call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "ups"}).GetApproval(); got.GetAuthFailed() || got.GetRefusedSince() != nil || got.GetRefusedWhy() != "" || got.GetOtherIdentitySince() != nil {
		t.Errorf("after the same login was entered again: %v", got)
	}
	if n := len(east.config().GetSingleDevices()); n != 1 {
		t.Errorf("the eye reads %d devices", n)
	}
}

// TestIntegrationSingleSnmpAfterRestoring: by the time that a backup is restored, another device can have the address. So nobody
// asks there until somebody says that it's still the same.
func TestIntegrationSingleSnmpAfterRestoring(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")})
	login := call(t, s.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{Name: "Printers", Access: v2c(hush+"-old", nil)}).GetLogin().GetLoginId()
	target := map[string]*apiv1.SingleSnmpTarget{}
	for _, last := range []string{"94", "95"} {
		seedSingleDevice(t, f, "prn-"+last, "lan", "10.0.0."+last, "00:00:5e:00:53:"+last)
		target[last] = &apiv1.SingleSnmpTarget{DeviceId: "prn-" + last, Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_PRINTER, AddressSpaceId: "lan", Address: "10.0.0." + last, Port: 161, EyeId: "east", LoginId: login}
		call(t, s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{Target: target[last]})
	}
	if _, err := d.Owner(t).Exec(t.Context(), afterRestoring(t)); err != nil {
		t.Fatal(err)
	}
	b = f.as("acme-admin") // everybody has to sign in again
	s = b.infrastructure()
	finish := func(want int) {
		t.Helper()
		if err := (&server.Finisher{Configs: *f.srv.cfg.Configs, Pool: f.pool, Log: slog.New(slog.DiscardHandler)}).Finish(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := east.config().GetSingleDevices(); len(got) != want {
			t.Errorf("the eye reads %v, want %d", got, want)
		}
	}
	waits := func(last string) string {
		t.Helper()
		a := call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "prn-" + last}).GetApproval()
		if (a.GetWaits() == "") != (a.GetWaitsHelp() == "") {
			t.Errorf("why it waits is %q, and what helps is %q", a.GetWaits(), a.GetWaitsHelp())
		}
		return a.GetWaits()
	}
	finish(0)
	if why := waits("94"); !strings.HasPrefix(why, "a backup was restored") {
		t.Errorf("it waits because %q", why)
	}
	logins := call(t, s.ListSingleSnmpLogins, &apiv1.ListSingleSnmpLoginsRequest{}).GetLogins()
	if d := logins[0].GetDevices(); len(d) != 2 || !d[0].GetWaitsSinceRestore() || !d[1].GetWaitsSinceRestore() {
		t.Errorf("who takes the login: %v", d)
	}
	// By now, somebody else can have the address. So a test sends the login to a new place.
	f.clock.advance(11 * time.Minute)
	if _, err := s.TestSingleSnmp(t.Context(), connect.NewRequest(&apiv1.TestSingleSnmpRequest{Target: target["94"]})); func() string { _, why := asked(err); return why }() == "" {
		t.Errorf("a test at the address from the backup doesn't ask who it is: %v", err)
	}
	b = f.as("acme-admin")
	s = b.infrastructure()
	// One goes on by itself, and the others when somebody enters their login again.
	call(t, s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{Target: target["94"]})
	finish(1)
	if one, other := waits("94"), waits("95"); one != "" || other == "" {
		t.Errorf("one was saved again, and they wait because %q and %q", one, other)
	}
	call(t, s.UpdateSingleSnmpLogin, &apiv1.UpdateSingleSnmpLoginRequest{LoginId: login, Name: "Printers", Access: v2c(hush+"-old", nil)})
	finish(2)
	if why := waits("95"); why != "" {
		t.Errorf("the login was entered again, and it waits because %q", why)
	}
}

// TestIntegrationSingleSnmpWhereASwitchWas: what's out of service keeps its address in the settings, and another device can have it.
func TestIntegrationSingleSnmpWhereASwitchWas(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")})
	seedSingleDevice(t, f, "printer", "lan", "10.0.0.96", "00:00:5e:00:53:96")
	sw := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Old switch", "10.0.0.96"), Access: v3("reader")}).GetDevice().GetInfrastructureDeviceId()
	// It has said that it has the address, too.
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) VALUES ('acme', $1, 'lan', '10.0.0.96', 1)`, sw)
	login := call(t, s.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{Name: "Printers", Access: v3("ro")}).GetLogin().GetLoginId()
	save := &apiv1.SaveSingleSnmpRequest{Target: &apiv1.SingleSnmpTarget{
		DeviceId: "printer", Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_PRINTER, AddressSpaceId: "lan", Address: "10.0.0.96", Port: 161, EyeId: "east", LoginId: login,
	}}
	refused(t, "where a switch is", s.SaveSingleSnmp, save, connect.CodeFailedPrecondition, "among the network gear")
	call(t, s.TakeInfrastructureDeviceOutOfService, &apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: sw})
	call(t, s.SaveSingleSnmp, save)
	// Its settings can still be changed, and that ends nothing.
	f.exec(`UPDATE infrastructure_devices SET address = '10.0.0.96' WHERE infrastructure_device_id = $1`, sw)
	if got := call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "printer"}); got.GetApproval() == nil {
		t.Errorf("a switch that's out of service ended it: %v", got.GetEnded())
	}
	f.exec(`UPDATE infrastructure_devices SET out_of_service_at = NULL WHERE infrastructure_device_id = $1`, sw)
	if got := call(t, s.GetSingleSnmp, &apiv1.GetSingleSnmpRequest{DeviceId: "printer"}); got.GetEnded().GetWhy() != "switch" {
		t.Errorf("the switch is back: %v", got)
	}
}

// PreviewExclusion names active single-device approvals alongside switches, and skips
// approvals that are auth_failed or waiting since a restore.
func TestIntegrationPreviewExclusionNamesSingleDevices(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	set := b.settings()
	call(t, set.CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")})
	call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.90"), Access: v3("reader")})
	login := call(t, s.CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{Name: "Printers", Access: v3("ro")}).GetLogin().GetLoginId()
	for _, d := range []struct{ id, name, ip, mac string }{
		{"prn-ok", "Office Printer", "10.0.0.91", "00:00:5e:00:53:91"},
		{"prn-auth", "Auth Failed Printer", "10.0.0.92", "00:00:5e:00:53:92"},
		{"prn-restored", "Restored Printer", "10.0.0.93", "00:00:5e:00:53:93"},
	} {
		seedSingleDevice(t, f, d.id, "lan", d.ip, d.mac)
		f.exec(`INSERT INTO device_names (org_id, device_id, name, source, first_seen, last_seen) VALUES ('acme', $1, $2, 'user', now(), now())`, d.id, d.name)
		call(t, s.SaveSingleSnmp, &apiv1.SaveSingleSnmpRequest{Target: &apiv1.SingleSnmpTarget{
			DeviceId: d.id, Kind: apiv1.SingleDeviceKind_SINGLE_DEVICE_KIND_PRINTER, AddressSpaceId: "lan", Address: d.ip, Port: 161, EyeId: "east", LoginId: login,
		}})
	}
	f.exec(`UPDATE single_approvals SET auth_failed = true WHERE org_id = 'acme' AND device_id = 'prn-auth'`)
	f.exec(`UPDATE single_approvals SET restored_at = now() WHERE org_id = 'acme' AND device_id = 'prn-restored'`)

	stopped := func(cidr, space string) (out []string) {
		for _, x := range call(t, set.PreviewExclusion, &apiv1.PreviewExclusionRequest{Cidr: cidr, AddressSpaceId: space}).GetStopped() {
			out = append(out, x.GetSwitch().GetId()+"|"+x.GetSwitch().GetName()+"|"+x.GetAddress()+"|"+x.GetExcluded())
		}
		return out
	}
	got := stopped("10.0.0.0/24", "lan")
	if len(got) != 2 || !strings.HasSuffix(got[0], "|Core|10.0.0.90|10.0.0.90") || got[1] != "prn-ok|Office Printer|10.0.0.91|10.0.0.91" {
		t.Errorf("PreviewExclusion(10.0.0.0/24, lan) = %v, want [Core, prn-ok]", got)
	}
	if single := stopped("10.0.0.91/32", "lan"); len(single) != 1 || single[0] != "prn-ok|Office Printer|10.0.0.91|10.0.0.91" {
		t.Errorf("PreviewExclusion(10.0.0.91/32, lan) = %v, want [prn-ok]", single)
	}
	if other := stopped("10.0.0.91/32", "lab"); len(other) != 0 {
		t.Errorf("PreviewExclusion(10.0.0.91/32, lab) = %v, want empty", other)
	}
}
