//go:build integration && netns

package main

import (
	"bytes"
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/fixtures"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// A switch that's saved in the database is read by the real program, on a VLAN that the guard
// covers, and what it finds comes out of the message bus.
func TestNetnsTheEyeReadsASwitch(t *testing.T) {
	if !enter(t) {
		return
	}
	const hush = "hush-hush"
	walk, err := fixtures.Read("snmp-decoders/access-switch/default.walk")
	if err != nil {
		t.Fatal(err)
	}
	view, err := snmptest.ParseWalk(bytes.NewReader(walk))
	if err != nil {
		t.Fatal(err)
	}
	agent := snmptest.New(t, snmptest.Options{
		Users:    []snmptest.User{{Name: "reader", Auth: snmptest.SHA256, AuthPassphrase: hush + " auth", Priv: snmptest.AES128, PrivPassphrase: hush + " priv"}},
		Contexts: map[string]*snmptest.View{"": view},
	})

	l := newLab(t, enrolltest.Options{})
	vlan := l.addVLAN(30, "192.0.2.2/24")
	l.addHost(30, "00:00:5e:00:53:01", "192.0.2.1/24").Do(t, func() { agent.ServeAt(t, netip.MustParseAddrPort("192.0.2.1:1161")) })
	l.enroll(newEye)
	in := l.listen()
	eye := l.start()

	keys := server.NewDeviceSecrets(enrolltest.Secrets(t))
	save := func(auth string) {
		t.Helper()
		sealed, err := keys.SealCredentials(&enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_User{User: &enrollv1.SnmpUser{
			Name:         "reader",
			AuthProtocol: enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA256, AuthPassphrase: auth,
			PrivProtocol: enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES128, PrivPassphrase: hush + " priv",
		}}}, "acme", "core")
		if err != nil {
			t.Fatal(err)
		}
		l.Tx(t, func(tx pgx.Tx) error {
			if _, err := tx.Exec(t.Context(), `
				INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
				VALUES ('acme', 'core', 'Core', '192.0.2.1', 'hq', 'home', $1) ON CONFLICT DO NOTHING`, l.id); err != nil {
				return err
			}
			if _, err := tx.Exec(t.Context(), `
				INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, port, credentials, version, username) VALUES ('acme', 'core', 1161, $1, 'v3', 'reader')
				ON CONFLICT (org_id, infrastructure_device_id) DO UPDATE SET credentials = EXCLUDED.credentials`, sealed); err != nil {
				return err
			}
			_, err := l.Configs.Write(t.Context(), tx, "acme", l.id, 0)
			return err
		})
	}
	status := func(state eyev1.CollectorState, message string) func() bool {
		return in.says(func(h *eyev1.Heartbeat) bool {
			return slices.ContainsFunc(h.GetCollectors(), func(c *eyev1.CollectorStatus) bool {
				return c.GetOnDevice() && c.GetTarget() == "core" && c.GetMethod() == envelopev1.Method_METHOD_SNMP_SYSTEM && c.GetState() == state && strings.Contains(c.GetMessage(), message)
			})
		})
	}
	test := func() *eyev1.CommandReply {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		reply, err := bus.Send(ctx, l.API, "acme", l.id, &eyev1.Command{Command: &eyev1.Command_TestDevice{TestDevice: &eyev1.TestDevice{InfrastructureDeviceId: "core"}}})
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}

	// The guard doesn't cover the VLAN that the switch is on, so nothing is sent to it.
	save(hush + " auth")
	l.setGuard(guards())
	eventually(t, long, "it says that the way to the switch isn't guarded", status(eyev1.CollectorState_COLLECTOR_STATE_ERROR, "isn't guarded"))
	if r := test(); r.GetOutcome() != eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING {
		t.Errorf("without a guard there, a test says %v", r)
	}
	if n := len(agent.Requests()); n > 0 {
		t.Errorf("without a guard there, the switch was asked %d times", n)
	}

	l.setGuard(guards(vlan))
	for _, m := range []envelopev1.Method{envelopev1.Method_METHOD_SNMP_SYSTEM, envelopev1.Method_METHOD_SNMP_INTERFACES, envelopev1.Method_METHOD_SNMP_LLDP, envelopev1.Method_METHOD_SNMP_FDB} {
		eventually(t, long, m.String()+" arrives", func() bool {
			return slices.ContainsFunc(in.snapshots(m), func(s *envelopev1.SnapshotChunk) bool {
				return s.GetHeader().GetComplete() && s.GetHeader().GetTarget().GetDevice().GetInfrastructureDeviceId() == "core"
			})
		})
	}
	if rows := in.snapshots(envelopev1.Method_METHOD_SNMP_FDB)[0].GetSnmpFdb().GetEntries(); len(rows) == 0 {
		t.Error("the forwarding table is empty")
	}
	eventually(t, long, "the heartbeat says that it's fine", status(eyev1.CollectorState_COLLECTOR_STATE_OK, ""))
	if d := test().GetDeviceTest(); d.GetFailure() != nil || d.GetSystem().GetSysName() == "" || len(d.GetChecks()) == 0 {
		t.Errorf("a test says %v", d)
	}

	save(hush + " wrong")
	eventually(t, long, "it says that the passphrase is wrong", status(eyev1.CollectorState_COLLECTOR_STATE_ERROR, "passphrase"))
	if d := test().GetDeviceTest(); d.GetFailure().GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH {
		t.Errorf("with a wrong passphrase, a test says %v", d)
	}
	save(hush + " auth")
	l.addRange("office", "192.0.2.0/24", vlan)
	fine := status(eyev1.CollectorState_COLLECTOR_STATE_OK, "")
	eventually(t, long, "it reads the switch again, and sweeps", func() bool { return fine() && in.swept("office") > 0 })
	eye.stop()

	// It gets new keys while the api is down, so there's no config for those yet. It carries on with
	// the one that it has, switch and all.
	l.SetAPI(false)
	l.enroll(server.TokenRequest{EyeID: l.id}, "--replace")
	asked, swept, before := len(agent.Requests()), in.swept("office"), eye
	eye = l.start()
	eventually(t, long, "it carries on", func() bool { return fine() && in.swept("office") > swept && len(agent.Requests()) > asked })
	applied := func() (version uint64) {
		in.says(func(h *eyev1.Heartbeat) bool { version = h.GetAppliedConfig().GetVersion(); return true })()
		return version
	}
	had := applied()
	// The api comes back, and it gets one for its new keys.
	l.SetAPI(true)
	eventually(t, long, "it gets a new config", func() bool { return applied() > had })
	eventually(t, long, "it reads the switch with that", fine)
	eye.stop()
	if strings.Contains(before.text()+eye.text(), hush) {
		t.Error("the eye's log has a secret in it")
	}
}
