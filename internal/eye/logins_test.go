package eye

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/prototext"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/snmp"
)

// Every change of a login in the config is in the heartbeats, whatever keeps the eye from trying it. If one is missing, the
// server takes this eye for one that's too old to change anything over.
func TestLoginChangesInHeartbeats(t *testing.T) {
	t.Parallel()
	changed := func(id, address string, change func(*enrollv1.InfrastructureDevice)) *enrollv1.InfrastructureDevice {
		d := infra(id, address)
		d.LoginChange = &enrollv1.SnmpLoginChange{ChangeId: "c-" + id, NewCredentials: infra("", address).GetCredentials()}
		if change != nil {
			change(d)
		}
		return d
	}
	cfg := &enrollv1.EyeConfig{Version: 1, InfrastructureDevices: []*enrollv1.InfrastructureDevice{
		changed("reads", "192.0.2.1", nil), changed("worked", "192.0.2.2", nil), infra("stays", "192.0.2.3"),
		changed("withheld", "192.0.2.4", func(d *enrollv1.InfrastructureDevice) {
			d.Credentials, d.WithheldBecause = nil, "two devices have its address"
		}),
		changed("string", "192.0.2.6", func(d *enrollv1.InfrastructureDevice) {
			d.LoginChange.NewCredentials = &enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_Community{Community: &enrollv1.SnmpCommunity{Community: hush}}}
		}),
		changed("newer", "192.0.2.5", func(d *enrollv1.InfrastructureDevice) { d.LoginChange.NewCredentials.GetUser().AuthProtocol = 99 }),
	}}
	around := office()
	around.Egress = map[netip.Addr]string{}
	p := mustPlan(t, cfg, around)
	if len(p.snmp.Devices) != 5 || p.snmp.Devices[0].Change.New.User == nil || p.snmp.Devices[2].Change != nil {
		t.Fatalf("the plan has %+v", p.snmp.Devices)
	}
	// The one that worked last goes on if the eye doesn't know how to use the new one.
	// SNMPv3 and a community string never go out next to each other, and nobody is left out for it either.
	if d := p.snmp.Devices[3]; d.ID != "string" || d.Credentials.User != nil || !d.Change.OnlyNew {
		t.Errorf("with a community string next to SNMPv3, it's %+v, change %+v", d, d.Change)
	}
	if d := p.snmp.Devices[4]; d.Credentials.User == nil || d.Change.New.User != nil {
		t.Errorf("with a protocol that the eye doesn't know, it's %+v, change %+v", d, d.Change)
	}
	at := time.Unix(1_800_000_000, 0)
	got := loginChanges(p, []snmp.DeviceHealth{
		{Device: "reads", Change: &snmp.ChangeHealth{ID: "c-reads", Tried: at, ReadsWithOld: true, Problem: &envelopev1.SnapshotError{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, Message: "no"}}},
		{Device: "worked", Change: &snmp.ChangeHealth{ID: "c-worked", Tried: at, Worked: true}},
		{Device: "newer", Change: &snmp.ChangeHealth{ID: "from the config before", Worked: true}},
	})
	var says []string
	for _, c := range got {
		line := c.GetInfrastructureDeviceId() + " " + c.GetChangeId()
		if c.GetTriedAt() != nil {
			line += " tried"
		}
		if c.GetWorked() {
			line += " worked"
		}
		if c.GetReadsWithOld() {
			line += " reads"
		}
		says = append(says, line+c.GetProblem().GetMessage())
	}
	if is, want := strings.Join(says, "\n"), "newer c-newerthe eye doesn't know how the new login authenticates or encrypts; it may have to be upgraded\nreads c-reads tried readsno\nstring c-string\nwithheld c-withheld\nworked c-worked tried worked"; is != want {
		t.Errorf("the heartbeat says\n%s\nwant\n%s", is, want)
	}
	h := &eyev1.Heartbeat{LoginChanges: got}
	if strings.Contains(prototext.Format(h), hush) {
		t.Error("the heartbeat has a login in it")
	}
	before := gist(h)
	got[1].Worked = true // the second is the one that's read
	if gist(h) == before {
		t.Error("that a new login has worked isn't told right away")
	}
}
