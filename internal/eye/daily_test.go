package eye

import (
	"bytes"
	"testing"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
)

func TestDailyCommunityCheck(t *testing.T) {
	t.Parallel()
	d := infra("daily", "192.0.2.1")
	d.FirstLook = true
	d.Credentials = &enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_Community{Community: &enrollv1.SnmpCommunity{Community: hush}}}
	cfg := &enrollv1.EyeConfig{Version: 7, InfrastructureDevices: []*enrollv1.InfrastructureDevice{d}}
	if p := mustPlan(t, cfg, office()); len(p.snmp.Devices) != 0 {
		t.Fatal("unguarded first look")
	}
	d.EngineId = []byte("engine")
	if p := mustPlan(t, cfg, office()); len(p.snmp.Devices) != 0 {
		t.Fatal("an engine ID cannot protect a community string")
	}
	d.EngineId = nil
	mac := []byte{0, 0, 0x5e, 0, 1, 2}
	d.OnlyMacs = [][]byte{mac}
	p := mustPlan(t, cfg, office())
	if len(p.snmp.Devices) != 1 || !p.snmp.Devices[0].FirstLook || !bytes.Equal(p.snmp.Devices[0].MAC, mac) {
		t.Fatal("missing guard or first look")
	}
}
