//go:build integration

package api

import (
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// A MAC address that belongs to gear already read over SNMPv3 appears somewhere else.
// Its silent day mustn't let a community string go to the other address.
func TestIntegrationSilenceDoesNotOfferACommunityString(t *testing.T) {
	t.Parallel()
	p := newItself(t)
	p.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
		SELECT 'acme', 'core', 'Core', '192.0.2.10', site_id, 'lan', eye_id FROM eyes WHERE org_id = 'acme' AND eye_id = 'east'`)
	p.exec(`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol)
		VALUES ('acme', 'core', 'x', 'v3', 'reader', 'sha256', 'aes128')`)
	p.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, port_macs)
		VALUES ('acme', 'core', $1, $1, '{00:00:5e:00:53:11}')`, p.clock.now())
	p.exec(`INSERT INTO infrastructure_silent_days (org_id, infrastructure_device_id, day, at, reason)
		VALUES ('acme', 'core', $1::timestamptz::date, $1, 'sweep')`, p.clock.now())
	ctx := t.Context()
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	check := tender{tx: tx, org: "acme", at: p.clock.now()}
	candidate := func(mac string) *find {
		return &find{Gear: &apiv1.Gear{V2C: &apiv1.Gear_V2C{IpAddress: "192.0.2.51", Mac: mac}}}
	}
	for mac, want := range map[string]int{"00:00:5e:00:53:11": 0, "00:00:5e:00:53:12": 1} {
		got, err := check.notForUs(ctx, &gearNetwork{space: "lan"}, []*find{candidate(mac)})
		if err != nil || len(got) != want {
			t.Errorf("for %s, %d offers, want %d: %v", mac, len(got), want, err)
		}
	}
}
