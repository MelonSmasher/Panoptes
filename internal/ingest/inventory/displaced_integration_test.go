//go:build integration

package inventory

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Once a device is displaced, something else is at its address. So what was last read there isn't its answer, and a list
// with somebody else's MAC isn't its own. But whoever is seen there has to count all the same, also while it's out of
// service: the next login that goes there could be anybody's otherwise.
func TestIntegrationAnAddressWhoseDeviceIsDisplaced(t *testing.T) {
	t.Parallel()
	pool := dbtest.NewBeside(t, dbtest.Usual).Seen
	seed(t, pool)
	store := New(dbtest.AppOf(pool), Config{})
	const own, common = "00:00:5e:00:53:01", "00:00:5e:00:53:02"
	for n, m := range map[string]string{"1": own, "2": common} {
		must(t, pool, insertDevice, "acme", "d"+n, "infrastructure", "active", "hq", nil)
		must(t, pool, `INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, m, "d"+n)
		must(t, pool, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id)
			VALUES ('acme', 'sw' || $1::text, 'sw' || $1, ('192.0.2.' || $1)::inet, 'hq', 'lan', 'east', 'd' || $1)`, n)
	}
	must(t, pool, `INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, interfaces_at) VALUES ('acme', 'sw1', $1, $1)`, start)
	must(t, pool, `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol, engine_id) VALUES ('acme', 'sw1', 'x', 'v3', 'reader', 'sha256', 'aes128', 'engine')`)
	must(t, pool, `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, engine_id) VALUES ('acme', 'sw1', $1, $1, 'engine')`, start)
	for i, m := range []string{own, common} {
		must(t, pool, `INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES ('acme', 'sw1', 'p' || $1::bigint, $1, 6, true, $2::text::macaddr)`, i+1, m)
	}
	must(t, pool, `INSERT INTO addresses (org_id, address_space_id, ip, router_device_id) VALUES ('acme', 'lan', '192.0.2.1', 'd1')`)

	is := func(what string, answered time.Time, shared int) {
		t.Helper()
		if err := store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
			list, err := tx.Addresses(ctx, identity.Keys{Org: org, Addrs: []identity.AddrKey{{Space: "lan", IP: netip.MustParseAddr("192.0.2.1")}}})
			if err != nil {
				return err
			}
			a := list[0]
			if !a.Answered.Equal(answered) || len(a.Shared) != shared || !a.Polled {
				t.Errorf("%s: it answered at %v, shares %v, and is read there: %v", what, a.Answered, a.Shared, a.Polled)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	is("in use", start, 1)
	must(t, pool, `UPDATE infrastructure_hardware SET part_since = now()`) // it isn't known yet which part of it goes on as this device
	is("a part of a stack that has split", start, 0)
	must(t, pool, `UPDATE infrastructure_hardware SET part_since = NULL`)
	is("the stack is whole again", start, 1)
	must(t, pool, `UPDATE infrastructure_devices SET displaced_at = now() WHERE infrastructure_device_id = 'sw1'`)
	is("displaced", time.Time{}, 0)
	must(t, pool, `UPDATE infrastructure_devices SET displaced_at = NULL, out_of_service_at = now() WHERE infrastructure_device_id = 'sw1'`)
	is("out of service", time.Time{}, 0)
}

// A historical record merged into another (same_as IS NOT NULL) can never be brought back, so its old address isn't one
// where a device is read.
func TestIntegrationMergedSwitchIsNotReadThere(t *testing.T) {
	t.Parallel()
	pool := dbtest.NewBeside(t, dbtest.Usual).Seen
	seed(t, pool)
	store := New(dbtest.AppOf(pool), Config{})
	for _, n := range []string{"1", "2"} {
		must(t, pool, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
			VALUES ('acme', 'sw' || $1::text, 'sw' || $1, ('192.0.2.' || $1)::inet, 'hq', 'lan', 'east')`, n)
	}
	polled := func(what string, want bool) {
		t.Helper()
		if err := store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
			list, err := tx.Addresses(ctx, identity.Keys{Org: org, Addrs: []identity.AddrKey{{Space: "lan", IP: netip.MustParseAddr("192.0.2.1")}}})
			if err != nil {
				return err
			}
			if list[0].Polled != want {
				t.Errorf("%s: Polled = %v, want %v", what, list[0].Polled, want)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	polled("in service", true)
	must(t, pool, `UPDATE infrastructure_devices SET out_of_service_at = now(), poller_eye_id = NULL WHERE infrastructure_device_id = 'sw1'`)
	polled("out of service, not merged", true)
	must(t, pool, `UPDATE infrastructure_devices SET same_as = 'sw2' WHERE infrastructure_device_id = 'sw1'`)
	polled("merged into another record", false)
}

// A shared MAC list only counts for SNMPv3, and only when the device itself owns a maker-assigned (globally administered
// unicast) MAC in that list.
func TestIntegrationRouterSharesRequiresSignedV3AndMakerMAC(t *testing.T) {
	t.Parallel()
	pool := dbtest.NewBeside(t, dbtest.Usual).Seen
	seed(t, pool)
	store := New(dbtest.AppOf(pool), Config{})
	const makerOwn, common = "00:00:5e:00:53:01", "00:00:5e:00:53:02"
	for n, m := range map[string]string{"1": makerOwn, "2": common} {
		must(t, pool, insertDevice, "acme", "d"+n, "infrastructure", "active", "hq", nil)
		must(t, pool, `INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, m, "d"+n)
		must(t, pool, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id)
			VALUES ('acme', 'sw' || $1::text, 'sw' || $1, ('192.0.2.' || $1)::inet, 'hq', 'lan', 'east', 'd' || $1)`, n)
	}
	must(t, pool, `INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at, interfaces_at) VALUES ('acme', 'sw1', $1, $1)`, start)
	must(t, pool, `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol, engine_id) VALUES ('acme', 'sw1', 'x', 'v3', 'reader', 'sha256', 'aes128', 'engine')`)
	must(t, pool, `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, engine_id) VALUES ('acme', 'sw1', $1, $1, 'engine')`, start)
	for i, m := range []string{makerOwn, common} {
		must(t, pool, `INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES ('acme', 'sw1', 'p' || $1::bigint, $1, 6, true, $2::text::macaddr)`, i+1, m)
	}
	must(t, pool, `INSERT INTO addresses (org_id, address_space_id, ip, router_device_id) VALUES ('acme', 'lan', '192.0.2.1', 'd1')`)

	shared := func(what string, want int) {
		t.Helper()
		if err := store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
			list, err := tx.Addresses(ctx, identity.Keys{Org: org, Addrs: []identity.AddrKey{{Space: "lan", IP: netip.MustParseAddr("192.0.2.1")}}})
			if err != nil {
				return err
			}
			if len(list[0].Shared) != want {
				t.Errorf("%s: got %d shared MACs (%v), want %d", what, len(list[0].Shared), list[0].Shared, want)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	shared("v3 with maker-assigned own MAC", 1)

	must(t, pool, `UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = '' WHERE infrastructure_device_id = 'sw1'`)
	shared("v2c with stale engine_id", 0)
	must(t, pool, `UPDATE infrastructure_snmp SET version = 'v3', username = 'reader', auth_protocol = 'sha256', priv_protocol = 'aes128' WHERE infrastructure_device_id = 'sw1'`)
	shared("v3 restored", 1)

	for name, mac := range map[string]string{
		"locally administered own MAC": "02:00:5e:01:00:00",
		"multicast own MAC":            "01:00:5e:00:53:01",
		"zero own MAC":                 "00:00:00:00:00:00",
	} {
		must(t, pool, `UPDATE device_macs SET mac = $1::text::macaddr WHERE device_id = 'd1'`, mac)
		must(t, pool, `UPDATE infrastructure_interfaces SET mac = $1::text::macaddr WHERE infrastructure_device_id = 'sw1' AND if_index = 1`, mac)
		shared(name, 0)
	}
	must(t, pool, `UPDATE device_macs SET mac = $1::text::macaddr WHERE device_id = 'd1'`, makerOwn)
	must(t, pool, `UPDATE infrastructure_interfaces SET mac = $1::text::macaddr WHERE infrastructure_device_id = 'sw1' AND if_index = 1`, makerOwn)
	shared("maker-assigned own MAC restored", 1)
}
