//go:build integration

package ingest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/enroll/silence"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	noAnswer = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT
	turned   = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH
	noWay    = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE
	another  = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE

	aDay = 24 * 60.0 // in minutes
)

// gear is a story about switches with hardware of their own, over days. now is its clock.
type gear struct {
	*world
	t   *testing.T
	i   *Ingest
	now time.Time
}

func newGear(t *testing.T) *gear {
	t.Helper()
	g := &gear{world: newWorld(t), t: t}
	g.start = time.Now().UTC().Add(-31 * 24 * time.Hour).Truncate(24 * time.Hour)
	g.now = g.start
	g.i = g.ingest(t, Config{Now: func() time.Time { return g.now }})
	// Eyes only ask a network for SNMPv3 that has a login for it.
	g.exec(t, `INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'l', 'Gear', 'x', 'v3', 'reader', 'sha256', 'aes128')`)
	g.exec(t, `UPDATE ranges SET anchor = '198.51.100.1' WHERE range_id = 'annex'`)
	return g
}

// add adds a switch at an address that an eye reads.
func (g *gear) add(id, ip, eye string, minute float64) {
	g.t.Helper()
	g.exec(g.t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, created_at) VALUES ('acme', $1, $1, $2::text::inet, 'hq', 'lan', $3, $4)`, id, ip, eye, g.at(minute))
	g.exec(g.t, `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', $1, 'x', 'v3', 'reader', 'sha256', 'aes128')`, id)
}

func (g *gear) take(minute float64, envs ...*envelopev1.Envelope) {
	g.t.Helper()
	if at := g.at(minute + 2); at.After(g.now) {
		g.now = at
	}
	for _, d := range g.deliver(g.t, g.i, envs...) {
		if d.refused != nil {
			g.t.Fatalf("at %v, a message was refused: %v", minute, d.refused)
		}
	}
}

func deviceTarget(id string) *envelopev1.Target {
	return &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: id}}}
}

// chassis is the hardware of a switch: which ports it has. Each unit has three.
type chassis []byte

func (c chassis) mac(port byte) string { return fmt.Sprintf("00:00:5e:00:%02x:%02x", c[0], port) }

func (g *gear) signed(engine string, x *envelopev1.SnapshotChunk) {
	if engine != "" {
		x.Header.SnmpEngine = &envelopev1.SnmpEngine{Id: []byte("\x80\x00\x7e\xd9\x04" + engine), Boots: 3, Seconds: 600}
	}
}

// read is a reading of a switch: its interfaces, and then its addresses. Without an engine, it's over SNMPv2c.
func (g *gear) read(id, eye string, minute float64, engine string, made chassis) []*envelopev1.Envelope {
	var rows []*envelopev1.InterfaceRow
	for _, unit := range made {
		for port := byte(1); port <= 3; port++ {
			name := fmt.Sprintf("%d/%d", unit, port)
			rows = append(rows, &envelopev1.InterfaceRow{IfIndex: uint32(unit)*10 + uint32(port), IfName: &name, IfDescr: &name, IfType: proto.Uint32(6), Mac: hw(chassis{unit}.mac(port))})
		}
	}
	return []*envelopev1.Envelope{
		g.run(eye, g.at(minute), interfaces, deviceTarget(id), func(x *envelopev1.SnapshotChunk) {
			g.signed(engine, x)
			x.Rows = &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: &envelopev1.SnmpInterfacesRows{Interfaces: rows}}
		}),
		g.run(eye, g.at(minute), envelopev1.Method_METHOD_SNMP_ADDRESSES, deviceTarget(id), func(x *envelopev1.SnapshotChunk) {
			g.signed(engine, x)
			x.Rows = &envelopev1.SnapshotChunk_SnmpAddresses{SnmpAddresses: &envelopev1.SnmpAddressesRows{}}
		}),
	}
}

// fails is a try that came to nothing.
func (g *gear) fails(id, eye string, minute float64, code envelopev1.SnapshotErrorCode) *envelopev1.Envelope {
	return g.run(eye, g.at(minute), envelopev1.Method_METHOD_SNMP_SYSTEM, deviceTarget(id), func(x *envelopev1.SnapshotChunk) {
		x.Header.Complete = false
		x.Header.Errors = []*envelopev1.SnapshotError{{Code: code, Message: "a test"}}
		x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{}}
	})
}

// displaces notes that other hardware has signed at the address of a device that's read because of a management network, as
// ingest does. Its eye doesn't read it any more. sure is whether that's clear.
func (g *gear) displaces(id string, minute float64, sure bool) {
	g.t.Helper()
	g.exec(g.t, `UPDATE infrastructure_devices SET by_network = true, displaced_at = $2, other_at = CASE WHEN $3 THEN $2::timestamptz END, poller_eye_id = NULL WHERE infrastructure_device_id = $1`, id, g.at(minute), sure)
}

// asked is a run of an eye through a management network that has asked everybody there.
func (g *gear) asked(eye string, minute float64) {
	g.t.Helper()
	g.exec(g.t, `INSERT INTO engine_answers (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at)
		VALUES ('acme', 'lan', '192.0.2.10', $1, 'new-engine', 1, $2, $2, $2)
		ON CONFLICT (org_id, address_space_id, ip, eye_id) DO UPDATE SET answered_at = EXCLUDED.answered_at`, eye, g.at(minute))
	g.exec(g.t, `INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, address_space_id, cidr, since, last_started_at, last_completed_at, last_ok, first_ok_started_at, first_ok_completed_at, last_ok_started_at, last_ok_completed_at)
		VALUES ('acme', $1, 'engine_discovery', 'range', 'gear', 'lan', '192.0.2.0/24', $2, $2, $2, true, $2, $2, $2, $2) ON CONFLICT (org_id, eye_id, method, target_kind, target) DO UPDATE SET last_started_at = $2, last_completed_at = $2, last_ok = true, last_ok_started_at = $2, last_ok_completed_at = $2, skipped = '{}'`, eye, g.at(minute))
}

// silent is on how many days a switch was silent, for whoever looks at a time.
func (g *gear) silent(id string, minute float64) (days int) {
	g.t.Helper()
	g.now = g.at(minute)
	if err := g.i.noticeSilentGear(g.t.Context(), "acme", g.now); err != nil {
		g.t.Fatal(err)
	}
	if err := g.seen.QueryRow(g.t.Context(), `SELECT count(*) FROM infrastructure_silent_days WHERE infrastructure_device_id = $1`, id).Scan(&days); err != nil {
		g.t.Fatal(err)
	}
	return days
}

// Which days of silence count, by what happens each day after the switch was last read. The number is the day on which seven of
// them have come together, or 0 for not a single one in 12 days.
func TestIntegrationWhatCountsAsSilence(t *testing.T) {
	t.Parallel()
	const it = "192.0.2.10"
	made := chassis{0x21}
	own := made.mac(1) + " " + it
	others := pc + " 192.0.2.50"
	const v2c = `UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = ''`
	for name, tt := range map[string]struct {
		prepare string
		ip      string // default it
		day     func(g *gear, day int, m float64) []*envelopev1.Envelope
		want    int
	}{
		"no answer, and others are there": {want: 7, day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.sweep(g.at(m), others), g.fails("core", "east", m+1, noAnswer)}
		}},
		"the eye is off for four of the days": {want: 11, day: func(g *gear, day int, m float64) []*envelopev1.Envelope {
			if day >= 3 && day <= 6 {
				return nil
			}
			return []*envelopev1.Envelope{g.sweep(g.at(m), others), g.fails("core", "east", m+1, noAnswer)}
		}},
		"the eye's interface is down": {day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.sweep(g.at(m), others), g.fails("core", "east", m+1, noWay)}
		}},
		"the login is kept back, so nothing is tried": {day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.sweep(g.at(m), others)}
		}},
		"nobody has looked at the network": {day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.fails("core", "east", m, noAnswer)}
		}},
		"nobody has looked, and the eye's interface there is up": {
			prepare: `INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'vlan30', '192.0.2.2', 24, true, false, '2020-01-01')`,
			want:    7, day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
				return []*envelopev1.Envelope{g.fails("core", "east", m, noAnswer)}
			}},
		"the eye has an interface with that network in another address space": {
			prepare: `INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'vlan77', '192.0.2.2', 24, true, false, '2020-01-01');
				INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'bench', 'hq', 'lab', 'east', 'attached', '192.0.2.0/24', 'vlan77')`,
			day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
				return []*envelopev1.Envelope{g.fails("core", "east", m, noAnswer)}
			}},
		"the eye asks a few addresses there, and others answer": {prepare: `INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks) VALUES ('acme', 'gear', 'lan', '192.0.2.0/24', 'hq', true); INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'gear', 'l', 0); INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'gear', 'east')`, day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.asksOnly(m, "192.0.2.50", "192.0.2.51"), g.fails("core", "east", m+1, noAnswer)}
		}},
		"somebody answers when the eye asks only its address": {prepare: `INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks) VALUES ('acme', 'gear', 'lan', '192.0.2.0/24', 'hq', true); INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'gear', 'l', 0); INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'gear', 'east')`, day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.sweep(g.at(m), others), g.fails("core", "east", m+1, noAnswer), g.asksOnly(m+1, it)}
		}},
		"the interface is up, and the eye sees nobody at all": {
			prepare: `INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'vlan30', '192.0.2.2', 24, true, false, '2020-01-01')`,
			day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
				return []*envelopev1.Envelope{g.sweep(g.at(m)), g.fails("core", "east", m+1, noAnswer)}
			}},
		"the eye reads another one next to it": {ip: "198.51.100.10", want: 7, day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return append(g.read("next", "east", m, "next", chassis{0x31}), g.fails("core", "east", m+1, noAnswer))
		}},
		"a sweep sees its MAC address": {day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.sweep(g.at(m), others, own), g.fails("core", "east", m+1, noAnswer)}
		}},
		"a sweep sees its MAC address somewhere else": {day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.sweep(g.at(m), others, made.mac(2)+" 192.0.2.77"), g.fails("core", "east", m+1, noAnswer)}
		}},
		"somebody who can't be told apart has its address now": {day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.sweep(g.at(m), others, pc2+" "+it), g.fails("core", "east", m+1, noAnswer)}
		}},
		"another switch has signed that the address is its own": {
			prepare: `INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) VALUES ('acme', 'next', 'lan', '192.0.2.10', 1)`, want: 7,
			day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
				out := g.read("next", "east", m, "next", chassis{0x31})
				out[1].GetSnapshot().GetSnmpAddresses().Addresses = []*envelopev1.InterfaceAddressRow{{IfIndex: 491, Ip: addr(it)}}
				return append(out, g.sweep(g.at(m), others, pc2+" "+it), g.fails("core", "east", m+1, noAnswer))
			}},
		"somebody who can't be told apart turns the login down": {day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.sweep(g.at(m), others, pc2+" "+it), g.fails("core", "east", m+1, turned)}
		}},
		"it turns the login down itself": {day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.sweep(g.at(m), others, own), g.fails("core", "east", m+1, turned)}
		}},
		"another MAC address than the approved one is there, and it takes SNMPv3": {day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.sweep(g.at(m), others), g.fails("core", "east", m+1, another)}
		}},
		"over SNMPv2c, another MAC address is there": {prepare: v2c, day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.sweep(g.at(m), others, pc2+" "+it), g.fails("core", "east", m+1, another)}
		}},
		"over SNMPv2c, its login is kept back, and somebody else is there": {prepare: v2c + `, withheld = 'other_mac', approved_macs = '{00:00:5e:00:21:01}'`, day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.sweep(g.at(m), pc2+" "+it)}
		}},
		"over SNMPv2c, its login is kept back, and nobody has its address": {prepare: v2c + `, withheld = 'address_needs_another_press'`, day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.sweep(g.at(m), others)}
		}},
		"over SNMPv2c, its eye isn't let in": {prepare: v2c + `, withheld = 'eye_not_let_in'`, day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.sweep(g.at(m), others)}
		}},
		"over SNMPv2c, its login is kept back, and its MAC address is there": {prepare: v2c + `, withheld = 'address_needs_another_press'`, day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.sweep(g.at(m), others, own)}
		}},
		"over SNMPv2c, nobody looks": {prepare: v2c + `, withheld = 'address_needs_another_press'`, day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return nil
		}},
		"over SNMPv2c, only an eye looks that may not read it": {prepare: v2c + `; UPDATE infrastructure_devices SET poller_eye_id = 'west'`, day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.sweep(g.at(m), others)}
		}},
		"a stack over SNMPv3, whose master has changed, answers with another MAC address": {day: func(g *gear, day int, m float64) []*envelopev1.Envelope {
			// Its eye can't read it for days, because another engine answers there. Nothing was signed, and no login was tried.
			return []*envelopev1.Envelope{g.sweep(g.at(m), others, pc2+" "+it), g.fails("core", "east", m+1, another)}
		}},
		"a running firewall, whose shared address answers with a MAC address that it doesn't list": {
			prepare: `INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) VALUES ('acme', 'core', 'lan', '192.0.2.20', 1)`,
			day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
				return []*envelopev1.Envelope{g.sweep(g.at(m), others, pc3+" 192.0.2.20"), g.fails("core", "east", m+1, noAnswer)}
			}},
		"the other one of the pair has signed that the shared address is its own": {
			prepare: `INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) VALUES ('acme', 'core', 'lan', '192.0.2.20', 1)`, want: 9, // the first ambiguous reply protects it through the next daily sweep
			day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
				out := g.read("next", "east", m, "next", chassis{0x31})
				out[1].GetSnapshot().GetSnmpAddresses().Addresses = []*envelopev1.InterfaceAddressRow{{IfIndex: 491, Ip: addr("192.0.2.20")}}
				return append(out, g.sweep(g.at(m), others, pc3+" 192.0.2.20"), g.fails("core", "east", m+1, noAnswer))
			}},
		"two claim its address": {
			prepare: `INSERT INTO addresses (org_id, address_space_id, ip, contest_until) VALUES ('acme', 'lan', '192.0.2.10', 'infinity') ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET contest_until = 'infinity'`,
			day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
				return []*envelopev1.Envelope{g.sweep(g.at(m), others), g.fails("core", "east", m+1, noAnswer)}
			}},
		"somebody else claims its engine": {day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			g.exec(g.t, `INSERT INTO engine_answers (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at) SELECT 'acme', 'lan', '192.0.2.66', 'west', engine_id, 1, $1, $1, $1 FROM infrastructure_hardware WHERE infrastructure_device_id = 'core'
				ON CONFLICT (org_id, address_space_id, ip, eye_id) DO UPDATE SET answered_at = EXCLUDED.answered_at`, g.at(m))
			return []*envelopev1.Envelope{g.sweep(g.at(m), others), g.fails("core", "east", m+1, noAnswer)}
		}},
		"somebody claims its engine at the same address in another address space": {day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			g.exec(g.t, `INSERT INTO engine_answers (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at) SELECT 'acme', 'lab', '192.0.2.10', 'west', engine_id, 1, $1, $1, $1 FROM infrastructure_hardware WHERE infrastructure_device_id = 'core'
				ON CONFLICT (org_id, address_space_id, ip, eye_id) DO UPDATE SET answered_at = EXCLUDED.answered_at`, g.at(m))
			return []*envelopev1.Envelope{g.sweep(g.at(m), others), g.fails("core", "east", m+1, noAnswer)}
		}},
		"another switch has the same engine ID, and never had its hardware": {want: 7, day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return append(g.read("next", "east", m, "core", chassis{0x31}), g.sweep(g.at(m), others), g.fails("core", "east", m+1, noAnswer))
		}},
		"its neighbor has it on a port": {day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return append(append(g.read("next", "east", m, "next", chassis{0x31}), g.hears("next", "east", m, hw(made.mac(3)))), g.sweep(g.at(m), others), g.fails("core", "east", m+1, noAnswer))
		}},
		"only one unknown router answers": {ip: "198.51.100.10", day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.answers(g.at(m), "198.51.100.77"), g.fails("core", "east", m+1, noAnswer)}
		}},
		"the interface only came up after the try": {
			prepare: `INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'vlan30', '192.0.2.2', 24, true, false, now())`,
			day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
				return []*envelopev1.Envelope{g.fails("core", "east", m, noAnswer)}
			}},
		"in a routed network, others answer": {ip: "198.51.100.10", want: 7, day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.answers(g.at(m), "198.51.100.77", "198.51.100.78"), g.fails("core", "east", m+1, noAnswer)}
		}},
		"the building is cut off, and only gateways answer": {
			ip: "198.51.100.10",
			prepare: `INSERT INTO virtual_gateways (org_id, address_space_id, ip, protocol, group_number, mac, eye_id, segment, baseline, first_seen, last_seen) VALUES ('acme', 'lan', '198.51.100.2', 'hsrp', 1, '00:00:0c:9f:f0:01', 'east', 'x', true, now(), now());
				INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'router', 'router', '192.0.2.1', 'hq', 'lan');
				INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ('acme', 'router', 'lan', '192.0.2.1', 1, 24), ('acme', 'router', 'lan', '198.51.100.3', 2, 24)`,
			day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
				return []*envelopev1.Envelope{g.answers(g.at(m), "198.51.100.1", "198.51.100.2", "198.51.100.3"), g.fails("core", "east", m+1, noAnswer)}
			}},
		"the building is cut off, and its eye reads the gateway there": {
			ip: "198.51.100.10", prepare: `UPDATE infrastructure_devices SET address = '198.51.100.1' WHERE infrastructure_device_id = 'next'`,
			day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
				return append(g.read("next", "east", m, "next", chassis{0x31}), g.fails("core", "east", m+1, noAnswer))
			}},
		"the eye reads another one in the same big management network, in another building": {
			ip: "198.18.100.10", prepare: `UPDATE infrastructure_devices SET address = '198.18.77.11' WHERE infrastructure_device_id = 'next'; INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks) VALUES ('acme', 'gear', 'lan', '198.18.0.0/16', 'hq', true); INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'gear', 'l', 0)`,
			day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
				return append(g.read("next", "east", m, "next", chassis{0x31}), g.fails("core", "east", m+1, noAnswer))
			}},
		"the eye reads another one next to it, and a sweep saw nobody": {ip: "198.51.100.10", day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return append(g.read("next", "east", m, "next", chassis{0x31}), g.answers(g.at(m)), g.fails("core", "east", m+1, noAnswer))
		}},
		"another eye sees others there": {prepare: `UPDATE infrastructure_devices SET poller_eye_id = 'west' WHERE infrastructure_device_id = 'core'`, day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.sweep(g.at(m), others), g.fails("core", "west", m+1, noAnswer)}
		}},
		"it shares a virtual MAC address, and the other one has it now": {
			prepare: `INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES ('acme', 'core', 'v1', 900, 53, false, '00:05:73:a0:00:07'), ('acme', 'core', 'v2', 901, 53, false, '00:07:b4:00:01:02'), ('acme', 'core', 'v3', 902, 53, false, '00:00:0c:9f:f0:07')`, want: 7,
			day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
				return []*envelopev1.Envelope{g.sweep(g.at(m), others, "00:05:73:a0:00:07 192.0.2.101", "00:07:b4:00:01:02 192.0.2.102", "00:00:0c:9f:f0:07 192.0.2.103"), g.fails("core", "east", m+1, noAnswer)}
			}},
		"in a routed network, something answers at its address": {ip: "198.51.100.10", day: func(g *gear, _ int, m float64) []*envelopev1.Envelope {
			return []*envelopev1.Envelope{g.answers(g.at(m), "198.51.100.10", "198.51.100.77"), g.fails("core", "east", m+1, noAnswer)}
		}},
		"it's back on the fifth day, and gone again": {want: 12, day: func(g *gear, day int, m float64) []*envelopev1.Envelope {
			out := []*envelopev1.Envelope{g.sweep(g.at(m), others), g.fails("core", "east", m+1, noAnswer)}
			if day == 5 {
				out = append(out, g.read("core", "east", m+3, "core", made)...)
			}
			return out
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := newGear(t)
			ip, next := it, "192.0.2.11"
			if tt.ip != "" {
				ip, next = tt.ip, "198.51.100.11"
			}
			g.add("core", ip, "east", 0)
			g.add("next", next, "east", 0)
			g.take(1, g.read("core", "east", 1, "core", made)...)
			g.take(3, g.sweep(g.at(3), others, own), g.answers(g.at(3), "198.51.100.10", "198.51.100.77"))
			for sql := range strings.SplitSeq(tt.prepare, ";") {
				if strings.TrimSpace(sql) != "" {
					g.exec(t, sql)
				}
			}
			got := 0
			for day := 1; day <= 12 && got == 0; day++ {
				m := float64(day)*aDay + 185
				g.take(m+1, tt.day(g, day, m)...)
				days := g.silent("core", m+30)
				if days >= 7 {
					got = day
				}
				if tt.want == 0 && days > 0 {
					t.Fatalf("on day %d, %d days count", day, days)
				}
				if day < 5 && strings.HasPrefix(name, "no answer") && days != day {
					t.Errorf("on day %d, %d days count", day, days)
				}
			}
			if n := g.query(t, `SELECT count(*) AS a FROM infrastructure_silent_days WHERE infrastructure_device_id <> 'core'`)[0]; n != "0" {
				t.Errorf("the other ones were silent on %s days", n)
			}
			if got != tt.want {
				t.Errorf("seven days have come together on day %d, want %d; %v", got, tt.want, g.query(t, `SELECT * FROM infrastructure_silent_days`))
			}
		})
	}
}

// asksOnly is an eye that asks some addresses at once who's there, and all of them answer.
func (g *gear) asksOnly(minute float64, ips ...string) *envelopev1.Envelope {
	target, rows := &envelopev1.AddressesTarget{DiscoveryId: "gear", LookId: fmt.Sprint("look", minute), AddressSpaceId: "lan"}, &envelopev1.EngineDiscoveryRows{}
	for _, ip := range ips {
		target.AskedIps = append(target.AskedIps, addr(ip))
		rows.Rows = append(rows.Rows, &envelopev1.EngineDiscoveryRow{Ip: addr(ip), Engine: &envelopev1.SnmpEngine{Id: []byte("somebody at " + ip), Boots: 3, Seconds: 60}, AnsweredAt: timestamppb.New(g.at(minute))})
	}
	return g.run("east", g.at(minute), envelopev1.Method_METHOD_ENGINE_DISCOVERY, &envelopev1.Target{Target: &envelopev1.Target_Addresses{Addresses: target}}, func(x *envelopev1.SnapshotChunk) {
		x.Rows = &envelopev1.SnapshotChunk_EngineDiscovery{EngineDiscovery: rows}
	})
}

// hears is a reading of the neighbors of a switch, with one that has a MAC address on its port 1.
func (g *gear) hears(id, eye string, minute float64, mac []byte) *envelopev1.Envelope {
	return g.run(eye, g.at(minute), lldp, deviceTarget(id), func(x *envelopev1.SnapshotChunk) {
		x.Rows = &envelopev1.SnapshotChunk_SnmpLldp{SnmpLldp: &envelopev1.SnmpLldpRows{
			LocalPorts: []*envelopev1.LldpLocalPortRow{{LocalPortNum: 1, PortId: &envelopev1.LldpPortId{Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_INTERFACE_NAME, Value: []byte("49/1")}}},
			Neighbors: []*envelopev1.LldpNeighborRow{{LocalPortNum: 1, RemoteIndex: 1, System: &envelopev1.LldpSystem{
				ChassisId: &envelopev1.LldpChassisId{Subtype: envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS, Value: mac},
				PortId:    &envelopev1.LldpPortId{Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_INTERFACE_NAME, Value: []byte("1")},
			}}},
		}}
	})
}

// When it was tried, when it was read and when there was a sign of it are three things.
func TestIntegrationTriedReadAndConfirmed(t *testing.T) {
	t.Parallel()
	g := newGear(t)
	g.add("core", "192.0.2.10", "east", 0)
	made := chassis{0x21}
	g.take(1, g.read("core", "east", 1, "core", made)...)
	is := func(what, want string) {
		t.Helper()
		m := func(col string) string {
			return "coalesce(" + fmt.Sprintf(minutes, col, g.at(0).Format(time.RFC3339)) + "::text, 'never')"
		}
		g.want(t, what, `SELECT `+m("t.answered_at")+` AS a, `+m("greatest(c.tried_at, t.answered_at)")+` AS b, `+m("greatest(c.confirmed_at, t.answered_at)")+` AS c, (SELECT count(*) FROM infrastructure_silent_days) AS d, (SELECT count(*) FROM infrastructure_unanswered_days) AS e
			FROM infrastructure_state t LEFT JOIN infrastructure_contact c USING (infrastructure_device_id)`, want)
	}
	is("once it was read", "1.0 1.0 1.0 0 0")
	g.take(130, g.fails("core", "east", 130, noAnswer), g.sweep(g.at(131), pc+" 192.0.2.50"))
	is("once it didn't answer", "1.0 130.0 1.0 1 0")
	g.take(140, g.sweep(g.at(140), made.mac(1)+" 192.0.2.10"))
	g.silent("core", 150)
	is("once a sweep saw it, it isn't silent, and still hasn't answered", "1.0 130.0 140.0 0 0")
	g.take(160, g.fails("core", "east", 160, noWay))
	is("an eye without a way there hasn't tried", "1.0 130.0 140.0 0 0")
}

// Other hardware has signed at the address of a switch that's read because of a management network. So that one isn't there,
// and a day counts once a completed search reaches the network.
func TestIntegrationWhatIsLookedForIsSilent(t *testing.T) {
	t.Parallel()
	made := chassis{0x21}
	for name, tt := range map[string]struct {
		sure bool
		sql  string
		day  func(g *gear, m float64)
		want int
	}{
		"its network is asked every day": {sure: true, day: func(g *gear, m float64) { g.asked("west", m) }, want: 7},
		"while something open may be it": {sure: true, sql: `INSERT INTO engine_answers (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at) SELECT 'acme', 'lan', '192.0.2.66', 'west', engine_id, 1, now(), now(), now() FROM infrastructure_hardware WHERE infrastructure_device_id = 'core'`, day: func(g *gear, m float64) { g.asked("west", m) }, want: 7},
		"nobody answered the search": {sure: true, day: func(g *gear, m float64) {
			g.asked("west", m)
			g.exec(g.t, `DELETE FROM engine_answers`)
		}},
		"nobody asks there":                       {sure: true, day: func(*gear, float64) {}},
		"an eye asks that isn't let in":           {sure: true, sql: `UPDATE eye_keys SET approved = false`, day: func(g *gear, m float64) { g.asked("west", m) }},
		"it isn't clear what's at its address":    {day: func(g *gear, m float64) { g.asked("west", m) }},
		"it's a stack, and a part of it is there": {sure: true, sql: `UPDATE infrastructure_devices SET split_into = 'part'`, day: func(g *gear, m float64) { g.asked("west", m) }},
		"its address was skipped": {sure: true, day: func(g *gear, m float64) {
			g.asked("west", m)
			g.exec(g.t, `UPDATE collection_coverage SET skipped = '{192.0.2.10/32}' WHERE target = 'gear'`)
		}},
		"the last completed run skipped it and the next one failed": {sure: true, day: func(g *gear, m float64) {
			g.asked("west", m)
			g.exec(g.t, `UPDATE collection_coverage SET last_started_at = $1, last_completed_at = $1, last_ok = false WHERE target = 'gear'`, g.at(m+1))
		}},
		"the same network in another address space": {sure: true, day: func(g *gear, m float64) {
			g.asked("west", m)
			g.exec(g.t, `UPDATE collection_coverage SET address_space_id = 'lab' WHERE target = 'gear'`)
		}},
		"its MAC address is seen somewhere else": {sure: true, day: func(g *gear, m float64) {
			g.asked("west", m)
			g.take(m+1, g.sweep(g.at(m+1), pc+" 192.0.2.50", made.mac(1)+" 192.0.2.77"))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := newGear(t)
			g.exec(t, `INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks) VALUES ('acme', 'gear', 'lan', '192.0.2.0/24', 'hq', true)`)
			g.exec(t, `INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'gear', 'l', 0)`)
			g.exec(t, `INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'gear', 'west')`)
			g.exec(t, `INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at, approved) VALUES ('acme', 'west', $1, $2, now(), true)`, "U"+strings.Repeat("B", 55), "X"+strings.Repeat("B", 55))
			g.add("core", "192.0.2.10", "east", 0)
			g.take(1, g.read("core", "east", 1, "core", made)...)
			g.displaces("core", 200, tt.sure)
			g.want(t, "before its first check", `SELECT day FROM infrastructure_silent_days`)
			if got := g.silent("core", 220); got != 0 {
				t.Fatalf("before any search, %d days count", got)
			}
			if tt.want == 7 {
				g.asked("west", 240)
				g.exec(t, `UPDATE collection_coverage SET skipped = '{192.0.2.10/32}' WHERE target = 'gear'`)
				if got := g.silent("core", 250); got != 0 {
					t.Fatalf("after a skipped search, %d days count", got)
				}
			}
			if tt.sql != "" {
				g.exec(t, tt.sql)
			}
			got := 0
			for day := 1; day <= 9 && got == 0; day++ {
				m := float64(day)*aDay + 185
				g.now = g.at(m)
				tt.day(g, m)
				days := g.silent("core", m+10)
				if tt.want == 0 && days != 0 {
					t.Fatalf("on day %d, %d days count", day, days)
				}
				if days >= 7 {
					got = day
				}
			}
			if tt.want == 7 && got == 7 {
				g.want(t, "days when the network was reached", `SELECT string_agg((day - '`+g.start.Format(time.DateOnly)+`'::date)::text, ',' ORDER BY day) AS a FROM infrastructure_silent_days WHERE reason = 'discovery'`, "1,2,3,4,5,6,7")
				g.exec(t, `UPDATE infrastructure_devices SET displaced_at = NULL, other_at = NULL, poller_eye_id = 'east' WHERE infrastructure_device_id = 'core'`)
				if after := g.silent("core", 8*aDay); after != 0 {
					t.Errorf("after it came back at its address, %d days count", after)
				}
			}
			if got != tt.want {
				t.Errorf("seven days have come together on day %d, want %d", got, tt.want)
			}
			if n := g.query(t, `SELECT count(*) AS a FROM infrastructure_unanswered_days`)[0]; n != "0" {
				t.Errorf("%s days count for a community string, and nobody has asked it", n)
			}
		})
	}
}

// Whoever brings a switch back, or gives it another address, has its silent days start again. For its community string, it takes an
// answer.
func TestIntegrationTheDaysStartAgain(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]string{
		"brought back":    `UPDATE infrastructure_devices SET out_of_service_at = now() WHERE infrastructure_device_id = 'core'; UPDATE infrastructure_devices SET out_of_service_at = NULL, poller_eye_id = 'east' WHERE infrastructure_device_id = 'core'`,
		"another address": `UPDATE infrastructure_devices SET address = '192.0.2.99' WHERE infrastructure_device_id = 'core'`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := newGear(t)
			g.add("core", "192.0.2.10", "east", 0)
			g.take(1, g.read("core", "east", 1, "core", chassis{0x21})...)
			silent := func(day int) int {
				m := float64(day) * aDay
				g.take(m, g.sweep(g.at(m-1), pc+" 192.0.2.50"), g.fails("core", "east", m, noAnswer))
				return g.silent("core", m+5)
			}
			for day := 1; day <= 4; day++ {
				if n := silent(day); n != day {
					t.Fatalf("on day %d, %d days count", day, n)
				}
			}
			for sql := range strings.SplitSeq(change, ";") {
				g.exec(t, sql)
			}
			// A sweep by itself mustn't count the last timeout from before the change again.
			g.take(4*aDay+10, g.sweep(g.at(4*aDay+10), pc+" 192.0.2.50"))
			if n := g.silent("core", 4*aDay+15); n != 0 {
				t.Errorf("after a sweep and no new try, %d days count", n)
			}
			if n := silent(5); n != 1 {
				t.Errorf("on the first day after that, %d days count", n)
			}
			if n := g.query(t, `SELECT count(*) AS a FROM infrastructure_unanswered_days`)[0]; n != "0" {
				t.Errorf("%s v3 days count against a community string", n)
			}
		})
	}
}

// Each message arrives in its own transaction. An ambiguous answer cancels the nearby timeout, even when it
// arrives last, and leaves a day from earlier in the week alone.
func TestIntegrationSilenceInAnyOrder(t *testing.T) {
	t.Parallel()
	for _, what := range []string{"shared address", "own address", "empty sweep", "login refused", "signed timeout", "bad answer", "partial table", "closed port"} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			g := newGear(t)
			g.add("core", "192.0.2.10", "east", 0)
			g.exec(t, `INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) VALUES ('acme', 'core', 'lan', '192.0.2.20', 1)`)
			const nearby = pc + " 192.0.2.50"
			g.take(aDay, g.sweep(g.at(aDay), nearby), g.fails("core", "east", aDay+1, noAnswer))
			rng := rand.New(rand.NewPCG(19, 42))
			orders := [][]int{{0, 1, 2}, {2, 1, 0}, {1, 0, 2}, {2, 0, 1}, {0, 2, 1}, {1, 2, 0}}
			rng.Shuffle(len(orders), func(i, j int) { orders[i], orders[j] = orders[j], orders[i] })
			for n, order := range orders {
				m := float64(n+2)*2*aDay + 300
				late := g.fails("core", "east", m+5, noAnswer)
				switch what {
				case "shared address":
					late = g.sweep(g.at(m+5), nearby, pc2+" 192.0.2.20")
				case "own address":
					late = g.sweep(g.at(m+5), nearby, pc2+" 192.0.2.10")
				case "empty sweep":
					late = g.sweep(g.at(m + 5))
				case "login refused":
					late = g.fails("core", "east", m+5, turned)
				case "signed timeout":
					g.signed("core", late.GetSnapshot())
				case "bad answer":
					late = g.fails("core", "east", m+5, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER)
				case "partial table":
					part := g.read("core", "east", m+5, "", chassis{0x21})[0]
					part.GetSnapshot().Header.Complete = false
					part.GetSnapshot().Header.Errors = late.GetSnapshot().Header.Errors
					late = part
				case "closed port":
					late.GetSnapshot().Header.Errors[0].Message = "nothing listens for SNMP on the device"
				}
				batch := []*envelopev1.Envelope{g.sweep(g.at(m), nearby), g.fails("core", "east", m+1, noAnswer), late}
				for _, j := range order {
					g.take(m+10, batch[j])
				}
				if n := g.silent("core", m+20); n != 1 {
					t.Fatalf("order %v left %d days", order, n)
				}
				g.want(t, "only the first day stays", `SELECT day FROM infrastructure_silent_days`, g.at(aDay).Format(time.DateOnly))
			}
		})
	}
}

func TestIntegrationSilenceNeedsTheSameEye(t *testing.T) {
	t.Parallel()
	g := newGear(t)
	g.add("core", "192.0.2.10", "east", 0)
	g.take(aDay, g.sweep(g.at(aDay), pc+" 192.0.2.50"), g.fails("core", "east", aDay+1, noAnswer))
	g.take(2*aDay, g.fails("core", "east", 2*aDay, noAnswer))
	g.exec(t, `UPDATE infrastructure_devices SET poller_eye_id = 'west'`)
	g.exec(t, `UPDATE ranges SET eye_id = 'west' WHERE range_id = 'office'`)
	sweep := g.sweep(g.at(2*aDay+1), pc+" 192.0.2.50")
	sweep.Producer.ProducerId = "west"
	g.take(2*aDay+1, sweep)
	g.exec(t, `UPDATE infrastructure_devices SET poller_eye_id = 'east'`)
	g.take(2*aDay+2, g.fails("core", "east", 2*aDay+2, noAnswer))
	g.want(t, "a change of eye keeps only the earlier day", `SELECT day FROM infrastructure_silent_days`, g.at(aDay).Format(time.DateOnly))
}

// A whole discovery can span buildings. The first answers mustn't stand in for, or crowd out, those near the switch.
func TestIntegrationSilenceInAWideNetwork(t *testing.T) {
	t.Parallel()
	g := newGear(t)
	g.add("core", "198.18.10.10", "east", 0)
	g.exec(t, `INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks) VALUES ('acme', 'gear', 'lan', '198.18.0.0/16', 'hq', true)`)
	g.exec(t, `INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'gear', 'l', 0)`)
	g.exec(t, `INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'gear', 'east')`)
	ask := func(m float64, extra ...string) {
		env := g.asksOnly(m, append([]string{"198.18.1.4", "198.18.1.5", "198.18.1.6"}, extra...)...)
		env.GetSnapshot().Header.Target = rangeTarget("gear", "198.18.0.0/16")
		g.take(m, env)
	}
	ask(aDay)
	g.take(aDay+1, g.fails("core", "east", aDay+1, noAnswer))
	g.want(t, "only the other building answers", `SELECT day FROM infrastructure_silent_days`)
	ask(2*aDay, "198.18.10.22", "198.18.10.23")
	g.take(2*aDay+1, g.fails("core", "east", 2*aDay+1, noAnswer))
	g.want(t, "the local building answers", `SELECT reason FROM infrastructure_silent_days`, "sweep")
	ask(3*aDay, "198.18.10.10")
	ask(3*aDay+180, "198.18.10.22", "198.18.10.23")
	g.take(3*aDay+181, g.fails("core", "east", 3*aDay+181, noAnswer))
	g.want(t, "an answer three hours earlier still counts", `SELECT day FROM infrastructure_silent_days`, g.at(2*aDay).Format(time.DateOnly))
}

// A week of unsuccessful v3 tries never counts against the community string when a shared login changes back.
func TestIntegrationSilenceNeverChangesAPress(t *testing.T) {
	t.Parallel()
	g := newGear(t)
	g.add("core", "198.51.100.10", "east", 0)
	g.exec(t, `UPDATE infrastructure_devices SET by_network = true`)
	g.exec(t, `UPDATE infrastructure_snmp SET login_id = 'l', login_copy = 'x', address_approved_at = $1, pressed_address_at = $1`, g.at(0))
	v2 := func() {
		g.exec(t, `UPDATE snmp_logins SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = ''`)
		g.exec(t, `UPDATE infrastructure_snmp SET version = 'v2c', username = '', auth_protocol = '', priv_protocol = ''`)
	}
	v2()
	g.exec(t, `UPDATE snmp_logins SET version = 'v3', username = 'reader', auth_protocol = 'sha256', priv_protocol = 'aes128'`)
	g.exec(t, `UPDATE infrastructure_snmp SET version = 'v3', username = 'reader', auth_protocol = 'sha256', priv_protocol = 'aes128'`)
	for day := 1; day <= 7; day++ {
		m := float64(day) * aDay
		g.take(m+1, g.answers(g.at(m), "198.51.100.20", "198.51.100.21"), g.fails("core", "east", m+1, noAnswer))
	}
	g.want(t, "the v3 tries were silent", `SELECT count(*) FROM infrastructure_silent_days`, "7")
	v2()
	all, err := mayuse.Facts(t.Context(), g.pool, "acme", "east")
	if err != nil || len(all) != 1 || all[0].AddressOver {
		t.Fatalf("after the change back: %v, %v", all, err)
	}
	g.want(t, "the previous reader and first look see no try", `SELECT count(*) AS a, max(at) IS NULL AS b FROM infrastructure_unanswered_days`, "0 true")
	var asked bool
	if err := g.seen.QueryRow(t.Context(), `SELECT `+inventory.AskedInVain("d", "$1")+` FROM infrastructure_devices d`, g.at(7*aDay+5)).Scan(&asked); err != nil || asked {
		t.Fatalf("the press was asked in vain: %t, %v", asked, err)
	}
	for day := 8; day <= 14; day++ {
		m := float64(day) * aDay
		g.take(m, g.fails("core", "east", m, noAnswer))
		all, err := mayuse.Facts(t.Context(), g.pool, "acme", "east")
		if err != nil || len(all) != 1 || all[0].AddressOver != (day == 14) {
			t.Fatalf("after %d actual v2c tries: %v, %v", day-7, all, err)
		}
	}
	g.want(t, "v2c tries with no local evidence add no silent days", `SELECT count(*) FROM infrastructure_silent_days`, "7")
}

// Two separate looks and two tries on one day. The second look says nothing about the first.
// The eye can deliver the two periods together or in either order after a restart.
func TestIntegrationSilenceWithMoreThanOneTry(t *testing.T) {
	t.Parallel()
	g := newGear(t)
	g.add("core", "192.0.2.10", "east", 0)
	rng := rand.New(rand.NewPCG(23, 47))
	for day := 1; day <= 30; day++ {
		m := float64(day)*aDay + 60
		batch := []*envelopev1.Envelope{
			g.sweep(g.at(m), pc+" 192.0.2.50"), g.fails("core", "east", m+1, noAnswer),
			g.sweep(g.at(m+480), pc+" 192.0.2.50"), g.fails("core", "east", m+481, noAnswer),
			g.sweep(g.at(m + 485)),
		}
		for _, index := range rng.Perm(len(batch)) {
			g.take(m+500, batch[index])
		}
		g.want(t, "only the morning counts", `SELECT count(*) AS a FROM infrastructure_silent_days
			WHERE reason = 'sweep' AND (at AT TIME ZONE 'UTC')::time = '01:01:00'`, fmt.Sprint(day))
		if got := g.silent("core", m+510); got != day {
			t.Fatalf("on day %d, %d days count", day, got)
		}
	}
}

// Each building has a /28 inside the same routed /24. A sweep, a reading and a
// discovery all have to respect the smaller network the switch reported.
func TestIntegrationSilenceInTwoBuildings(t *testing.T) {
	t.Parallel()
	g := newGear(t)
	g.add("core", "198.51.100.10", "east", 0)
	g.add("next", "198.51.100.18", "east", 0)
	g.exec(t, `INSERT INTO infrastructure_addresses (org_id,infrastructure_device_id,address_space_id,ip,if_index,prefix_length)
		VALUES ('acme','core','lan','198.51.100.10',1,28), ('acme','next','lan','198.51.100.18',1,28)`)
	g.take(aDay, g.answers(g.at(aDay), "198.51.100.19", "198.51.100.20"), g.fails("core", "east", aDay+1, noAnswer))
	g.want(t, "a sweep elsewhere", `SELECT day FROM infrastructure_silent_days`)
	g.take(2*aDay, g.read("next", "east", 2*aDay, "next", chassis{0x31})...)
	g.take(2*aDay+1, g.fails("core", "east", 2*aDay+1, noAnswer))
	g.want(t, "a reading elsewhere", `SELECT day FROM infrastructure_silent_days`)
	g.take(3*aDay, g.answers(g.at(3*aDay), "198.51.100.11", "198.51.100.12"), g.fails("core", "east", 3*aDay+1, noAnswer))
	g.want(t, "only the local sweep", `SELECT day FROM infrastructure_silent_days`, g.at(3*aDay).Format(time.DateOnly))
}

func TestIntegrationSilenceAfterANeighborMoves(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"eye", "address"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			g := newGear(t)
			g.add("core", "198.51.100.10", "east", 0)
			if change == "eye" {
				g.add("next", "198.51.100.11", "west", 0)
				g.take(aDay, g.read("next", "west", aDay, "next", chassis{0x31})...)
				g.exec(t, `UPDATE infrastructure_devices SET poller_eye_id='east' WHERE infrastructure_device_id='next'`)
			} else {
				g.add("next", "192.0.2.11", "east", 0)
				g.take(aDay, g.read("next", "east", aDay, "next", chassis{0x31})...)
				g.exec(t, `UPDATE infrastructure_devices SET address='198.51.100.11' WHERE infrastructure_device_id='next'`)
			}
			g.take(aDay+1, g.fails("core", "east", aDay+1, noAnswer))
			g.want(t, "the old reading vouches for nobody", `SELECT day FROM infrastructure_silent_days`)
			g.take(2*aDay, g.read("next", "east", 2*aDay, "next", chassis{0x31})...)
			g.take(2*aDay+1, g.answers(g.at(2*aDay), "198.51.100.77"), g.fails("core", "east", 2*aDay+1, noAnswer))
			g.want(t, "one unknown answer doesn't cancel a reading", `SELECT reason FROM infrastructure_silent_days`, "neighbor")
			g.take(3*aDay, g.answers(g.at(3*aDay), "198.51.100.11"), g.fails("core", "east", 3*aDay+1, noAnswer))
			g.want(t, "one known switch suffices", `SELECT reason FROM infrastructure_silent_days ORDER BY day`, "neighbor", "sweep")
		})
	}
}

func (g *gear) managed() {
	g.exec(g.t, `INSERT INTO management_networks (org_id,management_network_id,address_space_id,cidr,site_id,asks) VALUES ('acme','gear','lan','198.51.100.0/24','hq',true)`)
	g.exec(g.t, `INSERT INTO management_network_logins (org_id,management_network_id,login_id,place) VALUES ('acme','gear','l',0)`)
	g.exec(g.t, `INSERT INTO management_network_eyes (org_id,management_network_id,eye_id) VALUES ('acme','gear','east')`)
	g.exec(g.t, `INSERT INTO eye_keys (org_id,eye_id,nkey,curve_key,enrolled_at,approved) VALUES ('acme','east',$1,$2,now(),true)`, "U"+strings.Repeat("B", 55), "X"+strings.Repeat("B", 55))
}

func TestIntegrationSilenceAfterAReplacement(t *testing.T) {
	t.Parallel()
	g := newGear(t)
	g.managed()
	g.add("core", "198.51.100.10", "east", 0)
	g.take(1, g.read("core", "east", 1, "core", chassis{0x21})...)
	g.exec(t, `UPDATE infrastructure_addresses SET prefix_length=28 WHERE infrastructure_device_id='core' AND ip='198.51.100.10'`)
	g.add("router", "192.0.2.1", "east", 0)
	g.exec(t, `INSERT INTO infrastructure_addresses (org_id,infrastructure_device_id,address_space_id,ip,if_index,prefix_length)
		VALUES ('acme','router','lan','192.0.2.1',1,24),('acme','router','lan','203.0.113.1',2,24)`)
	g.displaces("core", 240, true)
	g.silent("core", 250)
	for i, ip := range []string{"198.51.100.18", "198.51.100.11"} {
		m := float64(i+1) * aDay
		env := g.asksOnly(m, ip)
		env.GetSnapshot().Header.Target = rangeTarget("gear", "198.51.100.0/24")
		g.take(m, env)
		if got := g.silent("core", m+5); got != i {
			t.Fatalf("after a reply from %s, got %d days, want %d", ip, got, i)
		}
	}
	g.want(t, "an unrelated router doesn't hide a local reply", `SELECT day FROM infrastructure_silent_days WHERE reason='discovery'`, g.at(2*aDay).Format(time.DateOnly))
}

func TestIntegrationSilenceAndALateReply(t *testing.T) {
	t.Parallel()
	for _, what := range []string{"engine elsewhere", "past contest", "the device answers, but not for this table", "the device doesn't answer for this context", "nothing listens for SNMP on the device", "malformed"} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			g := newGear(t)
			g.managed()
			g.add("core", "198.51.100.10", "east", 0)
			// Only the engine case needs a previous reading. Leave the others
			// behind a router where nobody has learned a MAC address for them.
			if what == "engine elsewhere" {
				g.take(1, g.read("core", "east", 1, "core", chassis{0x21})...)
			}
			for day := 1; day <= 8; day++ {
				m := float64(day) * aDay
				g.take(m+1, g.answers(g.at(m), "198.51.100.20", "198.51.100.21"), g.fails("core", "east", m+1, noAnswer))
			}
			if got := g.silent("core", 8*aDay+2); got != 8 {
				t.Fatalf("before the reply: %d days", got)
			}
			const m = 8*aDay + 5
			switch what {
			case "engine elsewhere":
				env := g.asksOnly(m, "198.51.100.88")
				env.GetSnapshot().GetEngineDiscovery().Rows[0].Engine.Id = []byte("\x80\x00\x7e\xd9\x04core")
				g.take(m, env)
			case "past contest":
				g.exec(t, `INSERT INTO addresses (org_id,address_space_id,ip,contests,contest_until)
					VALUES ('acme','lan','198.51.100.10',jsonb_build_array(jsonb_build_object('from',$1::timestamptz,'until',$2::timestamptz)), $2)
					ON CONFLICT (org_id,address_space_id,ip) DO UPDATE SET contests=EXCLUDED.contests, contest_until=EXCLUDED.contest_until`, g.at(m-6), g.at(m-1))
			default:
				env := g.fails("core", "east", m, noAnswer)
				e := env.GetSnapshot().Header.Errors[0]
				e.Message = what
				if what == "malformed" {
					e.Code = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER
				}
				g.take(m, env)
			}
			if got := g.silent("core", m+2); got != 7 {
				t.Fatalf("after the reply: %d days, want 7", got)
			}
			g.take(m+5, g.answers(g.at(m+5), "198.51.100.20", "198.51.100.21"))
			g.want(t, "the first week survives replay", `SELECT max(day) AS a, count(*) AS b FROM infrastructure_silent_days`, g.at(7*aDay).Format(time.DateOnly)+" 7")
		})
	}
}

// The timer waits for a sweep that is storing an old day. When the sweep
// commits, the deletion must see its day even if the sign never advances again.
func TestIntegrationSilenceWhileTheTimerWaits(t *testing.T) {
	t.Parallel()
	g := newGear(t)
	g.add("core", "192.0.2.10", "east", 0)
	g.take(2*aDay, g.read("core", "east", 2*aDay, "core", chassis{0x21})...)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	sweep, err := g.seen.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sweep.Rollback(t.Context()) }()
	if _, err = sweep.Exec(ctx, `SELECT 1 FROM infrastructure_devices WHERE org_id='acme' AND infrastructure_device_id='core' FOR NO KEY UPDATE`); err != nil {
		t.Fatal(err)
	}
	if _, err = sweep.Exec(ctx, `INSERT INTO infrastructure_silent_days (org_id,infrastructure_device_id,day,at,reason)
		VALUES ('acme','core',($1::timestamptz AT TIME ZONE 'UTC')::date,$1,'sweep')`, g.at(aDay)); err != nil {
		t.Fatal(err)
	}
	timer, err := g.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pid := timer.Conn().PgConn().PID()
	done := make(chan error, 1)
	go func() {
		defer timer.Release()
		done <- pgx.BeginFunc(ctx, timer, func(tx pgx.Tx) error {
			return silence.NoteSigns(ctx, tx, "acme", g.at(3*aDay))
		})
	}()
	for {
		select {
		case err := <-done:
			t.Fatalf("the timer didn't wait for the sweep: %v", err)
		default:
		}
		var waits bool
		if err = sweep.QueryRow(ctx, `SELECT pg_backend_pid() = ANY(pg_blocking_pids($1))`, pid).Scan(&waits); err != nil {
			t.Fatal(err)
		}
		if waits {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err = sweep.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if days := g.silent("core", 3*aDay+5); days != 0 {
		t.Fatalf("the old day survived two checks")
	}
}
