//go:build integration

package ingest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nkeys"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/api"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/snmp"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// lab is gear that's simulated, read as the real one is: the server writes and seals the eye's config, the eye's own
// poller reads agents over UDP by it, and ingest and the server make of that what they do. Only the bus between them is
// left out, and the eye's address is replaced by that of the agent that plays the device there. What the eye hears and
// asks besides that is made up: LLDP, ARP, and the discovery message.
type lab struct {
	*world
	t       *testing.T
	ingests *Ingest
	server  *api.Server
	opener  enroll.Opener
	agents  map[string]*snmptest.Agent  // by address
	macs    map[string]net.HardwareAddr // the same, for who answers there over ARP
	newer   bool                        // its eye looks who has an address before it sends a login to another engine than the one that has signed
	configs server.Configs
	// community has gear only take SNMPv2c, with this community string. Empty: SNMPv3.
	community string
	// only is the table that arrives of a reading, so far. Zero: all of them.
	only envelopev1.Method
}

const labAuth, labPriv = "made-up auth passphrase", "made-up priv passphrase"

func newLab(t *testing.T, newer bool) *lab {
	t.Helper()
	w := newWorld(t)
	keys, err := secrets.Parse(strings.Repeat("a1", secrets.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	apiKey, err := nkeys.CreateCurveKeys()
	if err != nil {
		t.Fatal(err)
	}
	eyeKey, err := nkeys.CreateCurveKeys()
	if err != nil {
		t.Fatal(err)
	}
	apiPublic, _ := apiKey.PublicKey()
	eyePublic, _ := eyeKey.PublicKey()
	l := &lab{world: w, t: t, ingests: w.ingest(t, Config{}), agents: map[string]*snmptest.Agent{}, macs: map[string]net.HardwareAddr{}, newer: newer, opener: enroll.Opener{OrgID: "acme", EyeID: "east", Key: eyeKey, API: apiPublic}, configs: server.Configs{Key: apiKey, Secrets: keys, ReadsGear: true}}
	if l.server, err = api.New(api.Config{Pool: w.pool, Log: slog.New(slog.DiscardHandler), Configs: &server.Configs{Key: apiKey}, Secrets: keys, ReadsGear: true}); err != nil {
		t.Fatal(err)
	}
	sealed, err := server.NewDeviceSecrets(keys).SealLogin(&enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_User{User: &enrollv1.SnmpUser{
		Name: "reader", AuthProtocol: enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA256, AuthPassphrase: labAuth, PrivProtocol: enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES128, PrivPassphrase: labPriv,
	}}}, "acme", "l")
	if err != nil {
		t.Fatal(err)
	}
	w.exec(t, `INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, approved) VALUES ('acme', 'east', 'U' || repeat('A', 55), $1, true)`, eyePublic)
	w.exec(t, `INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'vlan30', '192.0.2.250', 24, true, false, now())`)
	w.exec(t, `INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, applied_config_version, guard_state, asks_for_own_macs) VALUES ('acme', 'east', now(), now(), 0, 'ok', $1)`, newer)
	w.exec(t, `INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'l', 'Gear', $1, 'v3', 'reader', 'sha256', 'aes128')`, sealed)
	w.exec(t, `INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id) VALUES ('acme', 'gear', 'lan', '192.0.2.0/24', 'hq')`)
	w.exec(t, `INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'gear', 'l', 0)`)
	w.exec(t, `INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'gear', 'east')`)
	return l
}

func engineOfLab(name string) []byte { return []byte("\x80\x00\x7e\xd9\x04" + name) }

// plugs has a device answer at an address from now on: its name and its number, by which its ports and its chassis go. It
// lists the addresses that it says are its own. Nobody notices that by itself.
func (l *lab) plugs(ip, name string, number int, engine, passphrase string, own ...string) *snmptest.Agent {
	l.t.Helper()
	v := snmptest.NewView()
	v.Set("1.3.6.1.2.1.1.1.0", snmptest.Str("Example Switch 8, version 1.0")).Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.32473.1.8")).Set("1.3.6.1.2.1.1.5.0", snmptest.Str(name))
	for port := 1; port <= 3; port++ {
		mac := []byte{0, 0, 0x5e, 0, byte(0x10 + number), byte(port)} // those with 1 and 2 are for virtual gateways
		v.Row("1.3.6.1.2.1.2.2.1", fmt.Sprint(port), snmptest.Columns{
			1: snmptest.Int(int64(port)), 2: snmptest.Str(fmt.Sprintf("Port %d", port)), 3: snmptest.Int(6), 4: snmptest.Int(1500), 5: snmptest.Gauge(1_000_000_000), 6: snmptest.Bytes(mac...), 7: snmptest.Int(1), 8: snmptest.Int(1),
		})
		v.Row("1.3.6.1.2.1.31.1.1.1", fmt.Sprint(port), snmptest.Columns{1: snmptest.Str(fmt.Sprintf("0/%d", port)), 15: snmptest.Gauge(1000), 18: snmptest.Str("")})
	}
	for _, a := range own {
		v.Row("1.3.6.1.2.1.4.20.1", a, snmptest.Columns{1: snmptest.IP(a), 2: snmptest.Int(1), 3: snmptest.IP("255.255.255.0")})
	}
	if l.community != "" {
		a := snmptest.New(l.t, snmptest.Options{Community: l.community, Contexts: map[string]*snmptest.View{"": v}})
		l.agents[ip] = a
		return a
	}
	a := snmptest.New(l.t, snmptest.Options{EngineID: engineOfLab(engine), Contexts: map[string]*snmptest.View{"": v}, Users: []snmptest.User{{
		Name: "reader", Auth: snmptest.SHA256, AuthPassphrase: passphrase, Priv: snmptest.AES128, PrivPassphrase: labPriv,
	}}})
	l.agents[ip], l.macs[ip] = a, net.HardwareAddr{0, 0, 0x5e, 0, byte(0x10 + number), 1}
	return a
}

// holds has it that a known device has another one's address for half an hour. Ingest finds that out once nothing of the one that's read there
// has been seen for a while.
func (l *lab) holds(ip, name string, number int) {
	l.t.Helper()
	l.exec(l.t, `UPDATE bindings SET mac = $2::text::macaddr, device_id = (SELECT device_id FROM infrastructure_devices WHERE name = $3), opened_at = now() - interval '30 minutes', last_bound = now(), last_observed = now() WHERE host(ip) = $1 AND closed_at IS NULL`,
		ip, fmt.Sprintf("00:00:5e:00:%02x:01", 0x10+number), name)
}

// later has it that everything that's known is from six hours ago. Where a MAC address was seen is only known to the hour.
func (l *lab) later() {
	l.t.Helper()
	l.exec(l.t, `UPDATE infrastructure_state SET answered_at = answered_at - interval '6 hours'`)
	l.exec(l.t, `UPDATE collection_coverage SET since = since - interval '6 hours', last_started_at = last_started_at - interval '6 hours', last_completed_at = last_completed_at - interval '6 hours', first_ok_started_at = first_ok_started_at - interval '6 hours',
		first_ok_completed_at = first_ok_completed_at - interval '6 hours', last_ok_started_at = last_ok_started_at - interval '6 hours', last_ok_completed_at = last_ok_completed_at - interval '6 hours' WHERE target_kind = 'device'`)
	l.exec(l.t, `UPDATE interface_sightings SET first_at = first_at - interval '6 hours', last_at = last_at - interval '6 hours'`)
	l.exec(l.t, `UPDATE bindings SET opened_at = opened_at - interval '6 hours', last_bound = last_bound - interval '6 hours', last_observed = last_observed - interval '6 hours' WHERE closed_at IS NULL`)
}

// puts does the same, and it's noticed: it announces itself, answers the question of the day, and the eye hears it.
func (l *lab) puts(ip, name string, number int, engine, passphrase string, own ...string) *snmptest.Agent {
	l.t.Helper()
	a := l.plugs(ip, name, number, engine, passphrase, own...)
	// It announces itself under one ID, wherever it is.
	l.exec(l.t, `DELETE FROM eye_neighbors WHERE neighbor = $1`, name)
	l.exec(l.t, `INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen) VALUES ('acme', 'east', 'vlan30', 'lldp', $1, '1', $3::text::macaddr, $1, '{bridge}', ARRAY[$2::inet], now(), now())`, name, ip, fmt.Sprintf("00:00:5e:00:%02x:01", 0x10+number))
	l.answers(ip, engine)
	l.hears(ip, number)
	return a
}

// hears has the eye hear how a device asks for others over ARP.
func (l *lab) hears(ip string, number int) {
	l.t.Helper()
	arp := l.arp(time.Now().Add(-2*time.Second), fmt.Sprintf("00:00:5e:00:%02x:01", 0x10+number), ip)
	arp.ConfigVersion = nil
	l.one(l.t, l.ingests, arp)
}

// answers is the discovery message of the day, as the eye reports it.
func (l *lab) answers(ip, engine string) {
	l.t.Helper()
	now := time.Now()
	target := &envelopev1.Target{Target: &envelopev1.Target_Range{Range: &envelopev1.RangeTarget{RangeId: "gear", AddressSpaceId: "lan", Prefix: &envelopev1.IpPrefix{NetworkIp: addr("192.0.2.0"), Length: 24}}}}
	env := l.run("east", now, envelopev1.Method_METHOD_ENGINE_DISCOVERY, target, func(c *envelopev1.SnapshotChunk) {
		c.Header.CompletedAt = timestamppb.New(now)
		c.Rows = &envelopev1.SnapshotChunk_EngineDiscovery{EngineDiscovery: &envelopev1.EngineDiscoveryRows{Rows: []*envelopev1.EngineDiscoveryRow{{
			Ip: addr(ip), Engine: &envelopev1.SnmpEngine{Id: engineOfLab(engine), Boots: 3, Seconds: 3600}, AnsweredAt: timestamppb.New(now),
		}}}}
	})
	env.CreatedAt, env.ConfigVersion = timestamppb.New(now), nil
	l.one(l.t, l.ingests, env)
}

func (l *lab) tend() {
	l.t.Helper()
	if err := l.server.TendGear(l.t.Context()); err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) config() *enrollv1.EyeConfig {
	l.t.Helper()
	var payload []byte
	if err := l.seen.QueryRow(l.t.Context(), `SELECT payload FROM eye_configs WHERE eye_id = 'east' ORDER BY version DESC LIMIT 1`).Scan(&payload); err != nil {
		l.t.Fatal(err)
	}
	sealed := &enrollv1.SealedEyeConfig{}
	if err := proto.Unmarshal(payload, sealed); err != nil {
		l.t.Fatal(err)
	}
	c, err := l.opener.Open(sealed)
	if err != nil {
		l.t.Fatal(err)
	}
	return c
}

// reads has an eye that has just started read all that's in its config, once, and delivers what it finds.
func (l *lab) reads() {
	l.t.Helper()
	c := l.config()
	found := make(chan snmp.Result, 1000)
	var pollers []*snmp.Poller // one for each: they're all at one address here, and only differ in the port
	for _, d := range c.GetInfrastructureDevices() {
		ip, _ := netip.AddrFromSlice(d.GetIp())
		a := l.agents[ip.String()]
		if a == nil || d.GetCredentials() == nil {
			continue
		}
		device := snmp.Device{ID: d.GetInfrastructureDeviceId(), Address: a.Serve(l.t), EngineID: d.GetEngineId(), Tied: d.GetTied(), Timeout: 200 * time.Millisecond}
		for _, m := range d.GetOwnMacs() {
			device.OwnMACs = append(device.OwnMACs, m)
		}
		if u := d.GetCredentials().GetUser(); u != nil {
			device.FirstLook = d.GetFirstLook()
			priv := map[enrollv1.SnmpPrivProtocol]snmp.PrivProtocol{enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES128: snmp.PrivAES128, enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES256: snmp.PrivAES256}[u.GetPrivProtocol()]
			device.Credentials.User = &snmp.User{Name: u.GetName(), Auth: snmp.AuthSHA256, AuthPassphrase: snmp.NewSecret(u.GetAuthPassphrase()), Priv: priv, PrivPassphrase: snmp.NewSecret(u.GetPrivPassphrase())}
		} else {
			device.Credentials.Community = snmp.NewSecret(d.GetCredentials().GetCommunity().GetCommunity())
		}
		p, err := snmp.NewPoller(snmp.Options{Together: true, Guard: func() error { return nil }, Report: func(r snmp.Result) { found <- r }, Parallel: 8,
			WhoHasAll: func(context.Context, netip.Addr) ([]net.HardwareAddr, error) {
				return []net.HardwareAddr{l.macs[ip.String()]}, nil
			}})
		if err != nil {
			l.t.Fatal(err)
		}
		pollers = append(pollers, p)
		if err := p.Apply(snmp.Config{Version: c.GetVersion(), Devices: []snmp.Device{device}}); err != nil {
			l.t.Fatal(err)
		}
	}
	// Until each has been through its addresses, or can't be read.
	done := func() bool {
		return !slices.ContainsFunc(pollers, func(p *snmp.Poller) bool {
			h := p.Health()[0]
			return h.Failure == nil && (h.Running || !slices.ContainsFunc(h.Methods, func(m snmp.MethodHealth) bool { return m.Method == envelopev1.Method_METHOD_SNMP_ADDRESSES }))
		})
	}
	for until := time.Now().Add(20 * time.Second); !done(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(until) {
			l.t.Fatal("the eye isn't done")
		}
	}
	for _, p := range pollers {
		p.Stop()
	}
	close(found)
	for r := range found {
		if l.only != 0 && r.Snapshot.GetHeader().GetMethod() != l.only {
			continue
		}
		l.ids++
		got := l.deliver(l.t, l.ingests, &envelopev1.Envelope{
			SchemaVersion: envelopev1.SchemaVersion_SCHEMA_VERSION_1, MessageId: fmt.Sprintf("m%05d", l.ids), Kind: envelopev1.Kind_KIND_SNAPSHOT, CreatedAt: timestamppb.New(time.Now()), ConfigVersion: proto.Uint64(r.ConfigVersion),
			Producer: &envelopev1.Producer{Type: envelopev1.ProducerType_PRODUCER_TYPE_EYE, OrgId: "acme", SiteId: proto.String("hq"), ProducerId: "east"},
			Payload:  &envelopev1.Envelope_Snapshot{Snapshot: r.Snapshot},
		})[0].refused
		// Once it's clear that something else is there, nothing more is taken from it.
		if got != nil && reasonOf(got) != ReasonUnassigned {
			l.t.Fatalf("%v was refused: %v", r.Snapshot.GetHeader(), got)
		}
	}
	// None of these says what it's made of, and nobody waits minutes for that here.
	l.exec(l.t, `UPDATE gear_tries SET interfaces_at = interfaces_at - interval '6 minutes' WHERE state = 'trying'`)
	// Nor for what wasn't clear at first, and is now.
	l.exec(l.t, `UPDATE gear_tries SET made_at = made_at - interval '6 minutes', ended_at = ended_at - interval '6 minutes' WHERE state = 'dropped' AND judged_as IS NOT NULL`)
}

func (l *lab) is(what string, want ...string) {
	l.t.Helper()
	defer func() {
		if l.t.Failed() {
			l.tells(what)
		}
	}()
	l.want(l.t, what, `SELECT d.name AS a, host(d.address) AS b, coalesce(s.system_name, 'unread') AS c, CASE WHEN d.displaced_at IS NOT NULL THEN 'displaced' ELSE 'there' END AS d
		FROM infrastructure_devices d LEFT JOIN infrastructure_state s USING (org_id, infrastructure_device_id) ORDER BY d.name`, want...)
}

// tells is for a test that has failed: what the eye is told, what was tried, and who's where.
func (l *lab) tells(what string) {
	l.t.Helper()
	for _, d := range l.config().GetInfrastructureDevices() {
		l.t.Logf("%s: the eye has a login for %v: %v, or not because %q", what, net.IP(d.GetIp()), d.GetCredentials() != nil, d.GetWithheldBecause())
	}
	l.t.Logf("%s: the tries:\n  %s\nthe addresses:\n  %s\nwho has them:\n  %s", what,
		strings.Join(l.query(l.t, `SELECT host(ip) AS a, state AS b, why AS c, convert_from(substr(engine_id, 6), 'UTF8') AS d, coalesce(looks_like, '') AS e FROM gear_tries ORDER BY ip, made_at`), "\n  "),
		strings.Join(l.query(l.t, `SELECT host(ip) AS a, claim_since AS b, contest_until AS c, router_device_id AS d FROM addresses ORDER BY ip`), "\n  "),
		strings.Join(l.query(l.t, `SELECT host(ip) AS a, mac AS b, device_id AS c, contested AS d FROM bindings WHERE closed_at IS NULL ORDER BY ip`), "\n  "))
}

// A switch gets another address, and one that somebody has deleted gets the old one. The first table that arrives of that says which engine it is, and
// nothing about its hardware. The living one is found again by itself all the same, and the deleted one isn't read.
func TestIntegrationALivingSwitchIsFoundAgain(t *testing.T) {
	t.Parallel()
	for name, newer := range map[string]bool{"an older eye": false, "a newer one": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			aLivingSwitchIsFoundAgain(t, newer)
		})
	}
}

func aLivingSwitchIsFoundAgain(t *testing.T, newer bool) {
	t.Helper()
	l := newLab(t, newer)
	l.puts("192.0.2.11", "attic", 1, "attic", labAuth, "192.0.2.11")
	l.puts("192.0.2.12", "cellar", 2, "cellar", labAuth, "192.0.2.12")
	l.exec(t, `UPDATE management_networks SET reads_since = now()`)
	for range 2 {
		l.tend()
		l.reads()
	}
	l.is("both are read", "attic 192.0.2.11 attic there", "cellar 192.0.2.12 cellar there")
	if err := pgx.BeginFunc(t.Context(), l.pool, func(tx pgx.Tx) error {
		if err := errors.Join(server.LockSettings(t.Context(), tx, "acme"), lockSwitches(t.Context(), tx, "acme")); err != nil {
			return err
		}
		var id string
		if err := tx.QueryRow(t.Context(), `SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'cellar'`).Scan(&id); err != nil {
			return err
		}
		if _, err := deletion.LetGoOf(t.Context(), tx, "acme", id, "admin", time.Now(), true); err != nil {
			return err
		}
		_, err := tx.Exec(t.Context(), `DELETE FROM infrastructure_devices WHERE infrastructure_device_id = $1`, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	delete(l.agents, "192.0.2.12")
	l.exec(t, `DELETE FROM eye_neighbors`)
	if newer { // nobody signs at the old address, so it goes by how long the switch has been silent, and by whom the eye sees there
		l.later()
		l.exec(t, `UPDATE bindings SET mac = o.mac, device_id = o.device_id, opened_at = now() - interval '30 minutes', last_bound = now(), last_observed = now() FROM (SELECT mac, device_id FROM bindings WHERE host(ip) = '192.0.2.12' ORDER BY last_observed DESC LIMIT 1) o
			WHERE host(ip) = '192.0.2.11' AND closed_at IS NULL`)
	}
	l.puts("192.0.2.21", "attic", 1, "attic", labAuth, "192.0.2.21")
	l.plugs("192.0.2.11", "cellar", 2, "cellar", labAuth, "192.0.2.11")
	l.only = envelopev1.Method_METHOD_SNMP_SYSTEM
	l.reads()
	l.is("nobody knows yet whose engine that is", "attic 192.0.2.11 attic there")
	l.only = 0
	for range 4 {
		l.reads()
		l.tend()
	}
	l.is("it's found again", "attic 192.0.2.21 attic there")
	l.want(t, "the deletion only knows its own", `SELECT cardinality(macs) AS a, cardinality(records) AS b FROM deleted_gear`, "3 1")
}

// Somebody deletes a switch in the inventory that was never in the settings. An eye has only heard its MAC address over ARP. That's how it's known, so it
// doesn't come back by itself. Whoever has its address with another MAC address later is another device, and is read.
func TestIntegrationADeletedSwitchThatWasOnlyHeard(t *testing.T) {
	t.Parallel()
	for name, newer := range map[string]bool{"an older eye": false, "a newer one": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			aDeletedSwitchThatWasOnlyHeard(t, newer)
		})
	}
}

func aDeletedSwitchThatWasOnlyHeard(t *testing.T, newer bool) {
	t.Helper()
	l := newLab(t, newer)
	deletes := func() {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), l.pool, func(tx pgx.Tx) error {
			// As its page and a restore do. LetGo takes the others.
			if err := inventory.LockPictures(t.Context(), tx, "acme"); err != nil {
				return err
			}
			var id string
			if err := tx.QueryRow(t.Context(), `SELECT device_id FROM bindings WHERE ip = '192.0.2.12' AND closed_at IS NULL`).Scan(&id); err != nil {
				return err
			}
			_, ok, err := deletion.LetGo(t.Context(), tx, "acme", id, "admin", time.Now(), true)
			if err == nil && !ok {
				err = errors.New("it's in the settings")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	l.exec(t, `UPDATE management_networks SET reads_since = now()`)
	l.exec(t, `INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen) VALUES ('acme', 'east', 'vlan30', 'lldp', 'cellar', '1', '00:00:5e:00:12:01', 'cellar', '{bridge}', '{192.0.2.12}', now(), now())`)
	l.hears("192.0.2.12", 2)
	deletes()
	const noted = `SELECT array_to_string(macs, ',') AS a FROM deleted_gear ORDER BY deleted_at`
	l.want(t, "what's known of it", noted, "00:00:5e:00:12:01")
	l.answers("192.0.2.12", "cellar")
	l.tend()
	l.want(t, "it's still there, and answers", `SELECT count(*) AS a FROM gear_tries`, "0")

	l.exec(t, `DELETE FROM eye_neighbors`)
	l.puts("192.0.2.12", "attic", 3, "attic", labAuth, "192.0.2.12")
	l.tend()
	l.want(t, "another one has its address", `SELECT mac AS a, state AS b FROM gear_tries`, "00:00:5e:00:13:01 trying")
	deletes()
	l.want(t, "what's known of both", noted, "00:00:5e:00:12:01", "00:00:5e:00:13:01")
}

// A network has gear of two makers. All of it has the same user and the same passphrases, one maker's encrypts with AES-128 and the other's with AES-256,
// and neither says anything to a message that it can't decrypt. Whichever of the two logins comes first, each gets the one that it takes, and no
// more than three messages with the other one.
func TestIntegrationOneUserAndTwoKindsOfEncryption(t *testing.T) {
	t.Parallel()
	for name, order := range map[string][2]int{"AES-128 first": {0, 1}, "AES-256 first": {1, 0}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, true)
			sealed, err := server.NewDeviceSecrets(l.configs.Secrets).SealLogin(&enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_User{User: &enrollv1.SnmpUser{
				Name: "reader", AuthProtocol: enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA256, AuthPassphrase: labAuth, PrivProtocol: enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES256, PrivPassphrase: labPriv,
			}}}, "acme", "m")
			if err != nil {
				t.Fatal(err)
			}
			l.exec(t, `INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'm', 'AES-256', $1, 'v3', 'reader', 'sha256', 'aes256')`, sealed)
			l.exec(t, `DELETE FROM management_network_logins`)
			l.exec(t, `INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'gear', 'l', $1), ('acme', 'gear', 'm', $2)`, order[0], order[1])
			agents := map[string]*snmptest.Agent{}
			for n, priv := range []string{snmptest.AES128, snmptest.AES256} {
				ip, name := fmt.Sprintf("192.0.2.%d", 11+n), []string{"attic", "core"}[n]
				agents[name] = l.puts(ip, name, n+1, name, labAuth, ip)
				agents[name].SetLogin("", true, snmptest.User{Name: "reader", Auth: snmptest.SHA256, AuthPassphrase: labAuth, Priv: priv, PrivPassphrase: labPriv})
			}
			l.exec(t, `UPDATE management_networks SET reads_since = now()`)
			l.tend()
			for range 3 { // an eye asks three times within minutes
				l.want(t, "nobody gives up before that", `SELECT count(*) AS a FROM gear_tries WHERE state = 'silent'`, "0")
				l.reads()
				l.tend()
			}
			l.want(t, "one of them is silent", `SELECT count(*) AS a FROM gear_tries WHERE state = 'silent'`, "1")
			l.exec(t, `UPDATE gear_tries SET made_at = made_at - interval '6 minutes', ended_at = ended_at - interval '6 minutes' WHERE state = 'silent'`)
			for range 3 {
				l.tend()
				l.reads()
			}
			l.is("both are read", "attic 192.0.2.11 attic there", "core 192.0.2.12 core there")
			l.want(t, "each with its own", `SELECT d.name AS a, s.login_id AS b FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id) ORDER BY d.name`, "attic l", "core m")
			if a, c := len(agents["attic"].Wrong()), len(agents["core"].Wrong()); a+c != 3 || a*c != 0 {
				t.Errorf("one got %d messages with a login that isn't its own, and the other one %d", a, c)
			}
		})
	}
}

// From the press to the history, with simulated agents: gear is found, tried and read, a host that only acts like a switch
// gets nothing it can use, and after a power cut each device keeps its own history.
func TestIntegrationGearFromThePressToItsHistory(t *testing.T) {
	t.Parallel()
	t.Run("an older eye", func(t *testing.T) { t.Parallel(); fromThePressToItsHistory(t, false) })
	t.Run("a newer one", func(t *testing.T) { t.Parallel(); fromThePressToItsHistory(t, true) })
}

func fromThePressToItsHistory(t *testing.T, newer bool) {
	t.Helper()
	l := newLab(t, newer)
	// An older eye reads whoever is at an address, and ingest sees by the hardware that it's another one. A newer one sends it nothing.
	found := "displaced"
	if newer {
		found = "there"
	}
	attic := l.puts("192.0.2.11", "attic", 1, "attic", labAuth, "192.0.2.11")
	l.puts("192.0.2.12", "cellar", 2, "cellar", labAuth, "192.0.2.12")
	fake := l.puts("192.0.2.13", "fake", 3, "fake", "it only guesses this one", "192.0.2.13")
	l.tend()
	l.is("before the press")
	if n := l.query(t, `SELECT count(*) AS a FROM gear_tries`); n[0] != "0" {
		t.Fatalf("%s are tried before the press", n[0])
	}

	l.exec(t, `UPDATE management_networks SET reads_since = now()`)
	l.tend()
	if n := len(l.config().GetInfrastructureDevices()); n != 3 {
		t.Fatalf("the eye is to try %d", n)
	}
	l.reads()
	l.is("nothing has a history before it's known what it is")
	l.tend()
	l.is("two have shown who they are", "attic 192.0.2.11 unread there", "cellar 192.0.2.12 unread there")
	l.want(t, "the one that only acts like a switch", `SELECT state AS a FROM gear_tries WHERE ip = '192.0.2.13'`, "refused")
	if n := len(fake.Requests()); n != 0 {
		t.Errorf("it could read %d of our questions", n)
	}
	if len(attic.Requests()) == 0 {
		t.Error("nobody has asked the attic anything")
	}
	l.reads()
	l.is("they're read", "attic 192.0.2.11 attic there", "cellar 192.0.2.12 cellar there")
	for range 3 {
		l.tend()
	}
	l.want(t, "the fake one isn't tried again", `SELECT count(*) AS a FROM gear_tries WHERE ip = '192.0.2.13'`, "1")

	// A power cut: each has the other's address, and has made up another engine.
	ids := l.query(t, `SELECT name AS a, infrastructure_device_id AS b FROM infrastructure_devices ORDER BY name`)
	l.later()
	l.puts("192.0.2.11", "cellar", 2, "cellar again", labAuth, "192.0.2.11")
	l.puts("192.0.2.12", "attic", 1, "attic again", labAuth, "192.0.2.12")
	l.reads()
	l.is("what the other one says is in nobody's history", "attic 192.0.2.11 attic "+found, "cellar 192.0.2.12 cellar "+found)
	l.tend()
	l.reads()
	l.tend()
	l.is("each is found again", "attic 192.0.2.12 attic there", "cellar 192.0.2.11 cellar there")
	l.reads()
	l.is("and read on", "attic 192.0.2.12 attic there", "cellar 192.0.2.11 cellar there")
	l.want(t, "they're the same", `SELECT name AS a, infrastructure_device_id AS b FROM infrastructure_devices ORDER BY name`, ids...)
	l.want(t, "whose ports are whose", `SELECT DISTINCT d.name AS a, substr(i.mac::text, 13, 2) AS b FROM infrastructure_interfaces i JOIN infrastructure_devices d USING (org_id, infrastructure_device_id) ORDER BY 1`, "attic 11", "cellar 12")

	// They change places again. No eye asks who's there before tomorrow, no neighbor says anything, and ingest makes no device
	// of their MAC addresses. What has signed there says which engine it is, and an eye has seen whose MAC address is where.
	l.exec(t, `DELETE FROM eye_neighbors`)
	l.later()
	l.hears("192.0.2.12", 2)
	l.hears("192.0.2.11", 1)
	l.plugs("192.0.2.12", "cellar", 2, "cellar the third", labAuth, "192.0.2.12")
	l.plugs("192.0.2.11", "attic", 1, "attic the third", labAuth, "192.0.2.11")
	l.reads()
	l.is("each has the other's address again", "attic 192.0.2.12 attic "+found, "cellar 192.0.2.11 cellar "+found)
	if newer { // nobody has signed there, so the eye asks who it is. See inventory.Traces and engine_looks
		l.holds("192.0.2.12", "cellar", 2)
		l.holds("192.0.2.11", "attic", 1)
		l.answers("192.0.2.12", "cellar the third")
		l.answers("192.0.2.11", "attic the third")
	}
	// Where a MAC address was seen is only known to the hour, and each of them was at both addresses within this one. So both
	// can be taken for the attic's, and those are looked at one after the other.
	for range 4 {
		l.tend()
		l.reads()
	}
	l.is("nobody had to wait for a day", "attic 192.0.2.11 attic there", "cellar 192.0.2.12 cellar there")

	// The attic gets another address, and tells no neighbor. The eye sees its MAC address there, of which ingest makes no
	// device, and it answers the question of the day.
	l.puts("192.0.2.21", "attic", 1, "attic the third", labAuth, "192.0.2.21")
	delete(l.agents, "192.0.2.11")
	l.exec(t, `DELETE FROM eye_neighbors WHERE neighbor = 'attic'`)
	l.want(t, "devices at the new address", `SELECT count(*) AS a FROM bindings WHERE ip = '192.0.2.21'`, "0")
	l.exec(t, `UPDATE infrastructure_state SET answered_at = now() - interval '2 hours' WHERE system_name = 'attic'`)
	l.exec(t, `UPDATE collection_coverage SET last_ok = false, last_error = 'timeout: nobody', last_started_at = now() WHERE target_kind = 'device' AND target IN (SELECT infrastructure_device_id FROM infrastructure_devices WHERE name = 'attic')`)
	l.tend()
	l.reads()
	l.tend()
	l.reads()
	l.is("it's found by its MAC address", "attic 192.0.2.21 attic there", "cellar 192.0.2.12 cellar there")
	l.want(t, "they're still the same", `SELECT name AS a, infrastructure_device_id AS b FROM infrastructure_devices ORDER BY name`, ids...)
}

// All gear that there is changes its address in a power cut: six devices, as in a house. First, each says what it is at the
// address of another one, so all of them are looked for, and none is in service. After that, an eye hears where they are. No
// neighbor says anything, nobody waits for the daily question, and all of it goes through ingest. Everything is back by itself.
func TestIntegrationAllAtOnce(t *testing.T) {
	t.Parallel()
	t.Run("an older eye", func(t *testing.T) { t.Parallel(); allAtOnce(t, false) })
	t.Run("a newer one", func(t *testing.T) { t.Parallel(); allAtOnce(t, true) })
}

func allAtOnce(t *testing.T, newer bool) {
	t.Helper()
	l := newLab(t, newer)
	const n = 6
	at := func(i int) string { return fmt.Sprintf("192.0.2.%d", 30+i%n) }
	name := func(i int) string { return fmt.Sprintf("gear %d", i+1) }
	for i := range n {
		l.puts(at(i), name(i), i+3, name(i), labAuth, at(i))
	}
	l.exec(t, `UPDATE management_networks SET reads_since = now(), asks = true`)
	for range 4 {
		l.tend()
		l.reads()
	}
	const all = `SELECT name AS a, host(address) AS b, displaced_at IS NULL AS c FROM infrastructure_devices ORDER BY name`
	var before, after []string
	for i := range n {
		before, after = append(before, fmt.Sprintf("%s %s true", name(i), at(i))), append(after, fmt.Sprintf("%s %s true", name(i), at(i+1)))
	}
	l.want(t, "before the power cut", all, before...)
	ids := l.query(t, `SELECT name AS a, infrastructure_device_id AS b FROM infrastructure_devices ORDER BY name`)

	l.exec(t, `DELETE FROM eye_neighbors`)
	l.later()
	l.exec(t, `DELETE FROM interface_sightings`)
	for i := range n {
		l.plugs(at(i+1), name(i), i+3, name(i)+" again", labAuth, at(i+1))
	}
	l.reads()
	displaced := n
	if newer { // it sends none of them anything
		displaced = 0
	}
	l.want(t, "all of them are looked for", `SELECT count(*) AS a FROM infrastructure_devices WHERE displaced_at IS NOT NULL`, fmt.Sprint(displaced))
	for i := range n {
		l.hears(at(i+1), i+3)
		if newer {
			l.answers(at(i+1), name(i)+" again")
		}
	}
	l.want(t, "where an eye has seen them", `SELECT count(DISTINCT mac) AS a FROM interface_sightings`, fmt.Sprint(n))
	rounds := 4
	if newer { // only five are tried at once, and one of those isn't clear before the sixth has answered
		rounds = 7
	}
	for range rounds {
		l.tend()
		l.reads()
	}
	defer func() {
		if t.Failed() {
			l.tells("at the end")
		}
	}()
	l.want(t, "everything is back", all, after...)
	l.want(t, "they're still the same", `SELECT name AS a, infrastructure_device_id AS b FROM infrastructure_devices ORDER BY name`, ids...)
}
