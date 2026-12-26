//go:build integration

package ingest

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/crypto/argon2"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

const labCommunity = "made-up community"

// oldLab is a lab where gear only takes SNMPv2c, and somebody who looks at the page and presses.
type oldLab struct {
	*lab
	devices  apiv1connect.DeviceServiceClient
	switches apiv1connect.InfrastructureServiceClient
}

func newOldLab(t *testing.T) *oldLab {
	t.Helper()
	l := newLab(t, false)
	l.community = labCommunity
	sealed, err := server.NewDeviceSecrets(l.configs.Secrets).SealLogin(&enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_Community{Community: &enrollv1.SnmpCommunity{Community: labCommunity}}}, "acme", "old")
	if err != nil {
		t.Fatal(err)
	}
	l.exec(t, `INSERT INTO snmp_logins (org_id, login_id, name, credentials, version) VALUES ('acme', 'old', 'Old gear', $1, 'v2c')`, sealed)
	l.exec(t, `INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'gear', 'old', 1)`)

	const password, salt = "a long enough password", "sixteen letters."
	hash := argon2.IDKey([]byte(password), []byte(salt), 1, 64, 1, 32)
	l.exec(t, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'sam', 'sam', 'admin', $1)`,
		fmt.Sprintf("$argon2id$v=%d$m=64,t=1,p=1$%s$%s", argon2.Version, base64.RawStdEncoding.EncodeToString([]byte(salt)), base64.RawStdEncoding.EncodeToString(hash)))
	web := httptest.NewTLSServer(l.server.Handler())
	t.Cleanup(web.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Client{Transport: web.Client().Transport, Jar: jar}
	if _, err := apiv1connect.NewSessionServiceClient(browser, web.URL).SignIn(t.Context(), connect.NewRequest(&apiv1.SignInRequest{Username: "sam", Password: password})); err != nil {
		t.Fatal(err)
	}
	return &oldLab{l, apiv1connect.NewDeviceServiceClient(browser, web.URL), apiv1connect.NewInfrastructureServiceClient(browser, web.URL)}
}

func (l *oldLab) next() int { l.ids++; return l.ids }

func macOfLab(number int) string { return fmt.Sprintf("00:00:5e:00:%02x:01", 0x10+number) }

// stands has an old switch at an address, which announces itself, and whose MAC address the eye has seen there.
func (l *oldLab) stands(ip, name string, number int) {
	l.t.Helper()
	l.plugs(ip, name, number, "", "", ip)
	l.exec(l.t, `DELETE FROM eye_neighbors`)
	l.exec(l.t, `INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen) VALUES ('acme', 'east', 'vlan30', 'lldp', $1, '1', $3, $1, '{bridge}', ARRAY[$2::inet], now(), now())`, name, ip, macOfLab(number))
	l.exec(l.t, `UPDATE bindings SET closed_at = now(), close_reason = 'absent', relevant_until = now() WHERE ip = $1 AND closed_at IS NULL`, ip)
	l.exec(l.t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, site_id) VALUES ('acme', $1, 1, 'mac', 'active', now(), false, now(), now(), now(), 'hq') ON CONFLICT DO NOTHING`, name)
	l.exec(l.t, `INSERT INTO device_macs (org_id, mac, address_space_id, device_id, vendor) VALUES ('acme', $1, '', $2, '') ON CONFLICT DO NOTHING`, macOfLab(number), name)
	l.exec(l.t, `INSERT INTO device_types (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', $1, '', '', 0, '', '[]', 1, now()) ON CONFLICT DO NOTHING`, name)
	l.exec(l.t, `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval) VALUES ('acme', $1, 'lan', $2, $3, $4, (SELECT count(*) + 1 FROM bindings), now(), now(), now(), '30 minutes')`,
		fmt.Sprintf("%s-%d", name, l.next()), ip, macOfLab(number), name)
}

// offered is what the list says of an address, with what somebody can press for.
func (l *oldLab) offered(ip string) *apiv1.Gear {
	l.t.Helper()
	r, err := l.switches.ListGear(l.t.Context(), connect.NewRequest(&apiv1.ListGearRequest{ManagementNetworkId: "gear"}))
	if err != nil {
		l.t.Fatal(err)
	}
	for _, g := range r.Msg.GetGear() {
		if g.GetV2C().GetIpAddress() == ip {
			return g
		}
	}
	l.t.Fatalf("%s isn't offered: %v", ip, r.Msg.GetGear())
	return nil
}

func (l *oldLab) press(ip string) {
	l.t.Helper()
	list, err := l.switches.ListGear(l.t.Context(), connect.NewRequest(&apiv1.ListGearRequest{ManagementNetworkId: "gear"}))
	if err != nil {
		l.t.Fatal(err)
	}
	o := l.offered(ip).GetV2C()
	r, err := l.switches.ReadGearOverV2C(l.t.Context(), connect.NewRequest(&apiv1.ReadGearOverV2CRequest{ManagementNetworkId: "gear", NetworkRevision: list.Msg.GetNetworkRevision(), LoginId: "old",
		Choices: []*apiv1.ReadGearOverV2CRequest_Choice{{IpAddress: ip, Mac: o.GetMac(), EyeId: o.GetEye().GetId(), Routed: o.GetRouted()}}}))
	if err != nil {
		l.t.Fatal(err)
	}
	if r.Msg.GetReading() != 1 {
		l.t.Fatalf("the press says %v", r.Msg)
	}
}

// page is what the page of the only switch says: what it calls itself, and its ports by their MAC addresses.
func (l *oldLab) page() string {
	l.t.Helper()
	list, err := l.switches.ListInfrastructureDevices(l.t.Context(), connect.NewRequest(&apiv1.ListInfrastructureDevicesRequest{}))
	if err != nil {
		l.t.Fatal(err)
	}
	if len(list.Msg.GetDevices()) != 1 {
		l.t.Fatalf("the switches are %v", list.Msg.GetDevices())
	}
	id := list.Msg.GetDevices()[0].GetDeviceId()
	if id == "" {
		return "no page yet"
	}
	s, err := l.devices.GetSwitch(l.t.Context(), connect.NewRequest(&apiv1.GetSwitchRequest{DeviceId: id}))
	if err != nil {
		l.t.Fatal(err)
	}
	ports := l.query(l.t, `SELECT DISTINCT substr(mac::text, 13, 2) AS a FROM infrastructure_interfaces ORDER BY 1`)
	return fmt.Sprintf("%s with %d ports of %s", s.Msg.GetSystemName(), len(s.Msg.GetPorts()), strings.Join(ports, " and "))
}

// asks is how many devices the eye's config has with a login.
func (l *oldLab) asks() (n int) {
	l.t.Helper()
	for _, d := range l.config().GetInfrastructureDevices() {
		if d.GetCredentials() != nil {
			n++
		}
	}
	return n
}

// From the press for an old switch to its page with its ports: the list, the press, the eye's config, real questions over
// SNMPv2c, ingest, and the page. If other hardware is there later, nothing that it says gets into that history, it isn't
// asked any more, and the list says why. It's read once somebody has pressed for it.
func TestIntegrationOldGearFromThePressToItsPage(t *testing.T) {
	t.Parallel()
	l := newOldLab(t)
	const at = "192.0.2.40"
	l.stands(at, "attic", 1)
	l.press(at)
	if n := l.asks(); n != 1 {
		t.Fatalf("after the press, the eye has a login for %d", n)
	}
	l.exec(t, `UPDATE infrastructure_snmp SET address_approved_at = now() + interval '1 minute'`) // the eye's clock is behind
	l.reads()
	if got := l.page(); got != "attic with 3 ports of 11" {
		t.Fatalf("its page says: %s", got)
	}
	l.want(t, "what it's made of", `SELECT port_macs::text AS a, engine_id AS b FROM infrastructure_hardware`, "{00:00:5e:00:11:01,00:00:5e:00:11:02,00:00:5e:00:11:03} -")
	l.reads()
	for range 2 {
		l.tend()
	}
	l.is("it goes on", "attic 192.0.2.40 attic there")

	// Another one takes the same community string, with the MAC address that was pressed for still in everybody's tables.
	l.plugs(at, "stranger", 2, "", "", at)
	l.reads()
	if got := l.page(); got != "attic with 3 ports of 11" {
		t.Errorf("after other hardware has answered, its page says: %s", got)
	}
	l.want(t, "whose ports there are", `SELECT DISTINCT substr(mac::text, 13, 2) AS a FROM infrastructure_interfaces`, "11")
	l.want(t, "the eye is to be told at once", `SELECT config_incomplete_since IS NOT NULL AS a FROM eyes WHERE eye_id = 'east'`, "true")
	if f := l.offered(at); f.GetState() != apiv1.GearState_GEAR_STATE_WAITS || !strings.Contains(f.GetWhy(), "other hardware") || f.GetHelp() == "" {
		t.Errorf("the list says %v", f)
	}
	l.writesConfig()
	if n := l.asks(); n != 0 {
		t.Errorf("other hardware is there, and the eye has a login for %d", n)
	}

	// It's a replacement.
	l.stands(at, "stranger", 2)
	l.press(at)
	if n := l.asks(); n != 1 {
		t.Fatalf("after another press, the eye has a login for %d", n)
	}
	l.reads()
	if got := l.page(); got != "stranger with 3 ports of 12" {
		t.Errorf("then its page says: %s", got)
	}
}

// Its login becomes one with SNMPv3, and nobody has set that on the switch yet. It's read on over SNMPv2c, and what it says
// still gets onto its page.
func TestIntegrationOldGearWhileItsLoginBecomesABetterOne(t *testing.T) {
	t.Parallel()
	l := newOldLab(t)
	l.stands("192.0.2.31", "attic", 1)
	l.press("192.0.2.31")
	l.reads()
	const before = "attic with 3 ports of 11"
	if got := l.page(); got != before {
		t.Fatalf("after the press, its page has %s, want %s", got, before)
	}
	if _, err := l.switches.UpdateSnmpLogin(t.Context(), connect.NewRequest(&apiv1.UpdateSnmpLoginRequest{LoginId: "old", Name: "Old gear", Access: &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_User_{User: &apiv1.SnmpAccess_User{
		Name: "reader", AuthProtocol: "sha256", AuthPassphrase: labAuth, PrivProtocol: "aes128", PrivPassphrase: labPriv,
	}}}})); err != nil {
		t.Fatal(err)
	}
	for _, d := range l.config().GetInfrastructureDevices() {
		if d.GetCredentials().GetCommunity().GetCommunity() != labCommunity || d.GetLoginChange().GetNewCredentials().GetUser().GetName() != "reader" {
			t.Errorf("its eye isn't told to go on over SNMPv2c, and to try the new one: change %q", d.GetLoginChange().GetChangeId())
		}
	}
	l.plugs("192.0.2.31", "attic, moved", 1, "", "", "192.0.2.31") // the same hardware, and it says something new
	l.hears("192.0.2.31", 1)                                       // or nobody but the switch itself says who has the address
	l.reads()
	if got, want := l.page(), "attic, moved with 3 ports of 11"; got != want {
		t.Errorf("while its login changes, its page has %s, want %s", got, want)
	}
}

// writesConfig is what the server does once ingest has told it to.
func (l *oldLab) writesConfig() {
	l.t.Helper()
	tx, err := l.pool.Begin(l.t.Context())
	if err != nil {
		l.t.Fatal(err)
	}
	defer tx.Rollback(l.t.Context()) //nolint:errcheck // it's over by then
	if _, err := l.configs.Write(l.t.Context(), tx, "acme", "east", 0); err != nil {
		l.t.Fatal(err)
	}
	if err := tx.Commit(l.t.Context()); err != nil {
		l.t.Fatal(err)
	}
}

// The same without a press: somebody has said that the network's community string is sent by itself. A switch is found, it answers,
// and stands on its page under its own name. It has another address with a MAC address of its own, and is still one switch. A host
// that nobody can tell anything about isn't asked.
func TestIntegrationOldGearByItself(t *testing.T) {
	t.Parallel()
	l := newOldLab(t)
	l.writesConfig()
	l.stands("192.0.2.40", "attic", 1)
	laptop := l.plugs("192.0.2.50", "laptop", 5, "", "", "192.0.2.50")
	l.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, site_id) VALUES ('acme', 'laptop', 1, 'mac', 'active', now(), false, now(), now(), now(), 'hq')`)
	l.exec(t, `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval) VALUES ('acme', 'laptop', 'lan', '192.0.2.50', '00:00:5e:00:15:01', 'laptop', 1, now(), now(), now(), '30 minutes')`)
	l.tend()
	if n := l.asks(); n != 0 {
		t.Fatalf("nobody has said so, and the eye has a login for %d", n)
	}
	l.sendsByItself()
	l.tend()
	if n := l.asks(); n != 1 {
		t.Fatalf("somebody has, and the eye has a login for %d", n)
	}
	l.reads()
	if got := l.page(); got != "no page yet" {
		t.Errorf("during its first look: %s", got)
	}
	l.tend()
	l.reads()
	l.is("it's read", "attic 192.0.2.40 attic there")
	if got := l.page(); got != "attic with 3 ports of 11" {
		t.Errorf("its page says: %s", got)
	}
	if len(laptop.Requests()) != 0 {
		t.Error("the laptop was asked")
	}

	// Its management port has an address too, and the two list each other's.
	l.plugs("192.0.2.40", "attic", 1, "", "", "192.0.2.40", "192.0.2.41")
	l.plugs("192.0.2.41", "attic", 1, "", "", "192.0.2.40", "192.0.2.41")
	l.exec(t, `INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen) VALUES ('acme', 'east', 'vlan30', 'lldp', 'mgmt', '1', '00:00:5e:00:11:77', 'attic', '{bridge}', '{192.0.2.41}', now(), now())`)
	l.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, site_id) VALUES ('acme', 'mgmt', 1, 'mac', 'active', now(), false, now(), now(), now(), 'hq')`)
	l.exec(t, `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval) VALUES ('acme', 'mgmt', 'lan', '192.0.2.41', '00:00:5e:00:11:77', 'mgmt', 1, now(), now(), now(), '30 minutes')`)
	l.exec(t, `INSERT INTO device_types (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', 'mgmt', '', '', 0, '', '[]', 1, now())`)
	l.tend()
	l.reads()
	for range 2 {
		l.tend()
	}
	l.is("it's one switch", "attic 192.0.2.40 attic there")
}

// A switch has two addresses, each with a MAC address of its own, and both are looked at at once. Whichever answers first, it's one switch,
// with one record, one place in the inventory, and its ports.
func TestIntegrationOneSwitchLookedAtTwice(t *testing.T) {
	t.Parallel()
	const one, other = "192.0.2.40", "192.0.2.41"
	for _, order := range [][2]string{{one, other}, {other, one}} {
		t.Run(order[0]+" first", func(t *testing.T) {
			t.Parallel()
			l := newOldLab(t)
			l.writesConfig()
			for n, at := range []string{one, other} {
				id := fmt.Sprintf("seen-%d", n)
				l.exec(t, `INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen) VALUES ('acme', 'east', 'vlan30', 'lldp', $1, '1', $3, 'attic', '{bridge}', ARRAY[$2::inet], now(), now())`, id, at, fmt.Sprintf("00:00:5e:00:11:%02d", n+1))
				l.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, site_id) VALUES ('acme', $1, 1, 'mac', 'active', now(), false, now(), now(), now(), 'hq')`, id)
				l.exec(t, `INSERT INTO device_macs (org_id, mac, address_space_id, device_id, vendor) VALUES ('acme', $1, '', $2, '')`, fmt.Sprintf("00:00:5e:00:11:%02d", n+1), id)
				l.exec(t, `INSERT INTO device_types (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', $1, '', '', 0, '', '[]', 1, now())`, id)
				l.exec(t, `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval) VALUES ('acme', $1, 'lan', $2, $3, $1, 1, now(), now(), now(), '30 minutes')`, id, at, fmt.Sprintf("00:00:5e:00:11:%02d", n+1))
			}
			l.sendsByItself()
			l.tend()
			if n := l.asks(); n != 2 {
				t.Fatalf("the eye has a login for %d", n)
			}
			for _, at := range order {
				clear(l.agents)
				l.plugs(at, "attic", 1, "", "", one, other)
				l.reads()
				l.tend()
			}
			l.plugs(one, "attic", 1, "", "", one, other)
			l.plugs(other, "attic", 1, "", "", one, other)
			l.reads()
			l.tend()
			if got := l.page(); got != "attic with 3 ports of 11" {
				t.Errorf("its page says: %s", got)
			}
			l.want(t, "the switches in the inventory", `SELECT count(*) AS a FROM devices WHERE kind = 'infrastructure'`, "1")
		})
	}
}

// sendsByItself has the network's community string sent by itself, as somebody does on the page.
func (l *oldLab) sendsByItself() {
	l.t.Helper()
	if _, err := l.switches.UpdateManagementNetwork(l.t.Context(), connect.NewRequest(&apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: "gear", Settings: &apiv1.ManagementNetworkSettings{
		Cidr: "192.0.2.0/24", AddressSpaceId: "lan", SiteId: "hq", LoginIds: []string{"old"}, EyeIds: []string{"east"}, ReadV2CByItself: true,
	}})); err != nil {
		l.t.Fatal(err)
	}
}

// A switch gets another address, and all that's known of it is that an eye hears its MAC address there, of which ingest makes no device. It's
// looked at there, its hardware says which one it is, and it goes on under its record, with its history.
func TestIntegrationOldGearMoves(t *testing.T) {
	t.Parallel()
	l := newOldLab(t)
	l.writesConfig()
	l.stands("192.0.2.40", "attic", 1)
	l.sendsByItself()
	l.tend()
	l.reads()
	l.tend()
	l.reads()
	l.is("it's read", "attic 192.0.2.40 attic there")
	ids := l.query(t, `SELECT infrastructure_device_id AS a, device_id AS b FROM infrastructure_devices`)

	delete(l.agents, "192.0.2.40")
	l.plugs("192.0.2.60", "attic", 1, "", "", "192.0.2.60")
	l.exec(t, `DELETE FROM eye_neighbors`)
	l.exec(t, `UPDATE bindings SET closed_at = now(), close_reason = 'absent', relevant_until = now() WHERE closed_at IS NULL`)
	l.exec(t, `UPDATE infrastructure_state SET answered_at = now() - interval '2 hours'`)
	l.exec(t, `UPDATE infrastructure_hardware SET first_at = now() - interval '3 hours', last_at = now() - interval '2 hours'`)
	l.exec(t, `UPDATE collection_coverage SET last_ok = false, last_error = 'timeout: nobody', last_started_at = now() WHERE target_kind = 'device'`)
	l.exec(t, `INSERT INTO infrastructure_unanswered_days (org_id, infrastructure_device_id, day, at) SELECT org_id, infrastructure_device_id, now()::date, now() FROM infrastructure_devices`)
	l.hears("192.0.2.60", 1)
	l.want(t, "who has the new address, by ingest", `SELECT count(*) AS a FROM bindings WHERE ip = '192.0.2.60'`, "0")
	l.tend()
	l.reads()
	l.tend()
	l.reads()
	l.is("it's found where it is", "attic 192.0.2.60 attic there")
	l.want(t, "it's still the same", `SELECT infrastructure_device_id AS a, device_id AS b FROM infrastructure_devices`, ids...)
	if got := l.page(); got != "attic with 3 ports of 11" {
		t.Errorf("its page says: %s", got)
	}
}

// Nobody but the eye talks to a switch, so it drops out of everybody's ARP tables while it's read all the time. It keeps its login, and
// what it says goes on being kept. One whose login was taken for that gets it back by itself. Other hardware at its address still ends it.
func TestIntegrationOldGearThatNobodyElseSees(t *testing.T) {
	t.Parallel()
	l := newOldLab(t)
	const at = "192.0.2.40"
	// Its eye is behind a router, so it can't look itself who has the address.
	l.exec(t, `UPDATE ranges SET kind = 'routed', interface = NULL, anchor = '192.0.2.1' WHERE cidr = '192.0.2.0/24'`)
	l.exec(t, `INSERT INTO owned_networks (org_id, cidr) VALUES ('acme', '192.0.2.0/24')`)
	l.stands(at, "attic", 1)
	l.press(at)
	l.exec(t, `UPDATE infrastructure_snmp SET address_approved_at = now() - interval '1 day'`)
	l.reads()
	kept := `SELECT DISTINCT method AS a FROM infrastructure_snapshots WHERE started_at > (SELECT max(last_observed) FROM bindings WHERE closed_at IS NOT NULL) ORDER BY 1`
	l.exec(t, `UPDATE bindings SET closed_at = now(), last_observed = now(), close_reason = 'absent', relevant_until = now() WHERE closed_at IS NULL`)
	l.exec(t, `DELETE FROM infrastructure_snapshots`)

	l.writesConfig()
	if n := l.asks(); n != 1 {
		t.Fatalf("nobody else sees it, and the eye has a login for %d", n)
	}
	l.reads()
	tables := l.query(t, kept)
	if len(tables) < 3 || !slices.Contains(tables, "snmp_neighbors") {
		t.Errorf("of what it says, only this is kept: %v", tables)
	}
	if got := l.page(); got != "attic with 3 ports of 11" {
		t.Errorf("its page says: %s", got)
	}

	// As the version before has left it: the login was taken hours ago, and nobody has asked it since.
	l.exec(t, `UPDATE infrastructure_state SET answered_at = now() - interval '5 hours'`)
	l.exec(t, `UPDATE infrastructure_hardware SET first_at = now() - interval '6 hours', last_at = now() - interval '5 hours'`)
	l.exec(t, `UPDATE infrastructure_snmp SET withheld = 'mac_not_seen', withheld_since = now() - interval '5 hours'`)
	before := l.config().GetVersion()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&server.Finisher{Configs: l.configs, Pool: l.pool, Log: slog.New(slog.DiscardHandler), Every: 50 * time.Millisecond}).Run(ctx)
	}()
	for end := time.Now().Add(20 * time.Second); l.config().GetVersion() == before; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("nobody gives the eye the login back")
		}
	}
	stop()
	<-done
	l.want(t, "whether it's kept back", `SELECT withheld AS a FROM infrastructure_snmp`, "")
	if n := l.asks(); n != 1 {
		t.Fatalf("it's to be read again, and the eye has a login for %d", n)
	}

	// It was off for three days, and yesterday it was asked in vain. Or its eye was off for as long, and nobody has asked it. Now it answers. What
	// it says it is comes first, and its ports after that. If the server looks in between, it keeps its login.
	l.exec(t, `UPDATE infrastructure_snmp SET address_approved_at = now() - interval '30 days'`)
	for _, was := range []string{"it", "its eye"} {
		l.exec(t, `UPDATE infrastructure_state SET answered_at = now() - interval '3 days'`)
		l.exec(t, `UPDATE infrastructure_hardware SET first_at = now() - interval '4 days', last_at = now() - interval '3 days'`)
		if was == "it" {
			l.exec(t, `INSERT INTO infrastructure_unanswered_days (org_id, infrastructure_device_id, day, at) SELECT org_id, infrastructure_device_id, (now() - interval '1 day')::date, now() - interval '1 day' FROM infrastructure_devices`)
		}
		l.writesConfig()
		l.only = envelopev1.Method_METHOD_SNMP_SYSTEM
		l.reads()
		l.want(t, was+" was off: whether it has answered, and whether its ports were read", `SELECT t.answered_at > now() - interval '1 hour' AS a, h.last_at > now() - interval '1 hour' AS b FROM infrastructure_state t, infrastructure_hardware h`, "true false")
		l.writesConfig()
		if n := l.asks(); n != 1 {
			t.Errorf("%s was off, it has only just begun to answer, and the eye has a login for %d", was, n)
		}
		l.only = 0
		l.reads()
		l.want(t, was+" was off: whether its ports were read", `SELECT last_at > now() - interval '1 hour' AS a FROM infrastructure_hardware`, "true")
		l.exec(t, `DELETE FROM infrastructure_unanswered_days`)
	}

	// A virtual machine takes the address, and the same community string. Its MAC addresses are made up, so they don't say that it's another
	// device. They don't say that it's this one either, so nothing renews the login, and it ends a day later.
	l.reads()
	made := `SELECT port_macs::text AS a, last_at AS b FROM infrastructure_hardware`
	its := l.query(t, made)
	v := snmptest.NewView()
	v.Set("1.3.6.1.2.1.1.1.0", snmptest.Str("Example Host 2")).Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.32473.1.9")).Set("1.3.6.1.2.1.1.5.0", snmptest.Str("machine"))
	v.Row("1.3.6.1.2.1.2.2.1", "1", snmptest.Columns{
		1: snmptest.Int(1), 2: snmptest.Str("eth0"), 3: snmptest.Int(6), 4: snmptest.Int(1500), 5: snmptest.Gauge(1_000_000_000), 6: snmptest.Bytes(2, 0, 0x5e, 0, 0x53, 1), 7: snmptest.Int(1), 8: snmptest.Int(1),
	})
	attic := l.agents[at]
	l.agents[at] = snmptest.New(t, snmptest.Options{Community: l.community, Contexts: map[string]*snmptest.View{"": v}})
	l.reads()
	l.want(t, "what it's made of, and since when that's known", made, its...)
	l.want(t, "whose ports there are", `SELECT DISTINCT substr(mac::text, 13, 2) AS a FROM infrastructure_interfaces`, "11")
	l.exec(t, `UPDATE infrastructure_hardware SET first_at = now() - interval '4 days', last_at = now() - interval '3 days'`)
	l.exec(t, `INSERT INTO collection_runs (org_id, eye_id, snapshot_id, started_at, completed_at, received_at, method, target_kind, target, config_version, complete, rows, counted_from, counted_until)
		SELECT org_id, 'east', 'yesterday', n, n, n, 'snmp_system', 'device', infrastructure_device_id, 1, true, 1, n, n FROM infrastructure_devices, (SELECT now() - interval '1 day') x (n)`)
	l.reads()
	l.writesConfig()
	if n := l.asks(); n != 0 {
		t.Errorf("for days, nobody has said that it's this device, and the eye has a login for %d", n)
	}
	l.exec(t, `UPDATE infrastructure_hardware SET last_at = now()`)
	l.agents[at] = attic
	l.writesConfig()
	l.reads()

	l.plugs(at, "stranger", 2, "", "", at)
	l.reads()
	l.writesConfig()
	if n := l.asks(); n != 0 {
		t.Errorf("other hardware is there, and the eye has a login for %d", n)
	}
	l.want(t, "whose ports there are", `SELECT DISTINCT substr(mac::text, 13, 2) AS a FROM infrastructure_interfaces`, "11")
	l.want(t, "what it's made of", `SELECT port_macs::text AS a FROM infrastructure_hardware WHERE port_macs <> '{}'`, "{00:00:5e:00:11:01,00:00:5e:00:11:02,00:00:5e:00:11:03}")
}
