//go:build integration

package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
)

// replaced has a switch at 10.0.0.1 that somebody has set by hand, and other hardware can take its place.
type replaced struct {
	*fixture
	east *keyedEye
	id   string
}

func newReplaced(t *testing.T, access func(f *fixture) *apiv1.SnmpAccess) *replaced {
	t.Helper()
	r := &replaced{fixture: newFixture(t, withKey(t), keepsSecrets(t))} // it doesn't read gear by itself
	r.networks()
	r.east = r.enrolled("acme", "east")
	r.id = r.set("Core", access(r.fixture))
	r.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs, engine_id) SELECT 'acme', $1, $2, $2, '{SN1}', $3::text::macaddr[], $4`, r.id, r.clock.now(), macs(1), []byte(engineNo(1)))
	r.exec(`UPDATE infrastructure_snmp SET engine_id = $1`, []byte(engineNo(1)))
	return r
}

func (r *replaced) set(name string, access *apiv1.SnmpAccess) string {
	r.t.Helper()
	return call(r.t, r.as("acme-admin").infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", name, "10.0.0.1"), Access: access}).GetDevice().GetInfrastructureDeviceId()
}

// there has other hardware answer at the address, as ingest notes it.
func (r *replaced) there(n int) {
	r.t.Helper()
	r.clock.advance(time.Hour)
	r.exec(`UPDATE infrastructure_devices SET displaced_at = $1, other_at = $1 WHERE out_of_service_at IS NULL`, r.clock.now())
	r.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs, engine_id) SELECT org_id, infrastructure_device_id, displaced_at, displaced_at, ARRAY[$1::text], $2::text::macaddr[], $3
		FROM infrastructure_devices WHERE out_of_service_at IS NULL`, fmt.Sprintf("SN%d", n), macs(n), []byte(engineNo(n)))
}

// by is there, and returns the entry that's in service once the other hardware has one.
func (r *replaced) by(n int) (id string) {
	r.t.Helper()
	r.there(n)
	if err := r.srv.giveSuccessors(r.t.Context()); err != nil {
		r.t.Fatal(err)
	}
	if err := r.pool.QueryRow(r.t.Context(), `SELECT infrastructure_device_id FROM infrastructure_devices WHERE out_of_service_at IS NULL AND displaced_at IS NULL`).Scan(&id); err != nil {
		r.t.Fatal(err)
	}
	return id
}

// is checks all entries: what each is called, whether it's in service, what it's made of and whom its login is for.
func (r *replaced) is(what string, want ...string) {
	r.t.Helper()
	rows, _ := r.pool.Query(r.t.Context(), `SELECT d.name || CASE WHEN d.out_of_service_at IS NULL THEN ' in service, ' ELSE ' out, ' END || array_to_string(h.serial_numbers, '+') || ', ' || coalesce(right(convert_from(substr(s.engine_id, 6), 'UTF8'), 1), 'nobody')
		FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id) JOIN infrastructure_hardware h USING (org_id, infrastructure_device_id) ORDER BY h.serial_numbers, d.out_of_service_at`)
	var got []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			r.t.Fatal(err)
		}
		got = append(got, s)
	}
	if rows.Err() != nil || strings.Join(got, "\n") != strings.Join(want, "\n") {
		r.t.Errorf("%s: %v\n%s\nwant\n%s", what, rows.Err(), strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// replacedBy checks what the page says of one entry: which one has its address now, or "" if it didn't go out of service because of that.
func (r *replaced) replacedBy(what, id, want string) {
	r.t.Helper()
	s := r.as("acme-admin").infrastructure()
	for _, out := range []bool{true, false} {
		for _, d := range call(r.t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{OutOfService: out}).GetDevices() {
			if d.GetInfrastructureDeviceId() == id {
				if got := d.GetReplacedBy().GetId(); got != want {
					r.t.Errorf("%s: it was replaced by %q, want %q", what, got, want)
				}
				return
			}
		}
	}
	r.t.Errorf("%s: it isn't in any list", what)
}

// Other hardware is where somebody has set a switch by hand. It's read on as somebody has set that, with an entry of its own, and the old one goes out of
// service with its history. If the old one is back in its place, it goes on where it was.
func TestIntegrationOtherHardwareGetsAnEntry(t *testing.T) {
	t.Parallel()
	r := newReplaced(t, func(*fixture) *apiv1.SnmpAccess { return passphrases("auth1", "priv1") })
	community, err := r.srv.access.SealCommunity("tenants only", "acme", r.id, "tenants")
	if err != nil {
		t.Fatal(err)
	}
	r.exec(`INSERT INTO infrastructure_vrfs (org_id, infrastructure_device_id, vrf, address_space_id, snmp_context, snmp_community) VALUES ('acme', $1, 'tenants', 'lan', 'blue', $2)`, r.id, community)
	r.exec(`INSERT INTO port_overrides (org_id, infrastructure_device_id, port, treat_as) VALUES ('acme', $1, '1/1', 'uplink')`, r.id)
	r.exec(`UPDATE infrastructure_snmp SET fdb_every = '7 minutes', careful_neighbors = 'anyway'`)
	r.exec(`UPDATE infrastructure_devices SET name_by_hand = true`)

	next := r.by(2)
	if next == r.id {
		t.Fatal("other hardware goes on with the entry of the old one")
	}
	r.is("then", "Core out, SN1, 1", "Core in service, SN2, 2")
	r.replacedBy("the old one", r.id, next)
	r.replacedBy("the new one", next, "")
	if told, _ := r.east.logins(next); told != "auth1/priv1 then /" {
		t.Errorf("for the new one, the eye is told %q", told)
	}
	if told, _ := r.east.logins(r.id); told != "" {
		t.Errorf("for the old one, the eye is told %q", told)
	}
	var sealed []byte
	var set string
	if err := r.pool.QueryRow(t.Context(), `SELECT v.snmp_community, concat_ws(' ', d.site_id, d.poller_eye_id, d.by_network, v.vrf, v.snmp_context, p.port, p.treat_as, s.fdb_every, s.careful_neighbors, d.name_by_hand)
		FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id) JOIN infrastructure_vrfs v USING (org_id, infrastructure_device_id) JOIN port_overrides p USING (org_id, infrastructure_device_id)
		WHERE d.infrastructure_device_id = $1`, next).Scan(&sealed, &set); err != nil {
		t.Fatal(err)
	}
	if set != "hq east f tenants blue 1/1 uplink 00:07:00  t" {
		t.Errorf("it's set to %q", set)
	}
	if got, err := r.srv.access.OpenCommunity(sealed, "acme", next, "tenants"); err != nil || got != "tenants only" {
		t.Errorf("for its VRF, it has %q, %v", got, err)
	}

	r.exec(`UPDATE infrastructure_snmp SET login_outdated = true`) // since a restore, and nobody has entered it again
	third := r.by(3)
	if third == next || third == r.id {
		t.Error("the third one goes on with an entry of another one")
	}
	if told, _ := r.east.logins(third); strings.Contains(told, "auth1") {
		t.Errorf("it gets a login that's outdated: %q", told)
	}
	r.exec(`UPDATE infrastructure_snmp SET login_outdated = false`)
	r.is("a third one", "Core out, SN1, 1", "Core out, SN2, 2", "Core in service, SN3, 3")
	if back := r.by(1); back != r.id {
		t.Errorf("the first one is back, and goes on as %s, want %s", back, r.id)
	}
	r.is("it's back", "Core in service, SN1, 1", "Core out, SN2, 2", "Core out, SN3, 3")
	r.replacedBy("the third one, once the first is back", third, r.id)
	r.replacedBy("the first one, now that it's back", r.id, "")
	if told, _ := r.east.logins(r.id); told != "auth1/priv1 then /" {
		t.Errorf("when it's back, the eye is told %q", told)
	}
	if err := r.srv.giveSuccessors(t.Context()); err != nil {
		t.Fatal(err)
	}
	r.is("nothing is left to do", "Core in service, SN1, 1", "Core out, SN2, 2", "Core out, SN3, 3")
}

// Somebody is changing a shared login. Other hardware can have the one that worked last or the new one, so it's tried with both.
func TestIntegrationOtherHardwareWhileALoginChanges(t *testing.T) {
	t.Parallel()
	var login string
	r := newReplaced(t, func(f *fixture) *apiv1.SnmpAccess {
		login = call(t, f.as("acme-admin").infrastructure().CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: passphrases("auth1", "priv1")}).GetLogin().GetLoginId()
		return takes(login)
	})
	r.answered()
	call(t, r.as("acme-admin").infrastructure().UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: passphrases("auth2", "priv2")})
	before, _ := r.east.logins(r.id)
	next := r.by(2)
	if told, _ := r.east.logins(next); before != "auth1/priv1 then auth2/priv2" || told != before {
		t.Errorf("the eye was told %q for the old one, and is told %q for the new one", before, told)
	}
	var same int
	if err := r.pool.QueryRow(t.Context(), `SELECT count(*) FROM infrastructure_snmp WHERE login_copy = credentials AND login_id IS NOT NULL`).Scan(&same); err != nil || same != 2 {
		t.Errorf("%d have the shared login as it is, %v", same, err)
	}
}

// Somebody has taken a switch out of service, and it's in its old place again when another one is set there. They want it out, so it isn't brought back.
func TestIntegrationWhatAPersonHasTakenOutStaysOut(t *testing.T) {
	t.Parallel()
	r := newReplaced(t, func(*fixture) *apiv1.SnmpAccess { return passphrases("auth1", "priv1") })
	if _, err := r.as("acme-admin").infrastructure().TakeInfrastructureDeviceOutOfService(t.Context(), connect.NewRequest(&apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: r.id})); err != nil {
		t.Fatal(err)
	}
	second := r.set("Edge", passphrases("auth2", "priv2"))
	r.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs, engine_id) SELECT 'acme', $1, $2, $2, '{SN2}', $3::text::macaddr[], $4`, second, r.clock.now(), macs(2), []byte(engineNo(2)))
	r.exec(`UPDATE infrastructure_snmp SET engine_id = $1 WHERE infrastructure_device_id = $2`, []byte(engineNo(2)), second)
	if next := r.by(1); next == r.id || next == second {
		t.Error("it goes on with an entry that's there already")
	}
	r.is("then", "Core out, SN1, 1", "Edge in service, SN1, 1", "Edge out, SN2, 2")
	r.replacedBy("what a person has taken out", r.id, "")
}

// Other hardware has just been noticed, and before that gets an entry, a person decides something else about the one that's set there. Then nothing of the
// other hardware stays with it, and nobody gets an entry because of what was noticed.
func TestIntegrationAPersonIsFasterThanTheOtherHardware(t *testing.T) {
	t.Parallel()
	settings := func(eye, address string) *apiv1.InfrastructureSettings { return readBy(eye, "Core", address) }
	for name, x := range map[string]struct {
		does func(r *replaced, revision string) error
		want []string
	}{
		"it's taken out of service": {func(r *replaced, _ string) error {
			_, err := r.as("acme-admin").infrastructure().TakeInfrastructureDeviceOutOfService(r.t.Context(), connect.NewRequest(&apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: r.id}))
			return err
		}, []string{"Core out, SN1, 1"}},
		"it's set at another address": {func(r *replaced, revision string) error {
			_, err := r.as("acme-admin").infrastructure().UpdateInfrastructureDevice(r.t.Context(), connect.NewRequest(&apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: r.id, Revision: revision,
				Settings: settings("east", "10.0.0.9"), Access: passphrases("auth1", "priv1")}))
			return err
		}, []string{"Core in service, SN1, nobody"}},
		"nobody is to read it": {func(r *replaced, revision string) error {
			_, err := r.as("acme-admin").infrastructure().UpdateInfrastructureDevice(r.t.Context(), connect.NewRequest(&apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: r.id, Revision: revision, Settings: settings("", "10.0.0.1")}))
			return err
		}, []string{"Core in service, SN1, 1"}},
		"it's deleted": {func(r *replaced, _ string) error {
			_, err := r.as("acme-admin").infrastructure().DeleteInfrastructureDevice(r.t.Context(), connect.NewRequest(&apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: r.id}))
			return err
		}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newReplaced(t, func(*fixture) *apiv1.SnmpAccess { return passphrases("auth1", "priv1") })
			r.there(2)
			// Something else that can be of other hardware was put off before.
			r.exec(`UPDATE infrastructure_hardware SET part_since = $1, part_ports = $2::text::macaddr[] WHERE serial_numbers = '{SN1}'`, r.clock.now(), macs(4))
			d := call(t, r.as("acme-admin").infrastructure().ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()[0]
			if err := x.does(r, d.GetRevision()); err != nil {
				t.Fatal(err)
			}
			if err := r.srv.giveSuccessors(t.Context()); err != nil {
				t.Fatal(err)
			}
			r.is("then", x.want...)
			for what, sql := range map[string]string{
				"entries are noted as displaced":                      `SELECT count(*) FROM infrastructure_devices WHERE displaced_at IS NOT NULL OR other_at IS NOT NULL`,
				"entries still have something put off":                `SELECT count(*) FROM infrastructure_hardware WHERE part_since IS NOT NULL OR part_ports <> '{}'`,
				"times, what was deleted has something of the others": `SELECT count(*) FROM deleted_gear WHERE serial_numbers && '{SN2}' OR macs && ($1::text::macaddr[] || $2::text::macaddr[]) `,
			} {
				var args []any
				if strings.Contains(sql, "$1") {
					args = []any{macs(2), macs(4)}
				}
				var n int
				if err := r.pool.QueryRow(t.Context(), sql, args...).Scan(&n); err != nil || n != 0 {
					t.Errorf("%d %s, %v", n, what, err)
				}
			}
		})
	}
}

// Something else may be at the address of a switch that somebody has set by hand. As long as that isn't decided, its page says when it will be. If a person says
// that it was replaced, nobody waits.
func TestIntegrationItsPageSaysWhenThatIsDecided(t *testing.T) {
	t.Parallel()
	replaced := func(t *testing.T, s apiv1connect.InfrastructureServiceClient, id string) {
		if call(t, s.MarkInfrastructureDeviceReplaced, &apiv1.MarkInfrastructureDeviceReplacedRequest{InfrastructureDeviceId: id}).GetDevice().GetDecidesAt() == nil {
			t.Fatal("missing decision deadline in confirmation response")
		}
	}
	for name, says := range map[string]func(t *testing.T, s apiv1connect.InfrastructureServiceClient, id string){
		"it was replaced": replaced,
		"it was replaced, and nobody knows its engine": replaced,
		"the new MAC address is its own": func(t *testing.T, s apiv1connect.InfrastructureServiceClient, id string) {
			call(t, s.ApproveInfrastructureMac, &apiv1.ApproveInfrastructureMacRequest{InfrastructureDeviceId: id, Mac: "00:00:5e:00:00:02"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newReplaced(t, func(*fixture) *apiv1.SnmpAccess { return passphrases("auth1", "priv1") })
			s := r.as("acme-admin").infrastructure()
			const never = time.Duration(-1)
			decides := func(what string, want time.Duration) {
				t.Helper()
				if at := call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()[0].GetDecidesAt(); (at == nil) != (want == never) || at != nil && at.AsTime().Sub(r.clock.now()).Round(time.Second) != want {
					t.Errorf("%s: it's decided at %v, and it's %v", what, at.AsTime(), r.clock.now())
				}
			}
			decides("nothing has happened", never)
			r.exec(`UPDATE infrastructure_hardware SET part_since = $1, identity_at = $1, part_ports = $2::text::macaddr[]`, r.clock.now(), macs(2))
			r.clock.advance(20 * time.Minute)
			decides("something else has answered", 40*time.Minute)
			r.exec(`UPDATE infrastructure_devices SET by_network = true`)
			decides("it's a stack in a network that has split", never)
			r.exec(`UPDATE infrastructure_devices SET by_network = false`)
			r.clock.advance(41 * time.Minute)
			decides("after an hour, it's up to the next reading", -time.Minute)
			r.exec(`UPDATE infrastructure_hardware SET unclear_since = $1`, r.clock.now())
			decides("it's decided, and unclear", never)
			if strings.Contains(name, "nobody knows") {
				r.exec(`UPDATE infrastructure_snmp SET engine_id = NULL, own_macs = '{}'`)
			}
			says(t, r.as("acme-admin").infrastructure(), r.id) // whoever does this has just entered their password
			decides("a person has said so", 0)
			if strings.Contains(name, "nobody knows") {
				says(t, r.as("acme-admin").infrastructure(), r.id)
				var n int
				if err := r.pool.QueryRow(t.Context(), "SELECT count(*) FROM audit_log WHERE action='switch.replaced' AND object_id=$1", r.id).Scan(&n); err != nil || n != 1 {
					t.Fatalf("confirmation and unchanged retry logged %d times: %v", n, err)
				}
			}
			var since time.Time
			var ports int
			if err := r.pool.QueryRow(t.Context(), `SELECT part_since, cardinality(part_ports) FROM infrastructure_hardware WHERE identity_at = $1`, r.clock.now()).Scan(&since, &ports); err != nil {
				t.Fatal(err)
			}
			if got := r.clock.now().Sub(since).Round(time.Second); got != time.Hour || ports != 0 {
				t.Errorf("a person has said so, and it's waited for since %v ago, with %d ports", got, ports)
			}
		})
	}
}

// Something else may be at the address of a switch, and then nobody says anything of its hardware any more: there's an outage, say. Then nobody waits for that any
// longer, or the switch would never go out of service. The next one who answers is looked at anew.
func TestIntegrationNobodyWaitsForWhatIsSilent(t *testing.T) {
	t.Parallel()
	for name, x := range map[string]struct {
		before string
		ends   time.Duration // 0: never
	}{
		"something else has answered":              {``, time.Hour},
		"its interfaces are read every ten":        {`UPDATE infrastructure_snmp SET topology_every = '10 minutes'`, time.Hour},
		"its interfaces are read every 40":         {`UPDATE infrastructure_snmp SET topology_every = '40 minutes'`, 2 * time.Hour},
		"it's over, and still unclear who's there": {`UPDATE infrastructure_hardware SET unclear_since = part_since + interval '1 hour'`, 0},
		"it was unclear before that":               {`UPDATE infrastructure_hardware SET unclear_since = part_since - interval '1 hour'`, time.Hour},
		"it's a part of a stack in a network":      {`UPDATE infrastructure_devices SET by_network = true`, 0},
		"other hardware is noted there by now":     {`UPDATE infrastructure_devices SET displaced_at = created_at`, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newReplaced(t, func(*fixture) *apiv1.SnmpAccess { return passphrases("auth1", "priv1") })
			r.exec(`UPDATE infrastructure_hardware SET part_since = $1::timestamptz - interval '10 minutes', identity_at = $1, engine_started_at = $1, part_serials = '{SN2}', part_ports = $2::text::macaddr[]`, r.clock.now(), macs(2))
			if x.before != "" {
				r.exec(x.before)
			}
			waits := func(what string, want bool) {
				t.Helper()
				if err := r.srv.giveSuccessors(t.Context()); err != nil {
					t.Fatal(err)
				}
				var since, said, started bool
				if err := r.pool.QueryRow(t.Context(), `SELECT part_since IS NOT NULL, part_serials <> '{}' OR part_ports <> '{}', engine_started_at IS NOT NULL FROM infrastructure_hardware`).Scan(&since, &said, &started); err != nil || since != want || said != want || started != want {
					t.Errorf("%s: it's waited for: %t, something is still noted: %t, %t, %v, want %t", what, since, said, started, err, want)
				}
			}
			if x.ends == 0 {
				r.clock.advance(48 * time.Hour)
				waits("after two days", true)
				return
			}
			r.clock.advance(x.ends - time.Minute)
			waits("a minute before", true)
			r.clock.advance(2 * time.Minute)
			waits("a minute after", false)
		})
	}
}

// Somebody has taken a switch out just when other hardware was noticed there. Later, a third one has the address, and that other hardware is back. It has
// never had an entry, so it gets one, and what the person has taken out stays out.
func TestIntegrationWhatWasTakenOutDuringAHandoverStaysOut(t *testing.T) {
	t.Parallel()
	r := newReplaced(t, func(*fixture) *apiv1.SnmpAccess { return passphrases("auth1", "priv1") })
	r.there(2)
	call(t, r.as("acme-admin").infrastructure().TakeInfrastructureDeviceOutOfService, &apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: r.id})
	third := r.set("Edge", passphrases("auth2", "priv2"))
	r.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs, engine_id) SELECT 'acme', $1, $2, $2, '{SN3}', $3::text::macaddr[], $4`, third, r.clock.now(), macs(3), []byte(engineNo(3)))
	r.exec(`UPDATE infrastructure_snmp SET engine_id = $1 WHERE infrastructure_device_id = $2`, []byte(engineNo(3)), third)
	if next := r.by(2); next == r.id || next == third {
		t.Error("it goes on with an entry that's there already")
	}
	r.is("then", "Core out, SN1, 1", "Edge in service, SN2, 2", "Edge out, SN3, 3")
}

// While Panoptes is updated, the version before has taken a switch from its eye, because that did so with all that's displaced. Nobody guesses which eye that
// was, although one has read it before: no login goes anywhere, and a person is asked.
func TestIntegrationTheVersionBeforeHasTakenItsEye(t *testing.T) {
	t.Parallel()
	r := newReplaced(t, func(*fixture) *apiv1.SnmpAccess { return passphrases("auth1", "priv1") })
	r.exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, since, last_started_at, last_completed_at, last_ok, first_ok_started_at, first_ok_completed_at, last_ok_started_at, last_ok_completed_at)
		VALUES ('acme', 'east', 'snmp_interfaces', 'device', $1, $2, $2, $2, true, $2, $2, $2, $2)`, r.id, r.clock.now())
	r.there(2)
	r.exec(`UPDATE infrastructure_devices SET poller_eye_id = NULL`)
	if err := r.srv.giveSuccessors(t.Context()); err != nil {
		t.Fatal(err)
	}
	r.is("then", "Core out, SN1, 1", "Core in service, SN2, 2")
	for _, d := range call(t, r.as("acme-admin").infrastructure().ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices() {
		if told, _ := r.east.logins(d.GetInfrastructureDeviceId()); told != "" || d.GetPoller() != nil || !d.GetNeedsPerson() {
			t.Errorf("an eye is told %q, it's read by %v, and it needs a person: %t", told, d.GetPoller(), d.GetNeedsPerson())
		}
	}
}

// goesAlong and staysBehind are all columns that say something of an entry: those that go along to other hardware that takes the place of gear that somebody has
// set by hand, and those that don't. What a person has set does. What was found out about the old one doesn't. See succeed.
var (
	goesAlong = map[string]string{
		"infrastructure_devices": "name name_by_hand address site_id address_space_id poller_eye_id",
		"infrastructure_snmp": `port profile topology_every fdb_every neighbors_every careful_neighbors port_health credentials version username auth_protocol priv_protocol login_id login_copy login_since login_outdated
			login_change_id login_changed_at old_credentials old_version old_priv_protocol approved_macs address_approved_at`,
		"infrastructure_vrfs": "vrf address_space_id snmp_context snmp_community",
		"port_overrides":      "port treat_as",
	}
	staysBehind = map[string]string{
		"infrastructure_devices": `device_id created_at out_of_service_at last_poller_eye_id same_as by_network was_by_hand network_withdrawn displaced_at other_at moved_after hand_over_at split_into retired_after retirement_question
			retirement_waiting_since partner_id followed_id way_back way_back_since unheard_since`,
		"infrastructure_snmp": `engine_id engine_after own_macs withheld withheld_since withheld_told next_withheld told_engine told_mac told_macs told_maker told_own_macs told_tied contest_held_at pressed_address_at pressed_attached
			sent_by_itself first_look stopped_by_itself`,
	}
)

// Whoever adds something that's said of gear says here whether it goes along. TestIntegrationAllOfItGoesAlong checks that it does.
func TestIntegrationWhatGoesAlongToOtherHardware(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for table, columns := range goesAlong {
		rows, _ := f.pool.Query(t.Context(), `SELECT attname::text FROM pg_attribute WHERE attrelid = ('public.' || $1)::regclass AND attnum > 0 AND NOT attisdropped AND attname NOT IN ('org_id', 'infrastructure_device_id') ORDER BY 1`, table)
		has, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		said := slices.Sorted(slices.Values(append(strings.Fields(columns), strings.Fields(staysBehind[table])...)))
		for _, c := range has {
			if !slices.Contains(said, c) {
				t.Errorf("nobody has said whether %s.%s goes along to other hardware. If a person sets it, take it along in succeed, and say so here", table, c)
			}
		}
		if len(said) != len(has) {
			t.Errorf("%s has %d columns, and this test names %d: %v", table, len(has), len(said), said)
		}
	}
}

// Everything that somebody has set goes along, column by column. Each has a value here that an entry doesn't have by itself, or this would prove nothing.
func TestIntegrationAllOfItGoesAlong(t *testing.T) {
	t.Parallel()
	var login string
	r := newReplaced(t, func(f *fixture) *apiv1.SnmpAccess {
		login = call(t, f.as("acme-admin").infrastructure().CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: passphrases("auth1", "priv1")}).GetLogin().GetLoginId()
		return takes(login)
	})
	r.answered()
	s := r.as("acme-admin").infrastructure()
	call(t, s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: passphrases("auth2", "priv2")}) // that's still going on
	r.exec(`UPDATE infrastructure_snmp SET port = 1161, profile = 'cisco-ios', topology_every = '11 minutes', fdb_every = '7 minutes', neighbors_every = '9 minutes', careful_neighbors = 'never', port_health = false,
		approved_macs = '{00:00:5e:00:02:01,00:00:5e:00:02:02}', address_approved_at = '2026-01-02 03:04:05Z', login_since = '2026-01-02 03:04:06Z', login_outdated = true`)
	r.exec(`UPDATE infrastructure_devices SET name_by_hand = true`)
	r.clock.advance(time.Hour)
	plain := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Plain", "10.0.0.99"), Access: v2c(hush+" plain", nil)}).GetDevice().GetInfrastructureDeviceId()
	r.exec(`UPDATE infrastructure_devices SET name_by_hand = false WHERE infrastructure_device_id = $1`, plain)

	of := func(table, id string) (is map[string]any) {
		t.Helper()
		if err := r.pool.QueryRow(t.Context(), `SELECT to_jsonb(x) FROM `+table+` x WHERE infrastructure_device_id = $1`, id).Scan(&is); err != nil {
			t.Fatal(err)
		}
		return is
	}
	before := map[string]map[string]any{}
	for _, table := range []string{"infrastructure_devices", "infrastructure_snmp"} {
		before[table] = of(table, r.id)
	}
	r.there(2)
	r.exec(`UPDATE infrastructure_devices SET displaced_at = NULL, other_at = NULL WHERE infrastructure_device_id = $1`, plain)
	r.exec(`DELETE FROM infrastructure_hardware WHERE infrastructure_device_id = $1`, plain)
	if err := r.srv.giveSuccessors(t.Context()); err != nil {
		t.Fatal(err)
	}
	var next string
	if err := r.pool.QueryRow(t.Context(), `SELECT infrastructure_device_id FROM infrastructure_devices WHERE out_of_service_at IS NULL AND infrastructure_device_id <> $1`, plain).Scan(&next); err != nil || next == r.id {
		t.Fatalf("other hardware has the entry %q, %v", next, err)
	}
	sealed := []string{"credentials", "login_copy", "old_credentials"} // each device has these with its own ID, see TestIntegrationOtherHardwareWhileALoginChanges
	alike := []string{"site_id", "address_space_id", "poller_eye_id"}  // the plain one has the same
	for _, table := range []string{"infrastructure_devices", "infrastructure_snmp"} {
		is, other := of(table, next), of(table, plain)
		for _, c := range strings.Fields(goesAlong[table]) {
			was := fmt.Sprint(before[table][c])
			if slices.Contains(sealed, c) {
				continue
			}
			if got := fmt.Sprint(is[c]); got != was {
				t.Errorf("%s.%s was %s, and is %s with the other hardware", table, c, was, got)
			}
			if fmt.Sprint(other[c]) == was && !slices.Contains(alike, c) {
				t.Errorf("%s.%s is %s with any entry, so this proves nothing for it", table, c, was)
			}
		}
	}
}

// Other hardware was noticed, and before it gets an entry, somebody sets another switch at the address. That's the one that's read there. The old one goes out
// of service, and nobody gets an entry in its place.
func TestIntegrationSomebodyElseIsSetThereMeanwhile(t *testing.T) {
	t.Parallel()
	r := newReplaced(t, func(*fixture) *apiv1.SnmpAccess { return passphrases("auth1", "priv1") })
	r.there(2)
	edge := r.set("Edge", passphrases("auth2", "priv2"))
	for range 2 {
		if err := r.srv.giveSuccessors(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Contains(r.log.String(), "went wrong") {
		t.Errorf("something went wrong:\n%s", r.log.String())
	}
	r.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers) VALUES ('acme', $1, $2, $2, '{SN2}')`, edge, r.clock.now())
	r.is("then", "Core out, SN1, 1", "Edge in service, SN2, nobody")
	r.replacedBy("the old one", r.id, edge)
}
