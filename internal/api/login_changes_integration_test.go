//go:build integration

package api

import (
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
)

// passphrases is a user with others than those of v3.
func passphrases(auth, priv string) *apiv1.SnmpAccess {
	return &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_User_{User: &apiv1.SnmpAccess_User{Name: "reader", AuthPassphrase: hush + " " + auth, PrivPassphrase: hush + " " + priv}}}
}

// logins is what an eye is told to send to a device: the one in use, and the new one.
func (e *keyedEye) logins(id string) (told string, change *enrollv1.SnmpLoginChange) {
	short := func(c *enrollv1.SnmpCredentials) string {
		u := c.GetUser()
		return strings.ReplaceAll(c.GetCommunity().GetCommunity()+u.GetAuthPassphrase()+"/"+u.GetPrivPassphrase(), hush+" ", "")
	}
	for _, d := range e.config().GetInfrastructureDevices() {
		if d.GetInfrastructureDeviceId() == id {
			change = d.GetLoginChange()
			told = short(d.GetCredentials()) + " then " + short(change.GetNewCredentials())
			if change.GetOnlyNew() {
				told += ", only new"
			}
		}
	}
	return told, change
}

// answered has every device answer now.
func (f *fixture) answered() {
	f.t.Helper()
	f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) SELECT org_id, infrastructure_device_id, $1 FROM infrastructure_devices`, f.clock.now())
}

// waiting is what the page says about the devices that don't have the new one of the only login: name, why and what helps.
func (f *fixture) waiting(l *apiv1.SnmpLogin) string {
	f.t.Helper()
	var all []string
	for _, d := range l.GetDevices() {
		if w := d.GetWaiting(); w != nil {
			all = append(all, d.GetName()+": "+w.GetWhy()+" | "+w.GetHelp())
		}
	}
	return strings.Join(all, "\n")
}

// Four switches share a login, on two eyes. One of the eyes is offline while the login is changed.
func TestIntegrationLoginChangesDeviceByDevice(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	east, west := f.enrolled("acme", "east"), f.enrolled("acme", "west")
	s := f.as("acme-admin").infrastructure()
	login := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: passphrases("auth1", "priv1")}).GetLogin().GetLoginId()
	add := func(eye, name, address string, a *apiv1.SnmpAccess) string {
		return call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy(eye, name, address), Access: a}).GetDevice().GetInfrastructureDeviceId()
	}
	core, attic, barn := add("east", "Core", "10.0.0.1", takes(login)), add("east", "Attic", "10.0.0.2", takes(login)), add("west", "Barn", "10.0.0.3", takes(login))
	add("", "Shelf", "10.0.0.4", takes(login))
	own := add("east", "Own", "10.0.0.5", passphrases("own", "own"))
	f.exec(`UPDATE infrastructure_snmp SET engine_id = 'engine'`)
	f.answered()

	update := func(a *apiv1.SnmpAccess) *apiv1.SnmpLogin {
		return call(t, s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: a}).GetLogin()
	}
	told := func(want map[string]string) {
		t.Helper()
		got := map[string]string{}
		for id, eye := range map[string]*keyedEye{core: east, attic: east, barn: west, own: east} {
			got[id], _ = eye.logins(id)
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("the eyes are told (-want +got):\n%s", diff)
		}
	}
	// waits says who doesn't have the new one, and why.
	waits := func(want map[string]string) {
		t.Helper()
		got := map[string]string{}
		l := call(t, s.ListSnmpLogins, &apiv1.ListSnmpLoginsRequest{}).GetLogins()[0]
		for _, d := range l.GetDevices() {
			if w := d.GetWaiting(); w != nil {
				got[d.GetName()] = w.GetWhy()
				// For one that has turned it down, there's nothing else to do than to set it there, which the page says once for all.
				if turnedDown := w.GetTriedAt() != nil; (w.GetHelp() == "") != turnedDown {
					t.Errorf("about %s, it says that this helps: %q", d.GetName(), w.GetHelp())
				}
				if w.GetReadWithOld() {
					got[d.GetName()] += ", read with the old one"
				}
				if w.GetOldStopped() {
					got[d.GetName()] += ", stopped"
				}
			}
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("these wait (-want +got):\n%s", diff)
		}
		f.hushed("changing a login", l)
	}
	waits(map[string]string{})

	// Only the passphrase for encryption is another one.
	update(passphrases("auth1", "priv2"))
	both := "auth1/priv1 then auth1/priv2"
	told(map[string]string{core: both, attic: both, barn: both, own: "own/own then /"})
	waits(map[string]string{
		"Core": "its eye acme East is offline, and tries it once it's back", "Attic": "its eye acme East is offline, and tries it once it's back",
		"Barn": "its eye West is offline, and tries it once it's back", "Shelf": "nobody reads it, so nobody can try",
	})
	var engines int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(engine_id) FROM infrastructure_snmp`).Scan(&engines); err != nil || engines != 5 {
		t.Errorf("%d are known to have signed, want all 5, because they're still read with what they've signed: %v", engines, err)
	}

	// The eye has the config, and is too old to know what to do with a change.
	_, change := east.logins(core)
	says := func(list ...*eyev1.LoginChange) func(*eyev1.Heartbeat) {
		return func(h *eyev1.Heartbeat) { h.LoginChanges = list }
	}
	f.mustHear("acme", "east", beat(east.applied()))
	old := "the program of its eye acme East is too old to try it, read with the old one"
	waits(map[string]string{"Core": old, "Attic": old, "Barn": "its eye West is offline, and tries it once it's back", "Shelf": "nobody reads it, so nobody can try"})

	// One has it. The other turns it down, and is read all the same.
	f.clock.advance(time.Minute)
	f.mustHear("acme", "east", beat(east.applied(), says(
		&eyev1.LoginChange{InfrastructureDeviceId: core, ChangeId: change.GetChangeId(), Worked: true},
		&eyev1.LoginChange{
			InfrastructureDeviceId: attic, ChangeId: change.GetChangeId(), TriedAt: at(0), ReadsWithOld: true,
			Problem: &envelopev1.SnapshotError{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, Message: "the device can't decrypt"},
		},
		// It isn't this eye's.
		&eyev1.LoginChange{InfrastructureDeviceId: barn, ChangeId: change.GetChangeId(), Worked: true},
	)))
	told(map[string]string{core: "auth1/priv2 then /", attic: both, barn: both, own: "own/own then /"})
	offline := map[string]string{"Barn": "its eye West is offline, and tries it once it's back", "Shelf": "nobody reads it, so nobody can try"}
	waits(map[string]string{"Attic": "the device can't decrypt, read with the old one", "Barn": offline["Barn"], "Shelf": offline["Shelf"]})

	// Choosing the same login for it again, or giving it another name, doesn't end its change.
	call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: attic, Settings: readBy("east", "Attic", "10.0.0.2"), Access: takes(login)})
	told(map[string]string{core: "auth1/priv2 then /", attic: both, barn: both, own: "own/own then /"})

	// It's changed once more before everybody has it. Each goes on with the one that worked last there.
	update(passphrases("auth3", "priv3"))
	told(map[string]string{core: "auth1/priv2 then auth3/priv3", attic: "auth1/priv1 then auth3/priv3", barn: "auth1/priv1 then auth3/priv3", own: "own/own then /"})
	f.mustHear("acme", "west", beat(west.applied(), says(&eyev1.LoginChange{InfrastructureDeviceId: barn, ChangeId: change.GetChangeId(), Worked: true})))
	if got, _ := west.logins(barn); got != "auth1/priv1 then auth3/priv3" {
		t.Errorf("an answer to the change before ended this one: the eye is told %s", got)
	}

	// Once more. What nobody has answered to is forgotten, and what worked last stays.
	update(passphrases("auth4", "priv4"))
	if got, _ := east.logins(core); got != "auth1/priv2 then auth4/priv4" {
		t.Errorf("after one more, the eye is told %s", got)
	}
	// A community string never goes out next to SNMPv3. Whoever enters one has decided.
	update(v2c(hush+" open", nil))
	if got, _ := east.logins(core); got != "open/ then /, only new" {
		t.Errorf("after a community string, the eye is told %s", got)
	}
	update(passphrases("auth5", "priv5"))
	// Nobody has answered to that string, so nothing says that it ever worked.
	if got, _ := east.logins(core); got != "auth5/priv5 then /, only new" {
		t.Errorf("after SNMPv3 again, the eye is told %s", got)
	}
	f.hushed("all of it")
}

// While two devices have a switch's address, the one that worked last goes on for the engine that has signed with it. Nobody
// has answered to the new one yet, so it stays here.
func TestIntegrationNewLoginWaitsWhileTwoHaveTheAddress(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	s := f.as("acme-admin").infrastructure()
	login := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: passphrases("auth1", "priv1")}).GetLogin().GetLoginId()
	id := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.1"), Access: takes(login)}).GetDevice().GetInfrastructureDeviceId()
	f.exec(`UPDATE infrastructure_snmp SET engine_id = 'engine'`)
	f.exec(`INSERT INTO addresses (org_id, address_space_id, ip, contest_until) VALUES ('acme', 'lan', '10.0.0.1', 'infinity')`)
	call(t, s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: passphrases("auth2", "priv2")})
	got, c := east.logins(id)
	if d := east.config().GetInfrastructureDevices()[0]; got != "auth1/priv1 then /" || c.GetChangeId() == "" || string(d.GetEngineId()) != "engine" {
		t.Errorf("the eye is told %s, change %v, engine %q", got, c.GetChangeId(), d.GetEngineId())
	}
	// It's read all the same. So it says that it's about the new one, and what to do about that.
	f.mustHear("acme", "east", beat(east.applied()))
	if says := f.waiting(call(t, s.ListSnmpLogins, &apiv1.ListSnmpLoginsRequest{}).GetLogins()[0]); says != "Core: its new login isn't sent, because two devices have its address, and nobody knows which of them would get the login | find out which two have the address, and give one of them another" {
		t.Errorf("it says %q", says)
	}
	f.exec(`UPDATE addresses SET contest_until = NULL`)
	call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("east", "Center", "10.0.0.1")})
	if got, _ := east.logins(id); got != "auth1/priv1 then auth2/priv2" {
		t.Errorf("once one has it, the eye is told %s", got)
	}
	f.hushed("a login that waits")
}

// Which devices the page counts, and what it says right after somebody has entered a new login: the eye has the config from
// before, and isn't too old for this one.
func TestIntegrationWhoIsCountedDuringAChange(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	s := f.as("acme-admin").infrastructure()
	login := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: passphrases("auth1", "priv1")}).GetLogin().GetLoginId()
	add := func(name, address string) string {
		return call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", name, address), Access: takes(login)}).GetDevice().GetInfrastructureDeviceId()
	}
	add("Core", "10.0.0.1")
	gone := add("Gone", "10.0.0.2")
	f.answered()
	f.exec(`UPDATE infrastructure_devices SET out_of_service_at = $2 WHERE infrastructure_device_id = $1`, gone, f.clock.now())
	f.mustHear("acme", "east", beat(east.applied()))

	const notYet = "Core: its eye acme East hasn't got it yet | "
	l := call(t, s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: passphrases("auth2", "priv2")}).GetLogin()
	if says := f.waiting(l); says != notYet {
		t.Errorf("right after the change, it says %q", says)
	}
	for _, d := range l.GetDevices() {
		if d.GetOutOfService() != (d.GetName() == "Gone") {
			t.Errorf("%s is out of service: %t", d.GetName(), d.GetOutOfService())
		}
	}
	// One that comes to it meanwhile only knows the new one. Nobody can say that it takes it before it has answered.
	add("Fresh", "10.0.0.3")
	list := func() string {
		return f.waiting(call(t, s.ListSnmpLogins, &apiv1.ListSnmpLoginsRequest{}).GetLogins()[0])
	}
	if says := list(); says != notYet+"\nFresh: it hasn't answered since it got this login | see what its own entry here says" {
		t.Errorf("with one that has never answered, it says %q", says)
	}
	f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) SELECT org_id, infrastructure_device_id, $1 FROM infrastructure_devices WHERE name = 'Fresh'`, f.clock.now())
	if says := list(); says != notYet {
		t.Errorf("once that has answered, it says %q", says)
	}

	// The same goes for one that has answered, and only got this login after that.
	own := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Own", "10.0.0.5"), Access: passphrases("own", "own")}).GetDevice().GetInfrastructureDeviceId()
	f.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) VALUES ('acme', $1, $2)`, own, f.clock.now())
	f.clock.advance(time.Minute)
	call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: own, Settings: readBy("east", "Own", "10.0.0.5"), Access: takes(login)})
	if says := list(); says != notYet+"\nOwn: it hasn't answered since it got this login | see what its own entry here says" {
		t.Errorf("with one that was read with another login, it says %q", says)
	}
	f.exec(`UPDATE infrastructure_state SET answered_at = $2 WHERE infrastructure_device_id = $1`, own, f.clock.now())
	if says := list(); says != notYet {
		t.Errorf("once it has answered with this one, it says %q", says)
	}

	// With a community string, no old one is used on any of them, and not on one either that has come to it since and never answered.
	call(t, s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: v2c(hush+" open", nil)})
	add("Late", "10.0.0.4")
	waiting := 0
	for _, d := range call(t, s.ListSnmpLogins, &apiv1.ListSnmpLoginsRequest{}).GetLogins()[0].GetDevices() {
		if w := d.GetWaiting(); w != nil {
			if waiting++; !w.GetOldStopped() || w.GetReadWithOld() {
				t.Errorf("about %s, it says that the old one is used: %v", d.GetName(), w)
			}
		}
	}
	if waiting != 4 {
		t.Errorf("%d wait, want Core, Fresh, Late and Own", waiting)
	}
}

// From a community string to SNMPv3, a device is read with the string until it has answered to the new one. So the page has to know
// both: a person approves there where the string may go, and isn't asked for an approval that's there already.
func TestIntegrationWhichLoginIsInUse(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.enrolled("acme", "east")
	s := f.as("acme-admin").infrastructure()
	login := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: v2c(hush+" open", nil)}).GetLogin().GetLoginId()
	call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.1"), Access: takes(login)})
	f.answered()
	is := func(version, inUse string) {
		t.Helper()
		if a := call(t, s.ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices()[0].GetAccess(); a.GetVersion() != version || a.GetVersionInUse() != inUse {
			t.Errorf("it has %q and is read over %q, want %q and %q", a.GetVersion(), a.GetVersionInUse(), version, inUse)
		}
	}
	is("v2c", "v2c")
	f.exec(`UPDATE infrastructure_snmp SET approved_macs = ARRAY['00:00:5e:00:53:01'::macaddr]`)
	f.exec(`INSERT INTO addresses (org_id, address_space_id, ip, contest_until) VALUES ('acme', 'lan', '10.0.0.1', 'infinity')`)
	call(t, s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: passphrases("auth1", "priv1")})
	is("v3", "v2c")
	says := f.waiting(call(t, s.ListSnmpLogins, &apiv1.ListSnmpLoginsRequest{}).GetLogins()[0])
	if !strings.Contains(says, "two devices have its address") || strings.Contains(says, "Then approve the MAC address") || !strings.Contains(says, "It's read again by itself once that's settled") {
		t.Errorf("with an approved MAC address, it says %q", says)
	}
}

// The key for the logins is gone, and somebody enters one again. The one from before can't be opened any more, so it isn't kept as
// one that's still used.
func TestIntegrationALoginWhoseKeyIsGone(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.enrolled("acme", "east")
	s := f.as("acme-admin").infrastructure()
	login := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: passphrases("auth1", "priv1")}).GetLogin().GetLoginId()
	call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.1"), Access: takes(login)})
	f.answered()
	ring, err := secrets.Parse(strings.Repeat("b2", secrets.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	f.srv.cfg.Secrets, f.srv.access = ring, server.NewDeviceSecrets(ring) // as after another start
	l := call(t, s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: passphrases("auth2", "priv2")}).GetLogin()
	if w := l.GetDevices()[0].GetWaiting(); !w.GetOldStopped() || w.GetReadWithOld() {
		t.Errorf("it says that the old one is used: %v", w)
	}
	var kept int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(old_credentials) FROM infrastructure_snmp`).Scan(&kept); err != nil || kept != 0 {
		t.Errorf("%d are kept that nobody can open: %v", kept, err)
	}
}

// While a login is being changed, the version before runs again for a while, and somebody enters a community string there. It
// knows nothing of the change, and leaves the old login where it is. Nobody is asked with both.
func TestIntegrationTheVersionBeforeWritesDuringAChange(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	login := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: passphrases("auth1", "priv1")}).GetLogin().GetLoginId()
	id := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.1"), Access: takes(login)}).GetDevice().GetInfrastructureDeviceId()
	f.answered()
	call(t, s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: passphrases("auth2", "priv2")})
	if got, _ := east.logins(id); got != "auth1/priv1 then auth2/priv2" {
		t.Fatalf("during the change, the eye is told %s", got)
	}
	sealed, err := f.srv.access.SealCredentials(&enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_Community{Community: &enrollv1.SnmpCommunity{Community: hush + " open"}}}, "acme", id)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE infrastructure_snmp SET credentials = $2, login_copy = $2, version = 'v2c', username = '', auth_protocol = '', priv_protocol = '' WHERE infrastructure_device_id = $1`, id, sealed)

	call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "198.51.100.1"}) // which gives the eye another config
	if got, _ := east.logins(id); got != "open/ then /, only new" {
		t.Errorf("after the version before, the eye is told %s", got)
	}
	var version string
	if err := f.pool.QueryRow(t.Context(), `SELECT `+mayuse.VersionInUse("s")+` FROM infrastructure_snmp s WHERE infrastructure_device_id = $1`, id).Scan(&version); err != nil || version != "v2c" {
		t.Errorf("it's read over %q, want v2c: %v", version, err)
	}
	// SNMPv3 again: the login from before the string doesn't come back.
	call(t, s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: login, Name: "Shared", Access: passphrases("auth3", "priv3")})
	if got, _ := east.logins(id); got != "auth3/priv3 then /, only new" {
		t.Errorf("after one more, the eye is told %s", got)
	}
	f.hushed("the version before")
}
