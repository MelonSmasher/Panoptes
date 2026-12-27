//go:build integration

package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/sys/unix"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/ingest/keepaway"
)

// Whoever excludes something can rely on it as soon as that's answered, also if the database is lost right after that. And they can always do it,
// whatever has become of the disk that it's written down on.
func TestIntegrationWhatKeepsAwayIsWrittenDownAtOnce(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	f := newFixture(t, func(c *Config) { c.Deletions = dir })
	f.networks()
	s := f.as("acme-admin").settings()
	name := filepath.Join(dir, "acme.limits")
	has := func(text string) bool {
		if info, err := os.Stat(name); err != nil || !info.Mode().IsRegular() { // reading the pipe below would never end
			return false
		}
		raw, err := os.ReadFile(name) //nolint:gosec // it's this test's own
		return err == nil && strings.Contains(string(raw), text)
	}
	exclude := func(ip string) (id string, took time.Duration) {
		t.Helper()
		start := time.Now()
		id = call(t, s.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: ip, Reason: "a fragile controller"}).GetExclusion().GetExclusionId()
		return id, time.Since(start)
	}

	id, _ := exclude("192.0.2.7")
	if !has(`"192.0.2.7/32"`) {
		t.Error("an exclusion isn't written down once it's there")
	}
	call(t, s.DeleteExclusion, &apiv1.DeleteExclusionRequest{ExclusionId: id})
	if has(`"192.0.2.7/32"`) || !has(id) {
		t.Error("it isn't written down that somebody has lifted it")
	}
	call(t, s.CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")})
	if !has(`"10.0.0.0/24"`) {
		t.Error("a range isn't written down")
	}

	if err := os.Rename(dir, dir+".away"); err != nil {
		t.Fatal(err)
	}
	if _, took := exclude("192.0.2.8"); took > noteFor {
		t.Errorf("without the disk, an exclusion takes %s", took)
	}
	if !strings.Contains(f.log.String(), "a restore right now would lose what's new") {
		t.Error("nobody hears that it isn't written down")
	}
	if err := os.Rename(dir+".away", dir); err != nil {
		t.Fatal(err)
	}
	if err := (keepaway.File{Dir: dir}).Sync(t.Context(), f.pool, "acme"); err != nil || !has(`"192.0.2.8/32"`) {
		t.Errorf("it isn't made up for (%v)", err)
	}

	// Whoever opens this waits until somebody writes to it, as with a network drive that doesn't answer.
	if err := os.Rename(name, name+".before"); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(name, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, took := exclude("192.0.2.9"); took > noteFor+5*time.Second {
		t.Errorf("with a disk that doesn't answer, an exclusion takes %s", took)
	}
	if _, took := exclude("192.0.2.10"); took > noteFor {
		t.Errorf("the next one waits for that disk, too: %s", took)
	}
	pipe, err := os.OpenFile(name, os.O_WRONLY, 0) //nolint:gosec // it's this test's own
	if err != nil {
		t.Fatal(err)
	}
	if err := pipe.Close(); err != nil {
		t.Fatal(err)
	}
	for start := time.Now(); !has(`"192.0.2.10/32"`); time.Sleep(20 * time.Millisecond) {
		if time.Since(start) > 20*time.Second {
			t.Fatal("once the disk answers again, nobody writes down what's new")
		}
	}
}

// After a restore, the database only knows the keys that an eye or a worker had before it enrolled again. Nobody has shut it out.
func TestIntegrationWhatEnrolledAgainSinceTheBackup(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App, withKey(t))
	f.networks()
	f.enrolled("acme", "east")
	owner := func(sql string) {
		t.Helper()
		if _, err := d.Owner(t).Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	f.exec(`INSERT INTO workers (org_id, worker_id, name) VALUES ('acme', 'w', 'Worker')`)
	f.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey) VALUES ('acme', 'w', 'U' || repeat('C', 55))`)
	b := f.as("acme-admin")
	is := func(when string, state apiv1.EyeState, problem string, worker apiv1.WorkerState) {
		t.Helper()
		eye := call(t, b.eyes().GetEye, &apiv1.GetEyeRequest{EyeId: "east"}).GetEye()
		if says := strings.Join(eye.GetProblems(), " "); eye.GetState() != state || (eye.GetRevokedAt() != nil) != (state == apiv1.EyeState_EYE_STATE_REVOKED) || !strings.Contains(says, problem) {
			t.Errorf("%s, the eye is %s, shut out %v: %s", when, eye.GetState(), eye.GetRevokedAt(), says)
		}
		for _, w := range call(t, b.workers().ListWorkers, &apiv1.ListWorkersRequest{}).GetWorkers() {
			if w.GetState() != worker || (w.GetRevokedAt() != nil) != (worker == apiv1.WorkerState_WORKER_STATE_REVOKED) {
				t.Errorf("%s, the worker is %s, shut out %v", when, w.GetState(), w.GetRevokedAt())
			}
		}
	}
	f.exec(`UPDATE eye_keys SET revoked_at = now()`)
	f.exec(`UPDATE worker_keys SET revoked_at = now()`)
	is("once somebody has shut them out", apiv1.EyeState_EYE_STATE_REVOKED, "", apiv1.WorkerState_WORKER_STATE_REVOKED)
	owner(`UPDATE eye_keys SET enrolled_again = true`) // only a restore says that
	owner(`UPDATE worker_keys SET enrolled_again = true`)
	is("if they've enrolled again since the backup", apiv1.EyeState_EYE_STATE_OFFLINE, "enroll it again", apiv1.WorkerState_WORKER_STATE_NOT_ENROLLED)
}

// restored has a network wait as a restore does, because these logins and eyes aren't its own any more.
func (y *yard) restored(id, logins, eyes string) {
	y.t.Helper()
	y.exec(`UPDATE management_networks SET reads_since = NULL, v2c_sent_by_itself_since = NULL, outdated_logins = $2::text::text[], outdated_eyes = $3::text::text[] WHERE management_network_id = $1`, id, "{"+logins+"}", "{"+eyes+"}")
}

// waits is what's old about a network, whether it goes on, whether it sends its community string right now, and whether it does so at all.
func (y *yard) waits(what, id, want string) {
	y.t.Helper()
	if got := y.one(`SELECT concat(outdated, ' ', reads_since IS NOT NULL, ' ', v2c_sent_by_itself_since IS NOT NULL, ' ', sends_v2c) FROM management_networks WHERE management_network_id = $1`, id); got != want {
		y.t.Errorf("%s, the network is %q, want %q", what, got, want)
	}
}

// If the backup has an older login for a network, or doesn't know its eye, nothing new is read there, also an hour later. It goes on by itself once
// somebody has entered that login again, or changed the network.
func TestIntegrationANetworkWithALoginFromBeforeTheBackup(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	add := func(cidr string) string {
		return call(t, y.s.AddManagementNetworks, &apiv1.AddManagementNetworksRequest{Login: &apiv1.AddManagementNetworksRequest_LoginId{LoginId: y.login}, Networks: []*apiv1.AddManagementNetworksRequest_Network{{Cidr: cidr, AddressSpaceId: "lan"}}}).GetNetworks()[0].GetManagementNetworkId()
	}
	old, other, pressed := add("10.0.0.0/24"), add("10.0.1.0/24"), add("10.0.2.0/24")
	add("10.0.3.0/24")
	y.exec(`UPDATE management_networks SET reads_since = NULL`)
	y.restored(old, y.login, "")
	y.restored(other, "", "east")
	y.restored(pressed, "", "east")
	y.clock.advance(time.Hour + time.Minute)
	y.tend()
	is := func(when string, first, second, third string) {
		t.Helper()
		y.are(when, "10.0.0.0/24 with Gear because of "+first, "10.0.1.0/24 with Gear because of "+second, "10.0.2.0/24 with Gear because of "+third, "10.0.3.0/24 with Gear because of ")
	}
	const waits = ", waits"
	is("an hour after the restore", waits, waits, waits)

	y.exec(`UPDATE sessions SET confirmed_at = $1`, y.clock.now())
	refused(t, "a short passphrase, though new gear gets it then", y.s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: y.login, Name: "Gear", Access: v3("another")}, connect.CodeInvalidArgument, "can be guessed")
	call(t, y.s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: y.login, Name: "Gear", Access: v3("another"), ShortPassphrasesAccepted: true})
	y.tend()
	is("once somebody has entered the login again", "", waits, waits)

	for _, m := range call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks() {
		if m.GetManagementNetworkId() == other {
			call(t, y.s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: other, Settings: m.GetSettings(), Revision: m.GetRevision()})
		}
	}
	call(t, y.s.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: pressed})
	y.tend()
	is("once somebody has saved one, and had gear looked for in the other", "", "", "")
}

// Panoptes changes a network by itself with what's set up there. The login of a backup goes on being an old one for as long as anything has it, and the
// community string isn't forgotten meanwhile.
func TestIntegrationAnOldLoginStaysOneWhenSomethingElseChanges(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	y.hasRange("10.0.0.0/24")
	login := func(name string, a *apiv1.SnmpAccess) string {
		return call(t, y.s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: name, Access: a}).GetLogin().GetLoginId()
	}
	shared := func(id string) *apiv1.SnmpAccess {
		return &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: id}}
	}
	community, third := login("Community", v2c("for reading", nil)), login("Third", v3("third"))
	tend := func() {
		t.Helper()
		y.exec(`UPDATE infrastructure_snmp SET withheld = ''`)
		y.clock.advance(time.Minute)
		y.tend()
	}
	one := y.byHand("sw-one", "10.0.0.1", shared(y.login), true)
	y.byHand("sw-two", "10.0.0.2", shared(community), true)
	three := y.byHand("sw-three", "10.0.0.3", shared(third), true)
	tend()
	id := y.one(`SELECT management_network_id FROM management_networks`)
	y.waits("before", id, " t t t")

	y.restored(id, y.login, "")
	y.exec(`UPDATE infrastructure_devices SET out_of_service_at = $2, poller_eye_id = NULL WHERE infrastructure_device_id = $1`, three, y.clock.now())
	tend()
	tend()
	if got := y.one(`SELECT count(*)::text FROM management_network_logins`); got != "2" {
		t.Errorf("the network has %s logins, though a switch is out of service, so this shows nothing", got)
	}
	y.waits("once a switch with another login is out of service", id, "login f f t")

	y.exec(`UPDATE infrastructure_snmp SET login_id = $2 WHERE infrastructure_device_id = $1`, one, third)
	tend()
	tend()
	y.waits("once nothing has the old one any more", id, " t t t")
}

// Whoever has gear looked for again, saves the network or enters a login doesn't say more than that.
func TestIntegrationWhatEndsAnOldLogin(t *testing.T) {
	t.Parallel()
	y := aloneYard(t)
	login := func(name string, a *apiv1.SnmpAccess) string {
		return call(t, y.s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: name, Access: a}).GetLogin().GetLoginId()
	}
	community, second := login("Community", v2c("for reading", nil)), login("Second", longV3())
	add := func(login, cidr string) *apiv1.ManagementNetwork {
		return call(t, y.s.AddManagementNetworks, &apiv1.AddManagementNetworksRequest{Login: &apiv1.AddManagementNetworksRequest_LoginId{LoginId: login}, Networks: []*apiv1.AddManagementNetworksRequest_Network{{Cidr: cidr, AddressSpaceId: "lan"}}}).GetNetworks()[0]
	}
	save := func(id string, change func(*apiv1.ManagementNetworkSettings)) error {
		for _, m := range call(t, y.s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks() {
			if m.GetManagementNetworkId() == id {
				change(m.GetSettings())
				_, err := y.s.UpdateManagementNetwork(t.Context(), connect.NewRequest(&apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: id, Settings: m.GetSettings(), Revision: m.GetRevision()}))
				return err
			}
		}
		t.Fatalf("there's no network %s", id)
		return nil
	}

	off := add(community, "10.0.1.0/24").GetManagementNetworkId()
	if err := save(off, func(set *apiv1.ManagementNetworkSettings) { set.ReadV2CByItself = false }); err != nil {
		t.Fatal(err)
	}
	y.restored(off, "", "east")
	call(t, y.s.LeaveManagementNetworkAlone, &apiv1.LeaveManagementNetworkAloneRequest{ManagementNetworkId: off})
	y.waits("once somebody has gear looked for, who had turned the community string off", off, " t f f")

	both := add(y.login, "10.0.2.0/24").GetManagementNetworkId()
	if err := save(both, func(set *apiv1.ManagementNetworkSettings) { set.LoginIds = append(set.LoginIds, second) }); err != nil {
		t.Fatal(err)
	}
	y.restored(both, y.login+","+second, "")
	enter := func(id, name string) {
		t.Helper()
		call(t, y.s.UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: id, Name: name, Access: v3("another"), ShortPassphrasesAccepted: true})
		y.tend()
	}
	enter(y.login, "Gear")
	y.waits("once somebody has entered one of two old logins", both, "login f f f")
	enter(second, "Second")
	y.waits("once somebody has entered both", both, " t f f")

	saved := add(y.login, "10.0.3.0/24").GetManagementNetworkId()
	y.restored(saved, "", "east")
	y.exec(`UPDATE sessions SET confirmed_at = 'epoch'`)
	if err := save(saved, func(*apiv1.ManagementNetworkSettings) {}); !needsConfirmation(err) {
		t.Errorf("a network with an old eye is saved, and nobody is asked for the password: %v", err)
	}
	y.waits("after that", saved, "eye f f f")
}

// Leaving something alone in a network with an old login isn't a word for that login. Having something read is.
func TestIntegrationLeavingGearAloneKeepsAnOldLoginOut(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.restored(y.id, y.login, "")
	y.there(1, "10.0.0.1", true)
	y.answers("10.0.0.1", engineNo(1))
	y.press(y.list(), "10.0.0.1")
	if got := y.one(`SELECT wanted FROM gear_choices`); got != "leave" {
		t.Errorf("what was to be left alone is to %s", got)
	}
	y.waits("once somebody has left something alone", y.id, "login f f f")
	y.there(2, "10.0.0.2", true)
	y.answers("10.0.0.2", engineNo(2))
	y.press(y.list())
	y.waits("once somebody has had something read", y.id, " t f f")
}

// After a restore, a switch that somebody has brought back since the backup can have its old login, and that isn't sent. It's over once somebody enters
// the login again.
func TestIntegrationALoginFromBeforeTheBackup(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.enrolled("acme", "east")
	s := f.as("acme-admin").infrastructure()
	is := func(when, want string, why mayuse.Reason) {
		t.Helper()
		var got string
		if err := f.pool.QueryRow(t.Context(), `SELECT concat(login_since IS NOT NULL, ' ', login_outdated) FROM infrastructure_snmp`).Scan(&got); err != nil || got != want {
			t.Errorf("%s, when it was entered and whether it's an old one is %q, want %q (%v)", when, got, want, err)
		}
		facts, err := mayuse.Facts(t.Context(), f.pool, "acme", "east")
		if err != nil || len(facts) != 1 || (mayuse.May(facts[0].Asked) == mayuse.OldLogin) != (why == mayuse.OldLogin) {
			t.Errorf("%s: %+v (%v)", when, facts, err)
		}
	}
	id := call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.1"), Access: v3("reader")}).GetDevice().GetInfrastructureDeviceId()
	is("once somebody has entered it", "t f", mayuse.Yes)
	f.exec(`UPDATE infrastructure_snmp SET login_outdated = true`)
	is("after a restore", "t t", mayuse.OldLogin)
	call(t, s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("east", "Core", "10.0.0.1"), Access: v3("other")})
	is("once somebody has entered it again", "t f", mayuse.Yes)
}
