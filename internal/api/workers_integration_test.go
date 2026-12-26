//go:build integration

package api

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
)

func (b *browser) workers() apiv1connect.WorkerServiceClient {
	return apiv1connect.NewWorkerServiceClient(b, b.f.web.URL)
}

// worker returns one from the list, or nil.
func (b *browser) worker(id string) *apiv1.Worker {
	b.f.t.Helper()
	for _, w := range call(b.f.t, b.workers().ListWorkers, &apiv1.ListWorkersRequest{}).GetWorkers() {
		if w.GetWorkerId() == id {
			return w
		}
	}
	return nil
}

func spaceNames(w *apiv1.Worker) string {
	var names []string
	for _, a := range w.GetAddressSpaces() {
		names = append(names, a.GetId()+"="+a.GetName())
	}
	return strings.Join(names, " ")
}

func TestIntegrationWorkersTakeAnAdministrator(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.exec(`INSERT INTO workers (org_id, worker_id, name) VALUES ('acme', 'w1', 'Scanner')`)
	for name, code := range map[string]connect.Code{"acme-member": connect.CodePermissionDenied, "": connect.CodeUnauthenticated} {
		b := f.browser()
		if name != "" {
			b = f.as(name)
		}
		w := b.workers()
		refused(t, "the list for "+name, w.ListWorkers, &apiv1.ListWorkersRequest{}, code, "")
		refused(t, "a new one by "+name, w.CreateWorker, &apiv1.CreateWorkerRequest{Name: "x"}, code, "")
		refused(t, "a token for "+name, w.CreateWorkerToken, &apiv1.CreateWorkerTokenRequest{WorkerId: "w1"}, code, "")
		refused(t, "a change by "+name, w.UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: "w1", Name: "x"}, code, "")
		refused(t, "revoking by "+name, w.RevokeWorker, &apiv1.RevokeWorkerRequest{WorkerId: "w1"}, code, "")
	}
}

// installation is one that workers can enroll with, and its administrator.
func installation(t *testing.T) (*enrolltest.Installation, *browser) {
	t.Helper()
	i := enrolltest.Start(t, enrolltest.Options{})
	f := newFixtureOn(t, i.DB.App, func(c *Config) { c.now = time.Now }, withCA(i.CA.Cert))
	hash, err := newPasswords(cheap).hash(t.Context(), password)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'admin', 'acme-admin', 'admin', $1)`, hash)
	return i, f.as("acme-admin")
}

// A worker with too many address spaces would get no JWT, and stay away without a word. So whoever assigns
// them hears of it, and nothing changes.
func TestIntegrationTooManyAddressSpaces(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), withCA(enrolltest.NewCA(t).Cert))
	f.networks()
	b := f.as("acme-admin")
	var most []string
	for n := range permissions.MaxSpaces + 1 {
		id := fmt.Sprintf("space%d", n)
		f.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', $1, $1)`, id)
		most = append(most, id)
	}
	tooMany, most := most, most[1:]
	const says = "a worker can have 20 address spaces at most; add another worker for the others"
	refused(t, "a new worker with too many", b.workers().CreateWorker, &apiv1.CreateWorkerRequest{Name: "Scanner", AddressSpaceIds: tooMany}, connect.CodeInvalidArgument, says)
	id := call(t, b.workers().CreateWorker, &apiv1.CreateWorkerRequest{Name: "Scanner", AddressSpaceIds: append(most, most[0])}).GetWorker().GetWorkerId()
	refused(t, "one more", b.workers().UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: id, Name: "Renamed", AddressSpaceIds: tooMany}, connect.CodeInvalidArgument, says)
	if w := b.worker(id); w.GetName() != "Scanner" || len(w.GetAddressSpaces()) != permissions.MaxSpaces {
		t.Errorf("after that, %s has %d address spaces, want %d as before", w.GetName(), len(w.GetAddressSpaces()), permissions.MaxSpaces)
	}
}

// A worker's whole life, with the program's own code at the other end.
func TestIntegrationWorkerLifecycle(t *testing.T) {
	t.Parallel()
	i, b := installation(t)
	state := func(id string) apiv1.WorkerState { t.Helper(); return b.worker(id).GetState() }

	made := call(t, b.workers().CreateWorker, &apiv1.CreateWorkerRequest{Name: " Scanner ", AddressSpaceIds: []string{"home"}, Minutes: 30})
	id := made.GetWorker().GetWorkerId()
	if w := made.GetWorker(); w.GetName() != "Scanner" || spaceNames(w) != "home=Home" || w.GetState() != apiv1.WorkerState_WORKER_STATE_NOT_ENROLLED ||
		!w.GetTokenExpiresAt().AsTime().Equal(made.GetToken().GetExpiresAt().AsTime()) {
		t.Errorf("the new worker is %v", w)
	}
	if made.GetToken().GetServerUrl() != "https://panoptes.example:8444" {
		t.Errorf("it's to enroll at %q", made.GetToken().GetServerUrl())
	}
	if d := time.Until(made.GetToken().GetExpiresAt().AsTime()); d < 25*time.Minute || d > 31*time.Minute {
		t.Errorf("its token is good for %s, want half an hour", d)
	}

	enroll := func(dir, secret string) (*client.Worker, error) {
		if _, err := client.EnrollWorker(t.Context(), client.WorkerRequest{Dir: dir, Server: i.URL, Token: secret}); err != nil {
			return nil, err
		}
		return client.OpenWorker(dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}
	w, err := enroll(t.TempDir(), made.GetToken().GetSecret())
	if err != nil {
		t.Fatal(err)
	}
	if got := b.worker(id); got.GetState() != apiv1.WorkerState_WORKER_STATE_WAITING || got.GetTokenExpiresAt() != nil || got.GetEnrolledAt() == nil {
		t.Errorf("once it has enrolled: %v", got)
	}
	// What it's told follows from what was changed here.
	problem := "its rules are missing\x1b[2J"
	told := func() client.Limits {
		t.Helper()
		limits, err := w.Check(t.Context(), client.Report{Version: "1.2.3", Jobs: 2, GuardProblem: problem})
		if err != nil {
			t.Fatal(err)
		}
		return limits
	}
	if l := told(); len(l) != 1 || l["home"] == nil {
		t.Errorf("it's told %v", l)
	}
	if got := b.worker(id); got.GetState() != apiv1.WorkerState_WORKER_STATE_ONLINE || got.GetSoftwareVersion() != "1.2.3" || got.GetScanning() != 2 || got.GetLastHeardAt() == nil || got.GetTooOld() {
		t.Errorf("once it has asked: %v", got)
	} else if got.GetGuardProblem() != "its rules are missing[2J" {
		t.Errorf("about its host's guard, it says %q", got.GetGuardProblem())
	}
	problem = ""
	if told(); b.worker(id).GetGuardProblem() != "" {
		t.Errorf("once the guard is there again: %q", b.worker(id).GetGuardProblem())
	}
	changed := call(t, b.workers().UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: id, Name: "Scanner 2", AddressSpaceIds: []string{"dmz", "dmz"}}).GetWorker()
	if changed.GetName() != "Scanner 2" || spaceNames(changed) != "dmz=DMZ" {
		t.Errorf("after the change: %v", changed)
	}
	if l := told(); len(l) != 1 || l["dmz"] == nil {
		t.Errorf("then it's told %v", l)
	}

	// Moving to another host.
	again := call(t, b.workers().CreateWorkerToken, &apiv1.CreateWorkerTokenRequest{WorkerId: id})
	if again.GetWorker().GetState() != apiv1.WorkerState_WORKER_STATE_ONLINE || again.GetWorker().GetTokenExpiresAt() == nil {
		t.Errorf("a new token does something to the worker already: %v", again.GetWorker())
	}
	moved, err := enroll(t.TempDir(), again.GetToken().GetSecret())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Check(t.Context(), client.Report{Version: "1.2.3", Jobs: 0}); !errors.Is(err, client.ErrRevoked) {
		t.Errorf("the old host still gets an answer: %v", err)
	}
	if state(id) != apiv1.WorkerState_WORKER_STATE_WAITING {
		t.Errorf("what the old host said counts for the new one: %v", b.worker(id))
	}

	// Revoking it takes every token with it.
	spare := call(t, b.workers().CreateWorkerToken, &apiv1.CreateWorkerTokenRequest{WorkerId: id})
	call(t, b.workers().RevokeWorker, &apiv1.RevokeWorkerRequest{WorkerId: id})
	if _, err := moved.Check(t.Context(), client.Report{Version: "1.2.3", Jobs: 0}); !errors.Is(err, client.ErrRevoked) {
		t.Errorf("a revoked worker gets an answer: %v", err)
	}
	if _, err := enroll(t.TempDir(), spare.GetToken().GetSecret()); err == nil {
		t.Error("a revoked worker's token still works")
	}
	if got := b.worker(id); got.GetState() != apiv1.WorkerState_WORKER_STATE_REVOKED || got.GetRevokedAt() == nil || got.GetTokenExpiresAt() != nil {
		t.Errorf("once it's revoked: %v", got)
	}
	refused(t, "revoking it twice", b.workers().RevokeWorker, &apiv1.RevokeWorkerRequest{WorkerId: id}, connect.CodeFailedPrecondition, "already")
	back := call(t, b.workers().CreateWorkerToken, &apiv1.CreateWorkerTokenRequest{WorkerId: id})
	if _, err := enroll(t.TempDir(), back.GetToken().GetSecret()); err != nil {
		t.Errorf("it can't come back: %v", err)
	}
	if state(id) != apiv1.WorkerState_WORKER_STATE_WAITING {
		t.Errorf("once it's back: %v", b.worker(id))
	}

	// One that never enrolled has only its token to lose.
	never := call(t, b.workers().CreateWorker, &apiv1.CreateWorkerRequest{Name: "Never"})
	call(t, b.workers().RevokeWorker, &apiv1.RevokeWorkerRequest{WorkerId: never.GetWorker().GetWorkerId()})
	if _, err := enroll(t.TempDir(), never.GetToken().GetSecret()); err == nil {
		t.Error("a token that was taken back works")
	}
	refused(t, "with nothing left to revoke", b.workers().RevokeWorker, &apiv1.RevokeWorkerRequest{WorkerId: never.GetWorker().GetWorkerId()}, connect.CodeFailedPrecondition, "never enrolled")
}

func TestIntegrationWorkerRequests(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withCA(enrolltest.NewCA(t).Cert))
	f.networks()
	w := f.as("acme-admin").workers()
	first := call(t, w.CreateWorker, &apiv1.CreateWorkerRequest{Name: "Scanner", AddressSpaceIds: []string{"lan", "lab"}}).GetWorker()
	if spaceNames(first) != "lab=acme Lab lan=acme LAN" {
		t.Errorf("it's for %q", spaceNames(first))
	}
	second := call(t, w.CreateWorker, &apiv1.CreateWorkerRequest{Name: "Other"}).GetWorker()

	refused(t, "no name", w.CreateWorker, &apiv1.CreateWorkerRequest{Name: " "}, connect.CodeInvalidArgument, "name")
	refused(t, "a name that's taken", w.CreateWorker, &apiv1.CreateWorkerRequest{Name: "Scanner"}, connect.CodeAlreadyExists, "Scanner")
	refused(t, "no such address space", w.CreateWorker, &apiv1.CreateWorkerRequest{Name: "x", AddressSpaceIds: []string{"lan", "moon"}}, connect.CodeNotFound, "address space")
	refused(t, "a token for too long", w.CreateWorker, &apiv1.CreateWorkerRequest{Name: "x", Minutes: maxTokenMinutes + 1}, connect.CodeInvalidArgument, "7 days")
	refused(t, "another token for too long", w.CreateWorkerToken, &apiv1.CreateWorkerTokenRequest{WorkerId: first.GetWorkerId(), Minutes: maxTokenMinutes + 1}, connect.CodeInvalidArgument, "7 days")
	refused(t, "renaming it to nothing", w.UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: first.GetWorkerId()}, connect.CodeInvalidArgument, "name")
	refused(t, "renaming it to another's", w.UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: second.GetWorkerId(), Name: "Scanner"}, connect.CodeAlreadyExists, "Scanner")
	refused(t, "an address space that isn't there", w.UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: first.GetWorkerId(), Name: "Scanner", AddressSpaceIds: []string{"moon"}}, connect.CodeNotFound, "address space")
	for _, id := range []string{"", "nobody"} {
		refused(t, "a token for nobody", w.CreateWorkerToken, &apiv1.CreateWorkerTokenRequest{WorkerId: id}, connect.CodeNotFound, "worker")
		refused(t, "changing nobody", w.UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: id, Name: "x"}, connect.CodeNotFound, "worker")
		refused(t, "revoking nobody", w.RevokeWorker, &apiv1.RevokeWorkerRequest{WorkerId: id}, connect.CodeNotFound, "worker")
	}
	// What was refused has left nothing behind.
	if list := call(t, w.ListWorkers, &apiv1.ListWorkersRequest{}).GetWorkers(); len(list) != 2 || list[0].GetName() != "Other" || spaceNames(list[1]) != "lab=acme Lab lan=acme LAN" {
		t.Errorf("in the end, there are %v", list)
	}

	// Another organization has none of this.
	other := f.as("other-admin").workers()
	if list := call(t, other.ListWorkers, &apiv1.ListWorkersRequest{}).GetWorkers(); len(list) != 0 {
		t.Errorf("another organization sees %v", list)
	}
	refused(t, "another organization's worker", other.UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: first.GetWorkerId(), Name: "x"}, connect.CodeNotFound, "worker")
	refused(t, "another organization's worker", other.CreateWorkerToken, &apiv1.CreateWorkerTokenRequest{WorkerId: first.GetWorkerId()}, connect.CodeNotFound, "worker")
	refused(t, "another organization's worker", other.RevokeWorker, &apiv1.RevokeWorkerRequest{WorkerId: first.GetWorkerId()}, connect.CodeNotFound, "worker")

	bare := newFixture(t)
	bare.networks()
	refused(t, "without a certificate", bare.as("acme-admin").workers().CreateWorker, &apiv1.CreateWorkerRequest{Name: "x"}, connect.CodeFailedPrecondition, "PANOPTES_ENROLL_CA")
}

func TestIntegrationWorkerStates(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	now := f.clock.now()
	const never = -1
	add := func(name string, heard, enrolled, revoked time.Duration) {
		t.Helper()
		ago := func(d time.Duration) *time.Time {
			if d == never {
				return nil
			}
			at := now.Add(-d)
			return &at
		}
		id := strings.ReplaceAll(name, " ", "-")
		f.exec(`INSERT INTO workers (org_id, worker_id, name, checked_at, program_version, jobs, guard_problem) VALUES ('acme', $1, $2, $3, 'v1', 3, 'missing')`, id, name, ago(heard))
		if enrolled != never {
			_, nkey := natstest.NewUser(t)
			f.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey, enrolled_at, revoked_at) VALUES ('acme', $1, $2, $3, $4)`, id, nkey, ago(enrolled), ago(revoked))
		}
	}
	add("new", never, never, never)
	add("fresh", never, time.Minute, never)
	add("moved", time.Hour, time.Minute, never)
	add("busy", 74*time.Second, time.Hour, never)
	add("quiet", 76*time.Second, time.Hour, never)
	add("a former one", time.Second, time.Hour, time.Second)
	// These were written while the server's clock was ahead.
	add("early", time.Second, -time.Hour, never)
	add("late", -time.Hour, time.Hour, never)
	// Only the newest key counts.
	_, old := natstest.NewUser(t)
	f.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey, enrolled_at, revoked_at) VALUES ('acme', 'busy', $1, $2, $2)`, old, now.Add(-24*time.Hour))

	var got []string
	for _, w := range call(t, f.as("acme-admin").workers().ListWorkers, &apiv1.ListWorkersRequest{}).GetWorkers() {
		line := w.GetName() + ": " + strings.ToLower(strings.TrimPrefix(w.GetState().String(), "WORKER_STATE_"))
		if w.GetScanning() > 0 {
			line += ", scanning"
		}
		if (w.GetGuardProblem() != "") != (w.GetScanning() > 0) { // both are only about right now
			t.Errorf("%s says about its host's guard: %q", w.GetName(), w.GetGuardProblem())
		}
		got = append(got, line)
	}
	want := "busy: online, scanning; early: online, scanning; fresh: waiting; late: offline; moved: waiting; new: not_enrolled; quiet: offline; a former one: revoked"
	if text := strings.Join(got, "; "); text != want {
		t.Errorf("got  %s\nwant %s", text, want)
	}
}

// What an administrator excludes reaches a worker with its next question.
func TestIntegrationAnExclusionReachesAWorker(t *testing.T) {
	t.Parallel()
	i, b := installation(t)
	dir := t.TempDir()
	token := call(t, b.workers().CreateWorker, &apiv1.CreateWorkerRequest{Name: "Scanner", AddressSpaceIds: []string{"home"}}).GetToken()
	if _, err := client.EnrollWorker(t.Context(), client.WorkerRequest{Dir: dir, Server: i.URL, Token: token.GetSecret()}); err != nil {
		t.Fatal(err)
	}
	w, err := client.OpenWorker(dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	excluded := func(want ...netip.Prefix) {
		t.Helper()
		limits, err := w.Check(t.Context(), client.Report{Version: "", Jobs: 0})
		if err != nil {
			t.Fatal(err)
		}
		if got := limits["home"]; len(got) != len(want) || len(want) > 0 && got[0] != want[0] {
			t.Errorf("it leaves %v alone, want %v", got, want)
		}
	}
	excluded()
	made := call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "192.0.2.9"}).GetExclusion()
	excluded(netip.MustParsePrefix("192.0.2.9/32"))
	call(t, b.settings().DeleteExclusion, &apiv1.DeleteExclusionRequest{ExclusionId: made.GetExclusionId()})
	excluded()
}

// A worker's sites, who may set them, and how far the scans are at each.
func TestIntegrationAWorkersSites(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withCA(enrolltest.NewCA(t).Cert))
	f.networks()
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'harbor', 'Harbor', 'lan')`)
	f.exec(`INSERT INTO workers (org_id, worker_id, name, checked_at, places) VALUES ('acme', 'w1', 'Scanner', $1, 4)`, f.clock.now())
	f.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey, enrolled_at) VALUES ('acme', 'w1', 'U' || repeat('A', 55), $1)`, f.clock.now().Add(-time.Hour))
	b := f.as("acme-admin")
	set := func(sites ...string) *apiv1.Worker {
		t.Helper()
		return call(t, b.workers().UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: "w1", Name: "Scanner", AddressSpaceIds: []string{"lan"}, Sites: &apiv1.WorkerSites{SiteIds: sites}}).GetWorker()
	}
	w := set("harbor", "hq")
	if len(w.GetSites()) != 2 || w.GetSites()[1].GetName() != "Harbor" || !w.GetIgnoresSites() {
		t.Errorf("with sites that its version doesn't know: %v", w)
	}
	f.exec(`SELECT note_worker_sites('U' || repeat('A', 55), true, '')`) // what the enrollment endpoint does when it says so
	if w := set("harbor"); len(w.GetSites()) != 1 || w.GetIgnoresSites() {
		t.Errorf("with one site: %v", w)
	}
	// Somebody only gives it another name, with a page or a program from before there were sites.
	if w := call(t, b.workers().UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: "w1", Name: "Scanner 1", AddressSpaceIds: []string{"lan"}}).GetWorker(); len(w.GetSites()) != 1 {
		t.Errorf("without a word about its sites, it has %v", w.GetSites())
	}
	refused(t, "a site of nobody", b.workers().UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: "w1", Name: "Scanner", Sites: &apiv1.WorkerSites{SiteIds: []string{"x"}}}, connect.CodeNotFound, "no such site")
	var many []string
	for i := range 51 {
		many = append(many, fmt.Sprint("x", i))
	}
	refused(t, "too many", b.workers().UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: "w1", Name: "Scanner", Sites: &apiv1.WorkerSites{SiteIds: many}}, connect.CodeInvalidArgument, "50 sites at most")
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) SELECT 'acme', 'many' || i, 'Many ' || i, 'lan' FROM generate_series(1, 33) i`)
	f.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'second', 'Second')`)
	many = nil
	for i := range 33 {
		many = append(many, fmt.Sprint("many", i+1))
	}
	refused(t, "33 sites in two address spaces", b.workers().UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: "w1", Name: "Scanner 1", AddressSpaceIds: []string{"lan", "second"}, Sites: &apiv1.WorkerSites{SiteIds: many}},
		connect.CodeInvalidArgument, "add a second worker")
	refused(t, "a new one with those", b.workers().CreateWorker, &apiv1.CreateWorkerRequest{Name: "Large", AddressSpaceIds: []string{"lan", "second"}, SiteIds: many}, connect.CodeInvalidArgument, "add a second worker")
	call(t, b.workers().UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: "w1", Name: "Scanner 1", AddressSpaceIds: []string{"lan"}, Sites: &apiv1.WorkerSites{SiteIds: many}})
	refused(t, "another address space on top", b.workers().UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: "w1", Name: "Scanner 1", AddressSpaceIds: []string{"lan", "second"}}, connect.CodeInvalidArgument, "add a second worker")
	call(t, b.workers().UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: "w1", Name: "Scanner 1", AddressSpaceIds: []string{"lan"}, Sites: &apiv1.WorkerSites{SiteIds: []string{"harbor"}}})
	refused(t, "deleting its site", b.settings().DeleteSite, &apiv1.DeleteSiteRequest{SiteId: "harbor"}, connect.CodeFailedPrecondition, "a worker still uses this site")
	made := call(t, b.workers().CreateWorker, &apiv1.CreateWorkerRequest{Name: "New", AddressSpaceIds: []string{"lan"}, SiteIds: []string{"hq"}}).GetWorker()
	if len(made.GetSites()) != 1 || made.GetSites()[0].GetId() != "hq" || made.GetIgnoresSites() {
		t.Errorf("a new one: %v", made)
	}

	f.device("acme", "d1", "active")
	f.exec(`UPDATE devices SET site_id = 'harbor' WHERE device_id = 'd1'`)
	f.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) VALUES ('acme', 'd1', 'lan', $1, 'scheduled')`, f.clock.now().Add(-time.Minute))
	var harbor *apiv1.SiteScans
	for _, s := range call(t, b.workers().ListScansBySite, &apiv1.ListScansBySiteRequest{}).GetSites() {
		if s.GetSite().GetId() == "harbor" {
			harbor = s
		}
	}
	if harbor.GetDevices() != 1 || harbor.GetWaiting() != 1 || harbor.GetWaitingSince() == nil || !harbor.GetOwnWorkers() || len(harbor.GetInCharge()) != 1 || harbor.GetInCharge()[0].GetName() != "Scanner 1" {
		t.Errorf("harbor: %v", harbor)
	}
	refused(t, "a member", f.as("acme-member").workers().ListScansBySite, &apiv1.ListScansBySiteRequest{}, connect.CodePermissionDenied, "")
	for _, s := range call(t, f.as("other-admin").workers().ListScansBySite, &apiv1.ListScansBySiteRequest{}).GetSites() {
		if s.GetDevices() > 0 || s.GetSite().GetId() == "harbor" || len(s.GetInCharge()) > 0 {
			t.Errorf("another organization sees %v", s)
		}
	}
}

// A worker whose firewall guard only lets it into networks at some sites is for those, and nobody has to say so. It goes with what the guard opens, until
// somebody chooses its sites.
func TestIntegrationAWorkerFollowsItsGuard(t *testing.T) {
	t.Parallel()
	ca := enrolltest.NewCA(t).Cert
	d := dbtest.New(t)
	f, owner := newFixtureOn(t, d.App, withCA(ca)), d.Owner(t)
	f.networks()
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'mill', 'Mill', 'lan'), ('acme', 'depot', 'Depot', 'lan')`)
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'r1', 'hq', 'lan', 'east', 'attached', '192.0.2.0/24', 'vlan10'), ('acme', 'r2', 'mill', 'lan', 'east', 'attached', '198.51.100.0/24', 'vlan20'),
		('acme', 'r3', 'depot', 'lan', 'east', 'attached', '203.0.113.0/24', 'vlan30')`)
	b := f.as("acme-admin")
	// opens is what the guard of a worker lets it into now, in the worker's words.
	opens := func(id string, networks ...string) {
		t.Helper()
		f.exec(`SELECT note_guard_reach(nkey, jsonb_build_object('host', 'scanner', 'only', true, 'open',
			(SELECT jsonb_agg(jsonb_build_object('network', n, 'interface', 'eth0')) FROM unnest($2::text[]) n))) FROM worker_keys WHERE worker_id = $1`, id, networks)
	}
	// settles has what the guard of a worker says be from some time ago. The database goes by another clock than this test.
	settles := func(id string, ago time.Duration) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), `UPDATE workers SET guard_reach_at = $2 WHERE worker_id = $1`, id, f.clock.now().Add(-ago)); err != nil {
			t.Fatal(err)
		}
	}
	// comes adds a worker, which then says for the first time where it gets to.
	comes := func(name, open string, sites ...string) string {
		t.Helper()
		id := call(t, b.workers().CreateWorker, &apiv1.CreateWorkerRequest{Name: name, AddressSpaceIds: []string{"lan"}, SiteIds: sites}).GetWorker().GetWorkerId()
		_, nkey := natstest.NewUser(t)
		f.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey, enrolled_at) VALUES ('acme', $1, $2, $3)`, id, nkey, f.clock.now())
		f.exec(`SELECT note_worker_sites($1, true, '')`, nkey)
		f.exec(`UPDATE workers SET checked_at = $2 WHERE worker_id = $1`, id, f.clock.now())
		opens(id, open)
		settles(id, 5*time.Minute)
		return id
	}
	look := func() {
		t.Helper()
		if err := f.srv.GiveSites(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	const chosen, itself, follows = "chosen", "by itself", "by itself, as its guard says"
	is := func(what, id, sites, how string) {
		t.Helper()
		for _, w := range call(t, b.workers().ListWorkers, &apiv1.ListWorkersRequest{}).GetWorkers() {
			if w.GetWorkerId() != id {
				continue
			}
			var names []string
			for _, l := range w.GetSites() {
				names = append(names, l.GetName())
			}
			got := chosen
			switch {
			case w.GetFollowsGuard():
				got = follows
			case w.GetSiteByItself():
				got = itself
			}
			if at := strings.Join(names, " "); at != sites || got != how || w.GetFollowsGuard() && !w.GetSiteByItself() {
				t.Errorf("%s: its sites are %q, %s; want %q, %s", what, at, got, sites, how)
			}
			return
		}
		t.Errorf("%s: it isn't there", what)
	}
	// logged compares the newest entry of the log of changes.
	entries := func() []*apiv1.AuditEntry {
		t.Helper()
		return call(t, b.audit().ListAuditEntries, &apiv1.ListAuditEntriesRequest{}).GetEntries()
	}
	logged := func(id, detail, before, after string) {
		t.Helper()
		e := entries()[0]
		if e.GetAction() != "worker.site_by_itself" || e.GetBy() != apiv1.AuditEntry_BY_NOBODY || e.GetObjectId() != id || len(e.GetDetails()) != 1 {
			t.Errorf("the log of changes says %v", e)
			return
		}
		d := e.GetDetails()[0]
		if d.GetName() != detail || d.GetChange().GetBefore() != before || d.GetValue()+d.GetChange().GetAfter() != after {
			t.Errorf("the log of changes says %v, want %s from %q to %q", d, detail, before, after)
		}
	}
	save := func(id, name string, sites ...string) {
		t.Helper()
		call(t, b.workers().UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: id, Name: name, AddressSpaceIds: []string{"lan"}, Sites: &apiv1.WorkerSites{SiteIds: sites}})
	}

	mine := comes("One", "198.51.100.0/24")
	is("before anybody has looked", mine, "", chosen)
	save(mine, "One at the mill") // that isn't about its sites
	settles(mine, 4*time.Minute)
	look()
	is("its host may still be starting", mine, "", chosen)
	settles(mine, 5*time.Minute)
	look()
	is("a new one", mine, "Mill", follows)
	logged(mine, "site", "", "Mill")
	opens(mine, "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/24")
	look()
	is("two more are open, and one of them is in no range", mine, "Depot Mill", itself)
	logged(mine, "sites", "Mill", "Depot, Mill")
	save(mine, "One at the mill")
	f.exec(`UPDATE workers SET site_choice = 'itself' WHERE worker_id = $1`, mine) // and all over again
	settles(mine, time.Hour)
	look()
	is("without any sites, one in doubt is a reason to wait", mine, "", chosen)
	opens(mine, "198.51.100.0/24")
	settles(mine, time.Hour)
	look()
	opens(mine, "198.51.100.0/24", "203.0.113.0/24")
	is("before anybody has looked again", mine, "Mill", itself)
	look()
	is("another site's network is open as well", mine, "Depot Mill", follows)
	logged(mine, "sites", "Mill", "Depot, Mill")
	n := len(entries())
	save(mine, "One", "mill", "depot")
	look()
	is("it got another name", mine, "Depot Mill", follows)
	if got := len(entries()); got != n+1 {
		t.Errorf("nothing but the name has changed, and there are %d new entries in the log", got-n)
	}
	opens(mine, "198.51.100.0/24", "10.0.0.0/24")
	look()
	is("one of them is in no range", mine, "Depot Mill", itself)
	settles(mine, time.Hour)
	look()
	is("that's still so an hour later", mine, "Depot Mill", itself)
	// An interface restarts, and its networks are gone for a moment.
	n = len(entries())
	opens(mine, "198.51.100.0/24")
	settles(mine, 4*time.Minute)
	look()
	is("one of them has gone away just now", mine, "Depot Mill", itself)
	opens(mine, "198.51.100.0/24", "203.0.113.0/24")
	look()
	is("and is back", mine, "Depot Mill", follows)
	if got := len(entries()); got != n {
		t.Errorf("a network was away for a moment, and there are %d new entries in the log", got-n)
	}
	opens(mine, "192.0.2.0/24")
	settles(mine, 0)
	look()
	is("only the third one's, since just now", mine, "acme HQ Depot Mill", itself)
	logged(mine, "sites", "Depot, Mill", "Depot, Mill, acme HQ")
	settles(mine, 5*time.Minute)
	look()
	is("and five minutes later", mine, "acme HQ", follows)
	logged(mine, "sites", "Depot, Mill, acme HQ", "acme HQ")
	opens(mine, "198.51.100.0/24")
	settles(mine, 5*time.Minute)
	look()
	logged(mine, "site", "acme HQ", "Mill")
	save(mine, "One")
	look()
	is("somebody takes it away", mine, "", chosen)

	other := comes("Two", "198.51.100.0/24", "hq")
	look()
	is("somebody has chosen another one", other, "acme HQ", chosen)
	everywhere := comes("Three", "0.0.0.0/0")
	look()
	is("one that gets everywhere", everywhere, "", chosen)
	busy := comes("Four", "192.0.2.0/24")
	f.exec(`INSERT INTO enrichment_jobs (org_id, job_id, device_id, address_space_id, issued_at, start_before, job, finished_at, outcome, worker_id) VALUES ('acme', 'j', 'd', 'lan', $1, $1, '', $1, 'complete', $2)`, f.clock.now(), busy)
	look()
	is("one that has scanned before", busy, "acme HQ", follows)
	is("that's no reason to give one back that somebody took away", mine, "", chosen)
	is("or to change what somebody has chosen", other, "acme HQ", chosen)

	// More sites than a worker can have. It stays as it is, and holds up nobody.
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) SELECT 'acme', 's' || i, 'Site ' || i, 'lan' FROM generate_series(1, 51) i`)
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) SELECT 'acme', 'm' || i, 's' || i, 'lan', 'east', 'attached', ('10.9.' || i || '.0/24')::cidr, 'vlan40' FROM generate_series(1, 51) i`)
	var many []string
	for i := range 51 {
		many = append(many, fmt.Sprintf("10.9.%d.0/24", i+1))
	}
	opens(busy, many...)

	// What can't be read about one organization's worker doesn't hold up another's.
	f.exec(`INSERT INTO organizations (org_id, name) VALUES ('aaa', 'First in line')`)
	f.exec(`INSERT INTO workers (org_id, worker_id, name, site_choice, knows_sites, checked_at, guard_reach) VALUES ('aaa', 'w', 'Broken', 'open', true, $1, '{"only": 5}')`, f.clock.now())
	_, nkey := natstest.NewUser(t)
	f.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey, enrolled_at) VALUES ('aaa', 'w', $1, $2)`, nkey, f.clock.now())
	last := comes("Five", "203.0.113.0/24")
	if err := f.srv.GiveSites(t.Context()); err == nil {
		t.Error("nobody hears that one can't be read")
	}
	is("one behind it", last, "Depot", follows)
	is("51 sites", busy, "acme HQ", itself)
	f.exec(`SELECT note_guard_reach($1, NULL)`, nkey) // so that the rest can look without it

	// A site that nobody has chosen for it can go, and one that somebody has can't.
	f.exec(`DELETE FROM ranges WHERE range_id = 'r3'`)
	call(t, b.settings().DeleteSite, &apiv1.DeleteSiteRequest{SiteId: "depot"})
	if !slices.ContainsFunc(entries()[:2], func(e *apiv1.AuditEntry) bool {
		return e.GetAction() == "worker.changed" && e.GetBy() == apiv1.AuditEntry_BY_USER && e.GetObjectId() == last && len(e.GetDetails()) == 1 && e.GetDetails()[0].GetChange().GetBefore() == "Depot" && e.GetDetails()[0].GetChange().GetAfter() == ""
	}) {
		t.Errorf("the log of changes doesn't say whose site is gone: %v", entries()[:2])
	}
	look()
	is("its site is gone", last, "", chosen)
	save(other, "Two", "mill")
	f.exec(`DELETE FROM ranges WHERE range_id = 'r2'`)
	refused(t, "a site that somebody has chosen for a worker", b.settings().DeleteSite, &apiv1.DeleteSiteRequest{SiteId: "mill"}, connect.CodeFailedPrecondition, "a worker still uses this site")

	old := comes("Six", "192.0.2.0/24")
	knows := func(yes bool) {
		t.Helper()
		f.exec(`SELECT note_worker_sites(nkey, $2, '') FROM worker_keys WHERE worker_id = $1`, old, yes)
	}
	knows(false)
	look()
	is("one whose version doesn't know about sites", old, "", chosen)
	is("whoever has decided, it stays like that", mine, "", chosen)
	f.clock.advance(time.Hour)
	knows(true)
	f.exec(`UPDATE workers SET checked_at = $2 WHERE worker_id = $1`, busy, f.clock.now())
	look()
	is("one that isn't there, while another one is", old, "", chosen)
}

// Workers whose guards only let them into parts of sites have those sites by themselves. Each address is scanned by somebody who gets in there, if there's
// anybody, whatever becomes of the workers later.
func TestIntegrationNoNetworkLosesItsWorker(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f, owner := newFixtureOn(t, d.App, withCA(enrolltest.NewCA(t).Cert)), d.Owner(t)
	f.networks()
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'mill', 'Mill', 'lan'), ('acme', 'depot', 'Depot', 'lan')`)
	b := f.as("acme-admin")
	do := func(sql string, args ...any) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	const hq, mill1, mill2, mill3, depot = "192.0.2.0/24", "198.51.100.0/26", "198.51.100.64/26", "10.8.0.0/16", "203.0.113.0/24"
	places := []struct{ name, site, ip string }{
		{"hq", "hq", "192.0.2.5"}, {"mill1", "mill", "198.51.100.5"}, {"mill2", "mill", "198.51.100.70"}, {"mill3", "mill", "10.8.1.5"}, {"mill3b", "mill", "10.8.2.5"}, {"depot", "depot", "203.0.113.5"},
	}
	// scans says who gets in at each address out of those who are sent there. It leaves out where that's nobody.
	scans := func() string {
		t.Helper()
		var out []string
		for _, p := range places {
			var who string
			if err := owner.QueryRow(t.Context(), `SELECT coalesce(string_agg(w.name, '+' ORDER BY w.name), '')
				FROM scan_workers('acme', 'lan', nullif(site_for_scans('acme', 'lan', $1, $2, $3), ''), $3) x JOIN workers w ON w.org_id = 'acme' AND w.worker_id = x.worker_id
				WHERE w.checked_at > $3::timestamptz - interval '75 seconds' AND w.waits_for_guard = ''
					AND (w.guard_reach IS NULL OR EXISTS (SELECT 1 FROM jsonb_array_elements(w.guard_reach -> 'open') o WHERE (o ->> 'network')::cidr >>= $2::inet))`, p.site, netip.MustParseAddr(p.ip), f.clock.now()).Scan(&who); err != nil {
				t.Fatal(err)
			}
			if who != "" {
				out = append(out, p.name+"="+who)
			}
		}
		return strings.Join(out, " ")
	}
	opens := func(name string, networks ...string) { // without any, nothing holds it back
		t.Helper()
		do(`UPDATE workers SET guard_reach_at = $2, guard_reach = CASE WHEN $3::text[] IS NOT NULL THEN jsonb_build_object('host', 'scanner', 'only', true, 'open',
			(SELECT jsonb_agg(jsonb_build_object('network', n, 'interface', 'eth0')) FROM unnest($3::text[]) n)) END WHERE name = $1`, name, f.clock.now().Add(-time.Hour), networks)
	}
	away := func(name string, ago time.Duration) {
		t.Helper()
		do(`UPDATE workers SET checked_at = $2 WHERE name = $1`, name, f.clock.now().Add(-ago))
	}
	add := func(name string, sites []string, networks ...string) {
		t.Helper()
		_, nkey := natstest.NewUser(t)
		do(`INSERT INTO workers (org_id, worker_id, name, site_choice, knows_sites, checked_at) VALUES ('acme', lower($1), $1, CASE WHEN $2::text[] IS NULL THEN 'itself' ELSE 'people' END, true, $3)`, name, sites, f.clock.now())
		do(`INSERT INTO worker_keys (org_id, worker_id, nkey, enrolled_at) VALUES ('acme', lower($1), $2, $3)`, name, nkey, f.clock.now().Add(-24*time.Hour))
		do(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', lower($1), 'lan')`, name)
		do(`INSERT INTO worker_sites (org_id, worker_id, site_id) SELECT 'acme', lower($1), unnest($2::text[])`, name, sites)
		opens(name, networks...)
	}
	revoke := func(name string) {
		t.Helper()
		do(`UPDATE worker_keys SET revoked_at = $2 WHERE worker_id = lower($1)`, name, f.clock.now())
	}
	type step struct {
		what string
		do   func()
		want string // who scans where, and then the sites that workers have by themselves
	}
	const everywhere = "hq=Two mill1=One mill2=Two mill3=Two mill3b=Two depot=Two"
	for _, steps := range [][]step{
		{
			{"it gets into one of Mill's networks, and the other one everywhere", func() { add("One", nil, mill1); add("Two", nil) }, everywhere + " | One: mill, 1 of 3"},
			{"that one is away", func() { away("Two", 20*time.Minute) }, "mill1=One | One: mill, 1 of 3"},
			{"and is back", func() { away("Two", 0) }, everywhere + " | One: mill, 1 of 3"},
			{"Mill gets one more network", func() {
				do(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'more', 'mill', 'lan', 'east', 'attached', '10.8.2.0/24', 'vlan9')`)
			}, everywhere + " | One: mill, 1 of 4"},
			{"it gets into all of Mill", func() { opens("One", mill1, mill2, mill3) }, "hq=Two mill1=One mill2=One mill3=One mill3b=One depot=Two | One: mill"},
			{"nothing holds it back any more", func() { opens("One") }, "hq=Two mill1=One mill2=One mill3=One mill3b=One depot=Two | One: mill"},
		},
		{
			{"Mill has one that somebody has chosen", func() { add("One", nil, mill1); add("Three", nil); add("Two", []string{"mill"}) }, "hq=Three mill1=One+Two mill2=Two mill3=Two mill3b=Two depot=Three | One: mill, 1 of 3"},
			{"it's been away for two hours", func() { away("Two", 2*time.Hour) }, "hq=Three mill1=One mill2=Three mill3=Three mill3b=Three depot=Three | One: mill, 1 of 3"},
			{"it's back", func() { away("Two", 0) }, "hq=Three mill1=One+Two mill2=Two mill3=Two mill3b=Two depot=Three | One: mill, 1 of 3"},
			{"it's shut out", func() { revoke("Two") }, "hq=Three mill1=One mill2=Three mill3=Three mill3b=Three depot=Three | One: mill, 1 of 3"},
		},
		{
			{"each only gets into a part", func() { add("One", nil, mill1, depot); add("Two", nil, mill2, hq) }, "hq=Two mill1=One mill2=Two depot=One | One: depot mill, 1 of 3 | Two: hq mill, 1 of 3"},
			{"somebody adds one that nothing holds back", func() { add("Three", nil) }, "hq=Two mill1=One mill2=Two mill3=Three mill3b=Three depot=One | One: depot mill, 1 of 3 | Two: hq mill, 1 of 3"},
		},
		{
			{"two parts of the same network", func() { add("One", nil, "10.8.1.0/24"); add("Two", nil, "10.8.2.0/24"); add("Three", nil) }, "hq=Three mill1=Three mill2=Three mill3=One mill3b=Two depot=Three | One: mill, 1 of 3 | Two: mill, 1 of 3"},
		},
		{
			{"it waits for its guard", func() {
				add("One", nil, mill1)
				add("Two", nil)
				do(`UPDATE workers SET waits_for_guard = 'its rules are missing' WHERE name = 'One'`)
			}, "hq=Two mill1=Two mill2=Two mill3=Two mill3b=Two depot=Two"},
		},
		{
			{"it only gets into a part of another site now", func() { add("One", nil, depot); add("Two", nil) }, "hq=Two mill1=Two mill2=Two mill3=Two mill3b=Two depot=One | One: depot"},
			{"depot is closed, and one of Mill's is open", func() { opens("One", mill1) }, everywhere + " | One: mill, 1 of 3"},
		},
		{
			{"every worker has a site", func() { add("One", nil, depot); add("Two", []string{"hq"}) }, "hq=Two depot=One | One: depot"},
			{"two more are opened, and one of them is in no range", func() { opens("One", depot, mill3, "172.16.0.0/24") }, "hq=Two mill3=One mill3b=One depot=One | One: depot mill, 1 of 3"},
		},
		{
			{"without a site, and one of its networks is in no range", func() { add("One", nil, depot, "172.16.0.0/24") }, "depot=One"},
		},
	} {
		do(`DELETE FROM worker_sites`)
		do(`DELETE FROM worker_address_spaces`)
		do(`DELETE FROM worker_keys`)
		do(`DELETE FROM workers`)
		do(`DELETE FROM ranges`)
		do(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
			('acme', 'r1', 'hq', 'lan', 'east', 'attached', $1, 'vlan1'), ('acme', 'r2', 'mill', 'lan', 'east', 'attached', $2, 'vlan2'), ('acme', 'r3', 'mill', 'lan', 'east', 'attached', $3, 'vlan3'),
			('acme', 'r4', 'mill', 'lan', 'east', 'attached', $4, 'vlan4'), ('acme', 'r5', 'depot', 'lan', 'east', 'attached', $5, 'vlan5')`, hq, mill1, mill2, mill3, depot)
		for _, s := range steps {
			s.do()
			for range 2 { // also if it looks again
				if err := f.srv.GiveSites(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			got := []string{scans()}
			for _, w := range call(t, b.workers().ListWorkers, &apiv1.ListWorkersRequest{}).GetWorkers() {
				if !w.GetSiteByItself() {
					continue
				}
				var sites []string
				for _, s := range w.GetSites() {
					sites = append(sites, s.GetId())
				}
				line := w.GetName() + ": " + strings.Join(sites, " ")
				for _, p := range w.GetPartly() {
					line += fmt.Sprintf(", %d of %d", p.GetReached(), p.GetNetworks())
				}
				got = append(got, line)
			}
			if got := strings.Join(got, " | "); got != s.want {
				t.Errorf("%s:\n got %q\nwant %q", s.what, got, s.want)
			}
		}
	}
}
