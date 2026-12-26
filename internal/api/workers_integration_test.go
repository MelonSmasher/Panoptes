//go:build integration

package api

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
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

// A new worker whose firewall guard only lets it into networks at one site is for that site, and nobody has to say so. For one that has scanned
// before, the list says it. What somebody has decided stays.
func TestIntegrationAWorkerFindsItsSite(t *testing.T) {
	t.Parallel()
	ca := enrolltest.NewCA(t).Cert
	f := newFixture(t, withCA(ca))
	f.networks()
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'mill', 'Mill', 'lan')`)
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'r1', 'hq', 'lan', 'east', 'attached', '192.0.2.0/24', 'vlan10'), ('acme', 'r2', 'mill', 'lan', 'east', 'attached', '198.51.100.0/24', 'vlan20')`)
	b := f.as("acme-admin")
	// comes adds a worker, which then says for the first time where it gets to.
	comes := func(name, open string, sites ...string) string {
		t.Helper()
		id := call(t, b.workers().CreateWorker, &apiv1.CreateWorkerRequest{Name: name, AddressSpaceIds: []string{"lan"}, SiteIds: sites}).GetWorker().GetWorkerId()
		_, nkey := natstest.NewUser(t)
		f.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey, enrolled_at) VALUES ('acme', $1, $2, $3)`, id, nkey, f.clock.now())
		f.exec(`SELECT note_worker_sites($1, true, '')`, nkey)
		f.exec(`UPDATE workers SET checked_at = $2 WHERE worker_id = $1`, id, f.clock.now())
		f.exec(`SELECT note_guard_reach($1, jsonb_build_object('host', 'scanner', 'only', true, 'open', jsonb_build_array(jsonb_build_object('network', $2::text, 'interface', 'eth0'))))`, nkey, open)
		return id
	}
	look := func() {
		t.Helper()
		if err := f.srv.GiveSites(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	is := func(what, id, sites string, itself bool, offered string) {
		t.Helper()
		for _, w := range call(t, b.workers().ListWorkers, &apiv1.ListWorkersRequest{}).GetWorkers() {
			if w.GetWorkerId() != id {
				continue
			}
			var names []string
			for _, l := range w.GetSites() {
				names = append(names, l.GetName())
			}
			if got := strings.Join(names, " "); got != sites || w.GetSiteByItself() != itself || w.GetOnlyReaches().GetName() != offered {
				t.Errorf("%s: its sites are %q, by itself: %v, and it only reaches %q", what, got, w.GetSiteByItself(), w.GetOnlyReaches().GetName())
			}
			return
		}
		t.Errorf("%s: it isn't there", what)
	}
	save := func(id, name string, sites ...string) {
		t.Helper()
		call(t, b.workers().UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: id, Name: name, AddressSpaceIds: []string{"lan"}, Sites: &apiv1.WorkerSites{SiteIds: sites}})
	}

	mine := comes("One", "198.51.100.0/24")
	is("before anybody has looked", mine, "", false, "Mill")
	save(mine, "One at the mill") // that isn't about its sites
	look()
	is("a new one", mine, "Mill", true, "Mill")
	log := call(t, b.audit().ListAuditEntries, &apiv1.ListAuditEntriesRequest{}).GetEntries()
	if len(log) == 0 || log[0].GetAction() != "worker.site_by_itself" || log[0].GetBy() != apiv1.AuditEntry_BY_NOBODY || log[0].GetObjectId() != mine || !strings.Contains(fmt.Sprint(log[0].GetDetails()), "Mill") {
		t.Errorf("the log of changes says %v", log)
	}
	reaches := func(id string, open ...string) {
		t.Helper()
		f.exec(`SELECT note_guard_reach(nkey, jsonb_build_object('host', 'scanner', 'only', true, 'open',
			(SELECT jsonb_agg(jsonb_build_object('network', n, 'interface', 'eth0')) FROM unnest($2::text[]) n))) FROM worker_keys WHERE worker_id = $1`, id, open)
	}
	reaches(mine, "198.51.100.0/24", "192.0.2.0/24")
	look()
	is("its guard lets it into another site's network since", mine, "Mill", true, "")
	reaches(mine, "198.51.100.0/24")
	save(mine, "One at the mill")
	look()
	is("somebody takes it away again", mine, "", false, "Mill")

	chosen := comes("Two", "198.51.100.0/24", "hq")
	look()
	is("somebody has chosen another one", chosen, "acme HQ", false, "")
	everywhere := comes("Three", "0.0.0.0/0")
	look()
	is("one that gets everywhere", everywhere, "", false, "")

	busy := comes("Four", "192.0.2.0/24")
	f.exec(`INSERT INTO enrichment_jobs (org_id, job_id, device_id, address_space_id, issued_at, start_before, job, finished_at, outcome, worker_id) VALUES ('acme', 'j', 'd', 'lan', $1, $1, '', $1, 'complete', $2)`, f.clock.now(), busy)
	look()
	is("one that has scanned something", busy, "", false, "acme HQ")
	f.exec(`DELETE FROM enrichment_jobs`)
	look()
	is("also once nobody knows of that scan any more", busy, "", false, "acme HQ")

	refusing := comes("Five", "192.0.2.0/24")
	f.exec(`INSERT INTO enrichment_jobs (org_id, job_id, device_id, address_space_id, issued_at, start_before, job, finished_at, outcome, worker_id) VALUES ('acme', 'k', 'd', 'lan', $1, $1, '', $1, 'refused', $2)`, f.clock.now(), refusing)
	look()
	is("one that has only refused something so far", refusing, "acme HQ", true, "acme HQ")

	// What can't be read about one organization's worker doesn't hold up another's.
	f.exec(`INSERT INTO organizations (org_id, name) VALUES ('aaa', 'First in line')`)
	f.exec(`INSERT INTO workers (org_id, worker_id, name, site_choice, knows_sites, checked_at, guard_reach) VALUES ('aaa', 'w', 'Broken', 'open', true, $1, '{"only": 5}')`, f.clock.now())
	_, nkey := natstest.NewUser(t)
	f.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey, enrolled_at) VALUES ('aaa', 'w', $1, $2)`, nkey, f.clock.now())
	last := comes("Seven", "198.51.100.0/24")
	if err := f.srv.GiveSites(t.Context()); err == nil {
		t.Error("nobody hears that one can't be read")
	}
	is("one behind it", last, "Mill", true, "Mill")
	f.exec(`SELECT note_guard_reach($1, NULL)`, nkey) // so that the rest can look without it

	before := comes("Six", "192.0.2.0/24")
	knows := func(yes bool) {
		t.Helper()
		f.exec(`SELECT note_worker_sites(nkey, $2, '') FROM worker_keys WHERE worker_id = $1`, before, yes)
	}
	knows(false)
	look()
	is("one whose version doesn't know about sites", before, "", false, "acme HQ")
	is("whoever has decided, it stays like that", mine, "", false, "Mill")
	f.clock.advance(time.Hour)
	knows(true)
	look()
	is("one that isn't there", before, "", false, "")
}
