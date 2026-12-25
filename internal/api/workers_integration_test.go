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
