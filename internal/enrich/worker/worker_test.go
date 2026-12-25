package worker

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// plant is a bus with its streams, and what a central service would do on it.
type plant struct {
	nats  *natstest.Server
	relay jetstream.JetStream
	admin jetstream.JetStream // may look at everything
}

func newPlant(t *testing.T, spaces ...string) *plant {
	t.Helper()
	p := &plant{nats: natstest.Start(t)}
	var err error
	if p.relay, err = jetstream.New(p.nats.Service(t, permissions.Relay)); err != nil {
		t.Fatal(err)
	}
	if p.admin, err = jetstream.New(p.nats.Admin(t)); err != nil {
		t.Fatal(err)
	}
	if err := relay.EnsureStreams(t.Context(), p.relay, 1); err != nil {
		t.Fatal(err)
	}
	for _, space := range spaces {
		if _, err := p.relay.CreateOrUpdateConsumer(t.Context(), relay.StreamEnrich, relay.JobConsumer("acme", space)); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

// worker returns a worker with the permissions of a real one. It isn't running yet.
func (p *plant) worker(t *testing.T, id string, spaces ...string) (*runner, *assignment) {
	t.Helper()
	a := &assignment{id: client.Identity{OrgID: "acme", WorkerID: id, AddressSpaceIDs: spaces, NATSURLs: []string{p.nats.URL()}}}
	r, err := newRunner(p.nats.Worker(t, "acme", id, []string{"home", "lab"}), a.get, Options{Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	r.check, r.poll, r.pause, r.again = 20*time.Millisecond, 20*time.Millisecond, 20*time.Millisecond, 20*time.Millisecond
	// As of a time that's far ahead, so that it lasts for the whole test.
	r.limits.Set(dial.Moment()+24*time.Hour, map[string][]netip.Prefix{"home": nil, "lab": nil})
	return r, a
}

type assignment struct {
	mu sync.Mutex
	id client.Identity
}

func (a *assignment) get() client.Identity {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.id
}

func (a *assignment) set(spaces ...string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.id.AddressSpaceIDs = spaces
}

// start runs a worker until the test ends, or until stop is called.
func start(t *testing.T, r *runner) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.run(ctx) }()
	stop = func() {
		cancel()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Error("the worker doesn't stop")
		}
	}
	t.Cleanup(stop)
	return stop
}

func job(id, space string, targets ...string) *enrichv1.Job {
	j := &enrichv1.Job{
		JobId: id, OrgId: "acme", AddressSpaceId: space, DeviceId: "dev-" + id, Reason: enrichv1.JobReason_JOB_REASON_NEW_DEVICE,
		IssuedAt: timestamppb.Now(), StartBefore: timestamppb.New(time.Now().Add(time.Hour)),
		Profile: &enrichv1.Profile{
			TcpPorts: []*enrichv1.PortRange{{First: 22, Last: 22}, {First: 80, Last: 90}}, Identify: true,
			Rate: 1000, Concurrency: 20, ConnectTimeout: durationpb.New(time.Second), TimeLimit: durationpb.New(time.Minute),
		},
	}
	for _, ip := range targets {
		j.Targets = append(j.Targets, &enrichv1.Target{Ip: netip.MustParseAddr(ip).AsSlice(), Generation: 7})
	}
	return j
}

func (p *plant) publish(t *testing.T, subject string, m proto.Message) {
	t.Helper()
	data, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	msg := &nats.Msg{Subject: subject, Data: data, Header: nats.Header{wire.TypeHeader: {string(m.ProtoReflect().Descriptor().FullName())}}}
	if _, err := p.relay.PublishMsg(t.Context(), msg); err != nil {
		t.Fatal(err)
	}
}

func (p *plant) issue(t *testing.T, j *enrichv1.Job) {
	t.Helper()
	p.publish(t, wire.EnrichSubject(j.GetOrgId(), j.GetAddressSpaceId(), j.GetDeviceId()), j)
}

// results reads what comes back, as the results role does.
func (p *plant) results(t *testing.T) func() *contract.Result {
	t.Helper()
	js, err := jetstream.New(p.nats.Service(t, permissions.Results))
	if err != nil {
		t.Fatal(err)
	}
	c, err := js.Consumer(t.Context(), relay.StreamResults, relay.ConsumerResults)
	if err != nil {
		t.Fatal(err)
	}
	return func() *contract.Result {
		t.Helper()
		msg, err := c.Next(jetstream.FetchMaxWait(30 * time.Second))
		if err != nil {
			t.Fatalf("no result came: %v", err)
		}
		if err := msg.Ack(); err != nil {
			t.Fatal(err)
		}
		r, err := contract.OpenResult(msg.Subject(), msg.Data())
		if err != nil {
			t.Fatal(err)
		}
		if msg.Headers().Get(nats.MsgIdHdr) != r.MessageID {
			t.Errorf("the message's ID is %q, and the envelope's %q", msg.Headers().Get(nats.MsgIdHdr), r.MessageID)
		}
		return r
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
	}
}

// waiting returns how many jobs are on the bus, whether someone is working on them or not.
func (p *plant) waiting(t *testing.T) uint64 {
	t.Helper()
	s, err := p.admin.Stream(t.Context(), relay.StreamEnrich)
	if err != nil {
		t.Fatal(err)
	}
	return s.CachedInfo().State.Msgs
}

// done is a scan that finds nothing.
func done(ctx context.Context, j *enrichv1.Job, send func(*enrichv1.Result) error) error {
	outcome := enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE
	if ctx.Err() != nil {
		outcome = enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT
	}
	return send(&enrichv1.Result{JobId: j.GetJobId(), DeviceId: j.GetDeviceId(), Outcome: outcome})
}

func TestJobsAreDoneAndTakenOffTheBus(t *testing.T) {
	t.Parallel()
	p := newPlant(t, "home", "lab")
	r, a := p.worker(t, "w1", "home")
	r.scan = done
	next := p.results(t)
	p.issue(t, job("1", "home", "192.0.2.10"))
	p.issue(t, job("2", "home", "192.0.2.11"))
	p.issue(t, job("3", "lab", "192.0.2.10"))
	start(t, r)
	var got []string
	for range 2 {
		result := next()
		if result.AddressSpaceID != "home" || result.WorkerID != "w1" || result.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
			t.Errorf("got %+v", result)
		}
		got = append(got, result.GetJobId())
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"1", "2"}) {
		t.Errorf("jobs %v are done", got)
	}
	eventually(t, "only the lab's job is left", func() bool { return p.waiting(t) == 1 })

	a.set("lab")
	if result := next(); result.GetJobId() != "3" || result.AddressSpaceID != "lab" {
		t.Errorf("got %+v", result)
	}
	p.issue(t, job("4", "home", "192.0.2.12"))
	time.Sleep(200 * time.Millisecond)
	if n := p.waiting(t); n != 1 {
		t.Errorf("%d jobs are left, want the one of the address space that was taken away", n)
	}
	if ok, message := r.status(); !ok || !strings.Contains(message, "1 address space") {
		t.Errorf("it says %v, %q", ok, message)
	}
}

func TestJobsThatArentDone(t *testing.T) {
	t.Parallel()
	p := newPlant(t, "home")
	r, _ := p.worker(t, "w1", "home")
	var scans atomic.Int32
	r.scan = func(ctx context.Context, j *enrichv1.Job, send func(*enrichv1.Result) error) error {
		scans.Add(1)
		return done(ctx, j, send)
	}
	next := p.results(t)
	start(t, r)

	old := job("old", "home", "192.0.2.10")
	old.StartBefore = timestamppb.New(time.Now().Add(-time.Minute))
	p.issue(t, old)
	if result := next(); result.GetJobId() != "old" || result.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_REFUSED {
		t.Errorf("a job that's too old: %+v", result)
	}

	broken := job("broken", "home", "192.0.2.10")
	broken.Profile.Rate = contract.MaxRate + 1
	p.issue(t, broken)
	p.publish(t, wire.EnrichSubject("acme", "home", "strange"), timestamppb.Now()) // it isn't even a job
	eventually(t, "they're gone", func() bool { return p.waiting(t) == 0 })
	if scans.Load() != 0 {
		t.Errorf("%d of them were done", scans.Load())
	}
}

func TestAJobThatKeepsFailing(t *testing.T) {
	t.Parallel()
	p := newPlant(t, "home")
	r, _ := p.worker(t, "w1", "home")
	var tries, pictures, questions, known atomic.Int32
	r.scan = func(_ context.Context, j *enrichv1.Job, _ func(*enrichv1.Result) error) error {
		if len(j.GetQuestions())+len(j.GetKnownPorts()[0].GetQuestions()) != 0 {
			questions.Add(1)
		}
		if slices.Equal(j.GetKnownPorts()[1].GetQuestions(), []enrichv1.Question{enrichv1.Question_QUESTION_REDIS}) {
			known.Add(1)
		}
		if len(j.GetScreens())+len(j.GetCameras()) != 0 {
			pictures.Add(1)
		}
		tries.Add(1)
		return errors.New("no DNS")
	}
	next := p.results(t)
	j := job("1", "home", "192.0.2.10")
	j.Screens = []*enrichv1.Screen{{Port: 80, Upload: &enrichv1.Upload{UploadId: "screen", Secret: "x", MaxBytes: 100}}}
	j.Questions = []string{"hue-bridge"}
	j.KnownPorts = []*enrichv1.KnownPort{
		{Transport: enrichv1.Transport_TRANSPORT_TCP, Port: 82, Questions: []enrichv1.Question{enrichv1.Question_QUESTION_RDP}},
		{Transport: enrichv1.Transport_TRANSPORT_TCP, Port: 83, Protocol: "redis", Questions: []enrichv1.Question{enrichv1.Question_QUESTION_REDIS}},
	}
	j.Cameras = []*enrichv1.Camera{{Port: 81, Path: "/", Upload: &enrichv1.Upload{UploadId: "camera", Secret: "x", MaxBytes: 100}}}
	p.issue(t, j)
	start(t, r)
	if result := next(); result.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_REFUSED || result.GetDelivery() != maxDeliveries+1 {
		t.Errorf("got %+v", result)
	}
	if pictures.Load() != 1 {
		t.Errorf("dedicated pictures on %d deliveries", pictures.Load())
	}
	if questions.Load() != 1 {
		t.Errorf("questions on %d deliveries: a device can have had them, and have wanted a login", questions.Load())
	}
	if known.Load() != maxDeliveries {
		t.Errorf("what a port answered the last time is known on %d deliveries", known.Load())
	}
	if tries.Load() != maxDeliveries {
		t.Errorf("it was tried %d times, want %d", tries.Load(), maxDeliveries)
	}
	eventually(t, "it's gone", func() bool { return p.waiting(t) == 0 })
}

// A worker that's told to stop sends what it has, and someone else does the whole job.
func TestStoppingInTheMiddle(t *testing.T) {
	t.Parallel()
	p := newPlant(t, "home")
	first, _ := p.worker(t, "w1", "home")
	first.fetch = 2 * time.Second
	begun := make(chan struct{})
	first.scan = func(ctx context.Context, j *enrichv1.Job, send func(*enrichv1.Result) error) error {
		close(begun)
		<-ctx.Done()
		return done(ctx, j, send)
	}
	next := p.results(t)
	p.issue(t, job("1", "home", "192.0.2.10"))
	stop := start(t, first)
	<-begun
	// The bus doesn't always notice when a worker gives up on a request for a job. This one is as old
	// as any can be, and nobody reads what comes of it.
	forgotten, err := first.nc.SubscribeSync(first.nc.NewInbox())
	if err != nil {
		t.Fatal(err)
	}
	if err := first.nc.PublishRequest("$JS.API.CONSUMER.MSG.NEXT.ENRICH.acme=home", forgotten.Subject, []byte(`{"batch":1,"expires":1800000000}`)); err != nil {
		t.Fatal(err)
	}
	if _, message := first.status(); !strings.Contains(message, "1 jobs") {
		t.Errorf("it says %q", message)
	}
	stop()
	if result := next(); result.WorkerID != "w1" || result.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT || result.GetDelivery() != 1 {
		t.Errorf("the first worker: %+v", result)
	}
	second, _ := p.worker(t, "w2", "home")
	second.scan = done
	start(t, second)
	if result := next(); result.WorkerID != "w2" || result.GetJobId() != "1" || result.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE || result.GetDelivery() != 2 {
		t.Errorf("the second worker: %+v", result)
	}
	eventually(t, "it's done", func() bool { return p.waiting(t) == 0 })
}

// A worker takes no jobs while it doesn't know what's excluded, and none of an address space that
// has been taken away, even if its JWT still allows that.
func TestNoJobsWithoutKnowingWhatsExcluded(t *testing.T) {
	t.Parallel()
	p := newPlant(t, "home", "lab")
	r, _ := p.worker(t, "w1", "home", "lab")
	r.scan = done
	r.limits = &dial.Limits{} // nothing is known
	p.issue(t, job("1", "home", "192.0.2.10"))
	p.issue(t, job("2", "lab", "192.0.2.10"))
	next := p.results(t)
	start(t, r)

	var answer atomic.Pointer[func() (map[string][]netip.Prefix, error)]
	say := func(f func() (map[string][]netip.Prefix, error)) { answer.Store(&f) }
	say(func() (map[string][]netip.Prefix, error) { return nil, errors.New("no route") })
	ended := make(chan error, 1)
	go func() {
		ended <- r.watch(t.Context(), func(context.Context) (map[string][]netip.Prefix, error) { return (*answer.Load())() })
	}()
	time.Sleep(200 * time.Millisecond)
	if ok, message := r.status(); ok || !strings.Contains(message, "what's excluded") {
		t.Errorf("it says %v, %q", ok, message)
	}
	if n := p.waiting(t); n != 2 {
		t.Errorf("%d jobs are waiting, want both", n)
	}
	say(func() (map[string][]netip.Prefix, error) { return map[string][]netip.Prefix{"home": nil}, nil })
	if result := next(); result.GetJobId() != "1" {
		t.Errorf("got %+v", result)
	}
	eventually(t, "only the other address space's job is left", func() bool { return p.waiting(t) == 1 })
	if ok, message := r.status(); !ok {
		t.Errorf("it says %q", message)
	}
	say(func() (map[string][]netip.Prefix, error) { return nil, client.ErrRevoked })
	select {
	case err := <-ended:
		if !errors.Is(err, client.ErrRevoked) {
			t.Errorf("it ended with %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("it goes on after it was revoked")
	}
}

// A worker that's busy leaves the next jobs to others, in every address space that it's for.
func TestABusyWorkerTakesNoJobs(t *testing.T) {
	t.Parallel()
	p := newPlant(t, "home", "lab")
	busy, _ := p.worker(t, "w1", "home", "lab")
	busy.slots = make(chan struct{}, 1)
	begun, end := make(chan struct{}), make(chan struct{})
	busy.scan = func(ctx context.Context, j *enrichv1.Job, send func(*enrichv1.Result) error) error {
		close(begun)
		<-end
		return done(ctx, j, send)
	}
	next := p.results(t)
	start(t, busy)
	p.issue(t, job("1", "home", "192.0.2.10"))
	<-begun
	p.issue(t, job("2", "home", "192.0.2.11"))
	p.issue(t, job("3", "lab", "192.0.2.12"))
	time.Sleep(500 * time.Millisecond) // enough for it to take them, if it does that

	idle, _ := p.worker(t, "w2", "home", "lab")
	idle.scan = done
	start(t, idle)
	for range 2 {
		if result := next(); result.WorkerID != "w2" || result.GetJobId() == "1" {
			t.Errorf("got %+v, want the idle worker's", result)
		}
	}
	close(end)
	if result := next(); result.WorkerID != "w1" || result.GetJobId() != "1" {
		t.Errorf("got %+v, want the busy worker's", result)
	}
	eventually(t, "nothing is left", func() bool { return p.waiting(t) == 0 })
}

// With more address spaces than slots, each of them still gets its turn.
func TestMoreAddressSpacesThanSlots(t *testing.T) {
	t.Parallel()
	p := newPlant(t, "home", "lab")
	r, _ := p.worker(t, "w1", "home", "lab")
	r.slots, r.fetch, r.scan = make(chan struct{}, 1), 100*time.Millisecond, done
	next := p.results(t)
	start(t, r)
	for i := range 6 {
		p.issue(t, job(strconv.Itoa(i), []string{"home", "lab"}[i%2], "192.0.2.10"))
		if result := next(); result.GetJobId() != strconv.Itoa(i) {
			t.Errorf("got %+v, want job %d", result, i)
		}
	}
}

// Address spaces without jobs don't keep the last free slot from one that has some, for as long as they'd wait for a
// job of their own.
func TestIdleAddressSpacesLeaveASlot(t *testing.T) {
	t.Parallel()
	p := newPlant(t, "home", "lab")
	r, _ := p.worker(t, "w1", "home", "lab")
	r.slots, r.fetch = make(chan struct{}, 2), 20*time.Second
	begun, end := make(chan string, 2), make(chan struct{})
	r.scan = func(ctx context.Context, j *enrichv1.Job, send func(*enrichv1.Result) error) error {
		begun <- j.GetJobId()
		<-end
		return done(ctx, j, send)
	}
	start(t, r)
	time.Sleep(time.Second) // so that both have asked
	for _, id := range []string{"1", "2"} {
		p.issue(t, job(id, "home", "192.0.2.10"))
		select {
		case got := <-begun:
			if got != id {
				t.Errorf("job %s has begun, want %s", got, id)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("job %s has to wait, while the other address space waits for one", id)
		}
	}
	close(end)
	eventually(t, "nothing is left", func() bool { return p.waiting(t) == 0 })
}

func TestOnlySoManyJobsAtATime(t *testing.T) {
	t.Parallel()
	p := newPlant(t, "home")
	r, _ := p.worker(t, "w1", "home")
	var now, most atomic.Int32
	r.scan = func(ctx context.Context, j *enrichv1.Job, send func(*enrichv1.Result) error) error {
		n := now.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		time.Sleep(50 * time.Millisecond)
		now.Add(-1)
		return done(ctx, j, send)
	}
	for i := range 12 {
		p.issue(t, job(string(rune('a'+i)), "home", "192.0.2.10"))
	}
	next := p.results(t)
	start(t, r)
	for range 12 {
		next()
	}
	if n := most.Load(); n > defaultJobs || n < 2 {
		t.Errorf("it did %d jobs at a time, want %d", n, defaultJobs)
	}
}

// Without its consumer, a worker says so, and goes on once it's there.
func TestWaitingForTheConsumer(t *testing.T) {
	t.Parallel()
	p := newPlant(t)
	r, a := p.worker(t, "w1", "home")
	r.scan = done
	p.issue(t, job("1", "home", "192.0.2.10"))
	next := p.results(t)
	start(t, r)
	eventually(t, "it notices", func() bool { ok, _ := r.status(); return !ok })
	if _, err := p.relay.CreateOrUpdateConsumer(t.Context(), relay.StreamEnrich, relay.JobConsumer("acme", "home")); err != nil {
		t.Fatal(err)
	}
	if result := next(); result.GetJobId() != "1" {
		t.Errorf("got %+v", result)
	}
	eventually(t, "it's fine again", func() bool { ok, _ := r.status(); return ok })
	a.set()
	if ok, message := r.status(); !ok || !strings.Contains(message, "waiting for an admin") {
		t.Errorf("without address spaces it says %v, %q", ok, message)
	}
	p.nats.Stop()
	eventually(t, "it notices that the bus is gone", func() bool { ok, _ := r.status(); return !ok })
}

// It's also fine again if there's nothing to do. The next job can be a day away.
func TestWaitingForTheConsumerWithoutAJob(t *testing.T) {
	t.Parallel()
	p := newPlant(t)
	r, _ := p.worker(t, "w1", "home")
	start(t, r)
	eventually(t, "it notices", func() bool { ok, _ := r.status(); return !ok })
	if _, err := p.relay.CreateOrUpdateConsumer(t.Context(), relay.StreamEnrich, relay.JobConsumer("acme", "home")); err != nil {
		t.Fatal(err)
	}
	eventually(t, "it's fine again", func() bool { ok, _ := r.status(); return ok })
}

func TestTheWorkersOwnAddresses(t *testing.T) {
	t.Parallel()
	p := newPlant(t)
	r, a := p.worker(t, "w1")
	a.id.Server = "https://192.0.2.20:8444"
	a.id.NATSURLs = append(a.id.NATSURLs, "tls://[2001:db8::20]:4222")
	r.opts.Never = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	own, err := r.own(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"192.0.2.20/32", "2001:db8::20/128", "198.51.100.0/24", "127.0.0.1/32"} {
		if !slices.Contains(own, netip.MustParsePrefix(want)) {
			t.Errorf("%s is missing from %v", want, own)
		}
	}
	a.id.Server = "https://name.invalid:8444"
	if own, err := r.own(t.Context()); err == nil {
		t.Errorf("without knowing where its server is, it says %v", own)
	}
}

func TestHealth(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := ReadHealth(dir); err == nil {
		t.Error("a worker that never ran is healthy")
	}
	if err := writeHealth(dir, true, "doing 1 jobs"); err != nil {
		t.Fatal(err)
	}
	if h, err := ReadHealth(dir); err != nil || !h.OK || h.Message != "doing 1 jobs" {
		t.Errorf("got %+v and %v", h, err)
	}
}

// What a job brings along for its uploads is worth something to whoever finds it in a log.
func TestNoSecretInTheLog(t *testing.T) {
	t.Parallel()
	p := newPlant(t, "home")
	r, _ := p.worker(t, "w1", "home")
	var mu sync.Mutex
	var log strings.Builder
	r.log = slog.New(slog.NewTextHandler(writer(func(b []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return log.Write(b)
	}), &slog.HandlerOptions{Level: slog.LevelDebug}))
	text := func() string {
		mu.Lock()
		defer mu.Unlock()
		return log.String()
	}
	r.scan = func(ctx context.Context, j *enrichv1.Job, send func(*enrichv1.Result) error) error {
		if j.GetJobId() == "fails" {
			return errors.New("a test")
		}
		return done(ctx, j, send)
	}
	next := p.results(t)
	var secrets []string
	issue := func(id string, change func(*enrichv1.Job)) {
		j := job(id, "home", "192.0.2.10")
		secret, _ := enroll.NewUploadSecret()
		j.Uploads = []*enrichv1.Upload{{UploadId: "upload-" + id, Secret: secret, MaxBytes: 1 << 20}}
		secrets = append(secrets, secret)
		change(j)
		p.issue(t, j)
	}
	start(t, r)
	issue("done", func(*enrichv1.Job) {})
	issue("old", func(j *enrichv1.Job) { j.StartBefore = timestamppb.New(time.Now().Add(-time.Minute)) })
	issue("broken", func(j *enrichv1.Job) { j.Profile.Rate = contract.MaxRate + 1 })
	for range 2 {
		if id := next().GetJobId(); id != "done" && id != "old" {
			t.Errorf("there's a result of the job %s", id)
		}
	}
	issue("fails", func(*enrichv1.Job) {})
	for _, says := range []string{"did a job", "refused a job", "dropped a job", "a job failed"} {
		eventually(t, "the log says: "+says, func() bool { return strings.Contains(text(), says) })
	}
	for _, secret := range secrets {
		if strings.Contains(text(), secret) {
			t.Errorf("the log has the secret %s:\n%s", secret, text())
		}
	}
}

// writer is a function that takes what's written.
type writer func([]byte) (int, error)

func (w writer) Write(b []byte) (int, error) { return w(b) }

// A job that somebody cancels ends, is off the bus, and isn't done again by anybody. One that hasn't begun doesn't.
func TestACancelledJob(t *testing.T) {
	t.Parallel()
	p := newPlant(t, "home")
	r, _ := p.worker(t, "w1", "home")
	r.slots = make(chan struct{}, 1)
	begun := make(chan string, 5)
	r.scan = func(ctx context.Context, j *enrichv1.Job, send func(*enrichv1.Result) error) error {
		begun <- j.GetJobId()
		if j.GetJobId() == "3" {
			return done(ctx, j, send)
		}
		<-ctx.Done()
		return done(ctx, j, send)
	}
	next := p.results(t)
	start(t, r)
	p.issue(t, job("1", "home", "192.0.2.10"))
	if got := <-begun; got != "1" {
		t.Fatalf("job %s has begun", got)
	}
	p.issue(t, job("2", "home", "192.0.2.11")) // it waits for the only slot
	p.issue(t, job("3", "home", "192.0.2.12"))
	r.cancel([]string{"1", "2", "unknown"})
	if result := next(); result.GetJobId() != "1" || result.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT {
		t.Errorf("got %+v, want the first one, cut short", result)
	}
	if result := next(); result.GetJobId() != "2" || result.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_REFUSED {
		t.Errorf("got %+v, want the second one, not begun", result)
	}
	if result := next(); result.GetJobId() != "3" || result.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
		t.Errorf("got %+v, want the third one, done", result)
	}
	eventually(t, "nothing is left", func() bool { return p.waiting(t) == 0 })
	if got := <-begun; got != "3" {
		t.Errorf("job %s has begun as well", got)
	}
}
