//go:build e2e

package e2e

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

const (
	// longestWait is how long an honest eye may wait for a confirmation while another one floods the bus.
	longestWait = 2 * time.Second
	// shutOutWithin is how soon whoever floods the bus is shut out.
	shutOutWithin = time.Minute
	// probeEvery is how often the honest eye sends a message.
	probeEvery = 20 * time.Millisecond
	// ingestCost is what ingest charges for a message on top of its data and its headers: messageCost in
	// internal/ingest.
	ingestCost = 1 << 10
)

// The load test measures delivery with its own second eye. Keep the switch
// test's request and reply checks out of that load. Both still run alongside
// the other tests, after the shared installation is ready.
var busLoad sync.Mutex

func apartFromBusLoad(t *testing.T) {
	t.Helper()
	busLoad.Lock()
	t.Cleanup(busLoad.Unlock)
}

// Somebody has stolen an eye, and floods the bus. They're shut out, and people are told. Meanwhile, an
// honest eye goes on as if nothing was the matter. Once the time is up, the JWT from before is still no
// good, and the eye gets in again with a new one.
func TestStolenEyeFloodsTheBus(t *testing.T) {
	t.Parallel()
	i := installed(t)
	if !slow {
		t.Skip("it takes a minute")
	}
	apartFromBusLoad(t)
	alerts := i.hear(t, alert.EyeOffline, i.site)
	honest, thief := i.newEye(t, "probe"), i.newEye(t, "thief")
	if err := thief.before(); err != nil {
		t.Fatalf("the JWT that it enrolled with is no good to begin with: %v", err)
	}
	p := startProbe(t, honest)
	time.Sleep(time.Second) // for a few without a flood

	began := time.Now()
	cutOff, stop := thief.flood(t)
	page := func() string {
		for _, problem := range call(t, i.eyes.GetEye, &apiv1.GetEyeRequest{EyeId: thief.id.EyeID}).GetEye().GetProblems() {
			if strings.HasPrefix(problem, "It's shut out until ") {
				return problem
			}
		}
		return ""
	}
	eventually(t, "its page says that it's shut out", shutOutWithin, func() error {
		if page() == "" {
			return errors.New("it doesn't")
		}
		return nil
	})
	shutOut := time.Since(began)
	eventually(t, "there's an alert", 30*time.Second, func() error {
		if got := alerts.titles(); !slices.Contains(got, "Eye shut out for flooding the message bus: "+thief.name) {
			return fmt.Errorf("the alerts are %q", got)
		}
		return nil
	})
	stop()
	time.Sleep(time.Second)
	p.stop()
	select {
	case at := <-cutOff:
		t.Logf("NUMBERS: it was cut off after %s, and shut out by %s", at.Sub(began).Round(100*time.Millisecond), shutOut.Round(100*time.Millisecond))
	default:
		t.Error("its connection was never cut")
	}

	// Each of the honest eye's messages is on the bus, by its ID, and none had to wait for long.
	bad, worst := p.check()
	t.Logf("NUMBERS: the honest eye sent %d messages, %d of which weren't confirmed; the longest wait was %s", len(p.ids), len(bad), worst.Round(time.Millisecond))
	if len(bad) > 0 {
		t.Errorf("the honest eye lost messages: %s", strings.Join(bad, "; "))
	}
	if worst > longestWait {
		t.Errorf("the honest eye waited %s for a confirmation, want %s at most", worst, longestWait)
	}
	// And ingest took each of them off it, once. What it charged for them says so. What all of an eye's
	// interfaces were charged together is kept as well, in a pool of its own: togetherPool in internal/ingest.
	owner := connectToDatabase(t)
	want := 0
	for _, id := range p.ids {
		want += len(probeData) + len(nats.MsgIdHdr) + len(id) + 2 + ingestCost
	}
	eventually(t, "ingest has all that the honest eye sent", time.Minute, func() error {
		var got float64
		if err := owner.QueryRow(t.Context(), `SELECT coalesce(sum(bytes), 0) FROM eye_usage WHERE eye_id = $1 AND pool <> 'all heard'`, honest.id.EyeID).Scan(&got); err != nil {
			return err
		}
		if got != float64(want) {
			return fmt.Errorf("it has charged the eye %.0f bytes for %d messages, which are %d", got, len(p.ids), want)
		}
		return nil
	})

	// The event says when it began and until when it goes on.
	eventually(t, "there's an event", 30*time.Second, func() error {
		for _, ev := range call(t, i.events.ListEvents, &apiv1.ListEventsRequest{Types: []string{"bus.suspended"}, From: timestamppb.New(began.Add(-time.Minute))}).GetEvents() {
			about := ev.GetSuspended()
			if about.GetEye().GetId() != thief.id.EyeID {
				continue
			}
			from, until := ev.GetOccurredAt().AsTime(), about.GetUntil()
			if until == nil || until.AsTime().Sub(from).Round(time.Second) != 15*time.Minute || from.Before(began.Add(-5*time.Second)) || from.After(began.Add(shutOut+5*time.Second)) {
				return fmt.Errorf("it's shut out from %s until %v, and the flood went on from %s for %s", from, until, began.UTC(), shutOut)
			}
			t.Logf("NUMBERS: the event says %d messages and %d MB a second", about.GetMessagesPerSecond(), about.GetBytesPerSecond()/1e6)
			return nil
		}
		return errors.New("there's none about this eye")
	})

	// While it's shut out, neither the JWT that it has is any good, nor does it get another one.
	if err := thief.before(); !refused(err) {
		t.Errorf("it's shut out, and the bus says %v to the JWT from before", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = thief.eye.Run(ctx) }()
	nc, err := thief.eye.Connect()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Second)
	if thief.eye.Identity().JWT != thief.id.JWT || nc.IsConnected() {
		t.Error("it got back in while it was shut out")
	}

	// The time is up. Everything else stays as it is, or the JWT from before would be good again.
	if _, err := owner.Exec(t.Context(), `UPDATE bus_suspensions SET until = clock_timestamp() WHERE eye_id = $1`, thief.id.EyeID); err != nil {
		t.Fatal(err)
	}
	eventually(t, "it's back with a new JWT", 90*time.Second, func() error {
		if thief.eye.Identity().JWT == thief.id.JWT {
			return errors.New("it still has the JWT from before")
		}
		_, err := js.Publish(t.Context(), thief.subject, []byte("back"), jetstream.WithRetryAttempts(0))
		return err
	})
	if got := page(); got != "" {
		t.Errorf("it's back, and its page says %q", got)
	}
	// nats-auth looks every 2 seconds who's shut out.
	for since := time.Now(); time.Since(since) < 10*time.Second; time.Sleep(time.Second) {
		if err := thief.before(); !refused(err) {
			t.Fatalf("the time is up, and the bus says %v to the JWT from before", err)
		}
	}
}

// refused is whether the bus didn't take a JWT.
func refused(err error) bool {
	return errors.Is(err, nats.ErrAuthorization) || errors.Is(err, nats.ErrAuthRevoked)
}

// newEye is an eye that only the test plays.
type newEye struct {
	name, subject string
	id            client.Identity // as it enrolled
	eye           *client.Eye
	nc            *nats.Conn // which doesn't get a new JWT unless eye.Run runs
	// old has the same identity, and never renews its JWT.
	old *client.Eye
}

func (i *installation) newEye(t *testing.T, name string, opts ...nats.Option) *newEye {
	t.Helper()
	token := sure(t, i, i.eyes.CreateEnrollmentToken, &apiv1.CreateEnrollmentTokenRequest{For: &apiv1.CreateEnrollmentTokenRequest_SiteId{SiteId: i.site}})
	dir, copied := t.TempDir(), t.TempDir()
	id, err := client.Enroll(t.Context(), client.EnrollRequest{Dir: dir, Server: token.GetServerUrl(), Token: token.GetSecret(), Name: name})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(copied, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	e := &newEye{name: name, id: id, subject: natsauth.EyeSubject("obs." + id.OrgID + "." + id.SiteID + "." + id.EyeID + ".passive")}
	if e.eye, err = client.Open(dir, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if e.old, err = client.Open(copied, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if e.nc, err = e.eye.Connect(opts...); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.nc.Close)
	eventually(t, name+" is on the bus", 30*time.Second, func() error {
		if !e.nc.IsConnected() {
			return e.nc.LastError()
		}
		return nil
	})
	return e
}

// before tries to get on the bus with the JWT that the eye enrolled with, once.
func (e *newEye) before() error {
	nc, err := e.old.Connect(nats.RetryOnFailedConnect(false))
	if err != nil {
		return err
	}
	defer nc.Close()
	return nc.FlushTimeout(10 * time.Second)
}

// flood sends as much as it can, until it's told to stop. cutOff says when its connection was cut for
// the first time.
func (e *newEye) flood(t *testing.T) (cutOff <-chan time.Time, stop func()) {
	t.Helper()
	js, err := jetstream.New(e.nc, jetstream.WithPublishAsyncMaxPending(256))
	if err != nil {
		t.Fatal(err)
	}
	cut, status := make(chan time.Time, 1), e.nc.StatusChanged(nats.RECONNECTING, nats.DISCONNECTED)
	go func() {
		if _, ok := <-status; ok {
			cut <- time.Now()
		}
	}()
	done, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		id := strings.Repeat("a", 60<<10) // which the bus remembers for a moment
		for n := 0; ; n++ {
			select {
			case <-done:
				return
			default:
			}
			if _, err := js.PublishMsgAsync(&nats.Msg{Subject: e.subject, Data: []byte("x"), Header: nats.Header{nats.MsgIdHdr: {id + strconv.Itoa(n)}}}); err != nil {
				time.Sleep(10 * time.Millisecond) // it has no connection
			}
		}
	}()
	stop = sync.OnceFunc(func() {
		close(done)
		<-ended
		e.nc.Close()
	})
	t.Cleanup(stop)
	return cut, stop
}

// probe is what an honest eye sends, whatever the others do.
type probe struct {
	stop func()
	ids  []string // of all that it meant to send, in that order

	mu  sync.Mutex
	got map[string]answer
}

// answer is what the bus said to a message, and how long that took.
type answer struct {
	ack  *jetstream.PubAck
	err  error
	took time.Duration
}

var probeData = []byte("probe")

// startProbe sends a message every so often, whether the ones before are confirmed or not.
func startProbe(t *testing.T, e *newEye) *probe {
	t.Helper()
	js, err := jetstream.New(e.nc)
	if err != nil {
		t.Fatal(err)
	}
	p := &probe{got: map[string]answer{}}
	send := func(subject, id string) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		start := time.Now()
		ack, err := js.Publish(ctx, subject, probeData, jetstream.WithMsgID(id), jetstream.WithRetryAttempts(0))
		p.mu.Lock()
		defer p.mu.Unlock()
		p.got[id] = answer{ack, err, time.Since(start)}
	}
	done, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		var under sync.WaitGroup
		defer under.Wait()
		tick := time.NewTicker(probeEvery)
		defer tick.Stop()
		for n := 0; ; n++ {
			select {
			case <-done:
				return
			case <-tick.C:
			}
			id := fmt.Sprintf("probe-%05d", n)
			p.ids = append(p.ids, id)
			under.Go(func() { send(e.subject, id) })
		}
	}()
	p.stop = sync.OnceFunc(func() {
		close(done)
		<-ended
	})
	t.Cleanup(p.stop)
	return p
}

// check returns what's wrong with which messages, and the longest wait for an answer. It's for when the
// probe has stopped.
func (p *probe) check() (bad []string, worst time.Duration) {
	at := map[uint64]string{}
	for _, id := range p.ids {
		a, ok := p.got[id]
		worst = max(worst, a.took)
		switch {
		case !ok:
			bad = append(bad, id+" was never sent")
		case a.err != nil:
			bad = append(bad, fmt.Sprintf("%s: %v", id, a.err))
		case a.ack.Duplicate || at[a.ack.Sequence] != "":
			bad = append(bad, fmt.Sprintf("%s has the place of %q", id, at[a.ack.Sequence]))
		default:
			at[a.ack.Sequence] = id
		}
	}
	return bad, worst
}

// connectToDatabase connects as the owner of the tables. No role of Panoptes can end a suspension.
func connectToDatabase(t *testing.T) *pgx.Conn {
	t.Helper()
	url, err := os.ReadFile(env(t, "PANOPTES_OWNER_DB_URL_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(t.Context(), strings.TrimSpace(string(url)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.WithoutCancel(t.Context())) })
	return conn
}
