package worker

import (
	"context"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
)

// valve is a connection that takes everything, and passes nothing on while it's shut.
type valve struct {
	net.Conn
	mu     sync.Mutex
	shut   bool
	behind []byte
}

func (v *valve) Write(b []byte) (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.shut {
		v.behind = append(v.behind, b...)
		return len(b), nil
	}
	return v.Conn.Write(b)
}

func (v *valve) set(t *testing.T, shut bool) {
	t.Helper()
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.shut = shut; !shut {
		if _, err := v.Conn.Write(v.behind); err != nil {
			t.Error(err)
		}
		v.behind = nil
	}
}

func (v *valve) waiting() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.behind)
}

// Dial makes it the connection of a client that connects once.
func (v *valve) Dial(network, address string) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).Dial(network, address)
	v.Conn = conn
	return v, err
}

func onALine(t *testing.T, p *plant) (*runner, *valve) {
	t.Helper()
	line := &valve{}
	a := &assignment{id: client.Identity{OrgID: "acme", WorkerID: "w1", AddressSpaceIDs: []string{"home"}, NATSURLs: []string{p.nats.URL()}}}
	r, err := newRunner(p.nats.Worker(t, "acme", "w1", []string{"home"}, nats.SetCustomDialer(line)), a.get, Options{Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	r.pause = 20 * time.Millisecond
	return r, line
}

// Whatever goes out on a slow line holds up all that comes after it, such as the signs of life of other
// jobs. So there's one result on it at a time, and no second copy of that behind the first.
func TestResultsDontPileUpOnASlowLine(t *testing.T) {
	t.Parallel()
	p := newPlant(t, "home")
	next := p.results(t)
	r, line := onALine(t, p)
	line.set(t, true)
	var sending sync.WaitGroup
	for _, id := range []string{"1", "2", "3"} {
		sending.Go(func() {
			result := &enrichv1.Result{JobId: id, DeviceId: "dev", Outcome: enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE}
			if err := r.send(t.Context(), "home", result); err != nil {
				t.Errorf("sending the result of job %s: %v", id, err)
			}
		})
	}
	eventually(t, "the first one is on its way", func() bool { return line.waiting() > 0 })
	time.Sleep(300 * time.Millisecond)
	one := line.waiting()
	time.Sleep(sendStopping/2 + time.Second) // until it tries again
	if n := line.waiting(); n > one+100 {
		t.Errorf("%d bytes are on the line, and there were %d with the first result", n, one)
	}
	line.set(t, false)
	got := map[string]bool{}
	for len(got) < 3 {
		got[next().GetJobId()] = true // the first one may come twice
	}
	sending.Wait()
}

// A worker that's told to stop doesn't get longer because the line is slow.
func TestStoppingOnASlowLine(t *testing.T) {
	t.Parallel()
	r, line := onALine(t, newPlant(t, "home"))
	line.set(t, true)
	ctx, stop := context.WithCancel(t.Context())
	time.AfterFunc(200*time.Millisecond, stop)
	began := time.Now()
	err := r.send(ctx, "home", &enrichv1.Result{JobId: "1", DeviceId: "dev", Outcome: enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT})
	if took := time.Since(began); err == nil || took > sendStopping+2*time.Second {
		t.Errorf("it stopped after %v, with the error %v", took, err)
	}
}
