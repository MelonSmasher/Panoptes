package relay

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// testNATS is an embedded NATS server that can go away and come back with its data. It gets
// a new port each time, and clients find it by dialing through it.
type testNATS struct {
	dir string

	mu  sync.Mutex
	srv *server.Server // nil while it's down
}

func startNATS(t *testing.T) *testNATS {
	t.Helper()
	n := &testNATS{dir: t.TempDir()}
	n.start(t)
	t.Cleanup(n.stop)
	return n
}

func (n *testNATS) start(t *testing.T) {
	t.Helper()
	srv, err := server.NewServer(&server.Options{
		ServerName: "test", Host: "127.0.0.1", Port: server.RANDOM_PORT,
		JetStream: true, StoreDir: n.dir, NoLog: true, NoSigs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	if !srv.ReadyForConnections(20 * time.Second) {
		t.Fatal("the embedded NATS server didn't start")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.srv = srv
}

func (n *testNATS) stop() {
	n.mu.Lock()
	srv := n.srv
	n.srv = nil
	n.mu.Unlock()
	if srv != nil {
		srv.Shutdown()
		srv.WaitForShutdown()
	}
}

// Dial implements nats.CustomDialer.
func (n *testNATS) Dial(network, _ string) (net.Conn, error) {
	n.mu.Lock()
	srv := n.srv
	n.mu.Unlock()
	if srv == nil {
		return nil, errors.New("the server is down")
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	return d.DialContext(context.Background(), network, srv.Addr().String())
}

// connect returns a connection set up the way the relay's should be.
func (n *testNATS) connect(t *testing.T) *nats.Conn {
	t.Helper()
	nc, err := nats.Connect("nats://127.0.0.1:4222", nats.SetCustomDialer(n),
		nats.MaxReconnects(-1), nats.ReconnectWait(10*time.Millisecond), nats.ReconnectJitter(0, 0),
		nats.ReconnectBufSize(-1), nats.RetryOnFailedConnect(true))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	return nc
}

func (n *testNATS) jetStream(t *testing.T) jetstream.JetStream {
	t.Helper()
	js, err := jetstream.New(n.connect(t))
	if err != nil {
		t.Fatal(err)
	}
	return js
}

// messages returns everything a stream holds, oldest first, and the sequence number of the
// last message it ever stored.
func messages(t *testing.T, js jetstream.JetStream, name string) ([]*jetstream.RawStreamMsg, uint64) {
	t.Helper()
	// After a restart of the server, the test's own connection may be the last one back.
	eventually(t, "the test is connected to NATS", js.Conn().IsConnected)
	stream, err := js.Stream(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	state := stream.CachedInfo().State
	var all []*jetstream.RawStreamMsg
	for seq := max(state.FirstSeq, 1); seq <= state.LastSeq; seq++ {
		msg, err := stream.GetMsg(t.Context(), seq)
		if errors.Is(err, jetstream.ErrMsgNotFound) {
			continue // a newer message replaced it
		}
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, msg)
	}
	return all, state.LastSeq
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
