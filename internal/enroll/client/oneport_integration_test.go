//go:build integration

package client_test

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/melonsmasher/panoptes/internal/blob"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/natsauth"
)

// An eye and a worker only ever get to one port, and something there sorts their connections by the name in the TLS handshake. They
// enroll, connect, get their configs, renew their access and upload through it, and find their way back when it or NATS restarts.
func TestIntegrationEverythingThroughOnePort(t *testing.T) {
	t.Parallel()
	const ttl = 10 * time.Second
	port := enrolltest.NewOnePort(t)
	i := enrolltest.Start(t, enrolltest.Options{OnePort: port, JWTTTL: ttl})
	dir, id := enrolled(t, i, "East")
	if want := "tls://" + enrolltest.BusName + ":" + port.Port(); len(id.NATSURLs) != 1 || id.NATSURLs[0] != want {
		t.Fatalf("the eye is sent to %q, want %q", id.NATSURLs, want)
	}
	before := port.Connections(enrolltest.EnrollName) // the eye can renew its access as soon as it runs
	p := start(t, dir)
	p.works(t, i)
	if c := p.nextConfig(t); c.GetEyeId() != id.EyeID {
		t.Errorf("the config is %v", c)
	}
	if s, err := p.nc.TLSConnectionState(); err != nil || s.ServerName != enrolltest.BusName {
		t.Errorf("the connection is for %q, %v", s.ServerName, err)
	}

	// The largest message there can be gets through in one piece.
	subject := "hb.acme." + id.EyeID
	admin := i.NATS.Admin(t)
	heard, err := admin.SubscribeSync(subject)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = heard.Unsubscribe() }()
	if err := admin.Flush(); err != nil {
		t.Fatal(err)
	}
	large := make([]byte, p.nc.MaxPayload())
	for n := range large {
		large[n] = byte(n % 251)
	}
	if err := p.nc.Publish(natsauth.EyeSubject(subject), large); err != nil {
		t.Fatal(err)
	}
	msg, err := heard.NextMsg(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(msg.Data, large) {
		t.Fatalf("large message changed in transit: sent %d bytes, received %d", len(large), len(msg.Data))
	}

	eventually(t, "the access is renewed", func() bool { return expiry(t, p.Identity()).After(expiry(t, id)) })
	if port.Connections(enrolltest.EnrollName) == before {
		t.Error("the access was renewed around the port")
	}
	p.works(t, i)

	for what, restart := range map[string]func(){
		"the ingress": func() { port.Set(false); time.Sleep(300 * time.Millisecond); port.Set(true) },
		"NATS":        func() { i.NATS.Restart(t) },
	} {
		had := port.Connections(enrolltest.BusName)
		restart()
		eventually(t, "it's connected again after a restart of "+what, func() bool { return p.nc.IsConnected() && port.Connections(enrolltest.BusName) > had })
		p.works(t, i)
	}

	_, token := i.Worker(t, "Scanner", "home")
	workerDir := filepath.Join(t.TempDir(), "worker")
	if _, err := client.EnrollWorker(t.Context(), client.WorkerRequest{Dir: workerDir, Server: i.URL, Token: token.Text()}); err != nil {
		t.Fatal(err)
	}
	w, err := client.OpenWorker(workerDir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	nc, err := w.Connect(nats.RetryOnFailedConnect(false))
	if err != nil {
		t.Fatalf("the worker can't connect: %v", err)
	}
	defer nc.Close()
	secret, hash := enroll.NewUploadSecret()
	const upload = "01JHKZ0000000000000000AB01"
	if _, err := i.DB.App.Exec(t.Context(), `INSERT INTO enrichment_uploads (org_id, upload_id, job_id, secret_hash, max_bytes, expires_at) VALUES ('acme', $1, 'j', $2, 1000000, now() + interval '1 hour')`, upload, hash); err != nil {
		t.Fatal(err)
	}
	if err := w.Upload(t.Context(), secret, picture(t, 1280, 800)); err != nil {
		t.Errorf("the worker can't upload: %v", err)
	}
	if f, err := i.Inbox.Open(t.Context(), blob.Key{OrgID: "acme", ID: upload}); err != nil {
		t.Errorf("the picture isn't there: %v", err)
	} else {
		_ = f.Close()
	}
}

// Many an ingress closes a connection on which nobody has sent anything for a minute. A worker without a job has nothing to say for
// hours, and by itself, NATS only asks every two minutes whether the other side is still there.
func TestIntegrationAnIdleWorkerStaysConnected(t *testing.T) {
	t.Parallel()
	port := enrolltest.NewOnePort(t)
	port.Idle = idleFor
	i := enrolltest.Start(t, enrolltest.Options{OnePort: port})
	_, token := i.Worker(t, "Scanner", "home")
	dir := filepath.Join(t.TempDir(), "worker")
	if _, err := client.EnrollWorker(t.Context(), client.WorkerRequest{Dir: dir, Server: i.URL, Token: token.Text()}); err != nil {
		t.Fatal(err)
	}
	w, err := client.OpenWorker(dir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	nc, err := w.Connect(idleOptions...)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	eventually(t, "it's connected", nc.IsConnected)
	if every := nc.Opts.PingInterval; every > port.Idle/2 {
		t.Errorf("it only says something every %s", every)
	}
	time.Sleep(port.Idle*2 + port.Idle/4)
	if n := port.Connections(enrolltest.BusName); n != 1 || nc.Stats().Reconnects != 0 {
		t.Errorf("it has connected %d times, and %d times again", n, nc.Stats().Reconnects)
	}
}

// In a test, a minute is four seconds.
var (
	idleFor     = 4 * time.Second
	idleOptions = []nats.Option{nats.PingInterval(time.Second / 2)}
)

// How often an eye and a worker really say something has to fit an ingress that waits for a minute.
func TestIntegrationHowOftenAWorkerSaysSomething(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	dir, _ := enrolled(t, i, "East")
	if p := start(t, dir); p.nc.Opts.PingInterval > 30*time.Second || p.nc.Opts.PingInterval*time.Duration(p.nc.Opts.MaxPingsOut+1) < 6*time.Minute {
		t.Errorf("it pings every %s, and gives up after %d without an answer", p.nc.Opts.PingInterval, p.nc.Opts.MaxPingsOut)
	}
}
