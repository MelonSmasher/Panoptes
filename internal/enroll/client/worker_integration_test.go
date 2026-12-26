//go:build integration

package client_test

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
)

// A worker hears about a new exclusion the next time it asks, and gets no answer at all from an
// endpoint that's down.
func TestIntegrationWorkerChecks(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	workerID, token := i.Worker(t, "Scanner", "home")
	dir := filepath.Join(t.TempDir(), "worker")
	if _, err := client.EnrollWorker(t.Context(), client.WorkerRequest{Dir: dir, Server: i.URL, Token: token.Text()}); err != nil {
		t.Fatal(err)
	}
	w, err := client.OpenWorker(dir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	want := func(what string, want client.Limits) {
		t.Helper()
		for range 2 { // the second answer is that nothing has changed
			got, err := w.Check(t.Context(), client.Report{Version: "test"})
			if err != nil || !maps.EqualFunc(got, want, slices.Equal[[]netip.Prefix]) {
				t.Errorf("%s: %v, %v, want %v", what, got, err, want)
			}
			clear(got) // it's the caller's
		}
	}
	want("nothing excluded", client.Limits{"home": {}})
	if n := w.Routed()["home"]; n != 1800 {
		t.Errorf("%d connections a minute may go through routers, want 1800", n)
	}
	if bs := w.BlockStops()["home"]; !bs.Off {
		t.Errorf("by default whole blocks should be off: %+v", bs)
	}
	if _, err := i.DB.App.Exec(t.Context(), `UPDATE organizations SET whole_blocks = true WHERE org_id = 'acme'`); err != nil {
		t.Fatal(err)
	}
	if _, err := i.DB.App.Exec(t.Context(), `INSERT INTO block_stops (org_id, stop_id, address_space_id, cidr, reason, until_at) VALUES ('acme', 's1', 'home', '198.51.100.0/24', 'range stop', now() + interval '1 hour')`); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Check(t.Context(), client.Report{Version: "test", WholeBlocks: true}); err != nil {
		t.Fatal(err)
	}
	if bs := w.BlockStops()["home"]; bs.Off || !slices.Equal(bs.Exclusions, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}) {
		t.Errorf("block stops = %+v, want Off=false Exclusions=[198.51.100.0/24]", bs)
	}
	var supports bool
	if err := i.DB.App.QueryRow(t.Context(), `SELECT supports_blocks FROM workers WHERE worker_id = $1`, workerID).Scan(&supports); err != nil || !supports {
		t.Errorf("worker supports_blocks = %v (%v), want true", supports, err)
	}
	if _, err := i.DB.App.Exec(t.Context(), `INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'a', '192.0.2.9')`); err != nil {
		t.Fatal(err)
	}
	want("an exclusion", client.Limits{"home": {netip.MustParsePrefix("192.0.2.9/32")}})
	if _, err := i.DB.App.Exec(t.Context(), `INSERT INTO enrichment_jobs (org_id, job_id, device_id, address_space_id, issued_at, start_before, job, cancelled_at) VALUES ('acme', 'j1', 'd1', 'home', now(), now() + interval '1 hour', '', now())`); err != nil {
		t.Fatal(err)
	}
	want("a job that somebody has cancelled", client.Limits{"home": {netip.MustParsePrefix("192.0.2.9/32")}})
	if got := w.Cancelled(); !slices.Equal(got, []string{"j1"}) {
		t.Errorf("the jobs %q were cancelled, want j1", got)
	}
	// Another worker, which has its share already. This one says that it still goes by all of it, and the server keeps that.
	other, _ := i.Worker(t, "Other", "home")
	_, otherKey := natstest.NewUser(t)
	owner := i.DB.Owner(t)
	if _, err := owner.Exec(t.Context(), `INSERT INTO worker_keys (org_id, worker_id, nkey, enrolled_at) VALUES ('acme', $1, $2, now())`, other, otherKey); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(t.Context(), `UPDATE workers SET checked_at = now() WHERE worker_id = $1`, other); err != nil {
		t.Fatal(err)
	}
	for _, goesBy := range []int{1800, 900} {
		if _, err := w.Check(t.Context(), client.Report{Version: "test"}); err != nil {
			t.Fatal(err)
		}
		var kept int
		if err := owner.QueryRow(t.Context(), `SELECT routed FROM worker_address_spaces WHERE worker_id = $1`, workerID).Scan(&kept); err != nil || kept != goesBy || w.Routed()["home"] != 900 {
			t.Errorf("the server has it that the worker goes by %d a minute, want %d, and it was told %d, %v", kept, goesBy, w.Routed()["home"], err)
		}
	}
	i.SetEndpoint(false)
	if got, err := w.Check(t.Context(), client.Report{Version: "test"}); err == nil || errors.Is(err, client.ErrRevoked) {
		t.Errorf("without the endpoint: %v, %v", got, err)
	}
	i.SetEndpoint(true)
	want("when it's back", client.Limits{"home": {netip.MustParsePrefix("192.0.2.9/32")}})
	i.Tx(t, func(tx pgx.Tx) error { return server.RevokeWorker(t.Context(), tx, "acme", workerID) })
	if got, err := w.Check(t.Context(), client.Report{Version: "test"}); !errors.Is(err, client.ErrRevoked) {
		t.Errorf("once it's revoked: %v, %v", got, err)
	}
}

// A worker gets to work in a new address space as soon as it has heard of it, although its JWT is
// good for a lot longer.
func TestIntegrationANewAddressSpace(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	workerID, token := i.Worker(t, "Scanner", "home")
	dir := filepath.Join(t.TempDir(), "worker")
	if _, err := client.EnrollWorker(t.Context(), client.WorkerRequest{Dir: dir, Server: i.URL, Token: token.Text()}); err != nil {
		t.Fatal(err)
	}
	w, err := client.OpenWorker(dir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- w.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-ended; err != nil {
			t.Error(err)
		}
	}()
	check := func() {
		t.Helper()
		if _, err := w.Check(t.Context(), client.Report{Version: "test"}); err != nil {
			t.Fatal(err)
		}
	}
	check()
	before := w.Identity()
	check()
	for _, spaces := range [][]string{{"dmz", "home"}, {"dmz"}} {
		i.Tx(t, func(tx pgx.Tx) error { return server.SetWorkerAddressSpaces(t.Context(), tx, "acme", workerID, spaces) })
		check()
		eventually(t, "its JWT is for the new ones", func() bool { return slices.Equal(w.Identity().AddressSpaceIDs, spaces) })
		if w.Identity().JWT == before.JWT {
			t.Error("it still has the old JWT")
		}
	}
}

// A worker that isn't assigned to an address space any more gets no jobs of it from then on, although
// its JWT, and its connection, are good for longer. And it gets those of a new one.
func TestIntegrationJobsFollowTheAddressSpaces(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	workerID, token := i.Worker(t, "Scanner", "home")
	dir := filepath.Join(t.TempDir(), "worker")
	if _, err := client.EnrollWorker(t.Context(), client.WorkerRequest{Dir: dir, Server: i.URL, Token: token.Text()}); err != nil {
		t.Fatal(err)
	}
	w, err := client.OpenWorker(dir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	nc, err := w.Connect(nats.ReconnectWait(50*time.Millisecond), nats.ReconnectJitter(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	relay, err := jetstream.New(i.NATS.Service(t, permissions.Relay))
	if err != nil {
		t.Fatal(err)
	}
	// Whether it gets a job of an address space.
	fetches := func(space string) bool {
		t.Helper()
		if _, err := relay.Publish(t.Context(), "enrich.acme."+space+".camera", []byte("a job")); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel()
		msg, err := nc.RequestWithContext(ctx, "$JS.API.CONSUMER.MSG.NEXT.ENRICH."+natsauth.EnrichConsumer("acme", space), []byte(`{"batch":1,"expires":400000000}`))
		return err == nil && string(msg.Data) == "a job"
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- w.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-ended; err != nil {
			t.Error(err)
		}
	}()
	eventually(t, "it gets a job", func() bool { return fetches("home") })
	if fetches("dmz") {
		t.Error("it gets a job of an address space that isn't its own")
	}
	time.Sleep(1100 * time.Millisecond) // JWTs have whole seconds in them
	i.Tx(t, func(tx pgx.Tx) error {
		return server.SetWorkerAddressSpaces(t.Context(), tx, "acme", workerID, []string{"dmz"})
	})
	if _, err := w.Check(t.Context(), client.Report{Version: "test"}); err != nil { // as it does all the time
		t.Fatal(err)
	}
	changed := time.Now()
	eventually(t, "it gets a job of the new one", func() bool { return fetches("dmz") })
	t.Logf("it took %v", time.Since(changed))
	if fetches("home") {
		t.Error("it still gets jobs of the old one")
	}
}

// The same for the sites that a worker is only for. It hears of them when it enrolls and whenever it asks, and its JWT follows. It gets the jobs of
// its own sites, and none of another's.
func TestIntegrationJobsFollowTheSites(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	workerID, token := i.Worker(t, "Scanner", "home")
	i.Tx(t, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'harbor', 'Harbor', 'home'), ('acme', 'mill', 'Mill', 'home')`)
		return err
	})
	give := func(sites ...string) {
		t.Helper()
		i.Tx(t, func(tx pgx.Tx) error { return server.SetWorkerSites(t.Context(), tx, "acme", workerID, sites) })
	}
	give("harbor")
	dir := filepath.Join(t.TempDir(), "worker")
	if _, err := client.EnrollWorker(t.Context(), client.WorkerRequest{Dir: dir, Server: i.URL, Token: token.Text()}); err != nil {
		t.Fatal(err)
	}
	// stored is what a worker goes by that has just been started.
	stored := func() []string {
		t.Helper()
		w, err := client.OpenWorker(dir, quiet)
		if err != nil {
			t.Fatal(err)
		}
		return w.Identity().SiteIDs
	}
	if got := stored(); !slices.Equal(got, []string{"harbor"}) {
		t.Errorf("once it has enrolled, its JWT is for the sites %q", got)
	}
	w, err := client.OpenWorker(dir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	nc, err := w.Connect(nats.ReconnectWait(50*time.Millisecond), nats.ReconnectJitter(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	relay, err := jetstream.New(i.NATS.Service(t, permissions.Relay))
	if err != nil {
		t.Fatal(err)
	}
	// Whether it gets a job of a site.
	fetches := func(site string) bool {
		t.Helper()
		lane := natsauth.SiteLane("home", site)
		if _, err := relay.Publish(t.Context(), "enrich.acme."+lane+".camera", []byte("a job")); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel()
		msg, err := nc.RequestWithContext(ctx, "$JS.API.CONSUMER.MSG.NEXT.ENRICH."+natsauth.EnrichConsumer("acme", lane), []byte(`{"batch":1,"expires":400000000}`))
		return err == nil && string(msg.Data) == "a job"
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- w.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-ended; err != nil {
			t.Error(err)
		}
	}()
	hears := func(want ...string) {
		t.Helper()
		if _, err := w.Check(t.Context(), client.Report{Version: "test"}); err != nil { // as it does all the time
			t.Fatal(err)
		}
		if got := w.Sites(); !slices.Equal(got, want) {
			t.Errorf("it hears that it's for %q, want %q", got, want)
		}
	}
	hears("harbor")
	eventually(t, "it gets a job of its site", func() bool { return fetches("harbor") })

	time.Sleep(1100 * time.Millisecond) // JWTs have whole seconds in them
	give("mill")
	hears("mill")
	eventually(t, "it gets a job of its new site", func() bool { return fetches("mill") })
	if fetches("harbor") {
		t.Error("it still gets jobs of its old one")
	}
	if got := stored(); !slices.Equal(got, []string{"mill"}) {
		t.Errorf("after a restart, it would go by the sites %q", got)
	}

	give()
	hears()
	eventually(t, "its JWT is for no site any more", func() bool { return len(w.Identity().SiteIDs) == 0 })
}

// A worker enrolls, gets on the bus, and does as it's told when its address spaces change and
// when it's revoked.
func TestIntegrationWorkerLife(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{JWTTTL: 6 * time.Second}) // it's renewed every 2 s
	js, err := jetstream.New(i.NATS.Service(t, permissions.Relay))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := js.CreateOrUpdateStream(t.Context(), jetstream.StreamConfig{
		Name: "RESULTS", Subjects: []string{"results.>"}, Retention: jetstream.WorkQueuePolicy, Discard: jetstream.DiscardNew,
	}); err != nil && !errors.Is(err, jetstream.ErrStreamNameAlreadyInUse) {
		t.Fatal(err)
	}
	workerID, token := i.Worker(t, "Scanner", "home")
	dir := filepath.Join(t.TempDir(), "worker")
	if _, err := client.OpenWorker(dir, quiet); !errors.Is(err, client.ErrWorkerNotEnrolled) {
		t.Errorf("before it has enrolled: %v", err)
	}
	request := client.WorkerRequest{Dir: dir, Server: i.URL, Token: token.Text()}
	id, err := client.EnrollWorker(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if id.OrgID != "acme" || id.WorkerID != workerID || !slices.Equal(id.AddressSpaceIDs, []string{"home"}) {
		t.Errorf("it enrolled as %+v", id)
	}
	if _, err := client.EnrollWorker(t.Context(), request); !errors.Is(err, client.ErrAlreadyEnrolled) {
		t.Errorf("enrolling a second time: %v", err)
	}
	if _, err := client.Open(dir, quiet); err == nil {
		t.Error("an eye runs with a worker's identity")
	}

	w, err := client.OpenWorker(dir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	nc, err := w.Connect(nats.ReconnectWait(50*time.Millisecond), nats.ReconnectJitter(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- w.Run(ctx) }()
	bus, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	mayPublish := func(space string) bool {
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		defer cancel()
		_, err := bus.Publish(ctx, natsauth.WorkerSubject("results.acme."+space+"."+workerID), []byte("open ports"))
		return err == nil
	}
	eventually(t, "it can send results", func() bool { return mayPublish("home") })
	if mayPublish("dmz") {
		t.Error("it can send results about an address space that isn't its own")
	}

	i.Tx(t, func(tx pgx.Tx) error {
		return server.SetWorkerAddressSpaces(t.Context(), tx, "acme", workerID, []string{"dmz"})
	})
	eventually(t, "it knows its new address space", func() bool { return slices.Equal(w.Identity().AddressSpaceIDs, []string{"dmz"}) })
	eventually(t, "it can send results about that", func() bool { return mayPublish("dmz") })
	if mayPublish("home") {
		t.Error("it can still send results about the old one")
	}

	i.Tx(t, func(tx pgx.Tx) error { return server.RevokeWorker(t.Context(), tx, "acme", workerID) })
	select {
	case err := <-ended:
		if !errors.Is(err, client.ErrRevoked) {
			t.Errorf("Run returned %v, want ErrRevoked", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the worker hasn't noticed that it was revoked")
	}

	eyeDir, _ := enrolled(t, i, "East")
	if _, err := client.OpenWorker(eyeDir, quiet); err == nil {
		t.Error("a worker runs with an eye's identity")
	}
}
