//go:build integration

package results

import (
	"context"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

// withSites is what a scan found at a job's first address: a page for everybody, and one for each name.
func (w *world) withSites(j *enrichv1.Job, names ...string) *contract.Result {
	w.t.Helper()
	r := w.found(j, 0, complete, map[uint16]*enrichv1.Service{443: siteOf("", "Everybody", 1)}, nil, nil)
	for _, name := range names {
		r.GetTargets()[0].Sites = append(r.GetTargets()[0].Sites, &enrichv1.Site{Port: 443, Name: name, Secure: true, ObservedAt: timestamppb.New(w.now), Answered: true, Status: 200, Title: name})
	}
	return r
}

// Whoever changes or deletes a device holds it and then wants its sites. So nobody may hold those and wait for the device.
func TestIntegrationSitesWaitForTheirDevice(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	const a, b = "a.example.com", "b.example.com"
	w.device("proxy")
	w.bind("proxy", "lan", "192.0.2.10")
	w.lookedUp("192.0.2.10", w.now, a, b)
	ask := func() *enrichv1.Job {
		w.lookedUp("192.0.2.10", w.now, a, b)
		w.classified("proxy")
		return w.ask("proxy", "lan")
	}
	w.apply(w.withSites(ask(), a, b))
	w.step(24 * time.Hour)
	for _, c := range []struct {
		what string
		do   func(ctx context.Context) error
	}{
		{"a scan", func() func(ctx context.Context) error {
			r := w.withSites(ask(), a, b)
			return func(ctx context.Context) error { return w.r.apply(ctx, r, w.now) }
		}()},
		{"another generation of its address", func(ctx context.Context) error { return w.r.clean(ctx) }},
	} {
		if c.what != "a scan" {
			w.bind("proxy", "lan", "192.0.2.10")
		}
		holds, err := w.pool.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = holds.Rollback(context.WithoutCancel(t.Context())) }()
		if _, err := holds.Exec(t.Context(), `SELECT FROM devices WHERE device_id = 'proxy' FOR NO KEY UPDATE`); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- c.do(t.Context()) }()
		for waits, until := false, time.Now().Add(30*time.Second); !waits; {
			if err := holds.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pg_backend_pid() = ANY (pg_blocking_pids(pid)))`).Scan(&waits); err != nil {
				t.Fatal(err)
			}
			if time.Now().After(until) {
				t.Fatalf("%s doesn't wait for the device", c.what)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if _, err := holds.Exec(t.Context(), `SELECT FROM web_sites FOR UPDATE NOWAIT`); err != nil {
			t.Errorf("%s holds the sites while it waits for the device: %v", c.what, err)
		}
		if err := holds.Rollback(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Errorf("%s: %v", c.what, err)
		}
	}
	w.want("the sites went along", `SELECT s.name FROM web_sites s JOIN bindings b USING (org_id, address_space_id, ip, generation) WHERE b.closed_at IS NULL ORDER BY 1`, a, b)
}

func TestIntegrationSitesGoAlongWithTheirDevice(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	const a, b = "a.example.com", "b.example.com"
	w.device("proxy")
	w.bind("proxy", "lan", "192.0.2.10")
	w.lookedUp("192.0.2.10", w.now, a, b)
	w.classified("proxy")
	w.apply(w.withSites(w.ask("proxy", "lan"), a, b))
	w.exec(`DELETE FROM active_services`)
	w.bind("proxy", "lan", "192.0.2.10")
	version := func() (n int) {
		if err := w.pool.QueryRow(t.Context(), `SELECT version FROM devices`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := version()
	w.clean()
	w.want("the sites", `SELECT name, s.generation = b.generation FROM web_sites s JOIN bindings b ON b.ip = s.ip AND b.closed_at IS NULL ORDER BY 1`, a+" true", b+" true")
	if version() == before {
		t.Error("the search never hears of it")
	}
}

// Several use the other address, so nobody can say that this device has the site there.
func TestIntegrationASiteAtAContestedAddress(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	const a, b = "a.example.com", "b.example.com"
	w.device("proxy")
	for _, ip := range []string{"192.0.2.10", "192.0.2.11"} {
		w.bind("proxy", "lan", ip)
		w.lookedUp(ip, w.now, a, b)
	}
	w.classified("proxy")
	w.apply(w.withSites(w.ask("proxy", "lan"), a))
	w.exec(`INSERT INTO web_sites (org_id, address_space_id, ip, name, port, device_id, generation, secure, status, title, leads_to, cert_for_another, like_address, first_seen, last_seen, asked_at)
		SELECT org_id, address_space_id, '192.0.2.11', $1, port, device_id, 1, secure, status, $1, '', false, false, first_seen, last_seen, asked_at FROM web_sites WHERE name = $2`, b, a)
	w.exec(`DELETE FROM web_sites WHERE status = 0`)
	w.step(24 * time.Hour)
	w.classified("proxy")
	j := w.ask("proxy", "lan")
	w.exec(`UPDATE bindings SET contested = true WHERE ip = '192.0.2.11'`)
	w.apply(w.withSites(j, a, b))
	if list := w.told("proxy", "service.site_changed"); len(list) != 1 || list[0].GetServiceSiteChanged().GetName() != b {
		t.Errorf("people hear %v", list)
	}
}
