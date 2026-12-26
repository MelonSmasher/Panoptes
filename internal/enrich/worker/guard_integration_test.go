//go:build integration

package worker

import (
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"

	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

// A worker has a site by itself, and only gets into a part of it. Then the firewall guard on its host falls silent, and it reports what it always does
// then. That's no reason to send it into the rest of the site. If it has to wait for its guard, those who are there do its part as well.
func TestIntegrationAGuardFallsSilent(t *testing.T) {
	t.Parallel()
	for needs, silent := range map[bool]string{false: "One Two", true: "Two Two"} {
		i := enrolltest.Start(t, enrolltest.Options{})
		owner := i.DB.Owner(t)
		do := func(sql string, args ...any) {
			t.Helper()
			if _, err := owner.Exec(t.Context(), sql, args...); err != nil {
				t.Fatalf("%s: %v", sql, err)
			}
		}
		do(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'mill', 'Mill', 'home')`)
		enrolled := func(name string) (id string, w *client.Worker) {
			t.Helper()
			id, token := i.Worker(t, name, "home")
			dir := filepath.Join(t.TempDir(), "worker")
			if _, err := client.EnrollWorker(t.Context(), client.WorkerRequest{Dir: dir, Server: i.URL, Token: token.Text()}); err != nil {
				t.Fatal(err)
			}
			w, err := client.OpenWorker(dir, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			return id, w
		}
		id, one := enrolled("One")
		_, two := enrolled("Two")
		i.Tx(t, func(tx pgx.Tx) error { return server.GiveWorkerSites(t.Context(), tx, "acme", id, []string{"mill"}) })
		nc, err := one.Connect(nats.ReconnectWait(50 * time.Millisecond))
		if err != nil {
			t.Fatal(err)
		}
		defer nc.Close()
		r, err := newRunner(nc, one.Identity, Options{Log: slog.New(slog.DiscardHandler), NeedsGuard: needs})
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		good := status.Status{State: status.OK, Host: "scanner", Reach: &status.Reach{Only: true, Open: []status.Network{{Network: netip.MustParsePrefix("198.51.100.0/26"), Interface: "vlan10"}}}}
		// is compares who is sent to an address that the guard lets it into, and to one that it doesn't, once the worker has looked at its guard and reported.
		is := func(what, want string) {
			t.Helper()
			r.lookAtGuard(t.Context(), dir)
			for w, report := range map[*client.Worker]client.Report{one: r.report(), two: {Version: "test"}} {
				if _, err := w.Check(t.Context(), report); err != nil {
					t.Fatal(err)
				}
			}
			var got string
			if err := owner.QueryRow(t.Context(), `SELECT string_agg((SELECT string_agg(w.name, '+' ORDER BY w.name) FROM scan_workers('acme', 'home', nullif(site_for_scans('acme', 'home', 'mill', ip, now()), ''), now()) x JOIN workers w USING (worker_id)), ' ' ORDER BY ip)
				FROM unnest('{198.51.100.5,198.51.100.70}'::inet[]) ip`).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Errorf("it needs its guard: %v, %s: %q are sent there, want %q", needs, what, got, want)
			}
		}
		guardSays(t, dir, good, 0)
		r.lookAtGuard(t.Context(), dir)
		if _, err := one.Check(t.Context(), r.report()); err != nil {
			t.Fatal(err)
		}
		do(`UPDATE workers SET guard_reach_at = now() - interval '1 hour' WHERE worker_id = $1`, id)
		is("all is well", "One Two")
		guardSays(t, dir, good, status.MaxAge+10*time.Second)
		is("the guard has stopped", silent)
		guardSays(t, dir, good, 0)
		is("it goes on", "One Two")
		guardSays(t, dir, status.Status{State: status.Failed, Problem: "the table is gone"}, 0)
		is("the guard has failed", silent)
		guardSays(t, dir, good, 0)
		is("it's in place again", "One Two")
		more := good
		more.Reach = &status.Reach{Only: true, Open: append([]status.Network{{Network: netip.MustParsePrefix("10.9.0.0/24"), Interface: "vlan20"}}, good.Reach.Open...)}
		guardSays(t, dir, more, 0)
		is("somebody has opened something else for it", "One Two")
		if err := os.Remove(filepath.Join(dir, status.FileName)); err != nil {
			t.Fatal(err)
		}
		if needs {
			is("somebody has taken the guard away, which it still waits for", "Two Two")
		} else {
			is("somebody has taken the guard away, so nothing holds it back", "One One")
		}
	}
}
