//go:build integration

package results

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Ten equally sized groups. Three have a permanent change at a different
// time for each device. The others only vary in ways that aren't news.
//
// No device knows of another, so they live in four worlds side by side. In one
// world, one after the other, they took five minutes, longer than anything else.
func TestIntegrationWebPageHistories(t *testing.T) {
	t.Parallel()
	const devices, worlds = 200, 4
	for n := range worlds {
		from := n * devices / worlds
		t.Run(fmt.Sprintf("from %d", from), func(t *testing.T) {
			t.Parallel()
			pageHistories(t, from, from+devices/worlds)
		})
	}
}

func pageHistories(t *testing.T, from, to int) {
	w := newWorld(t, Config{})
	start := w.now
	for i := from; i < to; i++ {
		id := fmt.Sprintf("web%d", i)
		w.device(id)
		w.bind(id, "lan", fmt.Sprintf("192.0.2.%d", i+1))
	}
	for d := range 90 {
		if err := w.r.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			for i := from; i < to; i++ {
				changed := d >= 10+i/10*3
				s := site("Home", "", false)
				switch i % 10 {
				case 0:
					if changed {
						s = site("Files", "", false)
					}
				case 1:
					s = site("Home", "gitea", false)
					if changed {
						s = site("Home", "forgejo", false)
					}
				case 2:
					s = site("Home", "", changed)
				case 3:
					if d%2 == 1 {
						s = site("Alternate", "", false)
					}
				case 4:
					s = site(start.Add(time.Duration(d)*24*time.Hour+time.Duration(d%24)*time.Hour).Format("Home Jan 2 3:04 PM"), "", false)
				case 5:
					s = site("Inbox", "", false)
					if d%6 < 2 {
						s = site(fmt.Sprintf("Inbox (%d)", i*d), "", false)
					} else if d%6 < 4 {
						s = site(fmt.Sprintf("(%d) Inbox", i*d), "", false)
					}
				case 6:
					s = site(fmt.Sprintf("Session %d", i*1234+d), "", false)
				case 7:
					s = site("Home", "", d%7 == 1)
				case 8:
					if d%13 < 3 {
						s = site("Restarting", "", false)
						s.Http.Status = 503
					}
				case 9:
					if d%9 < 3 {
						s = site("Loading", "", false)
						s.Unfinished = true
					}
				}
				p := pageOf(s)
				if p == nil {
					continue
				}
				a := applier{Tx: tx, org: "acme", space: "lan", received: w.now, job: &enrichv1.Job{JobId: fmt.Sprintf("day%d", d)}}
				if err := applyLooks(ctx, &a, []pageLook{{IP: netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i+1)), Generation: 1, Port: 443, At: w.now, Page: *p}}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		w.step(day)
	}
	entries, wrong, missing := 0, 0, 0
	for i := from; i < to; i++ {
		list := w.told(fmt.Sprintf("web%d", i), "service.page_changed")
		entries += len(list)
		want := map[int]string{0: "Home > Files", 1: "Home Gitea > Home Forgejo", 2: "Home > Home (login)"}[i%10]
		for _, ev := range list {
			if want != "" && !ev.GetBaseline() && ev.GetOccurredAt().AsTime().Equal(start.Add(day*(11+3*time.Duration(i/10)))) && pageNews([]*eventsv1.Event{ev}) == want {
				want = ""
			} else {
				wrong++
			}
		}
		if want != "" {
			missing++
		}
	}
	t.Logf("%d devices, 90 days: %d entries, %d wrong, %d missed", to-from, entries, wrong, missing)
	if wrong+missing != 0 {
		t.Fail()
	}
}

func TestIntegrationConcurrentPageConfirmations(t *testing.T) {
	w := newWorld(t, Config{})
	w.device("web")
	looks := make([]pageLook, 2)
	for i, ip := range []string{"192.0.2.10", "192.0.2.11"} {
		looks[i] = pageLook{IP: netip.MustParseAddr(ip), Generation: w.bind("web", "lan", ip), Port: 443, At: w.now, Page: page{Title: "New"}}
		w.exec(`INSERT INTO web_pages (org_id,address_space_id,ip,port,device_id,page,since,last_seen,other,other_job_id,other_at)
			VALUES ('acme','lan',$1,443,'web','{"title":"Old"}',$2,$2,'{"title":"New"}','pending',$2)`, ip, w.now.Add(-time.Hour))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	confirm := func(i int, started chan<- int, wait func() error) error {
		return w.r.store.Update(ctx, "acme", func(ctx context.Context, tx *inventory.Tx) error {
			if started != nil {
				var pid int
				if err := tx.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
					return err
				}
				started <- pid
			}
			a := applier{Tx: tx, org: "acme", space: "lan", received: w.now, job: &enrichv1.Job{JobId: fmt.Sprintf("confirm%d", i)}}
			if err := applyLooks(ctx, &a, looks[i:i+1]); err != nil {
				return err
			}
			return wait()
		})
	}
	// Keep the first event uncommitted until the second writer waits for it
	// or (without the device lock) manages to commit an event of its own.
	done := make(chan error, 1)
	err := confirm(0, nil, func() error {
		started := make(chan int, 1)
		go func() { done <- confirm(1, started, func() error { return nil }) }()
		var pid int
		select {
		case pid = <-started:
		case err := <-done:
			return fmt.Errorf("starting second confirmation: %w", err)
		case <-ctx.Done():
			return ctx.Err()
		}
		for {
			select {
			case err := <-done:
				done <- err
				return nil
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(10 * time.Millisecond):
				var blocked bool
				if err := w.pool.QueryRow(ctx, "SELECT cardinality(pg_blocking_pids($1)) > 0", pid).Scan(&blocked); err != nil {
					return err
				}
				if blocked {
					return nil
				}
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := pageNews(w.told("web", "service.page_changed")); got != "Old > New" {
		t.Errorf("concurrent confirmations: %q", got)
	}
	w.want("both confirmed", `SELECT count(*) FROM web_pages WHERE page->>'title'='New'`, "2")
}

// A late answer and a change of frequency both need the device and its overdue
// schedule. Hold the device until the answer waits, then change the frequency.
func TestIntegrationPageAndFrequency(t *testing.T) {
	w := newWorld(t, Config{})
	w.device("web")
	w.bind("web", "lan", "192.0.2.10")
	res := w.found(w.ask("web", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: site("Home", "", false)}, nil, nil)
	w.step(day)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	tx, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT FROM devices WHERE org_id='acme' AND device_id='web' FOR NO KEY UPDATE`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- w.r.apply(ctx, res, w.now) }()
	for {
		var waiting bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE datname=current_database() AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("answer didn't wait: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if _, err := tx.Exec(ctx, "SET LOCAL lock_timeout='400ms'"); err != nil {
		t.Fatal(err)
	}
	if err := Configure(ctx, tx, "acme", "web", Settings{Every: day}, w.now); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func applyLooks(ctx context.Context, a *applier, looks []pageLook) error {
	if err := a.lockPages(ctx, looks); err != nil {
		return err
	}
	return a.finishPages(ctx, looks)
}
