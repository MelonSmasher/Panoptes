package worker

import (
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

// guardSays writes what hostguard found at a check so long ago.
func guardSays(t *testing.T, dir string, s status.Status, ago time.Duration) {
	t.Helper()
	now, err := status.Now()
	if err != nil {
		t.Fatal(err)
	}
	if s.Checked = now; ago > 0 {
		s.Checked.Uptime -= ago
	}
	if err := status.Write(dir, s); err != nil {
		t.Fatal(err)
	}
}

// The worker goes by what hostguard says about where it gets to, for as long as that's so.
func TestWhereHostguardLetsIt(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	r, _ := newPlant(t, "home").worker(t, "w1", "home")
	in, out := netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("198.51.100.7")
	reach := &status.Reach{Only: true, Open: []status.Network{{Network: netip.MustParsePrefix("192.0.2.0/24"), Interface: "vlan10"}}}
	d, err := r.gate.For(t.Context(), job("1", "home", in.String(), out.String()))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		what  string
		s     *status.Status
		ago   time.Duration
		known bool
	}{
		{"a host without hostguard", nil, 0, false},
		{"it says where", &status.Status{State: status.OK, Host: "scanner", Reach: reach}, 0, true},
		{"an older one", &status.Status{State: status.OK}, 0, false},
		{"it says where again", &status.Status{State: status.OK, Host: "scanner", Reach: reach}, 0, true},
		{"its rules are gone, and so nothing limits it", &status.Status{State: status.Failed, Problem: "gone", Reach: reach}, 0, false},
		{"it has stopped", &status.Status{State: status.OK, Reach: reach}, time.Hour, false},
	} {
		if tt.s != nil {
			guardSays(t, dir, *tt.s, tt.ago)
		}
		r.lookAtGuard(t.Context(), dir)
		if err := d.Check(in); err != nil {
			t.Errorf("%s: a device that it gets to: %v", tt.what, err)
		}
		// Also for a job that's running already.
		refused, _ := errors.AsType[*dial.RefusedError](d.Check(out))
		if got := refused != nil && refused.Why == dial.Guarded; got != tt.known {
			t.Errorf("%s: one that it doesn't get to is refused: %v", tt.what, got)
		}
		if said := r.report(); (said.Reach != nil) != tt.known || (said.Host == "scanner") != tt.known {
			t.Errorf("%s: it tells the server %+v", tt.what, said)
		}
	}
	// What's excluded is excluded, whatever the guard says.
	guardSays(t, dir, status.Status{State: status.OK, Reach: reach}, 0)
	r.lookAtGuard(t.Context(), dir)
	r.limits.Set(dial.Moment()+48*time.Hour, map[string][]netip.Prefix{"home": {netip.PrefixFrom(out, 32)}}) // the plant's are as of tomorrow
	if refused, _ := errors.AsType[*dial.RefusedError](d.Check(out)); refused == nil || refused.Why != dial.Excluded {
		t.Errorf("one that's excluded too: %v", refused)
	}
}

func TestWhenHostguardsRulesAreMissing(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	var log strings.Builder
	r, _ := newPlant(t, "home").worker(t, "w1", "home")
	r.log = slog.New(slog.NewTextHandler(&log, nil))
	r.opts.Version = "1.2.3"
	look := func(what, problem, logged string) {
		t.Helper()
		for range 3 { // and it only says so once
			r.lookAtGuard(t.Context(), dir)
		}
		if got := r.report(); got.GuardProblem != problem || got.Version != "1.2.3" {
			t.Errorf("%s: it reports %+v, want %q", what, got, problem)
		}
		if lines := strings.Count(log.String(), "\n"); (logged != "") != (lines == 1) || !strings.Contains(log.String(), logged) {
			t.Errorf("%s: want one line with %q in the log, or none if that's empty:\n%s", what, logged, log.String())
		}
		log.Reset()
		ok, message := r.status()
		if says := strings.Contains(message, "it may reach every network that its host does"); says != (problem != "") || !strings.Contains(message, problem) {
			t.Errorf("%s: its health is %q", what, message)
		}
		if !ok {
			t.Errorf("%s: it goes on, and so it's healthy, but it says %q", what, message)
		}
	}
	ok := status.Status{State: status.OK, WorkerBridge: "panoptes-worker"}
	failed := status.Status{State: status.Failed, Problem: "the table inet panoptes is gone", WorkerBridge: "panoptes-worker"}
	const stopped = "hostguard has stopped checking its rules; see if panoptes-hostguard is running on the host"

	look("a host without hostguard", "", "")
	guardSays(t, dir, ok, 0)
	look("in place", "", "")
	guardSays(t, dir, failed, 0)
	look("not in place", "hostguard's rules aren't in place: the table inet panoptes is gone", "level=WARN")
	guardSays(t, dir, ok, time.Hour)
	look("not checked for an hour", stopped, "level=WARN")
	guardSays(t, dir, ok, 2*time.Hour)
	look("not checked for two hours", stopped, "")
	guardSays(t, dir, ok, 0)
	look("in place again", "", "in place again")
	if err := os.WriteFile(filepath.Join(dir, status.FileName), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.lookAtGuard(t.Context(), dir)
	if got := r.report().GuardProblem; !strings.HasPrefix(got, "hostguard's status can't be read: ") {
		t.Errorf("with half a file: %q", got)
	}
	if err := os.Remove(filepath.Join(dir, status.FileName)); err != nil {
		t.Fatal(err)
	}
	log.Reset()
	look("uninstalled", "", "in place again")
}

// A worker in a container trusts hostguard's directly attached networks as near, and nothing else: without
// hostguard, or once hostguard fails or goes stale, every host counts as behind a router.
func TestHostguardConnectedNetworks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := newPlant(t, "home")
	a := &assignment{id: client.Identity{OrgID: "acme", WorkerID: "w1", AddressSpaceIDs: []string{"home"}, NATSURLs: []string{p.nats.URL()}}}
	r, err := newRunner(p.nats.Worker(t, "acme", "w1", []string{"home"}), a.get, Options{NearHops: 2, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	r.limits.Set(dial.Moment()+24*time.Hour, map[string][]netip.Prefix{"home": nil})

	in, out := netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("198.51.100.7")
	conn := []status.Network{{Network: netip.MustParsePrefix("192.0.2.0/24"), Interface: "vlan10"}}
	d, err := r.gate.For(t.Context(), job("1", "home", in.String(), out.String()))
	if err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		what string
		s    *status.Status
		ago  time.Duration
		near bool
	}{
		{"a host without hostguard", nil, 0, false},
		{"hostguard reports directly attached network", &status.Status{State: status.OK, Connected: conn}, 0, true},
		{"an older hostguard without connected networks", &status.Status{State: status.OK}, 0, false},
		{"hostguard reports it again", &status.Status{State: status.OK, Connected: conn}, 0, true},
		{"hostguard failed", &status.Status{State: status.Failed, Problem: "gone", Connected: conn}, 0, false},
		{"hostguard went stale", &status.Status{State: status.OK, Connected: conn}, time.Hour, false},
		{"hostguard sees nothing safely connected (e.g. policy routing or down VLAN)", &status.Status{State: status.OK}, 0, false},
	} {
		if tt.s != nil {
			guardSays(t, dir, *tt.s, tt.ago)
		}
		r.lookAtGuard(t.Context(), dir)
		if got := d.Near(in) != ""; got != tt.near {
			t.Errorf("%s: in (%s) near=%v, want %v (why=%q)", tt.what, in, got, tt.near, d.Near(in))
		}
		if got := d.Near(out) != ""; got {
			t.Errorf("%s: out (%s) near=true (%q), want false", tt.what, out, d.Near(out))
		}
	}
}
