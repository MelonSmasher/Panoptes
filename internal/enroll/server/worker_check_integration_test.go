//go:build integration

package server_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1/enrollv1connect"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
)

// asks is what a worker says when it asks.
var asks = &enrollv1.CheckWorkerRequest{Version: "1.2.3", Jobs: 2}

func checkWorker(t *testing.T, c enrollv1connect.EnrollmentServiceClient, k keys, sign func(nonce []byte) []byte, known []byte) (*enrollv1.CheckWorkerResponse, error) {
	t.Helper()
	r := proto.CloneOf(asks)
	r.KnownDigest = known
	return checkWorkerWith(t, c, k, sign, r)
}

func checkWorkerWith(t *testing.T, c enrollv1connect.EnrollmentServiceClient, k keys, sign func(nonce []byte) []byte, r *enrollv1.CheckWorkerRequest) (*enrollv1.CheckWorkerResponse, error) {
	t.Helper()
	start, err := c.StartRenewal(t.Context(), connect.NewRequest(&enrollv1.StartRenewalRequest{Nkey: k.nkey}))
	if err != nil {
		t.Fatal(err)
	}
	signature, err := k.user.Sign(sign(start.Msg.GetNonce()))
	if err != nil {
		t.Fatal(err)
	}
	r.Nkey, r.Nonce, r.Signature = k.nkey, start.Msg.GetNonce(), signature
	resp, err := c.CheckWorker(t.Context(), connect.NewRequest(r))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// described writes an answer the way that a test can read it.
func described(r *enrollv1.CheckWorkerResponse) string {
	var out []string
	for _, l := range r.GetAddressSpaces() {
		var list []string
		for _, x := range l.GetExclusions() {
			ip, _ := netip.AddrFromSlice(x.GetNetworkIp())
			list = append(list, fmt.Sprintf("%s/%d", ip, x.GetLength()))
		}
		slices.Sort(list)
		out = append(out, l.GetAddressSpaceId()+"="+strings.Join(list, ","))
	}
	return strings.Join(out, " ")
}

func TestIntegrationAWorkerAsksWhatToLeaveAlone(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	workerID, token := i.Worker(t, "Scanner", "home")
	k := newKeys(t)
	if _, err := enrollWorker(t, c, k, token); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string) {
		t.Helper()
		if _, err := i.DB.App.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	names := func() (n *int) {
		t.Helper()
		if err := i.DB.App.QueryRow(t.Context(), `SELECT bus_names FROM workers WHERE worker_id = $1`, workerID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := names(); n != nil {
		t.Errorf("before it has asked, its names are %d", *n)
	}
	var digest []byte
	want := func(what, text string) {
		t.Helper()
		got, err := checkWorker(t, c, k, enroll.WorkerCheckProof, digest)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got.GetUnchanged() || described(got) != text {
			t.Errorf("%s: unchanged %v, %q, want %q", what, got.GetUnchanged(), described(got), text)
		}
		digest = got.GetDigest()
		if again, err := checkWorker(t, c, k, enroll.WorkerCheckProof, digest); err != nil || !again.GetUnchanged() || len(again.GetAddressSpaces()) != 0 {
			t.Errorf("%s, asked again: %v, %v", what, again, err)
		}
	}
	want("nothing excluded", "home=")
	if n := names(); n == nil || *n != 0 {
		t.Errorf("a worker that says nothing about its names has %v", n)
	}
	exec(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES
		('acme', 'a', 'home', '192.0.2.9'), ('acme', 'b', NULL, '2001:db8:1::/48'), ('acme', 'c', 'dmz', '198.51.100.0/24')`)
	want("an exclusion here, one everywhere, and one elsewhere", "home=192.0.2.9/32,2001:db8:1::/48")
	i.Tx(t, func(tx pgx.Tx) error {
		return server.SetWorkerAddressSpaces(t.Context(), tx, "acme", workerID, []string{"dmz", "home"})
	})
	want("another address space", "dmz=198.51.100.0/24,2001:db8:1::/48 home=192.0.2.9/32,2001:db8:1::/48")
	exec(`DELETE FROM exclusions WHERE exclusion_id <> 'c'`)

	// Devices that scanning has been switched off for, one of them by a setting of the device that
	// it was before a merge. Only the addresses that they have now count.
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', d, 1, 'mac', 'active', now(), false, now(), now(), now() FROM unnest(ARRAY['plc', 'printer', 'before', 'nas']) d`)
	exec(`UPDATE devices SET status = 'merged', merged_into = 'printer' WHERE device_id = 'before'`)
	exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'before', 'printer', now())`)
	exec(`INSERT INTO addresses (org_id, address_space_id, ip, generation) VALUES
		('acme', 'home', '192.0.2.20', 1), ('acme', 'home', '2001:db8::20', 1), ('acme', 'dmz', '198.51.100.20', 1), ('acme', 'home', '192.0.2.21', 1), ('acme', 'home', '192.0.2.22', 1)`)
	exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval) VALUES
		('acme', 'b1', 'home', '192.0.2.20', 'plc', 1, now(), now(), '30 minutes'), ('acme', 'b2', 'home', '2001:db8::20', 'plc', 1, now(), now(), '30 minutes'),
		('acme', 'b3', 'dmz', '198.51.100.20', 'plc', 1, now(), now(), '30 minutes'), ('acme', 'b4', 'home', '192.0.2.21', 'printer', 1, now(), now(), '30 minutes'),
		('acme', 'b5', 'home', '192.0.2.22', 'nas', 1, now(), now(), '30 minutes')`)
	exec(`INSERT INTO enrichment_settings (org_id, device_id, off, profile) VALUES ('acme', 'plc', true, 'default'), ('acme', 'before', true, 'default'), ('acme', 'nas', false, 'full')`)
	want("devices that are switched off", "dmz=198.51.100.0/24,198.51.100.20/32 home=192.0.2.20/32,192.0.2.21/32,2001:db8::20/128")
	exec(`UPDATE bindings SET closed_at = now(), close_reason = 'absent', relevant_until = now() WHERE binding_id = 'b1'`)
	exec(`UPDATE enrichment_settings SET off = false WHERE device_id = 'before'`)
	want("one address is gone, and one device is switched on", "dmz=198.51.100.0/24,198.51.100.20/32 home=2001:db8::20/128")
	exec(`DELETE FROM enrichment_settings`)

	// Its sites, which it hears of like that too. They only count once it says that it goes by them.
	exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'harbor', 'Harbor', 'home')`)
	i.Tx(t, func(tx pgx.Tx) error {
		return server.SetWorkerSites(t.Context(), tx, "acme", workerID, []string{"harbor"})
	})
	if got, err := checkWorker(t, c, k, enroll.WorkerCheckProof, digest); err != nil || got.GetUnchanged() || !slices.Equal(got.GetSiteIds(), []string{"harbor"}) {
		t.Errorf("a worker with a site hears %v, %v", got, err)
	}
	var knows bool
	if err := i.DB.App.QueryRow(t.Context(), `SELECT knows_sites FROM workers`).Scan(&knows); err != nil || knows {
		t.Errorf("a worker that says nothing about sites goes by them: %v, %v", knows, err)
	}
	if err := pgx.BeginFunc(t.Context(), i.DB.App, func(tx pgx.Tx) error {
		return server.SetWorkerSites(t.Context(), tx, "acme", workerID, []string{"harbor", "nowhere"})
	}); !errors.Is(err, server.ErrNoSite) {
		t.Errorf("a site that isn't there: %v", err)
	}
	i.Tx(t, func(tx pgx.Tx) error { return server.SetWorkerSites(t.Context(), tx, "acme", workerID, nil) })

	i.Tx(t, func(tx pgx.Tx) error { return server.SetWorkerAddressSpaces(t.Context(), tx, "acme", workerID, nil) })
	want("no address space at all", "")

	var seen string
	if err := i.DB.App.QueryRow(t.Context(), `SELECT concat_ws(' ', program_version, jobs, checked_at > now() - interval '1 minute') FROM workers`).Scan(&seen); err != nil {
		t.Fatal(err)
	}
	if seen != "1.2.3 2 t" {
		t.Errorf("what's known about the worker is %q", seen)
	}

	// What it says about its host's firewall guard is for people to see. A worker can be somebody else's by now.
	guard := func(says string) (known string) {
		t.Helper()
		saying := proto.CloneOf(asks)
		saying.GuardProblem = says
		if _, err := checkWorkerWith(t, c, k, enroll.WorkerCheckProof, saying); err != nil {
			t.Fatal(err)
		}
		if err := i.DB.App.QueryRow(t.Context(), `SELECT guard_problem FROM workers`).Scan(&known); err != nil {
			t.Fatal(err)
		}
		return known
	}
	if got := guard("no rules\x1b[31m\n\u202e"); got != "no rules[31m" {
		t.Errorf("control characters: %q", got)
	}
	if got := guard(strings.Repeat("ü", 5000)); got != strings.Repeat("ü", 499)+"…" {
		t.Errorf("a very long one has %d letters: %.20q", len([]rune(got)), got)
	}
	if got := guard(""); got != "" {
		t.Errorf("once there's nothing wrong: %q", got)
	}

	// The same goes for which networks it gets into.
	network := func(cidr, name string) *enrollv1.GuardNetwork {
		p := netip.MustParsePrefix(cidr)
		return &enrollv1.GuardNetwork{Network: &envelopev1.IpPrefix{NetworkIp: p.Addr().AsSlice(), Length: uint32(p.Bits())}, Interface: name} //nolint:gosec // a prefix
	}
	good := &enrollv1.GuardReach{Host: "scan\x1bner", Only: true, Open: []*enrollv1.GuardNetwork{network("192.0.2.0/24", "vlan10")}, Closed: []*enrollv1.GuardNetwork{network("2001:db8::/64", "vlan20")}}
	const kept = `{"host": "scanner", "only": true, "open": [{"network": "192.0.2.0/24", "interface": "vlan10"}], "closed": [{"network": "2001:db8::/64", "interface": "vlan20"}]}`
	// A request that's too big would be refused, and then the worker would stop.
	most := `{"host": "", "only": false, "open": [], "closed": [` + strings.TrimSuffix(strings.Repeat(`{"network": "2001:db8::/64", "interface": "a-long-name-123"},`, enroll.MaxGuardNetworks), ",") + `]}`
	for _, tt := range []struct {
		what string
		says *enrollv1.GuardReach
		want string
	}{
		{"where it gets to", good, kept},
		{"an interface that would be something else in a configuration", &enrollv1.GuardReach{Only: true, Open: []*enrollv1.GuardNetwork{network("192.0.2.0/24", `x"]`)}}, ""},
		{"the same as before", good, kept},
		{"a guard with the command allow", &enrollv1.GuardReach{Host: "scanner", Only: true, CanAllow: true}, `{"host": "scanner", "only": true, "open": [], "closed": [], "allows": true}`},
		{"no network", &enrollv1.GuardReach{Open: []*enrollv1.GuardNetwork{{Network: &envelopev1.IpPrefix{NetworkIp: []byte{1}}, Interface: "vlan10"}}}, ""},
		{"one with host bits", &enrollv1.GuardReach{Open: []*enrollv1.GuardNetwork{network("192.0.2.7/24", "vlan10")}}, ""},
		{"too many", &enrollv1.GuardReach{Open: slices.Repeat([]*enrollv1.GuardNetwork{network("192.0.2.0/24", "vlan10")}, enroll.MaxGuardNetworks+1)}, ""},
		{"as many as there can be", &enrollv1.GuardReach{Closed: slices.Repeat([]*enrollv1.GuardNetwork{network("2001:db8::/64", "a-long-name-123")}, enroll.MaxGuardNetworks)}, most},
		{"nothing is open", &enrollv1.GuardReach{Only: true}, `{"host": "", "only": true, "open": [], "closed": []}`},
		{"an older worker, or no guard", nil, ""},
	} {
		saying := proto.CloneOf(asks)
		saying.GuardReach = tt.says
		if _, err := checkWorkerWith(t, c, k, enroll.WorkerCheckProof, saying); err != nil {
			t.Fatalf("%s: %v", tt.what, err)
		}
		var same bool
		if err := i.DB.App.QueryRow(t.Context(), `SELECT guard_reach IS NOT DISTINCT FROM nullif($1, '')::jsonb AND guard_reach_at IS NOT NULL FROM workers`, tt.want).Scan(&same); err != nil || !same {
			t.Errorf("%s: it isn't kept as %s, %v", tt.what, tt.want, err)
		}
	}

	// Only the worker itself gets an answer, and a signature for something else is no use.
	_, err := checkWorker(t, c, k, enroll.RenewalProof, nil)
	wantCode(t, "a signature for a renewal", err, connect.CodeUnauthenticated)
	_, err = checkWorker(t, c, newKeys(t), enroll.WorkerCheckProof, nil)
	wantCode(t, "a stranger", err, connect.CodePermissionDenied)
	i.Tx(t, func(tx pgx.Tx) error { return server.RevokeWorker(t.Context(), tx, "acme", workerID) })
	_, err = checkWorker(t, c, k, enroll.WorkerCheckProof, digest)
	wantCode(t, "a revoked worker", err, connect.CodePermissionDenied)
}

// All workers of an address space share what goes through its routers. Only those count that are there. Whoever joins gets
// next to nothing until all others say that they go by less.
func TestIntegrationWorkersShareTheRouters(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	type worker struct {
		keys
		goesBy map[string]uint32 // nil: it's an older one, which doesn't say
	}
	enrolled := func(name string, spaces ...string) (string, *worker) {
		t.Helper()
		id, token := i.Worker(t, name, spaces...)
		k := newKeys(t)
		if _, err := enrollWorker(t, c, k, token); err != nil {
			t.Fatal(err)
		}
		return id, &worker{k, map[string]uint32{}}
	}
	asks := func(w *worker) map[string]uint32 {
		t.Helper()
		r := proto.CloneOf(asks)
		r.RoutedPerMinute = w.goesBy
		resp, err := checkWorkerWith(t, c, w.keys, enroll.WorkerCheckProof, r)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]uint32{}
		for _, l := range resp.GetAddressSpaces() {
			got[l.GetAddressSpaceId()] = l.GetRoutedPerMinute()
		}
		return got
	}
	// lost is an answer that doesn't arrive.
	lost := func(what string, w *worker, want map[string]uint32) map[string]uint32 {
		t.Helper()
		got := asks(w)
		if !maps.Equal(got, want) {
			t.Errorf("%s: %v a minute, want %v", what, got, want)
		}
		return got
	}
	want := func(what string, w *worker, want map[string]uint32) {
		t.Helper()
		if got := lost(what, w, want); w.goesBy != nil {
			w.goesBy = got
		}
	}
	sends := func(id string, spaces ...string) {
		t.Helper()
		i.Tx(t, func(tx pgx.Tx) error { return server.SetWorkerAddressSpaces(t.Context(), tx, "acme", id, spaces) })
	}
	owner := i.DB.Owner(t)
	exec := func(sql, id string) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), sql, id); err != nil {
			t.Fatal(err)
		}
	}
	first, one := enrolled("One", "home", "dmz")
	other, two := enrolled("Two", "home")
	want("the other one has never been there", one, map[string]uint32{"home": 1800, "dmz": 1800})
	want("the other one has just joined", two, map[string]uint32{"home": 1})
	lost("the first one hears nothing of it", one, map[string]uint32{"home": 900, "dmz": 1800})
	want("so the other one still waits", two, map[string]uint32{"home": 1})
	want("now it does", one, map[string]uint32{"home": 900, "dmz": 1800})
	want("and nobody knows that yet", two, map[string]uint32{"home": 1})
	// Ignore a report with more spaces than any worker can have.
	one.goesBy["home"] = 1800
	for i := range permissions.MaxSpaces {
		one.goesBy[fmt.Sprint(i)] = 1
	}
	want("a report that's too large", one, map[string]uint32{"home": 900, "dmz": 1800})
	want("the other one gets its share", two, map[string]uint32{"home": 900})
	want("and keeps it", two, map[string]uint32{"home": 900})

	exec(`UPDATE workers SET checked_at = now() - interval '3 minutes' WHERE worker_id = $1`, other)
	want("the other one hasn't been heard for a while", one, map[string]uint32{"home": 1800, "dmz": 1800})
	want("it's back, and the first one has just been told that it may do more", two, map[string]uint32{"home": 1})
	want("less again", one, map[string]uint32{"home": 900, "dmz": 1800})
	want("it says so", one, map[string]uint32{"home": 900, "dmz": 1800})
	want("the other one gets its share again", two, map[string]uint32{"home": 900})

	_, three := enrolled("Three", "dmz")
	want("a third one elsewhere waits as well", three, map[string]uint32{"dmz": 1})
	one.goesBy = nil // an older version, of which it's only known that it has asked
	want("the first one is asked for less", one, map[string]uint32{"home": 900, "dmz": 900})
	want("that's enough", three, map[string]uint32{"dmz": 900})
	sends(other, "dmz")
	want("one that's sent there only now", two, map[string]uint32{"dmz": 1})
	want("the first one", one, map[string]uint32{"home": 1800, "dmz": 600})
	want("the third one hears of it", three, map[string]uint32{"dmz": 600})
	want("and doesn't say so yet", two, map[string]uint32{"dmz": 1})
	want("it says so", three, map[string]uint32{"dmz": 600})
	want("so there's a share for everybody", two, map[string]uint32{"dmz": 600})

	// Whoever claims too much holds up nobody for longer than an answer is good for.
	sends(first, "home")
	sends(other, "home")
	one.goesBy = map[string]uint32{"home": 1 << 30, "nowhere": 5}
	want("one that never goes by less", one, map[string]uint32{"home": 900})
	one.goesBy = map[string]uint32{"home": 1 << 30}
	want("and that's held against it", two, map[string]uint32{"home": 1})
	exec(`UPDATE worker_address_spaces SET joining_since = now() - interval '3 minutes' WHERE worker_id = $1`, other)
	want("but not forever", two, map[string]uint32{"home": 900})

	i.Tx(t, func(tx pgx.Tx) error { return server.RevokeWorker(t.Context(), tx, "acme", other) })
	want("it has been revoked", one, map[string]uint32{"home": 1800})
}

// A worker hears which jobs somebody has cancelled, in its own address spaces, until they've ended, or until they can't be on the bus any more.
func TestIntegrationWorkersHearOfCancelledJobs(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	_, token := i.Worker(t, "One", "home")
	k := newKeys(t)
	if _, err := enrollWorker(t, c, k, token); err != nil {
		t.Fatal(err)
	}
	if _, err := i.DB.App.Exec(t.Context(), `INSERT INTO enrichment_jobs (org_id, job_id, device_id, address_space_id, issued_at, start_before, lost_at, job, cancelled_at, finished_at, outcome) VALUES
		('acme', 'running', 'd1', 'home', now(), now(), now() + interval '1 hour', '', now(), NULL, NULL), ('acme', 'wanted', 'd2', 'home', now(), now(), now() + interval '1 hour', '', NULL, NULL, NULL),
		('acme', 'over', 'd3', 'home', now(), now(), now() + interval '1 hour', '', now(), now(), 'cut_short'), ('acme', 'elsewhere', 'd4', 'dmz', now(), now(), now() + interval '1 hour', '', now(), NULL, NULL),
		('acme', 'lost', 'd5', 'home', now() - interval '2 hours', now() - interval '1 hour', now() - interval '1 hour', '', now(), NULL, NULL),
		('acme', 'long gone', 'd6', 'home', now() - interval '25 hours', now() - interval '24 hours', now() - interval '24 hours', '', now(), NULL, NULL)`); err != nil {
		t.Fatal(err)
	}
	got, err := checkWorker(t, c, k, enroll.WorkerCheckProof, nil)
	if err != nil {
		t.Fatal(err)
	}
	if l := got.GetAddressSpaces(); len(l) != 1 || !slices.Equal(l[0].GetCancelledJobIds(), []string{"lost", "running"}) {
		t.Errorf("it hears %v, want the one that's running, and the one that can still be on the bus", l)
	}
}

// Workers report whether they support whole blocks, and receive block-only stops (the installation switch,
// space-wide stops, stopped ranges, and stopped devices including merged aliases) without affecting ordinary exclusions.
func TestIntegrationWorkersHearOfBlockStops(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	w1ID, token1 := i.Worker(t, "One", "home")
	w2ID, token2 := i.Worker(t, "Two", "home")
	k1, k2 := newKeys(t), newKeys(t)
	if _, err := enrollWorker(t, c, k1, token1); err != nil {
		t.Fatal(err)
	}
	if _, err := enrollWorker(t, c, k2, token2); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := i.DB.App.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}

	// An older worker (whole_blocks=false) leaves supports_blocks=false; a newer one sets supports_blocks=true.
	rOld := proto.CloneOf(asks)
	resp, err := checkWorkerWith(t, c, k1, enroll.WorkerCheckProof, rOld)
	if err != nil {
		t.Fatal(err)
	}
	var sup1, sup2 bool
	if err := i.DB.App.QueryRow(t.Context(), `SELECT supports_blocks FROM workers WHERE worker_id = $1`, w1ID).Scan(&sup1); err != nil || sup1 {
		t.Errorf("old worker supports_blocks = %v (%v), want false", sup1, err)
	}
	// Installation default is organizations.whole_blocks = false, so blocks_off is true.
	if len(resp.GetAddressSpaces()) != 1 || !resp.GetAddressSpaces()[0].GetBlocksOff() {
		t.Errorf("by default blocks_off = %v, want true", resp.GetAddressSpaces())
	}

	rNew := proto.CloneOf(asks)
	rNew.WholeBlocks = true
	if _, err := checkWorkerWith(t, c, k2, enroll.WorkerCheckProof, rNew); err != nil {
		t.Fatal(err)
	}
	// While whole_blocks is off, no write happens on worker check.
	if err := i.DB.App.QueryRow(t.Context(), `SELECT supports_blocks FROM workers WHERE worker_id = $1`, w2ID).Scan(&sup2); err != nil || sup2 {
		t.Errorf("with whole_blocks=false, new worker supports_blocks = %v (%v), want false", sup2, err)
	}

	// Switch whole blocks on for the organization.
	exec(`UPDATE organizations SET whole_blocks = true WHERE org_id = 'acme'`)
	resp, err = checkWorkerWith(t, c, k2, enroll.WorkerCheckProof, proto.CloneOf(rNew))
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAddressSpaces()[0].GetBlocksOff() || len(resp.GetAddressSpaces()[0].GetBlockExclusions()) != 0 {
		t.Errorf("switched on with no stops: %v", resp.GetAddressSpaces()[0])
	}
	if err := i.DB.App.QueryRow(t.Context(), `SELECT supports_blocks FROM workers WHERE worker_id = $1`, w2ID).Scan(&sup2); err != nil || !sup2 {
		t.Errorf("with whole_blocks=true, new worker supports_blocks = %v (%v), want true", sup2, err)
	}

	// Add a range stop for all workers, a worker-specific range stop for w1 only, an expired stop, and a device stop.
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', 'd1', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	exec(`INSERT INTO addresses (org_id, address_space_id, ip, generation) VALUES ('acme', 'home', '192.0.2.50', 1)`)
	exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		VALUES ('acme', 'b1', 'home', '192.0.2.50', 'd1', 1, now(), now(), '30 minutes')`)
	exec(`INSERT INTO block_stops (org_id, stop_id, address_space_id, worker_id, cidr, device_id, reason, until_at) VALUES
		('acme', 's-range', 'home', NULL, '198.51.100.0/24', NULL, 'three devices stopped', now() + interval '1 day'),
		('acme', 's-w1', 'home', $1, '203.0.113.0/24', NULL, 'worker specific', now() + interval '1 day'),
		('acme', 's-expired', 'home', NULL, '192.0.2.0/28', NULL, 'old', now() - interval '1 minute'),
		('acme', 's-dev', 'home', NULL, NULL, 'd1', 'device stopped', now() + interval '1 hour')`, w1ID)

	prefixes := func(r *enrollv1.CheckWorkerResponse) (off bool, out []string) {
		l := r.GetAddressSpaces()[0]
		for _, x := range l.GetBlockExclusions() {
			ip, _ := netip.AddrFromSlice(x.GetNetworkIp())
			out = append(out, fmt.Sprintf("%s/%d", ip, x.GetLength()))
		}
		slices.Sort(out)
		return l.GetBlocksOff(), out
	}

	resp1, err := checkWorkerWith(t, c, k1, enroll.WorkerCheckProof, proto.CloneOf(rNew))
	if err != nil {
		t.Fatal(err)
	}
	if off, got := prefixes(resp1); off || !slices.Equal(got, []string{"192.0.2.50/32", "198.51.100.0/24", "203.0.113.0/24"}) {
		t.Errorf("w1 block stops: off=%v got=%v", off, got)
	}
	// Ordinary exclusions remain untouched by block_stops.
	if len(resp1.GetAddressSpaces()[0].GetExclusions()) != 0 {
		t.Errorf("ordinary exclusions leaked block stops: %v", resp1.GetAddressSpaces()[0].GetExclusions())
	}
	resp2, err := checkWorkerWith(t, c, k2, enroll.WorkerCheckProof, proto.CloneOf(rNew))
	if err != nil {
		t.Fatal(err)
	}
	if off, got := prefixes(resp2); off || !slices.Equal(got, []string{"192.0.2.50/32", "198.51.100.0/24"}) {
		t.Errorf("w2 block stops: off=%v got=%v", off, got)
	}

	// A space-wide stop sets blocks_off = true for that space.
	exec(`INSERT INTO block_stops (org_id, stop_id, address_space_id, reason, until_at) VALUES ('acme', 's-space', 'home', 'space pause', now() + interval '1 hour')`)
	resp2, err = checkWorkerWith(t, c, k2, enroll.WorkerCheckProof, proto.CloneOf(rNew))
	if err != nil {
		t.Fatal(err)
	}
	if off, _ := prefixes(resp2); !off {
		t.Error("space-wide block stop did not set blocks_off")
	}
}

// While organizations.whole_blocks is off, CheckWorker must not write workers.supports_blocks;
// when whole_blocks is on, unchanged supports_blocks values must not rewrite the row; and any
// failure in the new whole-block queries must not fail an ordinary worker check (leaving BlocksOff = true).
func TestIntegrationWholeBlocksOffDoesNoWriteAndFailuresDoNotFailCheck(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	workerID, token := i.Worker(t, "One", "home")
	k := newKeys(t)
	if _, err := enrollWorker(t, c, k, token); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := i.DB.App.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	ctidOf := func() (ctid string) {
		t.Helper()
		if err := i.DB.App.QueryRow(t.Context(), `SELECT ctid::text FROM workers WHERE worker_id = $1`, workerID).Scan(&ctid); err != nil {
			t.Fatal(err)
		}
		return ctid
	}

	// 1. Switch off: CheckWorker with WholeBlocks=true returns BlocksOff=true and does NOT write supports_blocks.
	rNew := proto.CloneOf(asks)
	rNew.WholeBlocks = true
	resp, err := checkWorkerWith(t, c, k, enroll.WorkerCheckProof, rNew)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.GetAddressSpaces()) != 1 || !resp.GetAddressSpaces()[0].GetBlocksOff() {
		t.Fatalf("with whole_blocks=false, got %v, want BlocksOff=true", resp.GetAddressSpaces())
	}
	var sup bool
	if err := i.DB.App.QueryRow(t.Context(), `SELECT supports_blocks FROM workers WHERE worker_id = $1`, workerID).Scan(&sup); err != nil {
		t.Fatal(err)
	}
	if sup {
		t.Errorf("with whole_blocks=false, CheckWorker wrote supports_blocks=true")
	}

	// Direct note_worker_blocks call while whole_blocks=false also performs no write.
	before := ctidOf()
	exec(`SELECT note_worker_blocks($1, true)`, k.nkey)
	if after := ctidOf(); after != before {
		t.Errorf("note_worker_blocks rewrote workers row while whole_blocks=false (%s -> %s)", before, after)
	}

	// 2. Switch on: first check sets supports_blocks=true; repeating note_worker_blocks with the same value does no write.
	exec(`UPDATE organizations SET whole_blocks = true WHERE org_id = 'acme'`)
	resp, err = checkWorkerWith(t, c, k, enroll.WorkerCheckProof, proto.CloneOf(rNew))
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAddressSpaces()[0].GetBlocksOff() {
		t.Errorf("with whole_blocks=true, BlocksOff = true, want false")
	}
	if err := i.DB.App.QueryRow(t.Context(), `SELECT supports_blocks FROM workers WHERE worker_id = $1`, workerID).Scan(&sup); err != nil || !sup {
		t.Fatalf("with whole_blocks=true, supports_blocks = %v (%v), want true", sup, err)
	}
	before = ctidOf()
	exec(`SELECT note_worker_blocks($1, true)`, k.nkey)
	if after := ctidOf(); after != before {
		t.Errorf("note_worker_blocks rewrote workers row when supports_blocks was unchanged (%s -> %s)", before, after)
	}

	// 3. Failure in worker_block_stops or note_worker_blocks must NOT fail CheckWorker, and must default BlocksOff=true.
	exec(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'ex1', 'home', '192.0.2.9/32')`)
	owner := i.DB.Owner(t)
	if _, err := owner.Exec(t.Context(), `
		CREATE OR REPLACE FUNCTION worker_block_stops(p_nkey text) RETURNS TABLE (address_space_id text, blocks_off boolean, leave_alone cidr[])
		LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ BEGIN RAISE EXCEPTION 'broken block stops'; END $$;
		CREATE OR REPLACE FUNCTION note_worker_blocks(p_nkey text, p_supports boolean) RETURNS void
		LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ BEGIN RAISE EXCEPTION 'broken note blocks'; END $$;
	`); err != nil {
		t.Fatal(err)
	}
	resp, err = checkWorkerWith(t, c, k, enroll.WorkerCheckProof, proto.CloneOf(rNew))
	if err != nil {
		t.Fatalf("failure in whole-block helper queries failed ordinary CheckWorker: %v", err)
	}
	if got := described(resp); got != "home=192.0.2.9/32" {
		t.Errorf("ordinary exclusions = %q, want home=192.0.2.9/32", got)
	}
	if !resp.GetAddressSpaces()[0].GetBlocksOff() {
		t.Errorf("when worker_block_stops fails, BlocksOff = false, want true")
	}
}

// From the moment that a worker counts as being there, it's known whether it goes by its sites. In between, it would be taken for one that's for
// everything.
func TestIntegrationAFirstWordSaysAllOfIt(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	workerID, token := i.Worker(t, "One", "home")
	k := newKeys(t)
	if _, err := enrollWorker(t, c, k, token); err != nil {
		t.Fatal(err)
	}
	owner, err := pgx.Connect(t.Context(), i.DB.OwnerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(context.WithoutCancel(t.Context())) }()
	for _, sql := range []string{
		`CREATE TABLE there_too_soon (worker_id text)`,
		`CREATE FUNCTION look_at_worker() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN
			IF (NEW.checked_at IS NOT NULL OR NEW.joined_at IS NOT NULL) AND NOT NEW.knows_sites THEN INSERT INTO public.there_too_soon VALUES (NEW.worker_id); END IF; RETURN NEW; END $$`,
		`CREATE TRIGGER look_at_worker AFTER UPDATE ON workers FOR EACH ROW EXECUTE FUNCTION look_at_worker()`,
	} {
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	r := proto.CloneOf(asks)
	r.Sites = true
	if _, err := checkWorkerWith(t, c, k, enroll.WorkerCheckProof, r); err != nil {
		t.Fatal(err)
	}
	var there bool
	var soon int
	if err := owner.QueryRow(t.Context(), `SELECT checked_at IS NOT NULL AND knows_sites, (SELECT count(*) FROM there_too_soon) FROM workers WHERE worker_id = $1`, workerID).Scan(&there, &soon); err != nil {
		t.Fatal(err)
	}
	if !there || soon != 0 {
		t.Errorf("it's there: %v, and it was there %d times before it was known that it goes by its sites", there, soon)
	}
}

// A worker that comes back from a break keeps until when it had been there, if that was for at least an hour. Who's in charge of a site's devices
// follows from that.
func TestIntegrationUntilWhenAWorkerWasThere(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	workerID, token := i.Worker(t, "One", "home")
	k := newKeys(t)
	if _, err := enrollWorker(t, c, k, token); err != nil {
		t.Fatal(err)
	}
	owner := i.DB.Owner(t)
	// comesBack returns how many minutes ago it had last been there for an hour, or -1. Before that, it was there from one time on, and then heard last
	// at another, both in minutes ago.
	comesBack := func(from, until int) (ago int) {
		t.Helper()
		if from > 0 {
			if _, err := owner.Exec(t.Context(), `UPDATE workers SET joined_at = now() - $2 * interval '1 minute', checked_at = now() - $3 * interval '1 minute' WHERE worker_id = $1`, workerID, from, until); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := checkWorkerWith(t, c, k, enroll.WorkerCheckProof, proto.CloneOf(asks)); err != nil {
			t.Fatal(err)
		}
		if err := owner.QueryRow(t.Context(), `SELECT coalesce(floor(extract(epoch FROM now() - steady_until) / 60), -1)::int FROM workers WHERE worker_id = $1`, workerID).Scan(&ago); err != nil {
			t.Fatal(err)
		}
		return ago
	}
	for _, tt := range []struct {
		what              string
		from, until, want int
	}{
		{"it has never been there before", 0, 0, -1},
		{"it was there for half an hour", 40, 10, -1},
		{"for two hours", 150, 30, 30},
		{"then for a few minutes, after that", 20, 5, 30},
		{"without a break", 200, 1, 30},
		{"and for two hours again", 125, 5, 5},
	} {
		if got := comesBack(tt.from, tt.until); got != tt.want {
			t.Errorf("%s: it was last there for an hour until %d minutes ago, want %d", tt.what, got, tt.want)
		}
	}
}
