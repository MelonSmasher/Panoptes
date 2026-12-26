//go:build integration

package ingest

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db"
)

// lookLab is a lab whose clock the test turns, in minutes since noon. The eye's whole run of the day was at noon.
type lookLab struct {
	*lab
	now     float64
	devices int
}

func newLookLab(t *testing.T) *lookLab {
	t.Helper()
	y := &lookLab{lab: newLab(t, false)}
	y.configs.Trusted = func(_ context.Context, _ db.Querier, now time.Time) (time.Time, error) { return now, nil } // the database knows nothing of this clock
	y.exec(t, `UPDATE management_networks SET asks = true`)
	y.round()
	y.writes(``)
	return y
}

// writes changes a setting, and tells the eye.
func (y *lookLab) writes(sql string) {
	y.t.Helper()
	if err := pgx.BeginFunc(y.t.Context(), y.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(y.t.Context(), sql); err != nil {
			return err
		}
		_, err := y.configs.Write(y.t.Context(), tx, "acme", "east", 0)
		return err
	}); err != nil {
		y.t.Fatal(err)
	}
}

func (y *lookLab) time() time.Time { return y.at(y.now) }

// round is a run of the whole network, in which nobody answers.
func (y *lookLab) round() { y.t.Helper(); y.ran(1) }

// ran is the same under a version of the eye's config. It says whom it couldn't ask.
func (y *lookLab) ran(version uint64, skipped ...string) {
	y.t.Helper()
	y.ranIn("gear", "192.0.2.0", 24, version, skipped...)
}

func (y *lookLab) ranIn(id, network string, length uint32, version uint64, skipped ...string) {
	y.t.Helper()
	target := &envelopev1.RangeTarget{RangeId: id, AddressSpaceId: "lan", Prefix: &envelopev1.IpPrefix{NetworkIp: addr(network), Length: length}}
	for _, ip := range skipped {
		target.Skipped = append(target.Skipped, &envelopev1.IpPrefix{NetworkIp: addr(ip), Length: 32})
	}
	env := y.run("east", y.time(), envelopev1.Method_METHOD_ENGINE_DISCOVERY, &envelopev1.Target{Target: &envelopev1.Target_Range{Range: target}}, func(c *envelopev1.SnapshotChunk) {
		c.Rows = &envelopev1.SnapshotChunk_EngineDiscovery{EngineDiscovery: &envelopev1.EngineDiscoveryRows{}}
	})
	env.ConfigVersion = proto.Uint64(version)
	y.one(y.t, y.ingests, env)
}

// comes has somebody new at an address.
func (y *lookLab) comes(ip string) {
	y.t.Helper()
	y.devices++
	id, mac := fmt.Sprintf("d%d", y.devices), fmt.Sprintf("00:00:5e:00:%02x:%02x", 0x53+y.devices>>8, y.devices&255)
	y.exec(y.t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', $1, 1, 'mac', 'active', $2, false, $2, $2, $2)`, id, y.time())
	y.exec(y.t, `UPDATE bindings SET closed_at = $2, close_reason = 'absent', relevant_until = $2 WHERE closed_at IS NULL AND ip = $1`, ip, y.time())
	y.exec(y.t, `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', $1, 'lan', $2, $3::text::macaddr, $1, 1, $4, $4, $4, '30 minutes')`, id, ip, mac, y.time())
}

// readsAt puts gear at an address that the eye reads, and has last read now.
func (y *lookLab) readsAt(id, ip, eye string) {
	y.t.Helper()
	y.exec(y.t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, site_id, address_space_id, name, address, poller_eye_id, created_at) VALUES ('acme', $1, 'hq', 'lan', $1, $2, $3, $4)`, id, ip, eye, y.time())
	y.exec(y.t, `INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) VALUES ('acme', $1, $2)`, id, y.time())
}

// serves is one round of what the server does every minute.
func (y *lookLab) serves() {
	y.t.Helper()
	if err := pgx.BeginFunc(y.t.Context(), y.pool, func(tx pgx.Tx) error { return y.configs.AskAtOnce(y.t.Context(), tx, "acme", y.time()) }); err != nil {
		y.t.Fatal(err)
	}
}

func (y *lookLab) look() *enrollv1.EngineLook {
	y.t.Helper()
	for _, d := range y.config().GetEngineDiscoveries() {
		if d.GetDiscoveryId() == "gear" {
			return d.GetLook()
		}
	}
	return nil
}

func (y *lookLab) ips(l *enrollv1.EngineLook) string {
	var out []string
	for _, b := range l.GetIps() {
		ip, _ := netip.AddrFromSlice(b)
		out = append(out, ip.String())
	}
	return strings.Join(out, " ")
}

// reports is what the eye says of a look: all of it was asked but for some, and some have answered.
func (y *lookLab) reports(l *enrollv1.EngineLook, complete bool, notAsked []string, answered ...string) {
	y.t.Helper()
	y.one(y.t, y.ingests, y.report("east", l, complete, notAsked, answered...))
}

func (y *lookLab) report(eye string, l *enrollv1.EngineLook, complete bool, notAsked []string, answered ...string) *envelopev1.Envelope {
	target := &envelopev1.AddressesTarget{DiscoveryId: "gear", LookId: l.GetLookId(), AddressSpaceId: "lan"}
	for _, b := range l.GetIps() {
		if ip, _ := netip.AddrFromSlice(b); !slices.Contains(notAsked, ip.String()) {
			target.AskedIps = append(target.AskedIps, b)
		}
	}
	env := y.run(eye, y.time(), envelopev1.Method_METHOD_ENGINE_DISCOVERY, &envelopev1.Target{Target: &envelopev1.Target_Addresses{Addresses: target}}, func(c *envelopev1.SnapshotChunk) {
		rows := &envelopev1.EngineDiscoveryRows{}
		for _, ip := range answered {
			rows.Rows = append(rows.Rows, &envelopev1.EngineDiscoveryRow{Ip: addr(ip), Engine: &envelopev1.SnmpEngine{Id: engineOfLab(ip), Boots: 3, Seconds: 60}, AnsweredAt: timestamppb.New(y.time())})
		}
		c.Header.CompletedAt = c.Header.GetStartedAt()
		if !complete {
			c.Header.Complete, c.Header.Errors = false, []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED, Message: "a new config"}}
		}
		c.Rows = &envelopev1.SnapshotChunk_EngineDiscovery{EngineDiscovery: rows}
	})
	env.CreatedAt, env.ConfigVersion = timestamppb.New(y.time()), proto.Uint64(y.config().GetVersion())
	return env
}

// answeredOnce has an eye have got an answer at some addresses, an hour before noon.
func (y *lookLab) answeredOnce(eye string, ips ...string) {
	y.t.Helper()
	y.exec(y.t, `INSERT INTO engine_answers (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at) SELECT 'acme', 'lan', ip, $1, 'before', 1, $2, $2, $2 FROM unnest($3::text[]::inet[]) ip`, eye, y.at(-60), ips)
}

func (y *lookLab) version() (n uint64) { return y.config().GetVersion() }

func (y *lookLab) list(what string, want ...string) {
	y.t.Helper()
	y.want(y.t, what, `SELECT host(ip) AS a, eye_id AS b, times AS c, look_id IS NOT NULL AS d, coalesce(round(extract(epoch FROM next_at - `+"'"+y.at(0).Format(time.RFC3339)+"'"+`::timestamptz) / 60)::text, 'never') AS e FROM engine_looks ORDER BY eye_id, ip`, want...)
}

// Somebody new is asked with the next config, then after 5 minutes and after an hour, and then daily again. An answer is
// kept like one of the daily run's, and ends it. None of that is a run of the network.
func TestIntegrationSomebodyNewIsAskedAtOnce(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	run := y.query(t, `SELECT last_ok_started_at AS a, last_started_at AS b, last_ok AS c FROM collection_coverage WHERE method = 'engine_discovery'`)
	y.serves()
	y.list("before anybody is new")
	y.now = 60
	y.comes("192.0.2.7")
	y.comes("192.0.2.8")
	y.comes("192.0.2.9")
	y.comes("198.51.100.7") // not in a network where gear is looked for
	y.exec(t, `INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x', '192.0.2.9')`)
	y.now = 61
	y.serves()
	first := y.look()
	if got := y.ips(first); got != "192.0.2.7 192.0.2.8" {
		t.Fatalf("the eye is to ask %q", got)
	}
	version := y.version()
	y.serves()
	if y.version() != version {
		t.Error("a config is written while the eye is asking")
	}
	y.reports(first, true, nil, "192.0.2.8")
	y.reports(first, true, nil, "192.0.2.8") // it can arrive twice
	y.want(t, "who has answered", `SELECT host(ip) AS a, eye_id AS b FROM engine_answers`, "192.0.2.8 east")
	y.serves()
	y.list("after the first time", "192.0.2.7 east 1 false 66")
	if y.version() != version {
		t.Error("a config is written although nobody is due")
	}
	y.now = 66 // it's due, and the last look was too short a while ago
	y.serves()
	if y.version() != version {
		t.Error("a config is written for a repeat after 5 minutes")
	}
	y.now = 71
	y.serves()
	second := y.look()
	if y.ips(second) != "192.0.2.7" || second.GetLookId() == first.GetLookId() {
		t.Fatalf("after 10 minutes, it's to ask %v", second)
	}
	y.reports(second, true, nil)
	y.list("after the second time", "192.0.2.7 east 2 false 126")
	y.now = 126
	y.serves()
	y.reports(y.look(), true, nil)
	for y.now = 127; y.now < 700; y.now += 60 {
		y.serves()
	}
	y.list("after the third time", "192.0.2.7 east 3 false never")
	y.want(t, "nothing says that the network was asked", `SELECT last_ok_started_at AS a, last_started_at AS b, last_ok AS c FROM collection_coverage WHERE method = 'engine_discovery'`, run...)
	y.want(t, "or that it's gear", `SELECT count(*) AS a FROM address_looks`, "0")

	y.comes("192.0.2.7") // somebody else has the address now
	y.serves()
	if got := y.ips(y.look()); got != "192.0.2.7" {
		t.Errorf("the next one there: %q", got)
	}
	y.now += 5
	y.round()
	y.serves()
	y.list("it may be starting up while the daily run goes by", "192.0.2.7 east 0 true 727")
	y.now += 60
	y.round()
	y.serves()
	y.list("a run an hour later has asked them all")
}

// The eye that reads all access points loses power with them. Another one that may ask there asks each of them after an
// hour, a few times. Those that come back with another address are asked there at once.
func TestIntegrationAPowerCutWith40AccessPoints(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	y.exec(t, `INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'gear', 'west')`)
	y.exec(t, `INSERT INTO engine_answers (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at) SELECT 'acme', 'lan', ('192.0.2.' || n)::inet, 'east', 'before', 1, $1, $1, $1 FROM generate_series(1, 40) n`, y.at(-60))
	for n := 1; n <= 40; n++ {
		y.readsAt(fmt.Sprintf("ap-%d", n), fmt.Sprintf("192.0.2.%d", n), "west")
		y.now = -70
		y.comes(fmt.Sprintf("192.0.2.%d", n))
		y.now = 0
	}
	y.now = 1
	y.round()
	versions := map[uint64]bool{}
	silent := 0
	for y.now = 2; y.now < 600; y.now++ {
		y.serves()
		if l := y.look(); l != nil && !versions[y.version()] {
			if y.now < 60 {
				t.Fatalf("after %v minutes, it's to ask %s", y.now, y.ips(l))
			}
			versions[y.version()] = true
			silent += len(l.GetIps())
			y.reports(l, true, nil)
		}
	}
	if silent != 3*40 || len(versions) != 3 {
		t.Errorf("40 access points were asked %d times, by %d configs", silent, len(versions))
	}
	y.want(t, "what came of that", `SELECT count(DISTINCT ip) AS a, bool_or(answered) AS b, count(DISTINCT eye_id) AS c FROM address_looks`, "40 false 1")
	y.want(t, "it's not one of the network", `SELECT count(*) AS a FROM collection_runs WHERE method = 'engine_discovery'`, "2")

	for n := 1; n <= 40; n++ {
		y.comes(fmt.Sprintf("192.0.2.%d", 100+n))
	}
	before := y.version()
	y.serves()
	if l := y.look(); len(l.GetIps()) != 40 || y.version() != before+1 || !strings.HasPrefix(y.ips(l), "192.0.2.101 ") {
		t.Errorf("once they're back, it's to ask %s", y.ips(l))
	}
}

// An eye that's cut off, or doesn't know what a look is, gets one config a day out of this at the most. Once it's back, it
// asks for those that are of interest then.
func TestIntegrationAnEyeThatSaysNothing(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	y.now = 1
	y.comes("192.0.2.1")
	y.serves()
	first, version := y.look(), y.version()
	for y.now = 2; y.now < 24*60; y.now += 10 {
		y.comes(fmt.Sprintf("192.0.2.%d", 2+int(y.now)/10%50))
		y.serves()
	}
	if y.version() != version {
		t.Errorf("%d more configs were written within a day", y.version()-version)
	}
	y.now = 24*60 + 1
	y.serves()
	next := y.look()
	if y.version() != version+1 || next.GetLookId() == first.GetLookId() || len(next.GetIps()) != 51 {
		t.Errorf("after a day, it has %d more configs, and is to ask %s", y.version()-version, y.ips(next))
	}
	// It's back. What it still has to say about the first look counts for nothing, and the answers in it do.
	y.now++
	y.reports(first, true, nil, "192.0.2.1")
	y.want(t, "who has answered", `SELECT host(ip) AS a FROM engine_answers`, "192.0.2.1")
	y.reports(next, true, nil)
	y.now += 10
	y.serves()
	if n := len(y.look().GetIps()); n != 50 {
		t.Errorf("10 minutes later, it's to ask %d", n)
	}
}

// 2,000 new addresses at once are asked in turn, no more in one look than the eye can ask in 20 seconds, and it's soon
// through with them. Gear that isn't read any more comes first.
func TestIntegrationALotOfNewOnes(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	y.exec(t, `INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks) VALUES ('acme', 'big', 'lan', '10.0.0.0/20', 'hq', true)`)
	y.exec(t, `INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'big', 'east')`)
	y.exec(t, `INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'big', 'l', 0)`)
	many := func(at time.Time) {
		y.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) SELECT 'acme', 'm' || n, 1, 'mac', 'active', $1, false, $1, $1, $1 FROM generate_series(1, 2000) n`, at)
		y.exec(t, `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
			SELECT 'acme', 'm' || n, 'lan', '10.0.0.0'::inet + n, ('02005e' || lpad(to_hex(n), 6, '0'))::macaddr, 'm' || n, 1, $1, $1, $1, '30 minutes' FROM generate_series(1, 2000) n`, at)
	}
	many(y.at(1))
	y.now = 2
	y.serves()
	y.list("nobody is new before the first run of a network")

	y.writes(``) // so that its config has the network
	y.now = 0.5
	y.ranIn("big", "10.0.0.0", 20, y.version())
	y.now = 2
	y.readsAt("core", "192.0.2.2", "west")
	y.exec(t, `UPDATE infrastructure_state SET answered_at = $1`, y.at(-120))
	asked := map[string]int{}
	ask := func() (n int) {
		y.serves()
		for _, d := range y.config().GetEngineDiscoveries() {
			l := d.GetLook()
			if l == nil {
				continue
			}
			target := &envelopev1.AddressesTarget{DiscoveryId: d.GetDiscoveryId(), LookId: l.GetLookId(), AddressSpaceId: "lan", AskedIps: l.GetIps()}
			for _, ip := range l.GetIps() {
				asked[string(ip)]++
				n++
			}
			env := y.run("east", y.time(), envelopev1.Method_METHOD_ENGINE_DISCOVERY, &envelopev1.Target{Target: &envelopev1.Target_Addresses{Addresses: target}}, func(c *envelopev1.SnapshotChunk) {
				c.Rows = &envelopev1.SnapshotChunk_EngineDiscovery{EngineDiscovery: &envelopev1.EngineDiscoveryRows{}}
			})
			env.CreatedAt, env.ConfigVersion = timestamppb.New(y.time().Add(time.Second)), nil
			env.GetSnapshot().Header.CompletedAt = env.GetSnapshot().Header.GetStartedAt()
			y.one(t, y.ingests, env)
		}
		return n
	}
	if n := ask(); n != 1000 || asked[string(addr("192.0.2.2"))] != 1 {
		t.Errorf("the first look has %d addresses, and the switch %d times", n, asked[string(addr("192.0.2.2"))])
	}
	y.now++
	if n := ask(); n != 1000 {
		t.Errorf("the second look has %d addresses", n)
	}
	y.now++
	if n := ask(); n != 1 || len(asked) != 2001 {
		t.Errorf("the third look has %d addresses, and %d were asked in all", n, len(asked))
	}

	// One that may only send 5 packets a second gets a hundred at a time.
	y.exec(t, `UPDATE eyes SET routed_packets_per_second = 5 WHERE eye_id = 'east'`)
	y.now += 11
	if n := ask(); n != 100 {
		t.Errorf("a slow eye is to ask %d at once", n)
	}
}

// Whoever excludes an address in the middle of a look has it taken out of the config, and it's never asked again. What the
// eye couldn't ask doesn't count as silent, and is tried again later.
func TestIntegrationWhatIsntAskedIsntSilent(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	for n := 1; n <= 4; n++ {
		y.readsAt(fmt.Sprintf("sw-%d", n), fmt.Sprintf("192.0.2.%d", n), "west")
	}
	y.answeredOnce("east", "192.0.2.1", "192.0.2.2", "192.0.2.4")
	y.now = 60
	y.serves()
	look := y.look()
	if y.ips(look) != "192.0.2.1 192.0.2.2 192.0.2.3 192.0.2.4" {
		t.Fatalf("it's to ask %s", y.ips(look))
	}
	// The new config stops it when it has asked the first one.
	y.writes(`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x', '192.0.2.3')`)
	rest := y.look()
	if rest.GetLookId() != look.GetLookId() || y.ips(rest) != "192.0.2.1 192.0.2.2 192.0.2.4" {
		t.Errorf("with the exclusion, it's to ask %s in %s, which was %s", y.ips(rest), rest.GetLookId(), look.GetLookId())
	}
	y.reports(rest, false, []string{"192.0.2.2", "192.0.2.4"})
	y.now = 61
	y.serves()
	y.list("once it was cut short", "192.0.2.1 east 1 false 65", "192.0.2.2 east 0 true 60", "192.0.2.4 east 0 true 60")
	// It goes on, and its host has no way to one of them.
	y.reports(rest, true, []string{"192.0.2.1", "192.0.2.4"})
	y.list("once it's through", "192.0.2.1 east 1 false 65", "192.0.2.2 east 1 false 66", "192.0.2.4 east 0 false 121")
	y.want(t, "who was silent", `SELECT DISTINCT host(ip) AS a, answered AS b FROM address_looks ORDER BY 1`, "192.0.2.1 false", "192.0.2.2 false")
	y.now = 121
	y.serves()
	y.reports(y.look(), true, []string{"192.0.2.4"})
	y.want(t, "it waits longer each time", `SELECT missed AS a, round(extract(epoch FROM next_at - '`+y.at(121).Format(time.RFC3339)+`'::timestamptz) / 60) AS b FROM engine_looks WHERE ip = '192.0.2.4'`, "2 120")

	// An eye that isn't let in any more, or a network where nobody asks.
	y.exec(t, `UPDATE management_networks SET asks = false`)
	y.serves()
	y.list("where nobody may ask")
}

// An eye can only say something about a look that it was given, in a network where it may ask.
func TestIntegrationALookThatNobodyWanted(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	y.now = 1
	y.readsAt("core", "192.0.2.2", "east")
	y.answeredOnce("east", "192.0.2.2")
	y.now = 62
	y.serves()
	look := y.look()
	if got := y.deliver(t, y.ingests, y.report("west", look, true, nil, "192.0.2.2"))[0].refused; reasonOf(got) != ReasonUnassigned {
		t.Errorf("another eye's look: %v", got)
	}
	y.reports(&enrollv1.EngineLook{LookId: "made-up", Ips: look.GetIps()}, true, nil)
	y.list("a look that it made up", "192.0.2.2 east 0 true 62")
	y.want(t, "says nothing about gear", `SELECT count(*) AS a FROM address_looks`, "0")
	// It names one address, and has an answer of another one.
	y.reports(look, true, nil, "192.0.2.3")
	y.want(t, "an answer of somebody who wasn't asked", `SELECT count(*) AS a FROM engine_answers WHERE ip = '192.0.2.3'`, "0")
	y.want(t, "the look itself counts", `SELECT host(ip) AS a, answered AS b FROM address_looks`, "192.0.2.2 false")
	if err := y.ingests.tidySwitches(context.WithoutCancel(t.Context()), "acme", y.time().Add(answersKept+time.Hour)); err != nil {
		t.Fatal(err)
	}
	y.want(t, "a month later", `SELECT count(*) AS a FROM address_looks`, "0")
}

// ends takes an exclusion back at the test's time, and tells the eye.
func (y *lookLab) ends(sql string) {
	y.t.Helper()
	before := y.version()
	y.writes(sql)
	y.exec(y.t, `UPDATE exclusions_ended SET ended_at = $1 WHERE config_version = $2 AND eye_id = 'east'`, y.time(), int64(before))
}

// Access points change places while their network is excluded, and the daily run goes by without them. Once the exclusion
// is taken back, they're asked at once, by an eye that was cut off too: a run that it has made under its old config
// hasn't asked them.
func TestIntegrationWhoeverWasExcludedIsAskedAtOnce(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	y.now = 1
	for _, ip := range []string{"192.0.2.5", "192.0.2.20", "192.0.2.21"} {
		y.comes(ip)
	}
	y.now = 62
	y.ran(y.version())
	y.writes(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x', 'lan', '192.0.2.16/28')`)
	y.now = 70
	y.comes("192.0.2.20")
	y.comes("192.0.2.21")
	y.serves()
	y.list("while it's excluded")
	y.now = 1500
	y.ran(y.version())
	y.serves()
	y.list("after the daily run")

	y.now = 1600
	old := y.version()
	y.ends(`UPDATE exclusions SET cidr = '192.0.2.20/32'`) // made smaller
	y.now = 1601
	y.ran(old)
	y.serves()
	if got := y.ips(y.look()); got != "192.0.2.21" {
		t.Errorf("with a smaller exclusion, it's to ask %q", got)
	}
	y.reports(y.look(), true, nil, "192.0.2.21")
	y.now = 1700
	y.ends(`DELETE FROM exclusions`)
	y.serves()
	if got := y.ips(y.look()); got != "192.0.2.20" {
		t.Errorf("without the exclusion, it's to ask %q", got)
	}
	y.now = 1702
	y.ran(y.version())
	y.serves()
	y.list("once a run has asked them all")
	y.ends(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'y', 'lan', '192.0.2.5')`)
	y.ends(`UPDATE exclusions SET cidr = '192.0.2.0/29'`)
	y.want(t, "one that's made larger lets nobody go", `SELECT count(*) AS a FROM exclusions_ended WHERE exclusion_id = 'y'`, "0")
}

// Whoever excludes one address of a switch means the switch, so it isn't asked at its other addresses either. That's over
// once the exclusion is, or once somebody has pressed for the other address.
func TestIntegrationASwitchWithAnExcludedAddressIsLeftAlone(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	y.readsAt("core", "192.0.2.2", "west")
	y.exec(t, `UPDATE infrastructure_devices SET by_network = true`)
	y.exec(t, `INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) VALUES ('acme', 'core', 'lan', '192.0.2.2', 1), ('acme', 'core', 'lan', '192.0.2.3', 2)`)
	y.now = 5
	y.comes("192.0.2.3")
	y.now = 70
	y.serves()
	if got := y.ips(y.look()); got != "192.0.2.2 192.0.2.3" {
		t.Fatalf("it's to ask %q", got)
	}
	y.writes(`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x', '192.0.2.3')`)
	if l := y.look(); l != nil {
		t.Errorf("one of its addresses is excluded, and it's to ask %s", y.ips(l))
	}
	alone := func(want string) {
		t.Helper()
		var got []string
		for _, b := range y.config().GetEngineDiscoveries()[0].GetLeftAloneIps() {
			ip, _ := netip.AddrFromSlice(b)
			got = append(got, ip.String())
		}
		if strings.Join(got, " ") != want {
			t.Errorf("runs of the whole network leave out %v, want %s", got, want)
		}
	}
	alone("192.0.2.2")
	// It says that it has another address, and nobody has changed a setting.
	y.exec(t, `INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) VALUES ('acme', 'core', 'lan', '192.0.2.4', 3)`)
	y.serves()
	alone("192.0.2.2 192.0.2.4")
	version := y.version()
	y.serves()
	if y.version() != version {
		t.Error("a config is written although nothing has changed")
	}
	y.serves()
	y.list("while it's excluded")
	y.exec(t, `INSERT INTO gear_choices (org_id, management_network_id, about, ip, wanted, chosen_at, chosen_by, despite) VALUES ('acme', 'gear', '192.0.2.2', '192.0.2.2', 'read', now(), 'u', '{192.0.2.3}')`)
	y.serves()
	if got := y.ips(y.look()); got != "192.0.2.2" {
		t.Errorf("somebody has pressed for one, and it's to ask %q", got)
	}
	alone("192.0.2.4")
	y.reports(y.look(), true, nil, "192.0.2.2")
	y.exec(t, `DELETE FROM gear_choices`)
	y.ends(`DELETE FROM exclusions`)
	y.now++
	y.serves()
	if got := y.ips(y.look()); !strings.Contains(got, "192.0.2.3") {
		t.Errorf("without the exclusion, it's to ask %q", got)
	}
}

// An eye that's let in again asks at once for all who have come since its last whole run, and one that's new in a network
// is left to begin with a run of its own.
func TestIntegrationAnEyeThatsLetInAgain(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	y.now = 1
	y.comes("192.0.2.1")
	y.serves()
	y.exec(t, `UPDATE eye_keys SET approved = false`)
	y.now = 5
	y.comes("192.0.2.2")
	y.serves()
	y.list("while it's shut out")
	y.exec(t, `UPDATE eye_keys SET approved = true`)
	y.now = 300
	y.serves()
	if got := y.ips(y.look()); got != "192.0.2.1 192.0.2.2" {
		t.Errorf("once it's let in again, it's to ask %q", got)
	}
	y.exec(t, `INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, approved) VALUES ('acme', 'west', 'U' || repeat('B', 55), 'X' || repeat('B', 55), true)`)
	y.exec(t, `INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'gear', 'west')`)
	y.serves()
	y.want(t, "another eye begins with a run", `SELECT DISTINCT eye_id AS a FROM engine_looks`, "east")
}

// A device that was missing at the last complete sweep is asked at once when it's back, although its address and its MAC
// address are the same. Who was only missed by a sweep that was cut short, or has always been there, isn't.
func TestIntegrationWhoeverIsBackIsAskedAtOnce(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	stays, leaves := "00:00:5e:00:53:01 192.0.2.1", "00:00:5e:00:53:02 192.0.2.2"
	swept := func(minute float64, complete bool, pairs ...string) {
		t.Helper()
		y.now = minute
		env := y.sweep(y.time(), pairs...)
		if h := env.GetSnapshot().GetHeader(); !complete {
			h.Complete, h.Errors = false, []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED, Message: "a new config"}}
		}
		env.ConfigVersion = nil
		y.one(t, y.ingests, env)
		y.now += 2
		y.serves()
	}
	swept(1, true, stays, leaves)
	y.now = 65
	y.ran(y.version())
	y.serves()
	y.list("after a run")
	swept(70, false, stays)
	swept(80, true, stays, leaves)
	y.list("a sweep that was cut short has missed nobody")
	swept(90, true, stays)
	y.list("while it's away")
	y.want(t, "its address is still its own", `SELECT count(*) AS a FROM bindings WHERE ip = '192.0.2.2' AND closed_at IS NULL`, "1")
	swept(100, true, stays, leaves)
	if got := y.ips(y.look()); got != "192.0.2.2" {
		t.Fatalf("once it's back, it's to ask %q", got)
	}
	y.reports(y.look(), true, nil, "192.0.2.2")
	swept(110, true, stays, leaves)
	y.list("once it has answered")
	swept(120, true, stays)
	swept(130, true, stays, leaves)
	if got := y.ips(y.look()); got != "192.0.2.2" {
		t.Errorf("the second time, it's to ask %q", got)
	}
	y.reports(y.look(), true, nil)
	y.list("whoever is back is asked once", "192.0.2.2 east 1 false never")
	y.now = 195
	y.ran(y.version())
	y.serves()
	y.list("the daily run has asked them all")
}

// Somebody who makes up a MAC address every few minutes is somebody new each time. That address is asked six times a day.
func TestIntegrationSomebodyNewAllTheTime(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	asks := func(until float64) (n int) {
		for ; y.now < until; y.now += 7 {
			y.comes("192.0.2.7")
			y.serves()
			if l := y.look(); strings.Contains(y.ips(l), "192.0.2.7") {
				before := y.query(t, `SELECT count(*) AS a FROM engine_asked`)[0]
				y.reports(l, true, nil)
				if y.query(t, `SELECT count(*) AS a FROM engine_asked`)[0] != before {
					n++
				}
			}
		}
		return n
	}
	y.now = 1
	if n := asks(600); n != 6 {
		t.Errorf("it was asked %d times in ten hours", n)
	}
	y.comes("192.0.2.8")
	y.now++
	y.serves()
	if got := y.ips(y.look()); got != "192.0.2.8" {
		t.Errorf("somebody else who's new waits for that: it's to ask %q", got)
	}
	y.reports(y.look(), true, nil, "192.0.2.8")
	y.now = 24*60 + 60
	y.comes("192.0.2.7")
	y.serves()
	if got := y.ips(y.look()); got != "192.0.2.7" {
		t.Errorf("a day later, it's to ask %q", got)
	}
}

// What's asked right before a look is cut short counts as asked, and says nothing about who's there. Silence during a
// contest never counts, also not once that's over, and neither does what comes hours later.
func TestIntegrationWhatSilenceIsWorth(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	y.readsAt("core", "192.0.2.2", "west")
	y.answeredOnce("east", "192.0.2.2")
	worth := func(what string, want ...string) {
		t.Helper()
		y.want(t, what, `SELECT DISTINCT host(ip) AS a, answered AS b FROM address_looks`, want...)
	}
	y.now = 60
	y.serves()
	cut := y.report("east", y.look(), false, []string{"192.0.2.2"})
	cut.GetSnapshot().GetHeader().GetTarget().GetAddresses().UnsettledIps = [][]byte{addr("192.0.2.2")}
	y.one(t, y.ingests, cut)
	y.list("cut short", "192.0.2.2 east 1 false 65")
	worth("cut short")

	y.exec(t, `INSERT INTO addresses (org_id, address_space_id, ip, contest_until) VALUES ('acme', 'lan', '192.0.2.2', 'infinity')`)
	y.now = 70
	y.serves()
	during := y.report("east", y.look(), true, nil)
	y.one(t, y.ingests, during)
	y.exec(t, `UPDATE addresses SET contest_until = $1`, y.at(75))
	worth("in a contest that's over since")

	// The next one was asked during another contest, and says so after it.
	y.now = 125
	y.serves()
	late := y.report("east", y.look(), true, nil)
	y.exec(t, `UPDATE addresses SET contest_until = $1`, y.at(130))
	late.CreatedAt = timestamppb.New(y.at(135))
	y.one(t, y.ingests, late)
	worth("in a contest that was over when the report came")

	y.exec(t, `UPDATE addresses SET contest_until = NULL`)
	y.exec(t, `UPDATE infrastructure_state SET answered_at = $1`, y.at(1600))
	y.now = 1700 // a day later: gear is asked three times a day
	y.serves()
	hours := y.report("east", y.look(), true, nil)
	hours.CreatedAt = timestamppb.New(y.at(1900))
	y.one(t, y.ingests, hours)
	worth("in a report that's hours late")

	y.exec(t, `UPDATE infrastructure_state SET answered_at = $1`, y.at(1900))
	y.now = 2000
	y.serves()
	y.reports(y.look(), true, nil)
	worth("at last", "192.0.2.2 false")
}

// The eye that sees a switch at its new address isn't named in the management network. The one that is gets there through a
// router only, has just been through the network, and is busy with another look. The switch is still asked once that's over:
// it's noted for as long as nobody who may ask has done so.
func TestIntegrationSomebodyNewThatAnotherEyeSees(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	y.exec(t, `UPDATE ranges SET eye_id = 'west' WHERE range_id = 'office'`)
	swept := func(minute float64, pairs ...string) {
		t.Helper()
		y.now = minute
		env := y.sweep(y.time(), pairs...)
		env.Producer.ProducerId, env.ConfigVersion = "west", nil
		y.one(t, y.ingests, env)
	}
	swept(1, "00:00:5e:00:53:01 192.0.2.2")
	y.now = 65
	y.ran(y.version())
	y.serves()
	y.list("after the run")
	swept(66, "00:00:5e:00:53:01 192.0.2.2", "00:00:5e:00:53:02 192.0.2.9")
	y.now = 68
	y.serves()
	busy := y.look()
	if got := y.ips(busy); got != "192.0.2.9" {
		t.Fatalf("it's to ask %q", got)
	}
	swept(70, "00:00:5e:00:53:01 192.0.2.3", "00:00:5e:00:53:02 192.0.2.9")
	for y.now = 72; y.now < 120; y.now += 5 {
		y.serves()
		if y.look().GetLookId() != busy.GetLookId() {
			t.Fatal("it gets another look before it has said what came of the first")
		}
	}
	y.reports(busy, true, nil, "192.0.2.9")
	y.serves()
	next := y.look()
	if got := y.ips(next); got != "192.0.2.3" {
		t.Fatalf("the switch has moved, and it's to ask %q", got)
	}
	y.reports(next, true, nil, "192.0.2.3")
	y.now++
	y.serves()
	y.list("once it has been asked")
	y.want(t, "who has asked it", `SELECT eye_id AS a FROM engine_answers WHERE ip = '192.0.2.3'`, "east")
}

// A whole run says whom it couldn't ask. They stay on the list until somebody has asked them, and the others are off it.
func TestIntegrationSomebodyNewWhomARunCouldntAsk(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	y.now = 1
	y.comes("192.0.2.7")
	y.comes("192.0.2.8")
	y.now = 65
	y.ran(1, "192.0.2.8")
	y.now = 68
	y.serves()
	if got := y.ips(y.look()); got != "192.0.2.8" {
		t.Fatalf("it's to ask %q", got)
	}
	y.reports(y.look(), true, []string{"192.0.2.8"}) // the look can't either
	y.now = 80
	y.ran(1, "192.0.2.8")
	y.serves()
	y.list("nobody has asked it yet", "192.0.2.8 east 0 false 128")
	y.now = 90
	y.ran(1)
	y.serves()
	y.list("a run has asked it")
}

// A computer that never answers a ping isn't back each time that the eye next to it sees it over ARP, only because another
// one's IP sweep has gone by. One that has answered an IP sweep, and then doesn't, is missing.
func TestIntegrationWhoNeverAnswersAPingIsntMissing(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	y.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, anchor) VALUES ('acme', 'far', 'hq', 'lan', 'west', 'routed', '192.0.2.0/24', NULL, '192.0.2.1')`)
	pinged := func(minute float64, ips ...string) {
		t.Helper()
		y.now = minute
		env := y.world.answers(y.time(), ips...)
		env.Producer.ProducerId, env.ConfigVersion = "west", nil
		env.GetSnapshot().GetHeader().Target = rangeTarget("far", "192.0.2.0/24")
		env.GetSnapshot().GetHeader().GetIpSweepRun().PathCheck.AnchorIp = addr("192.0.2.1")
		y.one(t, y.ingests, env)
		y.now += 3
		y.serves()
	}
	// The eye next to them sweeps over ARP, which both answer.
	heard := func(minute float64) {
		t.Helper()
		y.now = minute
		env := y.sweep(y.time(), "00:00:5e:00:53:05 192.0.2.5", "00:00:5e:00:53:06 192.0.2.6")
		env.ConfigVersion = nil
		y.one(t, y.ingests, env)
		y.now += 3
		y.serves()
	}
	heard(1)
	pinged(5, "192.0.2.1", "192.0.2.6")
	y.now = 70
	y.ran(y.version())
	y.serves()
	for m := 80.0; m < 200; m += 30 {
		heard(m)
		pinged(m+10, "192.0.2.1", "192.0.2.6")
	}
	y.list("one never answers a ping, and the other always does")
	y.want(t, "nobody was missed", `SELECT count(*) AS a FROM missed_bindings o JOIN bindings b USING (org_id, binding_id) WHERE b.ip IN ('192.0.2.5', '192.0.2.6')`, "0")
	pinged(210, "192.0.2.1")
	heard(220)
	if got := y.ips(y.look()); got != "192.0.2.6" {
		t.Errorf("one was missing and is back, and it's to ask %q", got)
	}
}

// Phones that come and go all morning get into a look every ten minutes, and not into a config each minute. Somebody new
// doesn't wait for that.
func TestIntegrationArrivalsAllMorning(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	back := func(ip string) {
		y.comes(ip)
		y.exec(t, `INSERT INTO missed_bindings (org_id, binding_id, missed_at, back_at) SELECT 'acme', binding_id, $2, $3 FROM bindings WHERE ip = $1 AND closed_at IS NULL`, ip, y.at(-10), y.time())
		y.exec(t, `UPDATE bindings SET opened_at = $2, last_confirmed_alive = $3 WHERE ip = $1 AND closed_at IS NULL`, ip, y.at(-300), y.time())
	}
	before, version := y.version(), uint64(0)
	for y.now = 100; y.now < 160; y.now++ {
		back(fmt.Sprintf("192.0.2.%d", int(y.now)))
		y.serves()
		if v := y.version(); v != version {
			version = v
			y.reports(y.look(), true, nil)
		}
	}
	if n := y.version() - before; n < 5 || n > 7 {
		t.Errorf("%d configs in an hour", n)
	}
	y.serves()
	y.reports(y.look(), true, nil)
	version = y.version()
	y.comes("192.0.2.7")
	y.serves()
	if got := y.ips(y.look()); y.version() == version || !strings.Contains(got, "192.0.2.7") {
		t.Errorf("somebody new waits with the others: it's to ask %q", got)
	}
}

// A phone that's back again and again uses up its own questions, and none of those for a switch that gets its address.
func TestIntegrationAPhoneLeavesQuestionsForASwitch(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	y.now = 1
	y.comes("192.0.2.7")
	y.now = 65
	y.ran(y.version())
	for range 8 {
		y.now += 20
		y.exec(t, `INSERT INTO missed_bindings (org_id, binding_id, missed_at, back_at) SELECT 'acme', binding_id, $1, $1 FROM bindings WHERE ip = '192.0.2.7' AND closed_at IS NULL
			ON CONFLICT (org_id, binding_id) DO UPDATE SET missed_at = $1, back_at = $1`, y.time())
		y.exec(t, `UPDATE bindings SET last_confirmed_alive = $1 WHERE ip = '192.0.2.7' AND closed_at IS NULL`, y.time())
		y.serves()
		y.reports(y.look(), true, nil)
	}
	y.want(t, "how often the phone was asked", `SELECT count(*) AS a FROM engine_asked`, "3")
	for range 3 {
		y.now += 70
		y.comes("192.0.2.7")
		y.serves()
		y.reports(y.look(), true, nil)
	}
	y.want(t, "with the switch", `SELECT count(*) AS a FROM engine_asked`, "6")
}

// Eight days later, the lists of old runs are dropped. An address that no run could ask is still one that nobody has asked.
func TestIntegrationWhomNobodyCouldAskAfterACleanup(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	y.now = 1
	y.comes("192.0.2.8")
	for day := range 9 {
		y.now = float64(day*24*60 + 90)
		y.ran(1, "192.0.2.8")
	}
	y.serves()
	y.want(t, "before", `SELECT host(ip) AS a, times AS b FROM engine_looks`, "192.0.2.8 0")
	if err := y.ingests.dropLists(t.Context(), "acme", y.time().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	y.serves()
	y.want(t, "after", `SELECT host(ip) AS a, times AS b FROM engine_looks`, "192.0.2.8 0")
}

// Two reports arrive in another order than that in which the server takes its looks. Nobody waits for the other while the
// other waits for them.
func TestIntegrationLooksAreTakenInOneOrder(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	y.exec(t, `INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks) VALUES ('acme', 'yard', 'lan', '198.51.100.0/24', 'hq', true)`)
	y.exec(t, `INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'yard', 'east')`)
	y.exec(t, `INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'yard', 'l', 0)`)
	y.writes(``)
	y.ranIn("yard", "198.51.100.0", 24, y.version())
	y.now = 1
	y.comes("192.0.2.7")
	y.comes("198.51.100.7")
	y.serves()
	report := func(network, ip string) *delivery {
		env := y.report("east", y.look(), true, nil)
		a := env.GetSnapshot().GetHeader().GetTarget().GetAddresses()
		a.DiscoveryId, a.AskedIps = network, [][]byte{addr(ip)}
		m, err := open(subjectOf(env), env.GetCreatedAt().AsTime(), encode(t, env))
		if err != nil {
			t.Fatal(err)
		}
		return &delivery{message: m}
	}
	batch := []*delivery{report("yard", "198.51.100.7"), report("gear", "192.0.2.7")}
	server, err := y.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Rollback(context.WithoutCancel(t.Context())) }()
	lock := func(network string) error {
		_, err := server.Exec(t.Context(), `SELECT 1 FROM engine_looks WHERE management_network_id = $1 FOR UPDATE NOWAIT`, network)
		return err
	}
	if err := lock("gear"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- y.ingests.apply(t.Context(), "acme", batch) }()
	var xid string
	if err := server.QueryRow(t.Context(), `SELECT pg_current_xact_id()::xid::text`).Scan(&xid); err != nil {
		t.Fatal(err)
	}
	waits := func() (is bool) {
		if err := y.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND transactionid::text = $1)`, xid).Scan(&is); err != nil {
			t.Fatal(err)
		}
		return is
	}
	for end := time.Now().Add(20 * time.Second); !waits(); time.Sleep(20 * time.Millisecond) {
		select {
		case err := <-done:
			t.Fatalf("ingest doesn't wait for the server: %v, %v", err, batch[0].refused)
		default:
		}
		if time.Now().After(end) {
			t.Fatal("ingest doesn't wait for a look")
		}
	}
	if err := lock("yard"); err != nil {
		t.Errorf("ingest waits for one look, and has the next one already: %v", err)
	}
	if err := server.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
	y.want(t, "both count", `SELECT management_network_id AS a, times AS b FROM engine_looks ORDER BY 1`, "gear 1", "yard 1")
}

// The report that nobody has answered comes in one batch with the ARP of two who have the address, and before that. That's
// a contest, so the silence doesn't count, also not once it's over.
func TestIntegrationAContestInTheSameBatch(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	arp := func(minute float64, mac string) *envelopev1.Envelope {
		env := y.arp(y.at(minute), mac, "192.0.2.2")
		env.ConfigVersion = nil
		return env
	}
	if err := y.ingests.syncCoverage(t.Context(), "acme", y.at(-1)); err != nil {
		t.Fatal(err)
	}
	y.one(t, y.ingests, arp(56, "00:00:5e:00:53:01"))
	y.readsAt("core", "192.0.2.2", "west")
	y.answeredOnce("east", "192.0.2.2")
	y.now = 61
	y.serves()
	batch := []*envelopev1.Envelope{y.report("east", y.look(), true, nil), arp(56.1, "00:00:5e:00:53:02"), arp(61.1, "00:00:5e:00:53:01")}
	y.deliver(t, y.ingests, batch...)
	y.want(t, "two have the address", `SELECT count(*) AS a FROM bindings WHERE ip = '192.0.2.2' AND closed_at IS NULL AND contested`, "1")
	y.want(t, "it was asked", `SELECT count(*) AS a FROM engine_asked`, "1")
	y.want(t, "and that's all", `SELECT count(*) AS a FROM address_looks`, "0")
}

// A run says whether it has asked everybody that it could, and an eye from before that doesn't.
func TestIntegrationWhetherARunHasAskedEverybody(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	for n, all := range []*bool{proto.Bool(true), proto.Bool(false), nil} {
		y.now = float64(10 * (n + 1))
		env := y.run("east", y.time(), envelopev1.Method_METHOD_ENGINE_DISCOVERY, &envelopev1.Target{Target: &envelopev1.Target_Range{Range: &envelopev1.RangeTarget{
			RangeId: "gear", AddressSpaceId: "lan", Prefix: &envelopev1.IpPrefix{NetworkIp: addr("192.0.2.0"), Length: 24}, AskedAll: all,
		}}}, func(c *envelopev1.SnapshotChunk) {
			c.Rows = &envelopev1.SnapshotChunk_EngineDiscovery{EngineDiscovery: &envelopev1.EngineDiscoveryRows{}}
		})
		y.one(t, y.ingests, env)
	}
	y.want(t, "what's kept", `SELECT coalesce(asked_all::text, 'unknown') AS a FROM collection_runs WHERE method = 'engine_discovery' AND started_at > '`+y.at(5).Format(time.RFC3339)+`' ORDER BY started_at`, "true", "false", "unknown")
}

// Gear that's read gets another address. Its MAC address belongs to a polled device, so there's no binding at the new one, and
// what an eye has seen there is only written down. It's asked at once all the same, like somebody new. If it still answers
// where it's read, that address is asked too, but not again whenever it's read. An address that it lists itself isn't.
func TestIntegrationGearThatHasMovedIsAskedAtOnce(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	y.readsAt("sw", "192.0.2.5", "east")
	y.exec(t, `UPDATE infrastructure_state SET interfaces_at = $1, addresses_at = $1`, y.time())
	y.exec(t, `INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES ('acme', 'sw', '0/1', 1, 6, true, '00:00:5e:00:10:01')`)
	y.exec(t, `INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) VALUES ('acme', 'sw', 'lan', '192.0.2.5', 1), ('acme', 'sw', 'lan', '192.0.2.6', 1)`)
	shows := func(ip string) {
		y.exec(t, `INSERT INTO interface_sightings (org_id, mac, address_space_id, ip, first_at, last_at) VALUES ('acme', '00:00:5e:00:10:01', 'lan', $1, $2, $2) ON CONFLICT (org_id, mac, address_space_id, ip) DO UPDATE SET last_at = EXCLUDED.last_at`, ip, y.time())
	}
	reads := func() { y.exec(t, `UPDATE infrastructure_state SET answered_at = $1`, y.time()) }
	y.now = 40
	shows("192.0.2.6") // its own second address
	y.now = 41
	y.serves()
	y.list("it's where it was")

	y.now = 45
	shows("192.0.2.21")
	y.now = 46
	y.serves()
	if got := y.ips(y.look()); got != "192.0.2.21" {
		t.Fatalf("the eye is to ask %q", got)
	}
	y.reports(y.look(), true, nil, "192.0.2.21")
	y.serves()
	y.list("it has answered there")

	// Somebody shows its MAC address at another one, and it goes on answering where it's read. That's worth the usual
	// repeats, and not one after each reading.
	y.now = 60
	reads()
	shows("192.0.2.22")
	y.now = 61
	y.serves()
	y.reports(y.look(), true, nil)
	for _, m := range []float64{62, 63, 64} {
		y.now = m
		reads()
		y.serves()
	}
	y.want(t, "how often it was asked", `SELECT host(ip) AS a, times AS b FROM engine_looks`, "192.0.2.22 1")
}

// back has somebody at an address who has always been there, and was missing until now.
func (y *lookLab) back(ip string) {
	y.t.Helper()
	y.comes(ip)
	y.exec(y.t, `INSERT INTO missed_bindings (org_id, binding_id, missed_at, back_at) SELECT 'acme', binding_id, $2, $2 FROM bindings WHERE ip = $1 AND closed_at IS NULL`, ip, y.time())
	y.exec(y.t, `UPDATE bindings SET opened_at = $2, last_confirmed_alive = $3 WHERE ip = $1 AND closed_at IS NULL`, ip, y.at(-300), y.time())
}

func (y *lookLab) wasAsked(ip string) bool {
	y.t.Helper()
	return y.query(y.t, `SELECT count(*) AS a FROM engine_asked WHERE ip = '`+ip+`'`)[0] != "0"
}

// Somebody new comes every nine minutes, so an eye's last look is never ten minutes ago. Whoever is back goes along with the
// next one.
func TestIntegrationWhoCanWaitGoesAlong(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	y.now = 100
	y.comes("192.0.2.1")
	y.serves()
	y.reports(y.look(), true, nil, "192.0.2.1")
	y.now = 101
	y.back("192.0.2.200")
	for n := 2; n < 6; n++ {
		for ; y.now < float64(100+9*(n-1)); y.now++ {
			y.serves()
		}
		ip := fmt.Sprintf("192.0.2.%d", n)
		y.comes(ip)
		y.serves()
		y.reports(y.look(), true, nil, ip)
		if n == 2 && !y.wasAsked("192.0.2.200") {
			t.Errorf("it doesn't go along with the look after %v minutes", y.now-101)
		}
	}
	y.want(t, "how often it was asked", `SELECT count(*) AS a FROM engine_asked WHERE ip = '192.0.2.200'`, "1")
}

// If so many are new that there's no room in any look, whoever is back waits for an hour at the most.
func TestIntegrationWhoCanWaitWaitsAnHourAtTheMost(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	y.exec(t, `INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks) VALUES ('acme', 'big', 'lan', '10.0.0.0/20', 'hq', true)`)
	y.exec(t, `INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'big', 'east')`)
	y.exec(t, `INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'big', 'l', 0)`)
	y.exec(t, `UPDATE eyes SET routed_packets_per_second = 1 WHERE eye_id = 'east'`) // that's 20 in a look
	y.writes(``)
	y.ranIn("big", "10.0.0.0", 20, y.version())
	y.now = 100
	y.back("192.0.2.200")
	came := 0
	for ; y.now < 170 && !y.wasAsked("192.0.2.200"); y.now++ {
		for range 22 {
			came++
			y.comes(fmt.Sprintf("10.0.%d.%d", came/250, came%250+1))
		}
		y.serves()
		for _, d := range y.config().GetEngineDiscoveries() {
			if l := d.GetLook(); l != nil {
				env := y.report("east", l, true, nil)
				env.GetSnapshot().GetHeader().GetTarget().GetAddresses().DiscoveryId = d.GetDiscoveryId()
				y.one(t, y.ingests, env)
			}
		}
	}
	if waited := y.now - 101; waited < 55 || waited > 61 {
		t.Errorf("it has waited for %v minutes", waited)
	}
}

// A new switch restarts for an update, and a sweep misses it. It still gets the questions that it has left, and not only the
// one of somebody who's back.
func TestIntegrationSomebodyNewWhoRestarts(t *testing.T) {
	t.Parallel()
	y := newLookLab(t)
	y.now = 100
	y.comes("192.0.2.7")
	y.serves()
	y.reports(y.look(), true, nil)
	y.exec(t, `INSERT INTO missed_bindings (org_id, binding_id, missed_at, back_at) SELECT 'acme', binding_id, $1, $1 FROM bindings WHERE ip = '192.0.2.7' AND closed_at IS NULL`, y.at(104))
	y.exec(t, `UPDATE bindings SET last_confirmed_alive = $1 WHERE ip = '192.0.2.7' AND closed_at IS NULL`, y.at(104))
	for y.now = 105; y.now < 240; y.now++ {
		version := y.version()
		y.serves()
		if y.version() != version {
			y.reports(y.look(), true, nil)
		}
	}
	y.want(t, "how often it was asked", `SELECT count(*) >= 3 AS a FROM engine_asked`, "true")
}
