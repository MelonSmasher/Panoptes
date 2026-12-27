package doctor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go/jetstream"
	"golang.org/x/sys/unix"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/keepaway"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/relay"
	"github.com/melonsmasher/panoptes/internal/roles"
	"github.com/melonsmasher/panoptes/internal/roles/disk"
	"github.com/melonsmasher/panoptes/internal/vulns"
	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
)

// logs is how to see what a service has to say.
func logs(service string) string {
	return "docker compose -f deploy/compose/compose.yaml logs " + service
}

// ---------------------------------------------------------------- the process next to this one

// processes asks the process in this container whether its roles are ready.
func processes(ctx context.Context, p *patient) []Finding {
	const about = "services"
	addr := p.settings.String("HEALTH_ADDR", roles.DefaultHealthAddr)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return []Finding{{Problem, about, roles.EnvPrefix + "HEALTH_ADDR isn't an address", "Correct it in the settings."}}
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "localhost"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(host, port)+"/readyz", nil)
	if err != nil {
		return []Finding{{Problem, about, err.Error(), ""}}
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // our own address
	if err != nil {
		return []Finding{{Problem, about, "the central services don't run in this container", "If they should: " + logs("panoptes")}}
	}
	defer func() { _ = resp.Body.Close() }()
	var ready struct {
		Status string
		Checks map[string]string
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&ready); err != nil {
		return []Finding{{Problem, about, "the central services give an answer that makes no sense: " + err.Error(), logs("panoptes")}}
	}
	var bad []string
	for name, says := range ready.Checks {
		if says != "ok" {
			bad = append(bad, name+": "+says)
		}
	}
	slices.Sort(bad)
	switch {
	case len(bad) > 0:
		return []Finding{{Problem, about, "not everything that they need works: " + strings.Join(bad, "; "), logs("panoptes")}}
	case ready.Status != "running":
		return []Finding{{Warning, about, "they're " + ready.Status, "Look again in a minute, and then: " + logs("panoptes")}}
	}
	return []Finding{good(about, "running")}
}

// ---------------------------------------------------------------- the database

func database(ctx context.Context, p *patient) []Finding {
	const about = "database"
	if err := db.Check(ctx, p.pool); err != nil {
		do := logs("postgres")
		if errors.Is(err, db.ErrSchemaBehind) {
			do = "Run: docker compose -f deploy/compose/compose.yaml up -d"
		}
		return []Finding{{Problem, about, err.Error(), do}}
	}
	var total int64
	if err := p.pool.QueryRow(ctx, "SELECT pg_database_size(current_database())").Scan(&total); err != nil {
		return []Finding{{Problem, about, err.Error(), logs("postgres")}}
	}
	// A partition counts for the table that it's part of.
	rows, _ := p.pool.Query(ctx, `
		SELECT coalesce(pg_partition_root(c.oid), c.oid)::regclass::text AS name, sum(pg_total_relation_size(c.oid))::bigint AS bytes
		FROM pg_class c WHERE c.relkind = 'r' AND c.relnamespace = 'public'::regnamespace
		GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 3`)
	type table struct {
		Name  string
		Bytes int64
	}
	tables, err := pgx.CollectRows(rows, pgx.RowToStructByPos[table])
	if err != nil {
		return []Finding{{Problem, about, err.Error(), logs("postgres")}}
	}
	largest := make([]string, len(tables))
	for i, t := range tables {
		largest[i] = t.Name + " " + size(t.Bytes)
	}
	findings := []Finding{good(about, "%s, most of it in %s", size(total), strings.Join(largest, ", "))}
	return append(findings, append(changes(ctx, p), outbox(ctx, p)...)...)
}

// changes tries to write into the log of changes, and takes it back. Without that log, nobody can change
// anything in the web UI.
func changes(ctx context.Context, p *patient) []Finding {
	const about = "changes"
	taken := errors.New("taken back")
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO audit_log (org_id, entry_id, at, actor_kind, action) VALUES ('', 'doctor', $1, 'host', 'doctor.looked')`, p.now); err != nil {
			return err
		}
		return taken
	})
	if errors.Is(err, taken) {
		return []Finding{good(about, "can be written into their log")}
	}
	return []Finding{{
		Problem, about, "can't be written into their log, so nobody can change or export anything in the web UI: " + err.Error(),
		"docs/operations.md, \"When it can't be written\", says what still works, and how to repair it.",
	}}
}

// clock says what date the database has, by what date it's judged whether history is too old, and what's missing if that isn't today.
func clock(ctx context.Context, p *patient) []Finding {
	const about = "clock"
	var c inventory.Clock
	taken := errors.New("taken back")
	// It's as if somebody looked at it now. That's for ingest to do, and maybe it hasn't yet.
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) (err error) {
		if c, err = inventory.LookAtClock(ctx, tx); err != nil {
			return err
		}
		return taken
	})
	switch {
	case p.pool.Ping(ctx) != nil:
		return nil // the database has a finding of its own
	case !errors.Is(err, taken):
		return []Finding{{Problem, about, err.Error(), logs("postgres")}}
	case !c.Doubt:
		return []Finding{good(about, "%s", c)}
	case c.Trusted == nil && !c.Person:
		return []Finding{good(about, "%s", c)} // it's new, and that takes a few days
	}
	return []Finding{{
		Warning, about, c.String(),
		"If it's a wrong date, set this host's clock right. If it's today's date in UTC, you can say so under Settings, Old devices, or here: docker compose -f deploy/compose/compose.yaml exec panoptes /app clock --today " + c.Now.UTC().Format(time.DateOnly),
	}}
}

// waiting is what the outbox has.
type waiting struct {
	Messages, Failing int64
	Oldest            *time.Time
	LastError         *string
}

func outbox(ctx context.Context, p *patient) []Finding {
	rows, _ := p.pool.Query(ctx, `SELECT count(*), count(*) FILTER (WHERE attempts >= 3), min(created_at),
		(SELECT last_error FROM outbox WHERE last_error IS NOT NULL ORDER BY attempts DESC, seq LIMIT 1) FROM outbox`)
	w, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[waiting])
	if err != nil {
		return []Finding{{Problem, "outbox", err.Error(), logs("postgres")}}
	}
	return []Finding{w.judge(p.now)}
}

func (w waiting) judge(now time.Time) Finding {
	const about = "outbox"
	if w.Oldest == nil || now.Sub(*w.Oldest) < time.Minute {
		return good(about, "%d messages on their way to NATS", w.Messages)
	}
	says := fmt.Sprintf("%d messages wait for NATS, the oldest for %s", w.Messages, ago(now.Sub(*w.Oldest)))
	todo := logs("panoptes") + "\n" + logs("nats")
	if w.Failing > 0 && w.LastError != nil {
		has := func(words string) bool { return strings.Contains(*w.LastError, words) }
		switch {
		case has("timeout"), has("deadline exceeded"):
			// That's all that a publisher gets to see of a stream that couldn't write to its disk.
			says += fmt.Sprintf("; NATS doesn't say that it has stored %d of them: %s. It's like that after its disk was full, until it's restarted", w.Failing, *w.LastError)
			todo = afterFullDisk + "\n" + logs("nats")
		case has("insufficient resources"):
			says += fmt.Sprintf("; NATS has no room for %d of them: %s. That's its own limit, max_file_store", w.Failing, *w.LastError)
			todo = "The queues below say whose reader has stopped or can't keep up.\n" + todo
		default:
			says += fmt.Sprintf("; NATS refuses %d of them: %s", w.Failing, *w.LastError)
		}
	}
	return Finding{Problem, about, says, todo}
}

// afterFullDisk is what to do about NATS. Its health check in deploy/compose/nats does the same.
const afterFullDisk = `Make room, if there isn't any. Within ten minutes of having 1 GB, NATS is restarted by itself. To do it now:
docker compose -f deploy/compose/compose.yaml restart nats`

// ---------------------------------------------------------------- the disk

func disks(ctx context.Context, p *patient) []Finding {
	meter, err := disk.NewMeter(p.settings, p.pool, p.nc)
	if err != nil {
		return []Finding{{Problem, "disk", err.Error(), "Correct it in the settings."}}
	}
	samples, err := meter.Measure(ctx, p.now)
	var found []Finding
	if len(samples) == 0 {
		// Nobody has said where the data is. Docker keeps it next to this container's own files,
		// unless somebody has put it elsewhere.
		var s unix.Statfs_t
		if err := unix.Statfs("/", &s); err != nil {
			return []Finding{{Warning, "disk", "can't tell how full it is: " + err.Error(), "On the host: df -h"}}
		}
		samples = []disk.Sample{{At: p.now, Holds: []string{"docker"}, Total: int64(s.Blocks) * s.Bsize, Free: int64(s.Bavail) * s.Bsize}} //nolint:gosec // no disk is that large
	} else if err != nil {
		found = append(found, Finding{Warning, "disk", "not everything could be measured: " + err.Error(), logs("panoptes")})
	}
	for _, s := range samples {
		f, _, err := disk.Look(ctx, p.pool, s)
		if err != nil {
			f = disk.Judge([]disk.Sample{s}, disk.Fine) // without the database there's no pace
		}
		found = append(found, judgeDisk(f))
	}
	return found
}

func judgeDisk(f disk.Forecast) Finding {
	const about = "disk"
	total, free := f.Now.Total, f.Now.Free
	says := fmt.Sprintf("the one with %s is %d%% full, with %s free", strings.Join(f.Now.Holds, ", "), 100-int(free*100/max(total, 1)), size(free))
	if f.Days < 1000 {
		says += fmt.Sprintf(". At the pace of the last days, it's full in %d days", int(f.Days))
	}
	if f.Fastest != "" {
		says += fmt.Sprintf(". What grows fastest is %s, by %s a day", f.Fastest, size(f.PerDay))
	}
	if free < 1<<30 && slices.Contains(f.Now.Holds, disk.Messages) {
		says += ". NATS stores nothing more once it's full"
		return Finding{Problem, about, says, afterFullDisk + "\ndocs/operations.md, \"Disk\", says what else stops."}
	}
	switch f.Level {
	case disk.Urgent:
		return Finding{Problem, about, says, "docs/operations.md, \"Disk\", says what to do, and what stops when it's full."}
	case disk.Notice:
		return Finding{Warning, about, says, "docs/operations.md, \"Disk\", says what takes how much, and what to do."}
	}
	return good(about, "%s", says)
}

// ---------------------------------------------------------------- the message bus

func bus(ctx context.Context, p *patient) []Finding {
	const about = "NATS"
	if !p.nc.IsConnected() {
		says := "there's no connection to it"
		if err := p.nc.LastError(); err != nil {
			says += ": " + err.Error()
		}
		return []Finding{{Problem, about, says, logs("nats") + "\n" + logs("nats-auth")}}
	}
	js, err := jetstream.New(p.nc)
	if err != nil {
		return []Finding{{Problem, about, err.Error(), logs("nats")}}
	}
	account, err := js.AccountInfo(ctx)
	if errors.Is(err, jetstream.ErrJetStreamNotEnabled) {
		return []Finding{{
			Problem, about, "it stores no messages, because it has turned its storage off. It does that when it isn't allowed to write to its disk",
			logs("nats") + "\nAnd when the reason is out of the way: docker compose -f deploy/compose/compose.yaml restart nats",
		}}
	}
	if err != nil {
		return []Finding{{Problem, about, "it doesn't say how it is: " + err.Error(), logs("nats")}}
	}
	return []Finding{good(about, "%s of messages in %d streams", size(int64(account.Store)), account.Streams)} //nolint:gosec // not that large
}

// aimed checks the one rule of the NATS server's that keeps eyes from each other, and workers too: it
// refuses a message that wants its answer on a subject that starts with "$JS.". Another version of the
// server might not. See docs/decisions/20261222-nats-auth-identities.md.
func aimed(ctx context.Context, p *patient) []Finding {
	const about = "NATS accounts"
	if !p.nc.IsConnected() {
		return nil
	}
	// Nobody listens to this one. The api may send commands to any eye.
	target := natsauth.EyeSubject("cmd.doctor.doctor")
	if err := p.nc.PublishRequest("cmd.doctor.nobody", target, nil); err != nil {
		return []Finding{{Problem, about, "can't check them: " + err.Error(), logs("nats")}}
	}
	if err := p.nc.FlushWithContext(ctx); err != nil {
		return []Finding{{Problem, about, "can't check them: " + err.Error(), logs("nats")}}
	}
	if err := p.nc.LastError(); err == nil || !strings.Contains(err.Error(), strconv.Quote(target)) {
		return []Finding{{Problem, about, "this version of the NATS server lets an eye send messages to other eyes, in the name of the server. A stolen one could stop all of them",
			"Use the version that deploy/compose/nats.yaml names. Whatever version it is, report this."}}
	}
	return []Finding{good(about, "eyes and workers can't reach each other")}
}

// guard says if nobody looks for floods on the message bus. Everything else goes on without that.
func guard(ctx context.Context, p *patient) []Finding {
	const about = "NATS guard"
	var last *time.Time
	var anyone bool
	if err := p.pool.QueryRow(ctx, `SELECT (SELECT max(looked_at) FROM bus_guard), EXISTS (SELECT FROM organizations)`).Scan(&last, &anyone); err != nil {
		return nil // what's wrong with the database is in the findings already
	}
	const do = "It's part of the role nats-auth: "
	switch {
	case !anyone:
		// It's noted down for each organization.
		return []Finding{good(about, "can only be checked once Panoptes is set up in the web UI")}
	case last == nil:
		return []Finding{{Warning, about, "nobody has looked for floods on the message bus yet, so a stolen eye could stop it", do + logs("nats-auth")}}
	case p.now.Sub(*last) > 5*time.Minute:
		return []Finding{{Warning, about, "nobody has looked for floods on the message bus for " + ago(p.now.Sub(*last)) + ", so a stolen eye could stop it", do + logs("nats-auth")}}
	}
	return []Finding{good(about, "looks for floods")}
}

// between is how long to look at a queue, to see whether it moves.
const between = 3 * time.Second

func queues(ctx context.Context, p *patient) []Finding {
	if !p.nc.IsConnected() {
		return nil
	}
	js, err := jetstream.New(p.nc)
	if err != nil {
		return []Finding{{Problem, "queues", err.Error(), logs("nats")}}
	}
	look := func() (map[string]*jetstream.ConsumerInfo, []Finding) {
		all, bad := map[string]*jetstream.ConsumerInfo{}, []Finding{}
		for stream, config := range relay.Consumers() {
			if stream == relay.StreamIndex && p.search == nil {
				continue // nobody reads it then, and it holds one message for each device at most
			}
			c, err := js.Consumer(ctx, stream, config.Durable)
			if err != nil {
				bad = append(bad, Finding{Problem, "queue " + stream, "it isn't there: " + err.Error(), logs("panoptes")})
				continue
			}
			all[stream] = c.CachedInfo()
		}
		return all, bad
	}
	before, found := look()
	select {
	case <-ctx.Done():
		return found
	case <-time.After(between):
	}
	after, _ := look()
	for stream, a := range after {
		if b := before[stream]; b != nil {
			found = append(found, judgeQueue(stream, b, a))
		}
	}
	slices.SortFunc(found, func(a, b Finding) int { return strings.Compare(a.About, b.About) })
	return found
}

// manyWaiting is how many messages are more than a moment's work.
const manyWaiting = 10_000

func judgeQueue(stream string, before, after *jetstream.ConsumerInfo) Finding {
	about, role := "queue "+stream, after.Name
	pending, working := after.NumPending, after.NumAckPending
	moved := after.AckFloor.Consumer > before.AckFloor.Consumer || after.Delivered.Consumer > before.Delivered.Consumer
	switch {
	case pending > 0 && !moved && after.NumWaiting == 0:
		return Finding{Problem, about, fmt.Sprintf("%d messages wait, and nothing moves: the role %s isn't at work", pending, role), logs("panoptes")}
	case pending >= manyWaiting:
		says := fmt.Sprintf("%d messages wait", pending)
		if pending < before.NumPending {
			left := time.Duration(float64(pending) / float64(before.NumPending-pending) * float64(between))
			says += fmt.Sprintf(". At this pace, the role %s has caught up in %s", role, ago(left))
		} else {
			says += fmt.Sprintf(", and more come in than the role %s gets through", role)
		}
		return Finding{Warning, about, says, "Right after an outage that's normal. If it stays: " + logs("panoptes")}
	}
	return good(about, "%d messages wait, and the role %s is at work on %d", pending, role, working)
}

// ---------------------------------------------------------------- search

func search(ctx context.Context, p *patient) []Finding {
	const about = "search"
	if p.search == nil {
		return []Finding{good(about, "turned off")}
	}
	if err := p.search.Ping(ctx); err != nil {
		return []Finding{{Problem, about, err.Error(), logs("opensearch")}}
	}
	const block = "index.blocks.read_only_allow_delete"
	var settings map[string]struct{ Settings map[string]string }
	if err := p.search.Do(ctx, http.MethodGet, "/hosts/_settings/"+block+"?flat_settings=true", nil, &settings); err != nil {
		return []Finding{{Problem, about, "there's no index: " + err.Error(), "It's being built, or can't be: " + logs("panoptes")}}
	}
	for index, s := range settings {
		if s.Settings[block] == "true" {
			return []Finding{{
				Problem, about, "OpenSearch refuses changes to " + index + ", because the disk was too full",
				"Make room. It takes changes again by itself, once less than 90% of the disk is in use.",
			}}
		}
	}
	var indexed struct{ Count int64 }
	if err := p.search.Do(ctx, http.MethodGet, "/hosts/_count", nil, &indexed); err != nil {
		return []Finding{{Problem, about, err.Error(), logs("opensearch")}}
	}
	var devices int64
	if err := p.pool.QueryRow(ctx, "SELECT count(*) FROM devices WHERE status IN ('active', 'stale')").Scan(&devices); err != nil {
		return nil // the database has a finding of its own
	}
	found := []Finding{judgeIndex(devices, indexed.Count)}
	var c compared
	if err := p.pool.QueryRow(ctx, `SELECT since, requested_at, finished_at, devices, missing, old, extra, ahead, again, rebuilt_at FROM search_comparison`).Scan(
		&c.Since, &c.Requested, &c.Finished, &c.Devices, &c.Missing, &c.Old, &c.Extra, &c.Ahead, &c.Again, &c.Rebuilt); err == nil {
		found = append(found, judgeCompared(c, p.now))
	}
	var some, refused int64
	if err := p.pool.QueryRow(ctx, "SELECT count(*) FILTER (WHERE lacks = 'some'), count(*) FILTER (WHERE lacks <> 'some') FROM search_gaps").Scan(&some, &refused); err != nil {
		return found
	}
	return append(found, judgeGaps(some, refused)...)
}

// compared is what came of comparing the index with the database.
type compared struct {
	Since                                      time.Time
	Requested, Finished, Rebuilt               *time.Time
	Devices, Missing, Old, Extra, Ahead, Again int64
}

func judgeCompared(c compared, now time.Time) Finding {
	const about, late = "search", 3 * 24 * time.Hour
	last, says := c.Since, "the index hasn't been compared with the database yet"
	wrong := c.Missing + c.Old + c.Extra
	// It's built again right after the comparison that finds this.
	unbuilt := c.Finished != nil && c.Ahead > 0 && (c.Rebuilt == nil || c.Rebuilt.Before(*c.Finished))
	if c.Finished != nil {
		last = *c.Finished
		says = fmt.Sprintf("compared with the database %s ago", ago(now.Sub(last)))
		switch {
		case unbuilt:
			says += ". It's newer than the database, as after a backup was restored, and building it again isn't done yet"
		case wrong > 0:
			says += fmt.Sprintf(". Of %d devices, %d were missing and %d out of date, and %d were there that are gone", c.Devices, c.Missing, c.Old, c.Extra)
			if c.Requested != nil {
				says += ". They're being put right, and it's compared again soon"
			} else {
				says += ". That was after several tries to put it right. The next one is at night"
			}
		case c.Ahead == 0:
			says += fmt.Sprintf(", and all %d devices were right", c.Devices)
		}
	}
	if !unbuilt && c.Rebuilt != nil && now.Sub(*c.Rebuilt) < 7*24*time.Hour {
		says += fmt.Sprintf(". It was built again by itself %s ago, because it was newer than the database, as after a backup was restored", ago(now.Sub(*c.Rebuilt)))
	}
	switch {
	case c.Again > 0:
		return Finding{Problem, about, says + fmt.Sprintf(". %d of them had been put right a day before", c.Again),
			"Report it as a mistake in Panoptes, with the lines about it: docker compose -f deploy/compose/compose.yaml logs panoptes | grep 'search index'"}
	case now.Sub(last) > late:
		return Finding{Warning, about, says + ". That should happen every day", logs("panoptes")}
	case c.Requested != nil && now.Sub(*c.Requested) > time.Hour:
		return Finding{Warning, about, says + fmt.Sprintf(". It should have been compared again %s ago", ago(now.Sub(*c.Requested))), logs("panoptes")}
	case unbuilt, wrong > 0:
		return Finding{Warning, about, says, logs("panoptes")}
	}
	return good(about, "%s", says)
}

// judgeGaps says for how many devices the index doesn't have everything: because there's too much of
// it, or because OpenSearch refused it.
func judgeGaps(some, refused int64) (found []Finding) {
	const about = "search"
	if refused > 0 {
		found = append(found, Finding{
			Warning, about, fmt.Sprintf("OpenSearch refuses what there is about devices (%d), so searches and alert rules may miss them. Each says so on its page", refused),
			"Report it as a mistake in Panoptes, with the lines about it: docker compose -f deploy/compose/compose.yaml logs panoptes | grep refused",
		})
	}
	if some > 0 {
		found = append(found, good(about, "%d devices have more than the index holds, and say so on their pages", some))
	}
	return found
}

func judgeIndex(devices, indexed int64) Finding {
	const about = "search"
	off := devices - indexed
	if off < 0 {
		off = -off
	}
	// A few are always on their way.
	if off <= max(10, devices/50) {
		return good(about, "%d devices in the index, %d in the database", indexed, devices)
	}
	return Finding{
		Warning, about, fmt.Sprintf("%d devices in the index, but %d in the database", indexed, devices),
		"If the queue IDX is long, it's catching up. Otherwise, set PANOPTES_SEARCH_REBUILD in .env to any\n" +
			"new text, and run: docker compose -f deploy/compose/compose.yaml up -d",
	}
}

// ---------------------------------------------------------------- certificates and keys

func certificates(ctx context.Context, p *patient) []Finding {
	var found []Finding
	const again = "Run deploy/compose/setup.sh, which replaces it in its last 30 days, and then:\n" +
		"docker compose -f deploy/compose/compose.yaml up -d --force-recreate"
	authority := p.settings.String("ENROLL_CA", "")
	for _, c := range []struct{ name, text, do string }{
		{"of the web UI", p.settings.String("API_TLS_CERT", ""), again},
		{"of the authority", authority, "docs/operations.md, \"Certificates\". Every eye has to enroll again after that."},
	} {
		if c.text == "" {
			continue
		}
		block, _ := pem.Decode([]byte(c.text))
		if block == nil {
			found = append(found, Finding{Problem, "certificate", "the one " + c.name + " isn't PEM", c.do})
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			found = append(found, Finding{Problem, "certificate", "the one " + c.name + ": " + err.Error(), c.do})
			continue
		}
		found = append(found, judgeCertificate(c.name, cert.NotAfter, p.now, c.do))
	}
	if p.nc.IsConnected() {
		if state, err := p.nc.TLSConnectionState(); err == nil && len(state.PeerCertificates) > 0 {
			found = append(found, judgeCertificate("of NATS", state.PeerCertificates[0].NotAfter, p.now, again))
		}
	}
	if at := p.settings.String("ENROLL_URL", ""); at != "" {
		found = append(found, enrollment(ctx, endpoint{at, authority, p.settings.String("ENROLL_SERVICE", ""), usedLately(ctx, p)}, p.now, again))
	}
	if read := p.settings.Source("NATS_CREDS"); read != nil {
		found = append(found, credentials(read, p.now))
	}
	return found
}

func judgeCertificate(name string, until, now time.Time, do string) Finding {
	const about = "certificate"
	left := until.Sub(now)
	switch {
	case left <= 0:
		return Finding{Problem, about, fmt.Sprintf("the one %s expired %s ago", name, ago(-left)), do}
	case left < 30*24*time.Hour:
		return Finding{Warning, about, fmt.Sprintf("the one %s expires in %s", name, ago(left)), do}
	}
	return good(about, "the one %s is good until %s", name, until.Format(time.DateOnly))
}

// endpoint is where eyes enroll and renew their access.
type endpoint struct {
	url, authority string
	// service is where the same thing is reached from in here, without this host's own address, or empty. A
	// firewall such as ufw doesn't let a container go to its host's address, although everybody else can.
	service string
	// used is whether an eye has got its access there within the last day.
	used bool
}

// usedLately reports whether an eye is being heard right now. Its access lasts for a day at most, so it
// has got that from the endpoint since.
func usedLately(ctx context.Context, p *patient) bool {
	var heard bool
	err := p.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM eye_heartbeats WHERE received_at > now() - interval '2 minutes')`).Scan(&heard)
	return err == nil && heard
}

// enrollment goes where eyes go to enroll and to renew their access, the way they do.
func enrollment(ctx context.Context, e endpoint, now time.Time, do string) Finding {
	const about = "enrollment"
	u, err := url.Parse(e.url)
	if err != nil || u.Host == "" {
		return Finding{Problem, about, roles.EnvPrefix + "ENROLL_URL isn't an address", "Correct it in the settings."}
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(e.authority))
	expires := func(host string) (time.Time, error) {
		ctx, cancel := context.WithTimeout(ctx, reachFor)
		defer cancel()
		// Wherever it's asked, the certificate has to be for the address that eyes go to.
		d := tls.Dialer{Config: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, ServerName: u.Hostname()}}
		conn, err := d.DialContext(ctx, "tcp", host)
		if err != nil {
			return time.Time{}, err
		}
		defer func() { _ = conn.Close() }()
		return conn.(*tls.Conn).ConnectionState().PeerCertificates[0].NotAfter, nil
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "443")
	}
	says := "eyes can get to it"
	until, err := expires(host)
	// Without an answer at all, it's most likely the firewall. Whoever refuses a connection has got it.
	var silent net.Error
	if err != nil && errors.As(err, &silent) && silent.Timeout() && e.service != "" {
		says = "it's running, but this container can't try " + e.url + " itself, which is normal with a firewall like ufw on this host"
		if e.used {
			says += ". An eye has been there within the last day"
		} else {
			says += ". If an eye can't enroll, see if the firewall lets it in"
		}
		until, err = expires(e.service)
	}
	if err != nil {
		return Finding{
			Problem, about, "eyes can't get to " + e.url + ": " + err.Error(),
			"New eyes can't enroll, and the others lose their access within a day. " + logs("enrollment"),
		}
	}
	f := judgeCertificate("of the enrollment endpoint", until, now, do)
	f.About = about
	if f.Level == Good {
		f.Says = says + ". Its certificate" + strings.TrimPrefix(f.Says, "the one of the enrollment endpoint")
	}
	return f
}

// credentials are this container's own access to NATS, which the role nats-auth renews.
func credentials(read func() (string, error), now time.Time) Finding {
	const about = "NATS access"
	do := logs("nats-auth")
	raw, err := read()
	if err != nil {
		return Finding{Problem, about, err.Error(), do}
	}
	token, err := jwt.ParseDecoratedJWT([]byte(raw))
	if err != nil {
		return Finding{Problem, about, err.Error(), do}
	}
	claims, err := jwt.DecodeUserClaims(token)
	if err != nil {
		return Finding{Problem, about, err.Error(), do}
	}
	return judgeAccess(time.Unix(claims.Expires, 0), now, do)
}

func judgeAccess(until, now time.Time, do string) Finding {
	const about = "NATS access"
	switch left := until.Sub(now); {
	case left <= 0:
		return Finding{Problem, about, "it ran out " + ago(-left) + " ago: the role nats-auth isn't at work", do}
	case left < natsauth.UserTTL/2:
		// It's replaced long before this.
		return Finding{Problem, about, "it runs out in " + ago(left) + ", and nobody renews it: the role nats-auth isn't at work", do}
	}
	return good(about, "renewed in time")
}

// ---------------------------------------------------------------- eyes

type eye struct {
	Name     string
	Enrolled time.Time
	Heard    *time.Time
	Guard    *string
	Behind   *time.Time
	Twice    *time.Time
	Failing  int64
}

func eyes(ctx context.Context, p *patient) []Finding {
	rows, err := p.pool.Query(ctx, `
		SELECT e.name, k.enrolled_at, h.received_at, h.guard_state, h.config_behind_since, h.twice_at,
			(SELECT count(*) FROM eye_collector_status c WHERE c.org_id = e.org_id AND c.eye_id = e.eye_id AND c.state = 'error')
		FROM eyes e
		JOIN LATERAL (SELECT max(enrolled_at) AS enrolled_at FROM eye_keys k WHERE k.org_id = e.org_id AND k.eye_id = e.eye_id AND k.revoked_at IS NULL) k
			ON k.enrolled_at IS NOT NULL
		LEFT JOIN eye_heartbeats h ON h.org_id = e.org_id AND h.eye_id = e.eye_id
		ORDER BY e.name, e.eye_id`)
	if err != nil {
		return nil // the database has a finding of its own
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[eye])
	if err != nil {
		return []Finding{{Problem, "eyes", err.Error(), logs("postgres")}}
	}
	return judgeEyes(all, p.now)
}

func judgeEyes(all []eye, now time.Time) []Finding {
	const (
		about = "eye"
		// Heartbeats come every 30 seconds.
		silent = 2 * time.Minute
		behind = 10 * time.Minute
		// Two machines with the same keys are noticed with every other heartbeat.
		twice = 10 * time.Minute
	)
	onHost := "On its host: docker compose -f eye.yaml logs eye"
	var found []Finding
	for _, e := range all {
		var f Finding
		switch {
		case e.Heard == nil || e.Heard.Before(e.Enrolled):
			if now.Sub(e.Enrolled) < silent {
				continue
			}
			f = Finding{Problem, about, fmt.Sprintf("%s has enrolled, and hasn't been heard from", e.Name), onHost}
		case now.Sub(*e.Heard) > silent:
			f = Finding{Problem, about, fmt.Sprintf("%s hasn't been heard from for %s", e.Name, ago(now.Sub(*e.Heard))), onHost}
		case e.Twice != nil && now.Sub(*e.Twice).Abs() < twice:
			f = Finding{Problem, about, fmt.Sprintf("two machines have the keys of %s, and only one of them hears of each change", e.Name), "Stop one of them, or enroll it again with a token for a new eye."}
		case e.Guard != nil && *e.Guard != "ok":
			f = Finding{Problem, about, e.Name + " collects nothing, because its host's firewall guard isn't in place", "On its host: sudo panoptes-hostguard status"}
		case e.Behind != nil && now.Sub(*e.Behind) > behind:
			f = Finding{Warning, about, fmt.Sprintf("%s goes by old settings, and has for %s", e.Name, ago(now.Sub(*e.Behind))), onHost}
		case e.Failing > 0:
			f = Finding{Warning, about, fmt.Sprintf("%s has trouble with %d of the things that it collects", e.Name, e.Failing), "Its page in the web UI, under Settings, says what."}
		default:
			continue
		}
		found = append(found, f)
	}
	if well := len(all) - len(found); well > 0 || len(all) == 0 {
		found = append([]Finding{good("eyes", "%d of %d are well", well, len(all))}, found...)
	}
	return found
}

// ---------------------------------------------------------------- what comes from and goes elsewhere

func alerts(ctx context.Context, p *patient) []Finding {
	type channel struct {
		Name    string
		Failing *time.Time
		Error   string
	}
	rows, err := p.pool.Query(ctx, `SELECT c.name, h.failing_since, coalesce(h.last_error, '')
		FROM notification_channels c LEFT JOIN notification_channel_health h ON h.org_id = c.org_id AND h.channel_id = c.channel_id
		WHERE c.enabled AND c.deleted_at IS NULL ORDER BY c.name`)
	if err != nil {
		return nil
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[channel])
	if err != nil {
		return []Finding{{Problem, "alerts", err.Error(), logs("postgres")}}
	}
	var found []Finding
	for _, c := range all {
		if c.Failing != nil {
			found = append(found, Finding{
				Problem, "alerts", fmt.Sprintf("nothing has got through to %s for %s: %s", c.Name, ago(p.now.Sub(*c.Failing)), c.Error),
				"Monitor, Channels in the web UI has a button to test it.",
			})
		}
	}
	if len(found) == 0 {
		found = append(found, good("alerts", "%d channels", len(all)))
	}
	return found
}

// backups says when the last one was made. Nobody looks at a scheduled job that fails.
func backups(ctx context.Context, p *patient) []Finding {
	var last, since *time.Time
	if err := p.pool.QueryRow(ctx, `SELECT (SELECT max(made_at) FROM backups), (SELECT min(created_at) FROM organizations)`).Scan(&last, &since); err != nil || since == nil {
		return nil // the database has a finding of its own, or nobody has set this up yet
	}
	return []Finding{judgeBackups(last, *since, p.now)}
}

func judgeBackups(last *time.Time, since, now time.Time) Finding {
	todo := "deploy/compose/setup.sh turns on one every night. If that's on already: " + logs("backup")
	const (
		about = "backup"
		// A new installation has a day, and after that nobody goes longer than this without noticing.
		first, most = 24 * time.Hour, 7 * 24 * time.Hour
	)
	switch {
	case last == nil && now.Sub(since) < first:
		return good(about, "there's none yet")
	case last == nil:
		return Finding{Warning, about, "nobody has ever made one", todo}
	case now.Sub(*last) > most:
		return Finding{Warning, about, "the last one was made " + ago(now.Sub(*last)) + " ago", todo}
	}
	return good(about, "the last one was made %s ago", ago(now.Sub(*last)))
}

// kept says whether what keeps eyes and workers away from something is written down outside of the database. Without that, a restore loses what's newer
// than the backup.
func kept(ctx context.Context, p *patient) (found []Finding) {
	dir := p.settings.String("DELETIONS_DIR", "")
	if dir == "" {
		return nil
	}
	rows, _ := p.pool.Query(ctx, `SELECT org_id, created_at FROM organizations ORDER BY 1`)
	var org string
	var since time.Time
	if _, err := pgx.ForEachRow(rows, []any{&org, &since}, func() error {
		f := keepaway.File{Dir: dir}
		last, err := f.Checked(org)
		damaged, derr := f.Damaged(org)
		found = append(found, judgeKept(last, damaged, errors.Join(err, derr), since, p.now))
		return nil
	}); err != nil {
		return nil // the database has a finding of its own
	}
	return found
}

func judgeKept(last, damaged time.Time, err error, since, now time.Time) Finding {
	const (
		about = "exclusions"
		// Ingest looks every few minutes.
		most = 20 * time.Minute
		// A file was put aside then, because nobody could make sense of it. That's worth knowing for a while.
		worth = 7 * 24 * time.Hour
	)
	todo := "The volume deletions may be full or away. This says what's wrong: " + logs("panoptes")
	switch {
	case err != nil:
		return Finding{Warning, about, "a restore would lose the newest ones: " + err.Error(), todo}
	case last.IsZero() && now.Sub(since) < most:
		return good(about, "they aren't written down for a restore yet")
	case last.IsZero():
		return Finding{Warning, about, "a restore would lose the newest ones, because they were never written down outside of the database", todo}
	case now.Sub(last) > most:
		return Finding{Warning, about, "a restore would lose those of the last " + ago(now.Sub(last)) + ", because they aren't written down outside of the database", todo}
	case !damaged.IsZero() && now.Sub(damaged) < worth:
		return Finding{Warning, about, "the file that a restore takes the newest ones from was damaged " + ago(now.Sub(damaged)) + " ago, and is written anew", "See whether the disk with the volume deletions is all right."}
	}
	return good(about, "written down for a restore %s ago", ago(now.Sub(last)))
}

// asked is a directory that people sign in with, and how asking it goes.
type asked struct {
	Name string
	// Unasked is since when it hasn't said about everybody whether they're still there. Waits is until when it isn't
	// asked at all, because it has refused the service account.
	Unasked, Waits *time.Time
}

func directories(ctx context.Context, p *patient) []Finding {
	rows, err := p.pool.Query(ctx, `SELECT name, unasked_since, CASE WHEN waits_until > clock_timestamp() THEN waits_until END FROM sign_on_providers WHERE kind = 'ldap' AND off_since IS NULL AND removed_at IS NULL ORDER BY lower(name), provider_id`)
	if err != nil {
		return nil // the database has a finding of its own
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[asked])
	if err != nil {
		return []Finding{{Problem, "directory", err.Error(), logs("postgres")}}
	}
	var found []Finding
	for _, one := range all {
		found = append(found, judgeDirectory(one, p.now))
	}
	return found
}

func judgeDirectory(d asked, now time.Time) Finding {
	const (
		about   = "directory"
		nobody  = " Meanwhile, nobody notices here who leaves there."
		look    = "Under Settings, Signing in, edit it and test it: that says what's wrong. The owner can sign in with a password."
		another = "If its password was changed there, enter the new one: under Settings, Signing in, edit it, test it and turn it on. The owner can sign in with a password."
	)
	says := fmt.Sprintf("%q", d.Name)
	since := ""
	if d.Unasked != nil {
		since = " for " + ago(max(now.Sub(*d.Unasked), 0))
	}
	switch {
	case d.Waits != nil:
		return Finding{Problem, about, fmt.Sprintf("%s has refused the service account, so nobody can sign in through it. It's asked again in %s.%s", says, ago(max(d.Waits.Sub(now), 0)), nobody), another}
	case d.Unasked != nil:
		return Finding{Warning, about, says + " hasn't said about everybody" + since + " whether they're still there." + nobody, look}
	}
	return good(about, "%s answers", says)
}

func vulnerabilityData(ctx context.Context, p *patient) []Finding {
	all, err := catalog.Sources(ctx, p.pool)
	if err != nil {
		return nil // the database has a finding of its own
	}
	found := judgeSources(all, p.now)
	// During an upgrade that's right, but nobody asks the old version how everything is then.
	switch n, err := vulns.Newer(ctx, p.pool); {
	case err != nil:
		found = append(found, Finding{Problem, "vulnerabilities", err.Error(), logs("postgres")})
	case n > 0:
		found = append(found, Finding{Problem, "vulnerabilities", "a newer version of Panoptes was here, and so this one doesn't look for them any more", "If that one is gone, run: " + vulns.Retake})
	}
	return found
}

func judgeSources(all map[string]catalog.Source, now time.Time) []Finding {
	// Some of them only say which day they're from, and it's tomorrow already in other places.
	const ahead = 24 * time.Hour
	var found []Finding
	for _, name := range slices.Sorted(maps.Keys(all)) {
		s := all[name]
		if s.AsOf.After(now.Add(ahead)) {
			found = append(found, Finding{
				Warning, "vulnerabilities", fmt.Sprintf("the data from %s is from %s, which is in the future", strings.ToUpper(s.Name), s.AsOf.UTC().Format("2 January 2006")),
				"See whether this machine's clock is right, with: timedatectl. If it is, the next data replaces it.",
			})
			continue
		}
		age := s.Age(now)
		if s.TriedAt.IsZero() || age == catalog.Current {
			continue // nobody asks for it here, or it's as new as it gets
		}
		if age == catalog.Quiet {
			found = append(found, Finding{
				Warning, "vulnerabilities", fmt.Sprintf("%s hasn't had anything new for %s", strings.ToUpper(s.Name), ago(now.Sub(s.AsOf))),
				"Its address may have moved. A newer version of Panoptes would have the new one.",
			})
			continue
		}
		says := "there's no data from " + strings.ToUpper(s.Name) + " yet"
		if !s.AsOf.IsZero() {
			says = fmt.Sprintf("the data from %s is %s old", strings.ToUpper(s.Name), ago(now.Sub(s.AsOf)))
		}
		if s.Error != "" {
			says += ": " + s.Error
		}
		found = append(found, Finding{Warning, "vulnerabilities", says, "It needs to reach the internet, or a bundle. " + logs("panoptes")})
	}
	return found
}
