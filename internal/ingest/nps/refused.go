package nps

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/ingest/refusals"
	"github.com/melonsmasher/panoptes/internal/outbox"
)

// rowsADay is how many rows a server can add on a UTC day. What's beyond that is only counted. Each kind has its own, so that made-up names don't
// push out people, and neither do laptops at their login screens.
var rowsADay = map[refusals.Kind]int{refusals.Person: 5000, refusals.Unknown: 2000, refusals.Computer: 5000}

const (
	// refusedDays is for how long refusals are kept, as computers' sign-ins are.
	refusedDays = 90
	// rowsADevice is how many of them one device can have, so that it doesn't use up what the others need.
	rowsADevice = 200
	// oneByOne is how many refusals of a device on a day have a receipt. What it repeats after that still counts, but if a server sends that
	// twice, it counts twice.
	oneByOne = 500
	// placesADay is at how many places a device is told apart that's refused for the same reason all day. A phone with an old password that's
	// carried around tries at each access point.
	placesADay = 5
	// longestNAS is how much is kept of what an access point or a switch calls itself. Whatever is longer isn't a name.
	longestNAS = 100
)

// resolved is the ID of an account that a server has found in its directory: a domain's, a computer's own, or one of Entra ID. All others, such as
// S-1-0-0, say that it didn't find one.
var resolved = regexp.MustCompile(`^S-1-(?:5-21|12-1)-[0-9-]+$`)

// refusal is a record of somebody who was refused, without what they typed.
type refusal struct {
	place
	at           time.Time
	number       int64
	mac          string
	kind         refusals.Kind
	key, account string
	reason       refusals.Reason
	code         int
	// policy is the server's own name for the policy that it went by, or "".
	policy string
	// tried is the number for the name, if this can have been a guess.
	tried int32
}

// place is where: what asked for the device, and which Wi-Fi or port that was. The empty one is for all those that were too many.
type place struct {
	nas, address, port, wifi string
	nasPort                  int64
}

// refused says what's to be stored of a record of event 6273, and whether it's one at all: something that isn't a device at a port or on a Wi-Fi
// isn't. typed is the name that somebody gave, and nothing here passes it on.
func (n *Importer) refused(org, typed string, r Record, known *accounts) (f refusal, ok bool) {
	if !r.plain() {
		return f, false
	}
	f = refusal{at: r.At, number: r.Number, mac: r.MAC, kind: refusals.Unknown, place: r.place()}
	f.reason, f.code = why(r.Reason)
	f.policy = policyName(r.Policy)
	name := bare(typed)
	if r.Host != "" {
		match := host.FindStringSubmatch(r.Host)
		if match == nil {
			return f, false
		}
		f.kind, f.account = refusals.Computer, match[1]
		return f, true
	}
	if compact.Replace(name) == compact.Replace(r.MAC) { // a switch asks for a device that doesn't sign in itself
		f.kind = refusals.Computer
		return f, true
	}
	if found, ok := directoryName(r.Account); ok && !r.passedOn() && len(r.SID) <= 184 && resolved.MatchString(r.SID) {
		// A path in the directory leaves out the $ that a computer's account ends with.
		if strings.HasSuffix(found, "$") || strings.HasSuffix(strings.TrimSpace(typed), "$") {
			f.kind, f.account = refusals.Computer, strings.TrimSuffix(found[strings.LastIndex(found, `\`)+1:], "$")
			return f, true
		}
		f.kind, f.key, f.account = refusals.Person, r.SID, found
		if a, ok := known.byKey[r.SID]; ok {
			f.account = a.name // one person has one name, whatever the reason
		}
	} else if a, ok := known.find(spellings(typed, r.Account, r.Reason == noDomain || r.Reason == noAccount || r.passedOn())); ok {
		f.kind, f.key, f.account = refusals.Person, a.key, a.name
	}
	if f.key != "" {
		name = f.key
	}
	if name != "" && f.reason.Guess() {
		f.tried = n.number(org, r.MAC, name)
	}
	return f, true
}

// policyName is what a policy is called, or "" if there was none: Windows writes a dash then. A very long name gets the one that all of those share.
func policyName(name string) string {
	switch name = strings.TrimSpace(name); {
	case name == "-":
		return ""
	case len([]rune(name)) > 100:
		return otherPolicy
	}
	return name
}

// directoryName is an account as signin_days has it, if a directory can have put it like that: with its domain, or the last part of its path there.
func directoryName(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 512 || !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl) {
		return "", false
	}
	if strings.Contains(name, "/") {
		last := name[strings.LastIndexByte(name, '/')+1:]
		return last, last != "" && !strings.HasPrefix(name, "/") && strings.Count(name, "/") >= 2
	}
	if domain, local, ok := strings.Cut(name, `\`); ok {
		return name, domain != "" && local != "" && !strings.Contains(local, `\`)
	}
	local, realm, ok := strings.Cut(name, "@")
	return name, ok && local != "" && realm != ""
}

// place is where a record is from.
func (r *Record) place() place {
	p := place{nas: r.NAS, port: r.Port}
	if len(p.nas) > longestNAS {
		p.nas = ""
	}
	if a, err := netip.ParseAddr(r.NASAddress); err == nil && a.Zone() == "" {
		p.address = a.Unmap().String()
	}
	if r.Port == "Wi-Fi" {
		p.wifi = r.wifiName()
	} else if r.NASPort > 0 {
		p.nasPort = r.NASPort
	}
	return p
}

// budget is what a server has used up of a kind today: rows, and how many refusals were only counted.
type budget struct {
	rows    int
	counted int64
	changed bool
}

// tooMany counts a refusal, and that's all that becomes of it. The page with the refused sign-ins says how many these were. For the server it's no
// limit: that would say that sign-ins are missing.
func (w *writer) tooMany(kind refusals.Kind) {
	b := w.budgets[kind]
	b.counted++
	b.changed = true
}

// spent writes down what's used up by now.
func (w *writer) spent(ctx context.Context) error {
	for _, kind := range slices.Sorted(maps.Keys(w.budgets)) {
		b := w.budgets[kind]
		if !b.changed {
			continue
		}
		if _, err := w.Exec(ctx, `INSERT INTO signin_refused_days (org_id, server_id, day, kind, rows, counted) VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (org_id, server_id, day, kind) DO UPDATE SET rows = excluded.rows, counted = excluded.counted`,
			w.org, w.server, w.now.Format(time.DateOnly), kind, b.rows, b.counted); err != nil {
			return fmt.Errorf("nps: writing how much was refused today: %w", err)
		}
	}
	return nil
}

// same is what a day's refusals of one MAC address are told apart by, besides where.
type same struct {
	day, mac string
	kind     refusals.Kind
	key      string
	reason   refusals.Reason
	code     int
}

func (f refusal) same() same {
	return same{f.at.UTC().Format(time.DateOnly), f.mac, f.kind, f.key, f.reason, f.code}
}

// daily is a row of signin_refusals, with what a post adds to it.
type daily struct {
	same
	place
	// account and policy are those of the last one.
	account, policy string
	first, last     time.Time
	total           int64
}

// deviceDay is what a server has stored of a MAC address and a day.
type deviceDay struct {
	total int64
	rows  int
	at    map[same]map[place]*daily
}

// row is where a refusal counts, or nil if there's no such row yet, and at which place that is: after so many, it's one for all the others.
func (d *deviceDay) row(f refusal) (*daily, place) {
	there := d.at[f.same()]
	if r := there[f.place]; r != nil {
		return r, f.place
	}
	if len(there) < placesADay {
		return nil, f.place
	}
	return there[place{}], place{}
}

func (w *writer) dayOf(f refusal) *deviceDay {
	return w.devices[[2]string{f.at.UTC().Format(time.DateOnly), f.mac}]
}

// admitted says what becomes of a refusal.
type admitted int

const (
	onlyCounted admitted = iota
	repeated             // it counts in a row that's there, and has no receipt
	byItself
)

// admit goes by the device, so whatever others do all day, somebody new always gets through.
func (w *writer) admit(f refusal) admitted {
	d := w.dayOf(f)
	r, _ := d.row(f)
	switch {
	case r != nil && d.total >= oneByOne:
		return repeated
	case r == nil && (d.rows >= rowsADevice || w.budgets[f.kind].rows >= rowsADay[f.kind]):
		return onlyCounted
	}
	return byItself
}

// add counts a refusal that was admitted.
func (w *writer) add(f refusal) {
	d := w.dayOf(f)
	r, at := d.row(f)
	if r == nil {
		r = d.new(f.same(), at)
		b := w.budgets[f.kind]
		b.rows++
		b.changed = true
	}
	d.total++
	if r.total++; r.first.IsZero() || f.at.Before(r.first) {
		r.first = f.at
	}
	if !f.at.Before(r.last) {
		r.last, r.account, r.policy = f.at, f.account, f.policy
	}
}

func (d *deviceDay) new(s same, p place) *daily {
	if d.at == nil {
		d.at = map[same]map[place]*daily{}
	}
	if d.at[s] == nil {
		d.at[s] = map[place]*daily{}
	}
	r := &daily{same: s, place: p}
	d.at[s][p] = r
	d.rows++
	return r
}

// load reads what a server has stored of the days and devices of some refusals, and what it has used up today. The server's row is locked, so nobody
// else changes that.
func (w *writer) load(ctx context.Context, list []refusal) error {
	w.budgets = map[refusals.Kind]*budget{refusals.Person: {}, refusals.Unknown: {}, refusals.Computer: {}}
	rows, _ := w.Query(ctx, `SELECT kind, rows, counted FROM signin_refused_days WHERE org_id = $1 AND server_id = $2 AND day = $3`, w.org, w.server, w.now.Format(time.DateOnly))
	var kind refusals.Kind
	var b budget
	if _, err := pgx.ForEachRow(rows, []any{&kind, &b.rows, &b.counted}, func() error { have := b; w.budgets[kind] = &have; return nil }); err != nil {
		return fmt.Errorf("nps: reading how much was refused today: %w", err)
	}
	w.devices = map[[2]string]*deviceDay{}
	var days, macs []string
	for _, f := range list {
		k := [2]string{f.at.UTC().Format(time.DateOnly), f.mac}
		if w.devices[k] == nil {
			w.devices[k] = &deviceDay{}
			days, macs = append(days, k[0]), append(macs, k[1])
		}
	}
	rows, _ = w.Query(ctx, `SELECT to_char(r.day, 'YYYY-MM-DD'), r.mac::text, r.kind, r.identity_key, r.reason, r.code, r.nas, r.nas_address, r.port, r.wifi, r.nas_port, r.total
		FROM signin_refusals r JOIN unnest($3::text[]::date[], $4::text[]::macaddr[]) x (day, mac) USING (day, mac) WHERE r.org_id = $1 AND r.server_id = $2`, w.org, w.server, days, macs)
	var s same
	var p place
	var total int64
	if _, err := pgx.ForEachRow(rows, []any{&s.day, &s.mac, &s.kind, &s.key, &s.reason, &s.code, &p.nas, &p.address, &p.port, &p.wifi, &p.nasPort, &total}, func() error {
		d := w.devices[[2]string{s.day, s.mac}]
		d.new(s, p)
		d.total += total
		return nil
	}); err != nil {
		return fmt.Errorf("nps: reading where devices were refused: %w", err)
	}
	return nil
}

// refuse stores who was refused, and tells if somebody is guessing. holders are the devices with these MAC addresses. all are the refusals that
// came, and added those of them that were stored: a guess counts whether or not there was room for it.
func (w *writer) refuse(ctx context.Context, all, added []refusal, holders map[string]holder) error {
	news, err := w.changesSearch(ctx, added, holders)
	if err != nil {
		return err
	}
	if err := w.writeRefusals(ctx); err != nil {
		return err
	}
	if err := w.reindex(ctx, news); err != nil {
		return err
	}
	return w.tellOfGuessing(ctx, all, holders)
}

// deleted reads when the devices with some MAC addresses were deleted last. What one of them did before that isn't stored, also if it has been found
// again since.
func (w *writer) deleted(ctx context.Context, macs []string) (map[string]time.Time, error) {
	gone := map[string]time.Time{}
	if len(macs) == 0 {
		return gone, nil
	}
	rows, _ := w.Query(ctx, `SELECT mac::text, deleted_at FROM deleted_among($1, $2::text[]::macaddr[])`, w.org, macs)
	var mac string
	var at time.Time
	if _, err := pgx.ForEachRow(rows, []any{&mac, &at}, func() error { gone[mac] = at; return nil }); err != nil {
		return nil, fmt.Errorf("nps: looking for deleted devices: %w", err)
	}
	return gone, nil
}

// changesSearch returns the devices of which searches will find something else: they were refused for another reason than before, or again after
// an hour. Each refusal by itself would have a phone with an old password put into the index all day.
func (w *writer) changesSearch(ctx context.Context, list []refusal, holders map[string]holder) (devices []string, err error) {
	macs := map[string]bool{}
	for _, f := range list {
		if f.kind != refusals.Computer && holders[f.mac].one() != "" {
			macs[f.mac] = true
		}
	}
	if len(macs) == 0 {
		return nil, nil
	}
	type reason struct {
		mac string
		why refusals.Reason
	}
	last, had := map[string]time.Time{}, map[reason]bool{}
	rows, _ := w.Query(ctx, `SELECT mac::text, reason, max(last_at) FROM signin_refusals WHERE org_id = $1 AND mac = ANY ($2::text[]::macaddr[]) AND kind <> 'computer' GROUP BY 1, 2`,
		w.org, slices.Collect(maps.Keys(macs)))
	var r reason
	var at time.Time
	if _, err := pgx.ForEachRow(rows, []any{&r.mac, &r.why, &at}, func() error {
		had[r] = true
		if at.After(last[r.mac]) {
			last[r.mac] = at
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("nps: reading for what devices were refused before: %w", err)
	}
	for _, f := range list {
		if macs[f.mac] && f.kind != refusals.Computer && (!had[reason{f.mac, f.reason}] || f.at.Truncate(time.Hour).After(last[f.mac].Truncate(time.Hour))) {
			devices = append(devices, holders[f.mac].one())
		}
	}
	slices.Sort(devices)
	return slices.Compact(devices), nil
}

// reindex gives devices a new version, and has the search index look at them again.
func (w *writer) reindex(ctx context.Context, devices []string) error {
	if len(devices) == 0 {
		return nil
	}
	// In the inventory's order, or two servers could wait for each other.
	if _, err := w.Exec(ctx, `UPDATE devices d SET version = version + 1, indexed_last_seen = last_seen
		FROM (SELECT device_id FROM devices WHERE org_id = $1 AND device_id = ANY ($2) ORDER BY device_id COLLATE "C" FOR NO KEY UPDATE) x
		WHERE d.org_id = $1 AND d.device_id = x.device_id`, w.org, devices); err != nil {
		return fmt.Errorf("nps: giving devices a new version: %w", err)
	}
	var out outbox.Batch
	for _, id := range devices {
		out.IndexDevice(w.org, id)
	}
	return out.Write(ctx, w.Tx)
}

func (w *writer) writeRefusals(ctx context.Context) error {
	batch := &pgx.Batch{}
	for _, device := range w.devices {
		for _, there := range device.at {
			for _, d := range there {
				if d.total > 0 {
					queue(batch, w, d)
				}
			}
		}
	}
	if batch.Len() == 0 {
		return nil
	}
	if err := w.SendBatch(ctx, batch).Close(); err != nil {
		return fmt.Errorf("nps: writing who was refused: %w", err)
	}
	return nil
}

func queue(batch *pgx.Batch, w *writer, d *daily) {
	batch.Queue(`INSERT INTO signin_refusals AS r (org_id, server_id, day, mac, kind, identity_key, account, reason, code, nas, nas_address, port, wifi, nas_port, first_at, last_at, total, policy)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
		ON CONFLICT (org_id, server_id, day, mac, kind, identity_key, reason, code, nas, nas_address, port, wifi, nas_port) DO UPDATE SET
			account = CASE WHEN excluded.last_at >= r.last_at THEN excluded.account ELSE r.account END,
			policy = CASE WHEN excluded.last_at >= r.last_at THEN excluded.policy ELSE r.policy END,
			first_at = least(r.first_at, excluded.first_at), last_at = greatest(r.last_at, excluded.last_at), total = r.total + excluded.total`,
		w.org, w.server, d.day, d.mac, d.kind, d.key, d.account, d.reason, d.code, d.nas, d.address, d.port, d.wifi, d.nasPort, d.first, d.last, d.total, d.policy)
}
