package ingest

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	// maxSkippedInDay is how many networks and addresses a day can have that nobody looked at. An honest eye leaves out
	// its own addresses and the exclusions. Beyond this, a run doesn't count as looking.
	maxSkippedInDay = 1000
	// maxAnswered is how far those who answered a run are counted. It's about whether there's anybody.
	maxAnswered = 1000

	dateLayout = "2006-01-02"
)

// noteLookedAt writes down in which hour somebody looked at all of a range, and what that was worth. Runs can arrive in
// any order, and more than once. Most of them are in an hour that has one already, and then nothing changes.
func (t *taking) noteLookedAt(ctx context.Context, r *run) error {
	skipped := r.skipped()
	if !r.header.GetComplete() || len(skipped) > maxSkippedInDay {
		return nil
	}
	// Who answered: by MAC if that's known, since one host can have many addresses.
	var ips []netip.Addr
	var macs []string
	var there []identity.MAC
	spokenFor := r.header.GetIpSweepRun().GetBlanketResponder()
	add := func(ip netip.Addr, mac string) {
		if len(ips) < maxAnswered && r.rng.Prefix.Contains(ip) {
			ips, macs = append(ips, ip), append(macs, mac)
		}
	}
	switch r.header.GetMethod() {
	case envelopev1.Method_METHOD_ARP_SWEEP:
		for _, row := range r.rows.GetArpSweep().GetRows() {
			mac, ip := macOf(row.GetMac()), ipOf(row.GetIp())
			p := place{r.rng.Space, mac}
			if !t.evidence.proxies[p] {
				add(ip, mac.String())
				there = append(there, mac)
			} else if !t.evidence.own[held{p, ip}] {
				spokenFor = true
			}
		}
	case envelopev1.Method_METHOD_IP_SWEEP:
		for _, row := range r.rows.GetIpSweep().GetRows() {
			add(ipOf(row.GetIp()), "")
		}
	default:
		return nil
	}
	// A day on which something changed has all of what there was.
	const (
		gateways = `ARRAY(SELECT DISTINCT g FROM unnest(d.gateways || EXCLUDED.gateways) g ORDER BY g)`
		places   = `ARRAY(SELECT DISTINCT p FROM unnest(d.places || EXCLUDED.places) p ORDER BY p)`
	)
	sample := fmt.Sprintf(`ARRAY(SELECT DISTINCT s FROM unnest(d.sample || EXCLUDED.sample) s ORDER BY s LIMIT %d)`, sampleSize)
	// A sweep counts by the hour in which it ended, and only for looks-free (named) if it took at most an hour.
	at := r.finished.UTC()
	named := r.finished.Sub(r.started) <= time.Hour
	if _, err := t.Exec(ctx, `
		INSERT INTO range_days AS d (org_id, address_space_id, cidr, eye_id, method, day, hours, spoken_for, alone, answered, skipped, named, gateways, sample, places)
		SELECT $1::text, $2::text, $3::cidr, $4::text, $5::text, $6::date, h.hour,
			CASE WHEN $8 THEN h.hour ELSE 0 END,
			CASE WHEN o.others = 0 THEN h.hour ELSE 0 END, o.others, $11::cidr[], CASE WHEN $16 THEN h.hour ELSE 0 END,
			ARRAY(SELECT DISTINCT coalesce(g.next_mac, g.mac) AS mac FROM eye_gateways g WHERE g.org_id = $1 AND g.eye_id = $4 AND coalesce(g.next_mac, g.mac) IS NOT NULL ORDER BY 1), $15::integer[], ARRAY[$9::text]
		FROM (SELECT 1 << $7::integer AS hour) h, (
			SELECT count(DISTINCT coalesce(nullif(a.mac, ''), host(a.ip))) AS others FROM unnest($12::inet[], $13::text[]) a (ip, mac)
			WHERE NOT EXISTS (SELECT 1 FROM eye_gateways g WHERE g.org_id = $1 AND g.eye_id = $4 AND (g.ip = a.ip OR g.mac::text = a.mac))
				AND NOT EXISTS (SELECT 1 FROM virtual_gateways v WHERE v.org_id = $1 AND v.address_space_id = $2 AND v.ip = a.ip)
				AND NOT EXISTS (SELECT 1 FROM ranges x WHERE x.org_id = $1 AND x.range_id = $10 AND x.anchor = a.ip)) o
		ON CONFLICT (org_id, address_space_id, cidr, eye_id, method, day) DO UPDATE SET
			hours = d.hours | EXCLUDED.hours, spoken_for = d.spoken_for | EXCLUDED.spoken_for, alone = d.alone | EXCLUDED.alone, answered = greatest(d.answered, EXCLUDED.answered),
			skipped = ARRAY(SELECT DISTINCT s FROM unnest(d.skipped || EXCLUDED.skipped) s ORDER BY s), named = d.named | EXCLUDED.named,
			gateways = `+gateways+`, sample = `+sample+`, places = `+places+`
		WHERE (d.hours | EXCLUDED.hours, d.named | EXCLUDED.named, d.spoken_for | EXCLUDED.spoken_for, d.alone | EXCLUDED.alone, greatest(d.answered, EXCLUDED.answered), `+gateways+`, `+sample+`, `+places+`)
				<> (d.hours, d.named, d.spoken_for, d.alone, d.answered, d.gateways, d.sample, d.places)
				AND EXCLUDED.skipped <@ d.skipped
			OR NOT EXCLUDED.skipped <@ d.skipped AND (SELECT count(DISTINCT s) FROM unnest(d.skipped || EXCLUDED.skipped) s) <= $14`,
		r.org, r.rng.Space, r.rng.Prefix, r.eye, r.method(), at.Format(dateLayout), at.Hour(),
		spokenFor, r.site+"/"+r.rng.Interface, r.rng.ID, skipped, ips, macs, maxSkippedInDay, sampleOf(there), named); err != nil {
		return fmt.Errorf("ingest: writing down who looked at a range: %w", err)
	}
	return nil
}

// signKind is what a sign of somebody at an address is worth.
type signKind int

const (
	// seen is an answer from there, or a packet from somebody who has it.
	seen signKind = iota
	// spokenFor is an answer from something that answers for others as well.
	spokenFor
	// listed is an entry in a router's cache.
	listed
	// leased is what a client asks DHCP for, or gets.
	leased
	// entered is a router's entry that somebody has made by hand.
	entered
	signKinds
)

// signs are the newest days, as text, on which there was a sign of each kind.
type signs [signKinds]string

// sign notes that there's somebody at an address, or may be. It takes everything that says so, also what isn't good
// enough to say who it is, because nobody should be told that such an address is free.
//
// It returns false for an address that nobody keeps track of.
func (e *evidence) sign(kind signKind, space string, ip netip.Addr, at, received time.Time) bool {
	ip = ip.Unmap()
	at, _ = hold(at, received)
	if !ip.Is4() || at.Before(e.batch.Now.Add(-inventory.LookedKept)) || len(e.net.covering(space, ip)) == 0 {
		return false
	}
	k := identity.AddrKey{Space: identity.SpaceID(space), IP: ip}
	s := e.signs[k]
	s[kind] = max(s[kind], at.UTC().Format(dateLayout))
	e.signs[k] = s
	return true
}

// signHeard is sign for what a packet says. An address that belongs to another network can't be heard here.
func (e *evidence) signHeard(kind signKind, h heard, ip netip.Addr) {
	if ip.IsValid() && !e.net.elsewhere(h.eye, h.iface, h.space, ip) {
		e.signBy(witness{eye: h.eye, how: howHeard}, kind, h.space, ip, h.at, h.at, h.received)
	}
}

// noteSigns writes them down: once a day for each address, however often it answers.
func (e *evidence) noteSigns(ctx context.Context, tx pgx.Tx) error {
	if len(e.signs) == 0 {
		return nil
	}
	keys := make([]identity.AddrKey, 0, len(e.signs))
	for k := range e.signs {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b identity.AddrKey) int {
		if c := strings.Compare(string(a.Space), string(b.Space)); c != 0 {
			return c
		}
		return a.IP.Compare(b.IP)
	})
	spaces, ips := make([]string, len(keys)), make([]netip.Addr, len(keys))
	var days [signKinds][]string
	for i, k := range keys {
		spaces[i], ips[i] = string(k.Space), k.IP
		for kind, day := range e.signs[k] {
			days[kind] = append(days[kind], day)
		}
	}
	macs := make([]string, len(keys))
	for i, k := range keys {
		if mac := e.entries[k]; !mac.IsZero() {
			macs[i] = mac.String()
		}
	}
	// Looking first keeps rows that stay as they are from being locked, which is a write as well.
	if _, err := tx.Exec(ctx, `
		INSERT INTO address_signs AS a (org_id, address_space_id, ip, seen_on, spoken_for_on, listed_on, dhcp_on, entered_on, entered_mac)
		SELECT $1::text, k.space, k.ip, k.seen, k.spoken, k.listed, k.dhcp, k.entered, k.mac
		FROM (SELECT space, ip, nullif(seen, '')::date AS seen, nullif(spoken, '')::date AS spoken, nullif(listed, '')::date AS listed,
				nullif(dhcp, '')::date AS dhcp, nullif(entered, '')::date AS entered, nullif(mac, '')::macaddr AS mac, n
			FROM unnest($2::text[], $3::inet[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[]) WITH ORDINALITY u (space, ip, seen, spoken, listed, dhcp, entered, mac, n)) k
		LEFT JOIN address_signs o ON o.org_id = $1 AND o.address_space_id = k.space AND o.ip = k.ip
		WHERE k.seen > coalesce(o.seen_on, '-infinity') OR k.spoken > coalesce(o.spoken_for_on, '-infinity') OR k.listed > coalesce(o.listed_on, '-infinity')
			OR k.dhcp > coalesce(o.dhcp_on, '-infinity') OR k.entered > coalesce(o.entered_on, '-infinity')
		ORDER BY k.n
		ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET seen_on = greatest(a.seen_on, EXCLUDED.seen_on),
			spoken_for_on = greatest(a.spoken_for_on, EXCLUDED.spoken_for_on), listed_on = greatest(a.listed_on, EXCLUDED.listed_on),
			dhcp_on = greatest(a.dhcp_on, EXCLUDED.dhcp_on), entered_on = greatest(a.entered_on, EXCLUDED.entered_on),
			entered_mac = CASE WHEN EXCLUDED.entered_on > coalesce(a.entered_on, '-infinity') THEN EXCLUDED.entered_mac ELSE a.entered_mac END`,
		string(e.batch.Org), spaces, ips, days[seen], days[spokenFor], days[listed], days[leased], days[entered], macs); err != nil {
		return fmt.Errorf("ingest: writing down where somebody was: %w", err)
	}
	return nil
}
