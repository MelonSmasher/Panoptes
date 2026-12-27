package results

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/outbox"
)

// sitesGiven is how many names of a web server go with a job. The worker adds one that nobody has.
const sitesGiven = contract.MaxSites - 1

// What a web server has for a name. Nothing is that it turns it away, and address that it has what everybody gets, also whoever asks for
// a name that nobody has.
const (
	gotNothing = "nothing"
	gotSite    = "site"
	gotAddress = "address"
)

// inTurn puts the names of a web server in the order in which it's asked for them, one that had something the last time and one that
// hadn't by turns. known begins with the one that nobody has asked for the longest. Of the others, nothing is stored, so they begin
// at another place each time. The worker may not get to all of them, because there are too many or some of them hang, and nobody
// may be left out for good because of that.
func inTurn(known, others []string, now time.Time) []string {
	others = slices.DeleteFunc(slices.Clone(others), func(name string) bool { return slices.Contains(known, name) })
	if n := len(others); n > 0 {
		// Whatever the time between two looks is, multiples of the golden ratio leave no place out.
		_, at := math.Modf(float64(now.Unix()/3600) * math.Phi)
		from := min(int(at*float64(n)), n-1)
		others = slices.Concat(others[from:], others[:from])
	}
	out := make([]string, 0, len(known)+len(others))
	for i := range max(len(known), len(others)) {
		if i < len(known) {
			out = append(out, known[i])
		}
		if i < len(others) {
			out = append(out, others[i])
		}
	}
	return out
}

// addSites says which sites a job's web servers are asked for, from the names that addNames has found: a server with only one name has
// no list of them. A site is asked for even if nobody knows its name any more, but a name without one isn't. It returns those.
func addSites(ctx context.Context, q db.Querier, job *enrichv1.Job, targets map[netip.Addr]*enrichv1.Target, addresses []netip.Addr, names map[netip.Addr][]string, now time.Time) (without map[netip.Addr][]string, err error) {
	known, sites, without := map[netip.Addr][]string{}, map[netip.Addr]bool{}, map[netip.Addr][]string{}
	var ip netip.Addr
	var generation int64
	var name string
	var like bool
	rows, _ := q.Query(ctx, `SELECT ip, generation, name, like_address OR like_unknown FROM web_sites WHERE org_id = $1 AND address_space_id = $2 AND ip = ANY ($3::inet[]) AND gone_at IS NULL
		ORDER BY ip, asked_at, name`, job.GetOrgId(), job.GetAddressSpaceId(), addresses)
	if _, err := pgx.ForEachRow(rows, []any{&ip, &generation, &name, &like}, func() error {
		ip := ip.Unmap()
		if targets[ip].GetGeneration() != generation {
			return nil // they were somebody else's
		}
		if sites[ip] = sites[ip] || !like; like {
			without[ip] = append(without[ip], name)
		}
		if !like || slices.Contains(names[ip], name) {
			known[ip] = append(known[ip], name)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("results: looking for the sites of web servers: %w", err)
	}
	for ip, t := range targets {
		if all := inTurn(known[ip], names[ip], now); len(all) > 1 || sites[ip] {
			t.Sites = all[:min(len(all), sitesGiven)]
		}
	}
	return without, nil
}

// storedSite is what's known of one site.
type storedSite struct {
	status   int
	title    string
	leadsTo  string
	like     bool
	unknown  bool // like is because of what a name gets that nobody has
	seen     time.Time
	other    *string
	otherJob *string
	otherAt  *time.Time
	goneAt   *time.Time
}

// sites takes in what a web server has for each of its names. The first time says nothing about what's new. That somebody is asked in
// vain, or gets what everybody gets, only counts if the next job says so too, because a server can be starting.
func (a *applier) sites(ctx context.Context, ip netip.Addr, device identity.DeviceID, t *enrichv1.TargetResult) error {
	fail := func(err error) error { return fmt.Errorf("results: keeping the sites of a web server: %w", err) }
	if len(t.GetSites()) == 0 {
		return nil
	}
	const here = ` WHERE org_id = $1 AND address_space_id = $2 AND ip = $3`
	// Whoever had the address before has nothing to do with it.
	if err := carrySites(ctx, a.Tx, a.org, a.space, &ip); err != nil {
		return err
	}
	if _, err := a.Exec(ctx, `DELETE FROM web_sites`+here+` AND generation <> $4`, a.org, a.space, ip, t.GetGeneration()); err != nil {
		return fail(err)
	}
	known := map[string]storedSite{}
	rows, _ := a.Query(ctx, `SELECT name, status, title, leads_to, like_address OR like_unknown, like_unknown, last_seen, other, other_job_id, other_at, gone_at FROM web_sites`+here+` ORDER BY name FOR UPDATE`, a.org, a.space, ip)
	var name string
	var s storedSite
	if _, err := pgx.ForEachRow(rows, []any{&name, &s.status, &s.title, &s.leadsTo, &s.like, &s.unknown, &s.seen, &s.other, &s.otherJob, &s.otherAt, &s.goneAt}, func() error {
		known[name] = s
		return nil
	}); err != nil {
		return fail(err)
	}
	const row = here + ` AND name = $4`
	if err := a.notTold(ctx, ip, device, t); err != nil {
		return fail(err)
	}
	// With as many names as a job takes, there can be more, and what nobody has asked for yet isn't new.
	full := len(a.askedFor(ip)) >= sitesGiven
	if !full { // so every name was in the job
		if err := a.forgetNames(ctx, ip, device, a.askedFor(ip)); err != nil {
			return err
		}
	}
	// The server has something for any name. Then a worker that didn't ask for one that nobody has can't tell what an error means.
	catches := false
	for _, s := range known {
		catches = catches || s.unknown && s.goneAt == nil
	}
	for _, site := range t.GetSites() {
		at, name := a.when(site.GetObservedAt().AsTime()), site.GetName()
		old, there := known[name]
		if there && (at.Before(old.seen) || old.otherAt != nil && at.Before(*old.otherAt)) {
			continue // there's something newer
		}
		if there {
			if _, err := a.Exec(ctx, `UPDATE web_sites SET asked_at = $5`+row, a.org, a.space, ip, name, at); err != nil {
				return fail(err)
			}
		}
		if site.GetUnclear() || catches && site.GetStatus() >= 300 && !site.GetLikeAddress() && !t.GetAskedNobody() {
			continue
		}
		got, was := gotNothing, gotNothing
		if site.GetAnswered() {
			if got = gotSite; site.GetLikeAddress() || site.GetLikeUnknown() {
				got = gotAddress
			}
		}
		if there && old.goneAt == nil {
			if was = gotSite; old.like {
				was = gotAddress
			}
		}
		// Then only what's known of the server has changed, and not the site, so it's no news.
		same := was != gotNothing && got != gotNothing && old.status == int(site.GetStatus()) && old.title == site.GetTitle() && old.leadsTo == site.GetLeadsTo()
		switch {
		case got == was && got == gotNothing:
			if there && old.status == 0 { // now it's known, so what comes after this is news
				if _, err := a.Exec(ctx, `DELETE FROM web_sites`+row, a.org, a.space, ip, name); err != nil {
					return fail(err)
				}
			}
			continue
		case got != was && was != gotNothing && (old.other == nil || *old.other != got || *old.otherJob == a.job.GetJobId()):
			if old.other != nil && *old.other == got {
				continue // the same job has said so already
			}
			if _, err := a.Exec(ctx, `UPDATE web_sites SET device_id = $5, other = $6, other_job_id = $7, other_at = $8`+row, a.org, a.space, ip, name, device, got, a.job.GetJobId(), at); err != nil {
				return fail(err)
			}
			continue
		case got == gotNothing:
			if _, err := a.Exec(ctx, `UPDATE web_sites SET device_id = $5, gone_at = other_at, other = NULL, other_job_id = NULL, other_at = NULL`+row, a.org, a.space, ip, name, device); err != nil {
				return fail(err)
			}
		default:
			var ends *time.Time
			if c := site.GetCertNotAfter(); c != nil {
				end := c.AsTime()
				ends = &end
			}
			if _, err := a.Exec(ctx, `INSERT INTO web_sites AS s (org_id, address_space_id, ip, name, port, device_id, generation, secure, status, title, leads_to, cert_not_after, cert_for_another, like_address, like_unknown, first_seen, last_seen, asked_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $16, $16)
				ON CONFLICT (org_id, address_space_id, ip, name) DO UPDATE SET first_seen = CASE WHEN s.status = 0 THEN EXCLUDED.first_seen ELSE s.first_seen END, port = EXCLUDED.port, device_id = EXCLUDED.device_id, secure = EXCLUDED.secure, status = EXCLUDED.status, title = EXCLUDED.title, leads_to = EXCLUDED.leads_to,
					cert_not_after = EXCLUDED.cert_not_after, cert_for_another = EXCLUDED.cert_for_another, like_address = EXCLUDED.like_address, like_unknown = EXCLUDED.like_unknown, last_seen = EXCLUDED.last_seen, other = NULL, other_job_id = NULL, other_at = NULL, gone_at = NULL`,
				a.org, a.space, ip, name, site.GetPort(), device, t.GetGeneration(), site.GetSecure(), site.GetStatus(), site.GetTitle(), site.GetLeadsTo(), ends, site.GetCertForAnother(), site.GetLikeAddress(), site.GetLikeUnknown(), at); err != nil {
				return fail(err)
			}
		}
		a.Touch(device)
		isNew, isGone := got == gotSite && was != gotSite && !same, was == gotSite && got != gotSite && !same
		if len(known) == 0 || !isNew && !isGone || isNew && (there && old.status == 0 || !there && full) {
			continue
		}
		// A site that another address of the device has as well was there before, or is still there.
		var elsewhere bool
		if err := a.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM web_sites s JOIN bindings b USING (org_id, address_space_id, ip, generation)
			WHERE s.org_id = $1 AND s.name = $4 AND NOT s.like_address AND NOT s.like_unknown AND s.gone_at IS NULL AND (s.address_space_id, s.ip) <> ($2, $3) AND b.closed_at IS NULL AND NOT b.contested AND `+isDevice("b.device_id", "$5")+`)`,
			a.org, a.space, ip, name, device).Scan(&elsewhere); err != nil {
			return fail(err)
		}
		if elsewhere {
			continue
		}
		title, id := site.GetTitle(), string(device)
		if isGone {
			title = old.title
		}
		ev := &eventsv1.Event{OccurredAt: timestamppb.New(at), DeviceId: &id, Detail: &eventsv1.Event_ServiceSiteChanged{ServiceSiteChanged: &eventsv1.ServiceSiteChanged{
			AddressSpaceId: a.space, Ip: ip.AsSlice(), Transport: eventsv1.Transport_TRANSPORT_TCP, Port: site.GetPort(), Name: name, Title: title, Gone: isGone,
		}}}
		outbox.Quieten(ev, eventsv1.QuietReason_QUIET_REASON_OTHER_SITE)
		a.sent = append(a.sent, ev)
		a.Event(ev)
	}
	return nil
}

// askedFor returns the sites that the job has for an address. It's never nil.
func (a *applier) askedFor(ip netip.Addr) []string { return append([]string{}, a.at(ip).GetSites()...) }

// at returns what the job has for an address.
func (a *applier) at(ip netip.Addr) *enrichv1.Target {
	for _, j := range contract.Targets(a.job) {
		if at, _ := contract.Addr(j.GetIp()); at == ip {
			return j
		}
	}
	return nil
}

// tooFewNames reports whether an address has a name but none to compare it with, so that it's asked for no sites. A job without any name says
// nothing: the device may not be asked at all right now.
func (a *applier) tooFewNames(ip netip.Addr) bool {
	return len(a.at(ip).GetSites()) == 0 && len(a.at(ip).GetNames()) > 0
}

// forgetNames takes out the names without a site that nobody knows any more. They're of no use. Whoever calls it has locked the device.
func (a *applier) forgetNames(ctx context.Context, ip netip.Addr, device identity.DeviceID, still []string) error {
	done, err := a.Exec(ctx, `DELETE FROM web_sites WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND (like_address OR like_unknown) AND gone_at IS NULL AND name <> ALL ($4)`,
		a.org, a.space, ip, still)
	if err != nil {
		return fmt.Errorf("results: forgetting names without a site: %w", err)
	}
	if done.RowsAffected() > 0 {
		a.Touch(device)
	}
	return nil
}

// notTold keeps which names a job had without anybody getting to know what they get, because there was no time or the site took too
// long. If there turns out to be a site, it's most likely no new one.
func (a *applier) notTold(ctx context.Context, ip netip.Addr, device identity.DeviceID, t *enrichv1.TargetResult) error {
	names := slices.DeleteFunc(slices.Clone(a.askedFor(ip)), func(name string) bool {
		return slices.ContainsFunc(t.GetSites(), func(s *enrichv1.Site) bool { return s.GetName() == name && !s.GetUnclear() })
	})
	_, err := a.Exec(ctx, `INSERT INTO web_sites (org_id, address_space_id, ip, name, port, device_id, generation, secure, status, title, leads_to, cert_for_another, like_address, first_seen, last_seen, asked_at, gone_at)
		SELECT $1::text, $2::text, $3::inet, name, $4::integer, $5::text, $6::bigint, false, 0, '', '', false, false, $7::timestamptz, $7, $7, $7 FROM unnest($8::text[]) name ORDER BY name ON CONFLICT DO NOTHING`,
		a.org, a.space, ip, t.GetSites()[0].GetPort(), device, t.GetGeneration(), a.when(t.GetFinishedAt().AsTime()), names)
	return err
}

// carrySites is carryOver for the sites of web servers, of one address or of all. Whoever calls it for one has locked its device.
func carrySites(ctx context.Context, tx *inventory.Tx, org identity.OrgID, space string, ip *netip.Addr) error {
	from := `web_sites s JOIN bindings b ON b.org_id = s.org_id AND b.address_space_id = s.address_space_id AND b.ip = s.ip AND b.closed_at IS NULL AND NOT b.contested AND b.generation <> s.generation AND ` + sameDevice("s") + `
		WHERE s.org_id = $1 AND ($3::inet IS NULL OR s.address_space_id = $2 AND s.ip = $3)`
	rows, _ := tx.Query(ctx, `SELECT DISTINCT b.device_id FROM `+from, org, space, ip)
	devices, err := pgx.CollectRows(rows, pgx.RowTo[identity.DeviceID])
	if err != nil {
		return fmt.Errorf("results: looking for sites to carry over: %w", err)
	}
	if len(devices) == 0 {
		return nil
	}
	if ip == nil {
		if _, err := tx.Exec(ctx, `SELECT FROM devices WHERE org_id = $1 AND device_id = ANY ($2) ORDER BY device_id COLLATE "C" FOR NO KEY UPDATE`, org, devices); err != nil {
			return fmt.Errorf("results: locking the devices with sites: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE web_sites w SET generation = n.generation
		FROM (SELECT s.address_space_id, s.ip, s.name, b.generation FROM `+from+` AND b.device_id = ANY ($4) ORDER BY s.address_space_id COLLATE "C", s.ip, s.name COLLATE "C" FOR UPDATE OF s) n
		WHERE w.org_id = $1 AND (w.address_space_id, w.ip, w.name) = (n.address_space_id, n.ip, n.name)`, org, space, ip, devices); err != nil {
		return fmt.Errorf("results: carrying sites over: %w", err)
	}
	for _, d := range devices {
		tx.Touch(d)
	}
	return nil
}

// siteNames brings names into the form that web servers are asked by, and leaves out the others.
func siteNames(lists ...[]string) []string {
	var out []string
	for _, name := range slices.Concat(lists...) {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		if contract.SiteName(name) && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}
