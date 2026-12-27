package results

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/outbox"
)

const (
	// samePageFor is how long the same change of a page isn't told again. Some go back and forth all the time.
	samePageFor = 30 * 24 * time.Hour
	// pagesKept is how long it's known what a page was that nobody has seen since. A port that's back after that is new.
	pagesKept = 90 * 24 * time.Hour
	// maxPageTitle is how much of a title is kept, in characters.
	maxPageTitle = 200
)

// page is what tells web pages apart, as people do it. The text on them changes all the time, and their pictures do.
type page struct {
	Title string  `json:"title"`
	Key   *string `json:"key,omitempty"`
	// App is the application that it belongs to, and Rule the ID of what recognized it. Empty if nobody can tell.
	App   string `json:"app,omitempty"`
	Rule  string `json:"rule,omitempty"`
	Login bool   `json:"login"`
	// As is the name that the page was asked by. By another one, there's another page.
	As string `json:"as,omitempty"`
}

var (
	passwordField = regexp.MustCompile(`(?i)<input\b[^>]*\btype\s*=\s*["']?password\b`)
	counter       = regexp.MustCompile(`^(?:\([0-9]+\)|\[[0-9]+\])\s*|\s*(?:\([0-9]+\)|\[[0-9]+\])$`)
	pageClock     = regexp.MustCompile(`\b[0-9]{1,2}:[0-9]{2}(?::[0-9]{2})?\s*[ap]m\b`)
	pageDate      = regexp.MustCompile(`\b(?:(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+[0-9]{1,2}|[0-9]{1,2}\s+(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?))\b`)
	digits        = regexp.MustCompile(`[0-9]+`)
)

// pageOf returns what a service's web page is, or nil if it has none, or if that says nothing about it: the server has a
// problem, or there was no time to hear it out.
func pageOf(s *enrichv1.Service) *page {
	h := s.GetHttp()
	if s.GetProtocol() != "http" || h == nil || s.GetUnfinished() || h.GetStatus() != http.StatusOK {
		return nil
	}
	p := &page{Title: strings.Join(strings.Fields(h.GetTitle()), " "), Login: passwordField.MatchString(h.GetHtml()), As: s.GetAskedAs()}
	if r := []rune(p.Title); len(r) > maxPageTitle {
		// Normalize before clipping so a wider counter cannot push letters out.
		key := withoutNumbers(p.Title)
		p.Key = &key
		p.Title = string(r[:maxPageTitle])
	}
	for _, a := range s.GetAbout() {
		if a.GetSubject() == enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION {
			p.App, p.Rule = a.GetName(), a.GetRule()
		}
	}
	return p
}

// withoutNumbers is a title as it's compared: there are clocks, counters and versions among the numbers.
func withoutNumbers(title string) string {
	title = counter.ReplaceAllString(strings.ToLower(title), "")
	title = pageClock.ReplaceAllString(title, "0:00 am")
	title = pageDate.ReplaceAllString(title, "jan 0")
	title = digits.ReplaceAllString(title, "0")
	if r := []rune(title); len(r) > maxPageTitle {
		return string(r[:maxPageTitle])
	}
	return title
}

func (p *page) titleKey() string {
	if p.Key != nil {
		return *p.Key
	}
	return withoutNumbers(p.Title)
}

// is reports whether two pages are the same as far as people care. An application that nobody can tell is no other one: the
// server has a problem, or Panoptes has only just learned to recognize it.
func (p *page) is(q *page) bool {
	return p.titleKey() == q.titleKey() && p.Login == q.Login && (p.Rule == "" || q.Rule == "" || p.Rule == q.Rule)
}

func (p *page) summary() *eventsv1.PageSummary {
	return &eventsv1.PageSummary{Title: p.Title, App: p.App, Login: p.Login}
}

// pageChange is what a change is told by: the same one isn't news again.
func pageChange(c *eventsv1.ServicePageChanged) string {
	one := func(p *eventsv1.PageSummary) string {
		return fmt.Sprintf("%q %q %v", withoutNumbers(p.GetTitle()), p.GetApp(), p.GetLogin())
	}
	return "page " + one(c.GetOld()) + " " + one(c.GetNew())
}

// Only these facts wait with an incomplete run. A later part may say it was cut short.
type pageLook struct {
	owner      identity.DeviceID // resolved only in the transaction that ends the run
	IP         netip.Addr
	Generation int64
	Port       uint32
	At         time.Time
	Page       page
	Shot       *string
	DropShot   bool
	PassedOn   bool `json:",omitempty"`
}

// look keeps what a part has seen of a web page until the last part is there. A port has one page in a run, however often
// the worker says something about it: it decides how many parts there are, and all of this is written again with each.
func (r *run) look(l pageLook) {
	i := slices.IndexFunc(r.pages, func(o pageLook) bool { return o.Port == l.Port && o.IP == l.IP && o.Generation == l.Generation })
	if i < 0 {
		r.pages = append(r.pages, l)
		return
	}
	old := r.pages[i]
	if l.At.Before(old.At) {
		return
	}
	if l.Shot == nil && !l.DropShot && l.Page.is(&old.Page) {
		l.Shot, l.DropShot = old.Shot, old.DropShot
	}
	r.pages[i] = l
}

// lockPages takes all address and device locks before the schedule, as Configure does.
func (a *applier) lockPages(ctx context.Context, looks []pageLook) error {
	slices.SortStableFunc(looks, func(x, y pageLook) int { return x.IP.Compare(y.IP) })

	var ids []string
	for i, look := range looks {
		// Ownership can change while we wait for the last part.
		if _, err := a.Exec(ctx, `SELECT FROM addresses WHERE org_id=$1 AND address_space_id=$2 AND ip=$3 FOR UPDATE`, a.org, a.space, look.IP); err != nil {
			return err
		}
		var device identity.DeviceID
		err := a.QueryRow(ctx, `SELECT coalesce((SELECT new_device_id FROM device_aliases WHERE org_id=$1 AND old_device_id=b.device_id),b.device_id) FROM bindings b WHERE org_id=$1 AND address_space_id=$2 AND ip=$3 AND generation=$4 AND closed_at IS NULL AND NOT contested AND device_id IS NOT NULL`, a.org, a.space, look.IP, look.Generation).Scan(&device)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		looks[i].owner = device
		ids = append(ids, string(device))
	}
	// Two addresses may confirm the same change. Wait for the previous writer
	// before reading history, in a separate statement with a fresh snapshot.
	if len(ids) == 0 {
		return nil
	}
	if _, err := a.Exec(ctx, `SELECT FROM devices WHERE org_id=$1 AND device_id=ANY($2) ORDER BY device_id COLLATE "C" FOR NO KEY UPDATE`, a.org, ids); err != nil {
		return err
	}
	return nil
}

func (a *applier) finishPages(ctx context.Context, looks []pageLook) error {
	for _, look := range looks {
		device := look.owner
		if device == "" {
			continue
		}
		detail, err := a.pageChanged(ctx, device, look)
		if err != nil {
			return err
		}
		if detail == nil {
			continue
		}
		told, err := a.told(ctx, device, place{"tcp", look.Port}, detail, past{})
		if err != nil {
			return err
		}
		if !told {
			id := string(device)
			ev := &eventsv1.Event{OccurredAt: timestamppb.New(look.At), DeviceId: &id}
			detail(ev)
			a.sent = append(a.sent, ev)
			a.Event(ev)
			if _, err := a.Exec(ctx, `UPDATE web_pages SET before_event_id=$5 WHERE org_id=$1 AND address_space_id=$2 AND ip=$3 AND port=$4 AND before_shot_id IS NOT NULL`, a.org, a.space, look.IP, look.Port, ev.GetEventId()); err != nil {
				return err
			}
		}
	}
	return nil
}

// pageChanged takes in what a scan has seen of a web page, and returns what to tell if it's another one than before. It has
// to have been seen by two jobs in a row. Whoever calls it has made sure that it's the device that answered.
func (a *applier) pageChanged(ctx context.Context, device identity.DeviceID, look pageLook) (func(*eventsv1.Event), error) {
	ip, at, now, shot := look.IP, look.At, &look.Page, look.Shot
	var was, other page
	var rawWas, rawOther []byte
	var otherJob *string
	var otherAt *time.Time
	var seen time.Time
	var same bool
	err := a.QueryRow(ctx, `SELECT `+isDevice("device_id", "$5")+`, page, last_seen, other, other_job_id, other_at FROM web_pages
		WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND port = $4 FOR UPDATE`, a.org, a.space, ip, look.Port, device).Scan(&same, &rawWas, &seen, &rawOther, &otherJob, &otherAt)
	switch {
	case errors.Is(err, pgx.ErrNoRows), err == nil && !same:
		// It's the first time, or somebody else's address by now.
		if _, err := a.Exec(ctx, `INSERT INTO web_pages (org_id, address_space_id, ip, port, device_id, page, since, last_seen, screenshot_id) VALUES ($1, $2, $3, $4, $5, $6, $7, $7, $8)
			ON CONFLICT (org_id, address_space_id, ip, port) DO UPDATE SET device_id = EXCLUDED.device_id, page = EXCLUDED.page, since = EXCLUDED.since, last_seen = EXCLUDED.last_seen, screenshot_id = EXCLUDED.screenshot_id,
				other = NULL, other_job_id = NULL, other_at = NULL, other_shot_id = NULL, before_event_id = NULL, changed_at = NULL, before = NULL, before_until = NULL, before_shot_id = NULL`,
			a.org, a.space, ip, look.Port, device, now, at, shot); err != nil {
			return nil, fmt.Errorf("results: keeping what a web page is: %w", err)
		}
		return nil, nil //nolint:nilnil // likewise
	case err != nil:
		return nil, fmt.Errorf("results: reading what a web page was: %w", err)
	}
	if err := json.Unmarshal(rawWas, &was); err != nil {
		return nil, fmt.Errorf("results: reading what a web page was: %w", err)
	}
	if rawOther != nil {
		if err := json.Unmarshal(rawOther, &other); err != nil {
			return nil, fmt.Errorf("results: reading what a web page was: %w", err)
		}
	}
	if now.Rule == "" && now.titleKey() == was.titleKey() {
		now.App, now.Rule = was.App, was.Rule // nobody could look, so it's most likely still the same
	}
	where := []any{a.org, a.space, ip, look.Port, device}
	const row = ` WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND port = $4`
	matches := rawOther != nil && otherAt != nil && otherJob != nil && a.received.Before(otherAt.Add(samePageFor)) && now.is(&other)
	switch {
	case at.Before(seen) || otherAt != nil && at.Before(*otherAt):
		return nil, nil //nolint:nilnil // it's late
	case now.is(&was):
		if _, err := a.Exec(ctx, `UPDATE web_pages SET device_id = $5, page = $6, last_seen = $7, screenshot_id = CASE WHEN $9 THEN NULL ELSE coalesce($8, screenshot_id) END, other = NULL, other_job_id = NULL, other_at = NULL, other_shot_id = NULL`+row,
			append(where, now, at, shot, look.DropShot)...); err != nil {
			return nil, fmt.Errorf("results: keeping what a web page is: %w", err)
		}
		return nil, nil //nolint:nilnil // likewise
	case !matches || *otherJob == a.job.GetJobId():
		if _, err := a.Exec(ctx, `UPDATE web_pages SET device_id = $5, other = $6, other_job_id = $7, other_at = CASE WHEN $10 THEN other_at ELSE $8 END, other_shot_id = coalesce($9, CASE WHEN $10 THEN other_shot_id END)`+row, append(where, now, a.job.GetJobId(), at, shot, matches)...); err != nil {
			return nil, fmt.Errorf("results: keeping what a web page may be: %w", err)
		}
		return nil, nil //nolint:nilnil // likewise
	}
	if _, err := a.Exec(ctx, `UPDATE web_pages SET device_id = $5, before = page, before_until = last_seen, before_shot_id = screenshot_id, before_event_id = NULL, changed_at = $7,
		page = $6, since = other_at, last_seen = $7, screenshot_id = coalesce($8, other_shot_id), other = NULL, other_job_id = NULL, other_at = NULL, other_shot_id = NULL`+row, append(where, now, at, shot)...); err != nil {
		return nil, fmt.Errorf("results: keeping what a web page is now: %w", err)
	}
	return func(ev *eventsv1.Event) {
		if was.As != "" && now.As != "" && was.As != now.As { // as with anotherSite
			outbox.Quieten(ev, eventsv1.QuietReason_QUIET_REASON_OTHER_SITE)
		}
		ev.Detail = &eventsv1.Event_ServicePageChanged{ServicePageChanged: &eventsv1.ServicePageChanged{
			AddressSpaceId: a.space, Ip: ip.AsSlice(), Transport: eventsv1.Transport_TRANSPORT_TCP, Port: look.Port, Old: was.summary(), New: now.summary(), PassedOn: look.PassedOn,
		}}
	}, nil
}

// A first part may already have replaced the active picture. Keep the
// baseline until the last part decides whether this is a candidate.
const noPendingPage = `NOT EXISTS (
	SELECT FROM enrichment_runs r JOIN enrichment_jobs j USING (org_id, job_id)
	WHERE r.org_id=p.org_id AND j.address_space_id=p.address_space_id
	AND r.pages IS NOT NULL AND r.pages @> jsonb_build_array(jsonb_build_object('IP',host(p.ip),'Port',p.port)))`

const forgetUnconfirmed = `UPDATE web_pages SET other=NULL,other_job_id=NULL,other_at=NULL,other_shot_id=NULL WHERE other_at <= $1`

// forgetPages removes what web pages were that nobody has seen for long.
func (r *Results) forgetPages(ctx context.Context, now time.Time) error {
	if _, err := r.pool.Exec(ctx, forgetUnconfirmed, now.Add(-samePageFor)); err != nil {
		return fmt.Errorf("results: forgetting unconfirmed pages: %w", err)
	}
	if _, err := r.pool.Exec(ctx, `UPDATE web_pages SET before_shot_id=NULL,before_event_id=NULL WHERE before_shot_id IS NOT NULL AND changed_at <= $1`, now.Add(-pagesKept)); err != nil {
		return fmt.Errorf("results: forgetting previous pictures: %w", err)
	}
	if _, err := r.pool.Exec(ctx, `UPDATE web_pages p SET screenshot_id=NULL WHERE p.screenshot_id IS NOT NULL AND p.other IS NULL
		AND NOT EXISTS (SELECT FROM active_services s WHERE s.org_id=p.org_id AND s.screenshot_id=p.screenshot_id) AND `+noPendingPage); err != nil {
		return fmt.Errorf("results: forgetting unused pictures: %w", err)
	}
	if _, err := r.pool.Exec(ctx, `DELETE FROM web_pages p WHERE last_seen < $1 AND coalesce(other_at, last_seen) < $1 AND `+noPendingPage, now.Add(-pagesKept)); err != nil {
		return fmt.Errorf("results: forgetting old web pages: %w", err)
	}
	// What's gone stays for as long as the history does.
	if _, err := r.pool.Exec(ctx, `DELETE FROM web_sites WHERE last_seen < $1`, now.Add(-r.cfg.HistoryKept)); err != nil {
		return fmt.Errorf("results: forgetting old sites: %w", err)
	}
	return nil
}
