package inventory

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Rows are written as JSON that Postgres turns into rows of the table, so the json names here
// are the names of the columns. What only the identity rules read is one jsonb column each,
// and the types for those come first.

type source struct {
	Method   string    `json:"method"`
	Reporter string    `json:"reporter"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
}

type span struct {
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	From  time.Time `json:"from"`
	Until time.Time `json:"until"`
}

type lookup struct {
	Reporter string    `json:"reporter"`
	At       time.Time `json:"at"`
	Names    []string  `json:"names,omitempty"`
}

type presence struct {
	Space              string    `json:"space"`
	FirstSeen          time.Time `json:"first_seen"`
	LastSeen           time.Time `json:"last_seen"`
	LastConfirmedAlive time.Time `json:"last_confirmed_alive,omitzero"`
	Site               string    `json:"site,omitempty"`
	SiteAt             time.Time `json:"site_at,omitzero"`
	Spans              []span    `json:"spans,omitempty"`
	Sources            []source  `json:"sources,omitempty"`
}

type conflict struct {
	MAC    identity.MAC `json:"mac"`
	Spaces []string     `json:"spaces"`
}

type contest struct {
	First     time.Time       `json:"first"`
	From      time.Time       `json:"from"`
	Last      time.Time       `json:"last"`
	Until     time.Time       `json:"until,omitzero"`
	MACs      [2]identity.MAC `json:"macs"`
	Announced bool            `json:"announced"`
	Vacant    bool            `json:"vacant"`
}

// each converts every element of a list. The result is never nil, because an empty list is
// stored as [] and not as null.
func each[A, B any](list []A, f func(A) B) []B {
	out := make([]B, len(list))
	for i, v := range list {
		out[i] = f(v)
	}
	return out
}

// back converts every element of a stored list. An empty one is nil, as the engine has it.
func back[A, B any](list []A, f func(A) B) []B {
	if len(list) == 0 {
		return nil
	}
	return each(list, f)
}

func str[S ~string](s S) string { return string(s) }

func fromSource(s identity.Source) source {
	return source{string(s.Method), s.Reporter, s.First, s.Last}
}

func (s source) identity() identity.Source {
	return identity.Source{Method: identity.Method(s.Method), Reporter: s.Reporter, First: s.First, Last: s.Last}
}

func fromSpan(s identity.Span) span { return span(s) }

func (s span) identity() identity.Span { return identity.Span(s) }

func fromLookup(l identity.Lookup) lookup { return lookup{l.Reporter, l.At, l.Names} }

func (l lookup) identity() identity.Lookup {
	return identity.Lookup{Reporter: l.Reporter, At: l.At, Names: l.Names}
}

func fromRef(l identity.LookupRef) lookup { return lookup{Reporter: l.Reporter, At: l.At} }

func (l lookup) ref() identity.LookupRef { return identity.LookupRef{Reporter: l.Reporter, At: l.At} }

func fromPresence(p identity.Presence) presence {
	return presence{
		Space: string(p.Space), FirstSeen: p.FirstSeen, LastSeen: p.LastSeen, LastConfirmedAlive: p.LastConfirmedAlive,
		Site: string(p.Site), SiteAt: p.SiteAt, Spans: each(p.Spans, fromSpan), Sources: each(p.Sources, fromSource),
	}
}

func (p presence) identity() identity.Presence {
	return identity.Presence{
		Space: identity.SpaceID(p.Space), FirstSeen: p.FirstSeen, LastSeen: p.LastSeen, LastConfirmedAlive: p.LastConfirmedAlive,
		Site: identity.SiteID(p.Site), SiteAt: p.SiteAt, Spans: back(p.Spans, span.identity), Sources: back(p.Sources, source.identity),
	}
}

func fromConflict(c identity.Conflict) conflict { return conflict{c.MAC, each(c.Spaces, str)} }

func (c conflict) identity() identity.Conflict {
	return identity.Conflict{MAC: c.MAC, Spaces: back(c.Spaces, func(s string) identity.SpaceID { return identity.SpaceID(s) })}
}

func fromContest(c identity.Contest) contest { return contest(c) }

func (c contest) identity() identity.Contest { return identity.Contest(c) }

// The columns below hold NULL where the engine has a zero value.

func orNull[T comparable](v T) *T {
	var zero T
	if v == zero {
		return nil
	}
	return &v
}

func orZero[T any](p *T) T {
	if p == nil {
		var zero T
		return zero
	}
	return *p
}

func timeOrNull(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// utc returns a time that was read, in the form the engine compares: Postgres hands them out
// in the session's zone.
func utc(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.UTC()
}

func macOrNull(m identity.MAC) *identity.MAC {
	if m.IsZero() {
		return nil
	}
	return &m
}

// interval writes a duration the way Postgres reads one.
func interval(d time.Duration) string { return fmt.Sprintf("%d microseconds", d.Microseconds()) }

type deviceRow struct {
	OrgID              string     `json:"org_id"`
	ID                 string     `json:"device_id"`
	Version            int64      `json:"version"`
	Kind               string     `json:"kind"`
	Status             string     `json:"status"`
	StatusAt           time.Time  `json:"status_at"`
	Randomized         bool       `json:"randomized"`
	Site               *string    `json:"site_id"`
	SiteAt             *time.Time `json:"site_at"`
	FirstSeen          time.Time  `json:"first_seen"`
	LastSeen           time.Time  `json:"last_seen"`
	LastConfirmedAlive *time.Time `json:"last_confirmed_alive"`
	IndexedLastSeen    time.Time  `json:"indexed_last_seen"`
	ClaimBroken        bool       `json:"claim_broken"`
	Conflicts          []conflict `json:"conflicts"`
	MergedInto         *string    `json:"merged_into"`
	VisitorSince       *time.Time `json:"visitor_since"`
	JoinedAt           *time.Time `json:"joined_at"`
	Unplaced           bool       `json:"unplaced"`
	Untold             bool       `json:"untold"`
}

func fromDevice(d identity.Device) deviceRow {
	return deviceRow{
		OrgID: string(d.Org), ID: string(d.ID), Version: d.Version, Kind: string(d.Kind),
		Status: string(d.Status), StatusAt: d.StatusAt, Randomized: d.Randomized,
		Site: orNull(string(d.Site)), SiteAt: timeOrNull(d.SiteAt), FirstSeen: d.FirstSeen, LastSeen: d.LastSeen,
		LastConfirmedAlive: timeOrNull(d.LastConfirmedAlive), IndexedLastSeen: d.IndexedLastSeen,
		ClaimBroken: d.ClaimBroken, Conflicts: each(d.Conflicts, fromConflict), MergedInto: orNull(string(d.MergedInto)),
		VisitorSince: timeOrNull(d.VisitorSince), JoinedAt: timeOrNull(d.JoinedAt), Unplaced: d.Unplaced, Untold: d.Untold,
	}
}

type macRow struct {
	OrgID    string       `json:"org_id"`
	MAC      identity.MAC `json:"mac"`
	Space    string       `json:"address_space_id"`
	Device   string       `json:"device_id"`
	Vendor   string       `json:"vendor"`
	Presence []presence   `json:"presence"`
	ByHand   bool         `json:"by_hand"`
}

type nameRow struct {
	OrgID     string     `json:"org_id"`
	Device    string     `json:"device_id"`
	Source    string     `json:"source"`
	MAC       string     `json:"mac"` // all zeros, not empty, if there's none
	Space     string     `json:"address_space_id"`
	Name      string     `json:"name"`
	Reporter  string     `json:"reporter"`
	First     time.Time  `json:"first_seen"`
	Last      time.Time  `json:"last_seen"`
	OtherLast *time.Time `json:"other_last_seen"`
}

// noMAC is how a column that can't be NULL has a missing MAC.
const noMAC = "00:00:00:00:00:00"

func fromName(org string, device identity.DeviceID, n identity.Name) nameRow {
	mac := noMAC
	if !n.MAC.IsZero() {
		mac = n.MAC.String()
	}
	return nameRow{
		OrgID: org, Device: string(device), Source: string(n.Source), MAC: mac, Space: string(n.Space),
		Name: n.Name, Reporter: n.Reporter, First: n.First, Last: n.Last, OtherLast: timeOrNull(n.OtherLast),
	}
}

type addressRow struct {
	OrgID         string     `json:"org_id"`
	Space         string     `json:"address_space_id"`
	IP            netip.Addr `json:"ip"`
	Generation    int64      `json:"generation"`
	ClaimSince    *time.Time `json:"claim_since"`
	ClaimLast     *time.Time `json:"claim_last"`
	ClaimHold     *time.Time `json:"claim_hold_until"`
	ClaimBaseline bool       `json:"claim_baseline"`
	Provisional   *string    `json:"provisional_device_id"`
	Contests      []contest  `json:"contests"`
	ContestUntil  *string    `json:"contest_until"`
	Waiting       []lookup   `json:"waiting_lookups"`
	Apart         []lookup   `json:"apart_lookups"`
	Applied       []lookup   `json:"applied_lookups"`
}

func fromAddress(org string, a identity.Address) addressRow {
	r := addressRow{
		OrgID: org, Space: string(a.Key.Space), IP: a.Key.IP, Generation: a.Generation,
		Provisional: orNull(string(a.Provisional)), Contests: each(a.Contests, fromContest),
		Waiting: each(a.Waiting, fromLookup), Apart: each(a.Apart, fromLookup), Applied: each(a.LookedUp, fromRef),
	}
	if c := a.Claim; c != nil {
		r.ClaimSince, r.ClaimLast, r.ClaimHold, r.ClaimBaseline = &c.Since, &c.Last, &c.HoldUntil, c.Baseline
	}
	var until time.Time
	for _, c := range a.Contests {
		if c.Until.After(until) {
			until = c.Until
		}
	}
	if len(a.Contests) > 0 {
		last := until.Format(time.RFC3339Nano)
		if a.Contested() {
			last = "infinity"
		}
		r.ContestUntil = &last
	}
	return r
}

type bindingRow struct {
	OrgID              string         `json:"org_id"`
	ID                 string         `json:"binding_id"`
	Space              string         `json:"address_space_id"`
	IP                 netip.Addr     `json:"ip"`
	MAC                *identity.MAC  `json:"mac"`
	Earlier            []identity.MAC `json:"earlier_macs"`
	Device             *string        `json:"device_id"`
	Generation         int64          `json:"generation"`
	GenerationAt       *time.Time     `json:"generation_at"`
	OpenedAt           time.Time      `json:"opened_at"`
	ClosedAt           *time.Time     `json:"closed_at"`
	CloseReason        *string        `json:"close_reason"`
	Contested          bool           `json:"contested"`
	LastBound          *time.Time     `json:"last_bound"`
	LastObserved       time.Time      `json:"last_observed"`
	LastConfirmedAlive *time.Time     `json:"last_confirmed_alive"`
	Interval           string         `json:"source_interval"`
	Seen               []span         `json:"seen"`
	Sources            []source       `json:"sources"`
	Lookups            []lookup       `json:"lookups"`
	RelevantUntil      *time.Time     `json:"relevant_until"`
	Blame              blame          `json:"blame"`
	Visitors           string         `json:"visitor_network_id"`
}

// blame is identity.Blame, as it's stored.
type blame struct {
	Opened   string        `json:"opened,omitempty"`
	Closed   string        `json:"closed,omitempty"`
	From     *identity.MAC `json:"from,omitempty"`
	Until    *time.Time    `json:"until,omitempty"`
	Corrects bool          `json:"corrects,omitempty"`
	Over     *identity.MAC `json:"over,omitempty"`
	Against  string        `json:"against,omitempty"`
	Refused  bool          `json:"refused,omitempty"`
}

func fromBlame(b identity.Blame) blame {
	return blame{b.Opened, b.Closed, macOrNull(b.From), orNull(b.Until), b.Corrects, macOrNull(b.Over), b.Against, b.Refused}
}

func (b blame) identity() identity.Blame {
	out := identity.Blame{Opened: b.Opened, Closed: b.Closed, Corrects: b.Corrects, Against: b.Against, Refused: b.Refused, Until: utc(b.Until)}
	if b.Over != nil {
		out.Over = *b.Over
	}
	if b.From != nil {
		out.From = *b.From
	}
	return out
}

func fromBinding(org string, b identity.Binding) bindingRow {
	return bindingRow{
		OrgID: org, ID: string(b.ID), Space: string(b.Addr.Space), IP: b.Addr.IP, MAC: macOrNull(b.MAC),
		Earlier: append([]identity.MAC{}, b.Earlier...), Device: orNull(string(b.Device)),
		Generation: b.Generation, GenerationAt: timeOrNull(b.GenerationAt),
		OpenedAt: b.OpenedAt, ClosedAt: timeOrNull(b.ClosedAt), CloseReason: orNull(string(b.CloseReason)), Contested: b.Contested,
		LastBound: timeOrNull(b.LastBound), LastObserved: b.LastObserved, LastConfirmedAlive: timeOrNull(b.LastConfirmedAlive),
		Interval: interval(b.Interval), Seen: each(b.Seen, fromSpan), Sources: each(b.Sources, fromSource),
		Lookups: each(b.Lookups, fromLookup), RelevantUntil: timeOrNull(b.RelevantUntil()), Blame: fromBlame(b.Blame), Visitors: string(b.Visitors),
	}
}

type answerRow struct {
	OrgID     string     `json:"org_id"`
	Space     string     `json:"address_space_id"`
	IP        netip.Addr `json:"ip"`
	At        time.Time  `json:"answered_at"`
	Method    string     `json:"method"`
	Reporter  string     `json:"reporter"`
	Site      string     `json:"site_id"`
	Interval  string     `json:"source_interval"`
	Baseline  bool       `json:"baseline"`
	HoldUntil time.Time  `json:"hold_until"`
}

func fromAnswer(org string, a identity.Answer) answerRow {
	return answerRow{
		OrgID: org, Space: string(a.Addr.Space), IP: a.Addr.IP, At: a.At, Method: string(a.Method), Reporter: a.Reporter,
		Site: string(a.Site), Interval: interval(a.Interval), Baseline: a.Baseline, HoldUntil: a.HoldUntil,
	}
}

type sightingRow struct {
	OrgID string       `json:"org_id"`
	Space string       `json:"address_space_id"`
	IP    netip.Addr   `json:"ip"`
	At    time.Time    `json:"seen_at"`
	MAC   identity.MAC `json:"mac"`
}

func fromSighting(org string, s identity.Sighting) sightingRow {
	return sightingRow{org, string(s.Addr.Space), s.Addr.IP, s.At, s.MAC}
}

type dayRow struct {
	OrgID  string `json:"org_id"`
	Day    string `json:"day"`
	Device string `json:"device_id"`
}

type sweepRow struct {
	OrgID    string         `json:"org_id"`
	ID       string         `json:"snapshot_id"`
	Range    string         `json:"range_id"`
	Space    string         `json:"address_space_id"`
	Prefix   netip.Prefix   `json:"cidr"`
	Skipped  []netip.Prefix `json:"skipped"`
	Started  time.Time      `json:"started_at"`
	Finished time.Time      `json:"finished_at"`
}

func fromSweep(org string, s identity.Sweep) sweepRow {
	return sweepRow{
		org, s.ID, s.Range, string(s.Space), s.Prefix, append([]netip.Prefix{}, s.Skipped...), s.StartedAt, s.FinishedAt,
	}
}
