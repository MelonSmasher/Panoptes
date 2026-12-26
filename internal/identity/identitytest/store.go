// Package identitytest provides an in-memory inventory for tests. It stands in for the
// Postgres tables: it answers the engine's queries with exactly the rows they ask for,
// and applies changes the way a transaction would.
package identitytest

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// ErrVersionConflict means a device changed after the state was loaded.
var ErrVersionConflict = errors.New("identitytest: device version conflict")

// Store holds one or more organizations' rows. Every row goes through serialization when
// it's written, so that nothing survives in a test that wouldn't survive in a database.
// Rows that it returns are shared: change a copy, and put that. It isn't safe for
// concurrent use.
type Store struct {
	// WholeLogs has Sightings return everything that was seen at an address, however little is asked for.
	WholeLogs bool
	// LoadedSightings is how many it has returned.
	LoadedSightings int

	devices   map[identity.DeviceID]identity.Device
	bindings  map[identity.BindingID]identity.Binding
	addresses map[identity.AddrKey]identity.Address
	infra     map[identity.MAC]bool
	answers   []identity.Answer
	aliases   map[identity.DeviceID]identity.DeviceID
	joinedAt  map[identity.DeviceID]identity.AddrKey // see identity.Alias.Addr
	sweeps    []identity.Sweep
	coverage  []identity.Coverage
	sightings map[identity.AddrKey][]identity.Sighting
	days      map[identity.DeviceDay]bool
	polls     map[identity.Table][]time.Time
	listings  map[identity.ListingID]identity.Listing
	reached   map[place]reach
	unsettled map[identity.AddrKey]identity.Unsettled
}

var (
	_ identity.Loader        = (*Store)(nil)
	_ identity.RouterLoader  = (*Store)(nil)
	_ identity.AgingLoader   = (*Store)(nil)
	_ identity.GlimpseLoader = (*Store)(nil)
	_ identity.VisitLoader   = (*Store)(nil)
)

// New returns an empty store.
func New() *Store {
	return &Store{
		devices:   map[identity.DeviceID]identity.Device{},
		bindings:  map[identity.BindingID]identity.Binding{},
		addresses: map[identity.AddrKey]identity.Address{},
		infra:     map[identity.MAC]bool{},
		aliases:   map[identity.DeviceID]identity.DeviceID{},
		joinedAt:  map[identity.DeviceID]identity.AddrKey{},
		sightings: map[identity.AddrKey][]identity.Sighting{},
		days:      map[identity.DeviceDay]bool{},
		polls:     map[identity.Table][]time.Time{},
		listings:  map[identity.ListingID]identity.Listing{},
		reached:   map[place]reach{},
		unsettled: map[identity.AddrKey]identity.Unsettled{},
	}
}

// stored returns a copy that has been through serialization.
func stored[T any](v T) T {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	var out T
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}

func selectRows[K cmp.Ordered, V any](rows map[K]V, keep func(V) bool) []V {
	var out []V
	for _, k := range slices.Sorted(maps.Keys(rows)) {
		if keep(rows[k]) {
			out = append(out, rows[k])
		}
	}
	return out
}

// Commit applies changes. It fails, writing nothing, if a device's version moved on.
func (s *Store) Commit(ch *identity.Changes) error {
	for _, d := range ch.Devices {
		if have := s.devices[d.Device.ID].Version; have != d.BaseVersion {
			return fmt.Errorf("%w: %s is at %d, not %d", ErrVersionConflict, d.Device.ID, have, d.BaseVersion)
		}
	}
	for _, u := range ch.Unsettled {
		if slices.Contains(ch.Settled, u.Addr) {
			return fmt.Errorf("%v is both settled and unsettled", u.Addr)
		}
	}
	for _, d := range ch.Devices {
		s.devices[d.Device.ID] = stored(d.Device)
	}
	for _, a := range ch.Addresses {
		s.addresses[a.Key] = stored(a)
	}
	for _, b := range slices.Concat(ch.Bindings, ch.Archived) {
		s.bindings[b.ID] = stored(b)
	}
	for _, a := range ch.RemoveAnswers {
		s.answers = slices.DeleteFunc(s.answers, func(b identity.Answer) bool {
			return a.Addr == b.Addr && a.At.Equal(b.At) && a.Method == b.Method && a.Reporter == b.Reporter
		})
	}
	for _, a := range ch.AddAnswers {
		s.answers = append(s.answers, stored(a))
	}
	for _, w := range ch.Sweeps {
		s.sweeps = append(s.sweeps, stored(w))
	}
	for _, x := range ch.Sightings {
		s.sightings[x.Addr] = append(s.sightings[x.Addr], stored(x))
	}
	for _, d := range ch.Days {
		s.days[stored(d)] = true
	}
	for _, p := range ch.PollTimes {
		s.polls[p.Table] = append(s.polls[p.Table], p.At)
		slices.SortFunc(s.polls[p.Table], time.Time.Compare)
	}
	for _, l := range ch.Listings {
		if l.End.IsZero() {
			l.Last = time.Time{} // it follows from the polls
		}
		s.listings[l.ID] = stored(l)
	}
	for _, id := range ch.RemoveListings {
		delete(s.listings, id)
	}
	for _, u := range ch.Unsettled {
		s.unsettled[u.Addr] = stored(u)
	}
	for _, k := range ch.Settled {
		delete(s.unsettled, k)
	}
	for _, a := range ch.Aliases {
		for from, to := range s.aliases {
			if to == a.Old {
				s.aliases[from] = a.New
			}
		}
		s.aliases[a.Old], s.joinedAt[a.Old] = a.New, a.Addr
	}
	for _, p := range ch.Partings {
		if p.Undone {
			delete(s.aliases, p.To)
			for from := range s.aliases {
				if s.partOf(from, p.To) {
					s.aliases[from] = p.To
				}
			}
		}
		for id, b := range s.bindings {
			// If a merge is undone, an address without a MAC that another part of From had is that one's.
			if p.Recorded {
				break // they've all been written
			}
			whole, part := b.Device == p.From, s.aliases[b.Device] == p.From && b.Device != ""
			if (whole || part && !p.Undone) && p.Moves(&b) || (whole || part) && !b.MAC.IsZero() && s.owner(b.MAC, b.Addr.Space) == p.To {
				b.Device = p.To
				s.bindings[id] = b
			}
		}
	}
	for _, p := range ch.Partings {
		s.joined(p)
		either := slices.Concat(s.SeenOn(p.From), s.SeenOn(p.To))
		for id, days := range map[identity.DeviceID][]time.Time{p.To: p.Took, p.From: p.Kept} {
			for _, day := range days {
				if slices.ContainsFunc(either, day.Equal) {
					s.days[identity.DeviceDay{Device: id, Day: day}] = true
				}
			}
		}
		for _, day := range p.Left {
			delete(s.days, identity.DeviceDay{Device: p.From, Day: day})
		}
	}
	return nil
}

// joined has devices that became a part of From while To was one lead to To, if what they were is To's: one that was only
// known by its address, until somebody saw To's MAC there.
func (s *Store) joined(p identity.Parting) {
	for old, id := range s.aliases {
		d := s.devices[old]
		if id != p.From || !p.Recorded || d.Kind != identity.KindProvisional || d.MergedInto != p.From || d.StatusAt.Before(p.Merged) {
			continue
		}
		if b, ok := s.heldThen(s.joinedAt[old], d.StatusAt); ok && s.Resolve(b.Device) == p.To {
			s.aliases[old], d.MergedInto = p.To, p.To
			s.devices[old] = d
		}
	}
}

// heldThen returns the binding of whoever had an address at a time, as Postgres does: of several, it's the one that was
// seen there then, or else the last one that began, and of those the one with the lowest ID.
func (s *Store) heldThen(k identity.AddrKey, at time.Time) (best identity.Binding, ok bool) {
	there := func(b identity.Binding) int {
		if b.Open() || !b.LastHeld().Before(at) {
			return 0
		}
		return 1
	}
	for _, b := range s.bindings {
		if b.Addr != k || b.Device == "" || b.CloseReason == identity.CloseContested || b.OpenedAt.After(at) || !b.Open() && b.ClosedAt.Before(at) {
			continue
		}
		if !ok || cmp.Or(cmp.Compare(there(b), there(best)), best.OpenedAt.Compare(b.OpenedAt), cmp.Compare(b.ID, best.ID)) < 0 {
			best, ok = b, true
		}
	}
	return best, ok
}

// MergeRecord is what a merge of two devices keeps, for identity.Past.
func (s *Store) MergeRecord(stays, goes identity.DeviceID) *identity.Record {
	rec := &identity.Record{Goes: []identity.DeviceID{goes}}
	for old, id := range s.aliases {
		if id == goes {
			rec.Goes = append(rec.Goes, old)
		}
	}
	slices.Sort(rec.Goes)
	rec.Held = selectRows(s.bindings, func(b identity.Binding) bool {
		return b.Device != "" && slices.Contains([]identity.DeviceID{stays, goes}, s.Resolve(b.Device))
	})
	for d := range s.days {
		if d.Device == stays {
			rec.Days = append(rec.Days, d.Day)
		}
	}
	slices.SortFunc(rec.Days, time.Time.Compare)
	return stored(rec)
}

// Bindings implements identity.UndoLoader.
func (s *Store) Bindings(_ context.Context, _ identity.OrgID, ids []identity.BindingID, device identity.DeviceID, _ time.Time) (current, archived []identity.Binding, err error) {
	at := map[identity.AddrKey]bool{}
	for _, id := range ids {
		at[s.bindings[id].Addr] = true
	}
	return selectRows(s.bindings, func(b identity.Binding) bool {
		return slices.Contains(ids, b.ID) || b.Open() && at[b.Addr] || b.Device == device
	}), nil, nil
}

// owner returns the device that owns a MAC in an address space.
func (s *Store) owner(m identity.MAC, space identity.SpaceID) (id identity.DeviceID) {
	for _, d := range s.devices {
		for _, o := range d.MACs {
			if o.MAC == m && (o.Space == space || o.Space == "" && id == "") {
				id = d.ID
				if o.Space == space {
					return id
				}
			}
		}
	}
	return id
}

// partOf reports whether a device was merged into another, or into one that was.
func (s *Store) partOf(id, whole identity.DeviceID) bool {
	for id = s.devices[id].MergedInto; id != "" && id != whole; {
		id = s.devices[id].MergedInto
	}
	return id == whole
}

// Undecide takes it back that a user has decided about a device's MACs.
func (s *Store) Undecide(id identity.DeviceID) {
	for i := range s.devices[id].MACs {
		s.devices[id].MACs[i].ByHand = false
	}
}

// AddInfrastructureMAC records a MAC as one of a polled device's own.
func (s *Store) AddInfrastructureMAC(m identity.MAC) { s.infra[m] = true }

// PutDevice writes a device row directly, as other parts of the system do.
func (s *Store) PutDevice(d identity.Device) { s.devices[d.ID] = stored(d) }

// PutBinding writes a binding row directly.
func (s *Store) PutBinding(b identity.Binding) { s.bindings[b.ID] = stored(b) }

// PutCoverage records an arp_sweep schedule. A second one for the same prefix replaces it.
func (s *Store) PutCoverage(c identity.Coverage) {
	s.coverage = slices.DeleteFunc(s.coverage, func(o identity.Coverage) bool {
		return o.Space == c.Space && o.Prefix == c.Prefix && o.From.Equal(c.From)
	})
	s.coverage = append(s.coverage, stored(c))
}

// Days returns the days on which devices were seen, by device and then by day.
func (s *Store) Days() []identity.DeviceDay {
	return slices.SortedFunc(maps.Keys(s.days), func(a, b identity.DeviceDay) int {
		return cmp.Or(cmp.Compare(a.Device, b.Device), a.Day.Compare(b.Day))
	})
}

// SeenOn returns the days on which a device was seen, also as one that was merged into it.
func (s *Store) SeenOn(id identity.DeviceID) []time.Time {
	var days []time.Time
	for d := range s.days {
		if d.Device == id || s.aliases[d.Device] == id {
			days = append(days, d.Day)
		}
	}
	slices.SortFunc(days, time.Time.Compare)
	return slices.CompactFunc(days, time.Time.Equal)
}

// ForgetSightings deletes the sightings from before a time, and ForgetSweeps the sweeps that
// began before it, except the newest of each range.
func (s *Store) ForgetSightings(before time.Time) {
	for k, list := range s.sightings {
		s.sightings[k] = slices.DeleteFunc(list, func(x identity.Sighting) bool { return x.At.Before(before) })
	}
}

// ForgetSweeps is described at ForgetSightings.
func (s *Store) ForgetSweeps(before time.Time) {
	newest := s.newestSweeps()
	s.sweeps = slices.DeleteFunc(s.sweeps, func(w identity.Sweep) bool {
		return w.StartedAt.Before(before) && newest[w.Range].ID != w.ID
	})
}

func (s *Store) newestSweeps() map[string]identity.Sweep {
	newest := map[string]identity.Sweep{}
	for _, w := range s.sweeps {
		if prev, ok := newest[w.Range]; !ok || w.StartedAt.After(prev.StartedAt) {
			newest[w.Range] = w
		}
	}
	return newest
}

// PutAddress writes an address record directly.
func (s *Store) PutAddress(a identity.Address) { s.addresses[a.Key] = stored(a) }

// FirstSeen implements identity.VisitLoader.
func (s *Store) FirstSeen(_ context.Context, _ identity.OrgID, visits []identity.Visit) (map[identity.Visit]time.Time, error) {
	out := map[identity.Visit]time.Time{}
	for _, v := range visits {
		for _, x := range s.sightings[v.Addr] {
			if first, ok := out[v]; x.MAC == v.MAC && (!ok || x.At.Before(first)) {
				out[v] = x.At
			}
		}
	}
	return out, nil
}

// Devices implements identity.Loader.
func (s *Store) Devices(_ context.Context, org identity.OrgID, macs []identity.MAC, ids []identity.DeviceID) ([]identity.Device, error) {
	return selectRows(s.devices, func(d identity.Device) bool {
		return d.Org == org && (slices.Contains(ids, d.ID) ||
			slices.ContainsFunc(d.MACs, func(m identity.DeviceMAC) bool { return slices.Contains(macs, m.MAC) }))
	}), nil
}

// Addresses implements identity.Loader.
func (s *Store) Addresses(_ context.Context, keys identity.Keys) ([]identity.Address, error) {
	var out []identity.Address
	for _, k := range slices.SortedFunc(maps.Keys(s.addresses), identity.AddrKey.Compare) {
		if slices.Contains(keys.Addrs, k) || keys.Selects(s.addresses[k]) {
			out = append(out, s.addresses[k])
		}
	}
	return out, nil
}

// Coverage implements identity.Loader.
func (s *Store) Coverage(_ context.Context, _ identity.OrgID, spaces []identity.SpaceID, since time.Time) ([]identity.Coverage, error) {
	var out []identity.Coverage
	for _, c := range s.coverage {
		if slices.Contains(spaces, c.Space) && (c.Until.IsZero() || !c.Until.Before(since)) {
			out = append(out, c)
		}
	}
	return out, nil
}

// Sweeps implements identity.Loader.
func (s *Store) Sweeps(_ context.Context, _ identity.OrgID, spaces []identity.SpaceID, since time.Time) ([]identity.Sweep, error) {
	newest := s.newestSweeps()
	var out []identity.Sweep
	for _, w := range s.sweeps {
		if slices.Contains(spaces, w.Space) && (!w.FinishedAt.Before(since) || newest[w.Range].ID == w.ID) {
			out = append(out, w)
		}
	}
	return out, nil
}

// Sightings implements identity.Loader.
func (s *Store) Sightings(_ context.Context, addrs []identity.AddrSince) ([]identity.Sighting, error) {
	var out []identity.Sighting
	for _, a := range addrs {
		from := a.Since
		for _, x := range s.sightings[a.Addr] {
			if a.Newest && x.At.Before(a.Since) && (from.Equal(a.Since) || x.At.After(from)) {
				from = x.At
			}
		}
		for _, x := range s.sightings[a.Addr] {
			if !x.At.Before(from) || s.WholeLogs {
				out = append(out, x)
			}
		}
	}
	s.LoadedSightings += len(out)
	return out, nil
}

// PollTimes implements identity.RouterLoader.
func (s *Store) PollTimes(_ context.Context, _ identity.OrgID, tables []identity.TableSince) ([]identity.PollTime, error) {
	var out []identity.PollTime
	for _, t := range tables {
		times := s.polls[t.Table]
		i, _ := slices.BinarySearchFunc(times, t.Since, time.Time.Compare)
		for _, at := range times[max(i-1, 0):] {
			out = append(out, identity.PollTime{Table: t.Table, At: at})
		}
	}
	return out, nil
}

// Listings implements identity.RouterLoader.
func (s *Store) Listings(_ context.Context, _ identity.OrgID, addrs []identity.AddrKey, tables []identity.TableSince) ([]identity.Listing, error) {
	var out []identity.Listing
	for _, id := range slices.Sorted(maps.Keys(s.listings)) {
		l := s.listings[id]
		if !slices.Contains(addrs, l.Addr) && !slices.ContainsFunc(tables, func(t identity.TableSince) bool {
			return t.Table == l.Table && (l.End.IsZero() || l.End.After(t.Since))
		}) {
			continue
		}
		if times := s.polls[l.Table]; l.End.IsZero() {
			l.Last = times[len(times)-1]
		}
		out = append(out, l)
	}
	return out, nil
}

// place is an address in a router's table.
type place struct {
	table identity.Table
	addr  identity.AddrKey
}

// reach is whom a router has reached at an address last, and at which poll.
type reach struct {
	mac identity.MAC
	at  time.Time
}

// NoteReached writes down whom routers have reached. That's not for the engine but for the absence rules, so whoever hands in
// the polls does this, as ingest does. Only the newest is kept.
func (s *Store) NoteReached(polls ...identity.CachePoll) {
	for _, p := range polls {
		for _, x := range p.Entries {
			k := place{p.Table, identity.AddrKey{Space: x.Space, IP: x.IP}}
			if x.Reached && p.StartedAt.After(s.reached[k].at) {
				s.reached[k] = reach{x.MAC, p.StartedAt.UTC()}
			}
		}
	}
}

// SeenItself implements identity.GlimpseLoader.
func (s *Store) SeenItself(_ context.Context, _ identity.OrgID, macs []identity.MAC, since time.Time) ([]identity.Glimpse, error) {
	var out []identity.Glimpse
	for _, b := range s.AllBindings() {
		for _, x := range b.Sources {
			switch x.Method {
			case identity.MethodARPSweep, identity.MethodARPRefresh, identity.MethodARP, identity.MethodNeighborTable:
				if slices.Contains(macs, b.MAC) && b.Addr.IP.Is4() && x.Last.After(since) {
					out = append(out, identity.Glimpse{Space: b.Addr.Space, IP: b.Addr.IP, MAC: b.MAC, Reporter: x.Reporter, First: x.First, Last: x.Last})
				}
			}
		}
	}
	return out, nil
}

// ForgetRouter drops all that a router has said, as deleting it does.
func (s *Store) ForgetRouter(id string) {
	maps.DeleteFunc(s.listings, func(_ identity.ListingID, l identity.Listing) bool { return l.Table.Router == id })
	maps.DeleteFunc(s.reached, func(p place, _ reach) bool { return p.table.Router == id })
	maps.DeleteFunc(s.polls, func(t identity.Table, _ []time.Time) bool { return t.Router == id })
}

// LastReached returns when a router has reached a MAC at an address last, or zero.
func (s *Store) LastReached(t identity.Table, k identity.AddrKey, m identity.MAC) time.Time {
	if r := s.reached[place{t, k}]; r.mac == m {
		return r.at
	}
	return time.Time{}
}

// Unsettled implements identity.RouterLoader.
func (s *Store) Unsettled(_ context.Context, _ identity.OrgID, addrs []identity.AddrKey, timer bool) ([]identity.Unsettled, error) {
	var out []identity.Unsettled
	for _, k := range slices.SortedFunc(maps.Keys(s.unsettled), identity.AddrKey.Compare) {
		if timer || slices.Contains(addrs, k) {
			out = append(out, s.unsettled[k])
		}
	}
	return out, nil
}

// Aging implements identity.AgingLoader.
func (s *Store) Aging(_ context.Context, _ identity.OrgID, tables []identity.Table, now time.Time) ([]identity.Table, error) {
	var out []identity.Table
	for _, t := range tables {
		dropped, kept := map[time.Time]bool{}, 0
		for _, b := range s.bindings {
			at := b.ClosedAt
			until := at.Add(identity.Lasting)
			if b.CloseReason != identity.CloseAbsent || until.After(now) || slices.ContainsFunc(s.AllBindings(), func(o identity.Binding) bool {
				return o.Addr == b.Addr && o.OpenedAt.After(at) && !o.OpenedAt.After(until)
			}) {
				continue
			}
			alive := b.OpenedAt
			if b.LastConfirmedAlive.After(alive) {
				alive = b.LastConfirmedAlive
			}
			var last *identity.Listing
			for _, l := range s.listings {
				if l.Table == t && l.Addr == b.Addr && l.MAC == b.MAC && !l.First.After(at) && (l.End.IsZero() || l.End.After(alive)) && (last == nil || l.First.After(last.First)) {
					last = &l
				}
			}
			switch {
			case last == nil:
			case !last.End.IsZero() && !last.End.After(until):
				dropped[last.End] = true
			default:
				kept++
			}
		}
		if len(dropped) > kept {
			out = append(out, t)
		}
	}
	return out, nil
}

// AllListings returns every listing at an address, oldest first, as a loader would.
func (s *Store) AllListings(k identity.AddrKey) []identity.Listing {
	out, _ := s.Listings(context.Background(), "", []identity.AddrKey{k}, nil)
	slices.SortStableFunc(out, func(a, b identity.Listing) int {
		return cmp.Or(a.First.Compare(b.First), a.Table.Compare(b.Table))
	})
	return out
}

// ForgetPolls deletes the polls from before a time, except the newest of each table, and the
// listings that ended before it.
func (s *Store) ForgetPolls(before time.Time) {
	for t, times := range s.polls {
		i, _ := slices.BinarySearchFunc(times, before, time.Time.Compare)
		s.polls[t] = slices.Clone(times[min(i, len(times)-1):])
	}
	maps.DeleteFunc(s.listings, func(_ identity.ListingID, l identity.Listing) bool {
		return !l.End.IsZero() && l.End.Before(before)
	})
}

// since returns how far back to look at an address, and whether to look at all.
func since(addrs []identity.AddrSince, k identity.AddrKey) (time.Time, bool) {
	for _, a := range addrs {
		if a.Addr == k {
			return a.Since, true
		}
	}
	return time.Time{}, false
}

// BindingsAt implements identity.Loader.
func (s *Store) BindingsAt(_ context.Context, addrs []identity.AddrSince) ([]identity.Binding, error) {
	last := map[identity.AddrKey]identity.Binding{}
	for _, id := range slices.Sorted(maps.Keys(s.bindings)) {
		b := s.bindings[id]
		if b.Open() || b.CloseReason == identity.CloseContested || b.CloseReason == identity.CloseMerged {
			continue
		}
		if prev, ok := last[b.Addr]; !ok || b.ClosedAt.After(prev.ClosedAt) {
			last[b.Addr] = b
		}
	}
	return selectRows(s.bindings, func(b identity.Binding) bool {
		from, wanted := since(addrs, b.Addr)
		return wanted && (b.Open() || !b.RelevantUntil().Before(from) || last[b.Addr].ID == b.ID)
	}), nil
}

// Answers implements identity.Loader.
func (s *Store) Answers(_ context.Context, addrs []identity.AddrSince) ([]identity.Answer, error) {
	var out []identity.Answer
	for _, a := range s.answers {
		claim := s.addresses[a.Addr].Claim
		from, wanted := since(addrs, a.Addr)
		if wanted && (!a.At.Before(from) || (claim != nil && !a.At.Before(claim.Since))) {
			out = append(out, a)
		}
	}
	return out, nil
}

// CurrentBindings implements identity.Loader.
func (s *Store) CurrentBindings(_ context.Context, ids []identity.DeviceID) ([]identity.Binding, error) {
	type scope struct {
		device identity.DeviceID
		space  identity.SpaceID
		ipv4   bool
	}
	last := map[scope]identity.Binding{}
	for _, id := range slices.Sorted(maps.Keys(s.bindings)) {
		b := s.bindings[id]
		k := scope{b.Device, b.Addr.Space, b.Addr.IP.Is4()}
		if prev, ok := last[k]; !b.Open() && b.CloseReason != identity.CloseContested && (!ok || b.LastHeld().After(prev.LastHeld())) {
			last[k] = b
		}
	}
	return selectRows(s.bindings, func(b identity.Binding) bool {
		return slices.Contains(ids, b.Device) && (b.Open() || last[scope{b.Device, b.Addr.Space, b.Addr.IP.Is4()}].ID == b.ID)
	}), nil
}

// InfrastructureMACs implements identity.Loader.
func (s *Store) InfrastructureMACs(_ context.Context, _ identity.OrgID, macs []identity.MAC) ([]identity.MAC, error) {
	infra := maps.Clone(s.infra)
	for _, d := range s.devices {
		for _, m := range d.MACs {
			if d.Kind == identity.KindInfrastructure && !m.ByHand {
				infra[m.MAC] = true
			}
		}
	}
	var out []identity.MAC
	for _, m := range macs {
		if infra[m] {
			out = append(out, m)
		}
	}
	return out, nil
}

// AllDevices returns every device, by ID.
func (s *Store) AllDevices() []identity.Device {
	return selectRows(s.devices, func(identity.Device) bool { return true })
}

// Device returns one device.
func (s *Store) Device(id identity.DeviceID) (identity.Device, bool) {
	d, ok := s.devices[id]
	return d, ok
}

// AllBindings returns every binding, by ID.
func (s *Store) AllBindings() []identity.Binding {
	return selectRows(s.bindings, func(identity.Binding) bool { return true })
}

// AllAddresses returns every address record, in address order.
func (s *Store) AllAddresses() []identity.Address {
	var out []identity.Address
	for _, k := range slices.SortedFunc(maps.Keys(s.addresses), identity.AddrKey.Compare) {
		out = append(out, s.addresses[k])
	}
	return out
}

// Address returns an address record, or a blank one.
func (s *Store) Address(k identity.AddrKey) identity.Address {
	if a, ok := s.addresses[k]; ok {
		return a
	}
	return identity.Address{Key: k}
}

// Record returns the answers kept on an address's record, in time order.
func (s *Store) Record(k identity.AddrKey) []identity.Answer {
	var out []identity.Answer
	for _, a := range s.answers {
		if a.Addr == k {
			out = append(out, a)
		}
	}
	slices.SortStableFunc(out, func(a, b identity.Answer) int { return a.At.Compare(b.At) })
	return out
}

// Resolve follows the alias table.
func (s *Store) Resolve(id identity.DeviceID) identity.DeviceID {
	if to, ok := s.aliases[id]; ok {
		return to
	}
	return id
}

// Holder returns the address's open binding.
func (s *Store) Holder(k identity.AddrKey) (identity.Binding, bool) {
	for _, b := range s.bindings {
		if b.Addr == k && b.Open() {
			return b, true
		}
	}
	return identity.Binding{}, false
}

// Check verifies what must hold of any inventory, whatever evidence built it.
func (s *Store) Check() error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	owners := map[string]identity.DeviceID{}
	for _, d := range s.AllDevices() {
		for _, m := range d.MACs {
			k := fmt.Sprintf("%s/%s/%s", d.Org, m.MAC, m.Space)
			if other, ok := owners[k]; ok {
				bad("MAC %s belongs to both %s and %s", k, other, d.ID)
			}
			owners[k] = d.ID
		}
		if d.LastSeen.Before(d.FirstSeen) {
			bad("device %s was last seen before it was first seen", d.ID)
		}
		if d.LastConfirmedAlive.After(d.LastSeen) {
			bad("device %s was alive after it was last seen", d.ID)
		}
		if (d.Status == identity.StatusMerged) != (d.MergedInto != "") {
			bad("device %s is %s, merged into %q", d.ID, d.Status, d.MergedInto)
		}
		if d.Version < 1 {
			bad("device %s has version %d", d.ID, d.Version)
		}
		if to := s.aliases[d.ID]; d.Status == identity.StatusMerged && s.devices[to].Status == identity.StatusMerged {
			bad("the alias of %s leads to %q, which is merged too", d.ID, to)
		}
		if to, there := s.aliases[d.ID]; there != (d.Status == identity.StatusMerged) || there && !s.partOf(d.ID, to) {
			bad("device %s is %s, and its alias leads to %q", d.ID, d.Status, to)
		}
		claims := 0
		for _, a := range s.addresses {
			if a.Provisional == d.ID {
				claims++
			}
		}
		current := d.Status == identity.StatusActive || d.Status == identity.StatusStale
		if provisional := d.Kind == identity.KindProvisional; (provisional && current) != (claims == 1) || claims > 1 {
			bad("device %s is %s and %s, with %d addresses claimed", d.ID, d.Kind, d.Status, claims)
		} else if provisional && len(d.MACs) > 0 {
			bad("provisional device %s has a MAC", d.ID)
		}
	}
	for _, a := range s.addresses {
		if a.Claim != nil && a.Provisional != "" {
			bad("%v has both a pending claim and a provisional device", a.Key)
		}
		if a.Claim != nil && a.Claim.Last.Before(a.Claim.Since) {
			bad("the claim on %v ends before it starts", a.Key)
		}
		if a.Claim != nil && a.Contested() {
			bad("%v is contested, and has a pending claim", a.Key)
		}
		for i, c := range a.Contests {
			if !c.From.After(c.First) || !c.Last.After(c.From) || (!c.Until.IsZero() && c.Until.Before(c.Last)) {
				bad("contest %d on %v is out of order: %+v", i, a.Key, c)
			}
			if c.Until.IsZero() && i < len(a.Contests)-1 {
				bad("%v has a contest after one that's still running", a.Key)
			}
		}
	}

	for id, l := range s.listings {
		times := s.polls[l.Table]
		newest := times[len(times)-1]
		if l.ID != id || !l.Floor.Before(l.First) || (l.End.IsZero() != l.Last.IsZero()) || (l.End.IsZero() && l.First.After(newest)) ||
			(!l.End.IsZero() && (l.Last.Before(l.First) || !l.End.After(l.Last))) {
			bad("listing %s is out of order: %+v", id, l)
		}
	}

	open := map[identity.AddrKey]identity.BindingID{}
	for _, b := range s.AllBindings() {
		if !b.Addr.Bindable() {
			bad("binding %s is for %v, which can't be bound", b.ID, b.Addr)
		}
		_, gateway := b.Gateway()
		detached := b.MAC.IsZero() && !b.Open()
		if (gateway && b.Device != "") || (b.Device == "" && !gateway && !detached) {
			bad("binding %s: MAC %s, device %q", b.ID, b.MAC, b.Device)
		}
		if !b.Open() {
			if b.Contested || (b.CloseReason == identity.CloseContested && b.Generation != 0) {
				bad("binding %s is over, but contested=%v, generation %d", b.ID, b.Contested, b.Generation)
			}
			if b.CloseReason == "" || b.ClosedAt.Before(b.OpenedAt) {
				bad("binding %s was open from %v until %v (%q)", b.ID, b.OpenedAt, b.ClosedAt, b.CloseReason)
			}
			continue
		}
		if other, ok := open[b.Addr]; ok {
			bad("bindings %s and %s are both open at %v", other, b.ID, b.Addr)
		}
		open[b.Addr] = b.ID
		// A provisional device's hold on an address can't be contested.
		if a := s.addresses[b.Addr]; b.Contested != (a.Contested() && !b.MAC.IsZero()) {
			bad("open binding %s has contested=%v, its address %v", b.ID, b.Contested, a.Contested())
		}
		if g := s.addresses[b.Addr].Generation; b.Generation != g || g == 0 {
			bad("open binding %s has generation %d, its address %d", b.ID, b.Generation, g)
		}
		if b.GenerationAt.IsZero() {
			bad("nothing says when the generation of binding %s began", b.ID)
		}
		if b.Device != "" && s.devices[b.Device].Status != identity.StatusActive {
			bad("open binding %s belongs to %s, which is %q", b.ID, b.Device, s.devices[b.Device].Status)
		}
	}
	return errors.Join(errs...)
}
