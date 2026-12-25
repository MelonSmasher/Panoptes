package identity

import (
	"slices"
	"time"
)

// Charge says who some changes in a batch are put down to. An eye can cause many of them with a
// few bytes, so what it sends doesn't say what it costs.
//
// What counts is each binding that a report opens, each one that it ends, and each name that it
// changes. A device that's made in this batch has its first binding for free, because the caller has
// its own limit for new devices. Nobody pays for what falls due with time, such as an absence or the
// end of a contest.
type Charge struct {
	// Index is the observation in Batch.Observations that caused it, or -1 if it's something else: a
	// router's table, a name, or somebody else's report.
	Index int
	// Reporter pays, and Method is how they saw it. Reporter is empty if nobody does.
	Reporter string
	Method   Method
	Count    int
}

// Blame says whose word moved a binding's address. The next change there may have to be put down to
// them.
type Blame struct {
	// Opened is who reported what opened the binding, and Closed whose silence ended it.
	Opened, Closed string
	// From is the MAC that Opened took the address from, though somebody else had seen it there, and Until
	// is up to when that one takes something back if it says so again. If Opened names one host after the
	// other, they pass on. It's empty if nobody else had seen the host that had the address before.
	From  MAC
	Until time.Time
	// Corrects says that it took back what another reporter had just changed, or that it's the other
	// way round again after one that did. Over is the MAC that had the address in between, if any, and
	// Against is who had reported that. From then on, contradicting it takes more than another report (see
	// disputed). That passes on to whoever gets the address next, unless it's by the word of Against.
	Corrects bool
	Over     MAC
	Against  string
	// Refused says that somebody has contradicted it since, in vain.
	Refused bool
}

// Dispute says that two reporters contradict each other about who has an address, or about a device's
// name, and that what one of them said wasn't believed. There's one for each binding or name.
type Dispute struct {
	Addr AddrKey
	// Device is the one that has the address, or none for a virtual gateway. For a name, it's the one
	// whose name it is, and Addr isn't set. Other is the one that was seen there too. It stays without
	// the address, however often it's seen.
	Device, Other DeviceID
	// Reporters are who says so, and who doesn't.
	Reporters [2]string
	At        time.Time
}

// undoing is for how long whoever takes a change back needn't pay for that, and for how long what
// somebody else has just seen stands against a contradiction.
const undoing = time.Hour

// cause is the report that's being worked in.
type cause struct {
	index    int
	reporter string
	method   Method
	at       time.Time
	// pays says that it's the reporter's change whatever was there before.
	pays bool
}

// causedBy has what follows put down to a report, until it's called with nil.
func (r *run) causedBy(c *cause) { r.cause, r.replaced = c, nil }

// charge puts some changes down to somebody.
func (r *run) charge(c cause, n int) {
	if n == 0 {
		return
	}
	i := slices.IndexFunc(r.out.Charges, func(o Charge) bool { return o.Index == c.index && o.Reporter == c.reporter && o.Method == c.method })
	if i < 0 {
		i = len(r.out.Charges)
		r.out.Charges = append(r.out.Charges, Charge{Index: c.index, Reporter: c.reporter, Method: c.method})
	}
	r.out.Charges[i].Count += n
}

// chargeOpening puts a new binding down to whoever reported it, together with the end of the one that
// it replaced. If it takes back what somebody else had changed in the last hour, nobody pays. It can't be
// told which of them is right: an eye that sees an address change hands looks like one that makes that up,
// and whoever speaks first would have the other one pay. That can't be used to have things stored for
// free, because it only comes with a change that somebody does pay for, and after the first correction no
// more changes are made for a contradiction (see disputed).
func (r *run) chargeOpening(b *Binding, dev *Device) {
	c, replaced := r.cause, r.replaced
	r.replaced = nil
	if c == nil {
		return
	}
	n := 1
	if dev != nil && r.st.baseDevices[dev.ID] == nil && !r.housed[dev.ID] {
		n, r.housed[dev.ID] = 0, true
	}
	side := r.st.side(b)
	b.Blame.Opened = c.reporter
	if replaced != nil {
		n++
	}
	if c.pays {
		r.charge(*c, n)
		return
	}

	// Whose change it is that this takes back, if it does.
	last, before := replaced, r.st.before(b, replaced)
	var other string
	undoes := false
	switch {
	case replaced != nil:
		other = replaced.Blame.Opened
		undoes = !replaced.Blame.From.IsZero() && r.st.who(replaced.Blame.From, b.Addr.Space) == side && c.at.Before(replaced.Blame.Until)
		switch {
		case replaced.vouches(c.reporter, c.at) != "" || other != c.reporter:
			b.Blame.From, b.Blame.Until = replaced.MAC, c.at.Add(standing(replaced))
		case c.at.Before(replaced.Blame.Until):
			b.Blame.From, b.Blame.Until = replaced.Blame.From, replaced.Blame.Until
		}
	case before != nil && before.CloseReason == CloseAbsent:
		last, other = before, before.Blame.Closed
		undoes = r.st.heldBy(before, side) && c.at.Sub(before.ClosedAt) < standing(before)
	}
	payer := *c
	// What came of a correction isn't a fresh change, whoever makes it next. It's only possible once the
	// other side has been silent for a while.
	corrected := last != nil && last.Blame.Corrects && c.at.Sub(last.OpenedAt) < settledAfter && (replaced == nil && r.st.heldBy(last, side) || replaced != nil && r.st.over(last, side))
	if undoes && other != c.reporter && !corrected {
		payer = cause{index: -1}
	}
	switch {
	case corrected || undoes && other != c.reporter:
		b.Blame.Corrects, b.Blame.Against = true, other
		if replaced != nil {
			b.Blame.Over = replaced.MAC
		}
	case replaced != nil && replaced.Blame.Corrects && replaced.Blame.Against != c.reporter && c.at.Sub(replaced.LastBound) < standing(replaced):
		// The two still contradict each other. One of them has only seen the address change hands.
		b.Blame.Corrects, b.Blame.Against, b.Blame.Over = true, replaced.Blame.Against, replaced.Blame.Over
	}
	r.charge(payer, n)
}

// standing is for how long a report about a binding stands against a contradiction.
func standing(b *Binding) time.Duration { return max(undoing, 2*b.Interval) }

// vouches returns somebody else who has seen a binding's host there itself around a time, or "".
func (b *Binding) vouches(reporter string, at time.Time) string {
	who := ""
	for _, s := range b.Sources {
		if s.Reporter != reporter && s.Method.showsUse() && within(at, s.First.Add(-standing(b)), s.Last.Add(standing(b))) && (who == "" || s.Reporter < who) {
			who = s.Reporter
		}
	}
	return who
}

// disputed reports whether a sighting contradicts what has been corrected once already, while somebody
// else still sees the host there: the one that had the address in between is back, or whoever had
// reported that one names somebody else now. Then the address stays with its host, and nothing is written.
// The other one is a device like any other, without that address. Where ARP sweeps ask the hosts, contests
// see to that.
//
// It goes by who says it, and not only by which host is named. Otherwise somebody who makes hosts up could
// have the address change hands for ever by taking turns with two of them. If it's real, and the address
// does go to a third host, whoever sees the old one sees that too, or has nothing to say for an hour.
//
// This is the one case in which it depends on the order of reports who has an address. There's nothing
// better to go by: two reporters say different things about the same moment.
func (r *run) disputed(addr *Address, dev *Device, s sighting) bool {
	// That goes for a while after the sweeps have ended, too: contests decide who comes after them.
	if slices.ContainsFunc(r.st.coverage, func(c Coverage) bool { return sweeps(c.Space, c.Prefix, c.Skipped, addr.Key) }) {
		return false
	}
	for _, b := range r.st.at[addr.Key] {
		side := sideOf(dev, s.mac)
		again := r.st.over(b, side) || b.Blame.Corrects && b.Blame.Against == s.reporter
		if !again || r.st.heldBy(b, side) || s.at.Before(b.OpenedAt) || (!b.Open() && !s.at.Before(b.ClosedAt)) {
			continue
		}
		if who := b.vouches(s.reporter, s.at); who != "" {
			r.dispute(b, idOf(dev), who, s.reporter, s.at)
			return true
		}
	}
	return false
}

// over reports whether a binding corrected a report that this side has the address.
func (st *State) over(b *Binding, side DeviceID) bool {
	return !b.Blame.Over.IsZero() && st.who(b.Blame.Over, b.Addr.Space) == side
}

// dispute notes that somebody has contradicted a binding in vain, the first time that it happens.
func (r *run) dispute(b *Binding, other DeviceID, who, contradicts string, at time.Time) {
	if !b.Blame.Refused {
		b.Blame.Refused = true
		r.out.Disputes = append(r.out.Disputes, Dispute{Addr: b.Addr, Device: r.st.holder(b), Other: other, Reporters: [2]string{who, contradicts}, At: at})
	}
}

// before returns the binding that had an address last before one, and before the one that it replaced.
// It goes by what's always loaded (see Loader.BindingsAt), whatever else happens to be. So it's nil if
// that isn't one that says who had the address, though there may be others from before it.
func (st *State) before(b, replaced *Binding) *Binding {
	var last *Binding
	for _, o := range st.at[b.Addr] {
		if o == b || o == replaced || o.Open() || o.CloseReason == CloseContested || o.CloseReason == CloseMerged {
			continue
		}
		if last == nil || o.ClosedAt.After(last.ClosedAt) || o.ClosedAt.Equal(last.ClosedAt) && o.ID < last.ID {
			last = o
		}
	}
	if last == nil || last.MAC.IsZero() || last.CloseReason == CloseLate {
		return nil
	}
	return last
}

// chargeName puts a device's new name down to whoever gave it.
func (r *run) chargeName(before, after Name) {
	c := cause{index: -1, reporter: after.Reporter, method: after.Source.method()}
	if after.Name == "" {
		c.reporter, c.method = before.Reporter, before.Source.method()
	}
	r.charge(c, 1)
}

// misnamed reports whether somebody gives a device another name than the one that someone else has just
// given it, from the same source. That one stands for a while, so that two of them can't take turns. If
// the device has really been renamed, whoever gave the old name hears the new one too, or nothing any
// more.
func (r *run) misnamed(d *Device, n Name) bool {
	i := nameIndex(d, n)
	if i < 0 {
		return false
	}
	have := &d.Names[i]
	if have.Name == n.Name || have.Reporter == n.Reporter || have.Source == NameUser || !within(n.Last, have.First.Add(-undoing), have.Last.Add(undoing)) {
		return false
	}
	if have.OtherLast.Before(have.First) {
		have.OtherLast = latest(n.Last, have.First) // which also says that it's been told
		r.out.Disputes = append(r.out.Disputes, Dispute{Device: d.ID, Reporters: [2]string{have.Reporter, n.Reporter}, At: n.Last})
	}
	return true
}
