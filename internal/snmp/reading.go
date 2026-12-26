package snmp

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/oklog/ulid/v2"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/rules"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A table is where a MIB keeps rows. Its entry's columns are numbered, and rows are found by
// an index after the column's number.
type table struct {
	name  string // as its MIB calls it
	entry oid.OID
}

func mib(name, entry string) table { return table{name, oid.MustParse(entry)} }

// A cell is the value of one row in one column.
type cell struct {
	index oid.OID
	value value
	mark  mark // only in a timedColumn
}

// A mark is the time of a row in a table whose index starts with one.
type mark struct {
	at uint32
	// ticks says that the device has repeated the whole table for later times. Then the time only shows how far that was read.
	// A row that's there twice is no sign of it: some devices keep an old one next to the new one.
	ticks bool
}

// says is whether the time tells anything about the row.
func (m mark) says() bool { return m.at != 0 && !m.ticks }

// before is whether a row is older than one of another table that has the same index. A device that goes by when something
// changed can have one that's left over from who was there before. One that's newer only came later, or was read later.
func (m mark) before(other mark) bool { return m.says() && other.says() && earlier(m.at, other.at) }

// earlier is whether a time is before another one. After 497 days, they start over.
func earlier(a, b uint32) bool { return int32(a-b) < 0 } //nolint:gosec // that's the point

// key is an index in a form that a map can use.
func key(index oid.OID) string { return index.String() }

// A reading is one run: one method's tables, read from one place on a device.
//
// Reading goes on for as long as it makes sense. When a table can't be read to its end, the
// rows until there are still used, the run counts as incomplete, and the next table is read.
// When the device is gone, nothing more is read. So the code that decodes tables needn't
// check for errors: it gets fewer rows.
type reading struct {
	ctx     context.Context
	session *session
	place   place // that the run is about
	started time.Time
	waited  time.Duration // what the session had waited by then, for other places

	stopped        error                       // why nothing more is read from the device
	closed         error                       // why nothing more is read from the place
	broken         []*envelopev1.SnapshotError // the tables that weren't read to the end
	notes          []*envelopev1.SnapshotError // what's worth knowing about a complete run
	odd            map[string]int              // values that make no sense, by table
	lenient        bool                        // whether what's read now is something to do without
	brittle        bool                        // whether it's over with the first thing that goes wrong
	expect         int                         // how many rows the table has that's read now, if that's known
	peeks          bool                        // whether to find out if a column ended where it can't be read on
	extremeVlanIDs map[uint32]uint32           // extremeVlanIfIndex -> vlanID, cached from extremeVLANs for stp
	few            uint32                      // if it's set, how many rows to ask for at once, with a pause before each question
	rushed         bool                        // whether it has so little time that there's none for pauses, or for looking at the CPU
	// unsettled is whether it isn't known what to read. Then nothing is. withheld is whether what was read isn't told to anybody
	// yet, because it's looked at once more first.
	unsettled, withheld bool
}

// expecting reads columns of a table that has this many rows, going by another column.
func (r *reading) expecting(rows int, read func()) {
	before := r.expect
	r.expect = rows
	read()
	r.expect = before
}

// ended is whether a column was read to its end, although reading on failed. Where it ends only shows
// by what comes after it, and that can be what the device can't serve. Then nothing is missing.
//
// A device can also have been silent for just as long as all of this took. So if it's back, it's asked
// for the rows after at once more. If there are some, they're returned, and reading goes on.
//
// Without knowing how many rows there are, that's only for lists of interfaces. If a forwarding table is
// cut off, and nobody notices, hosts are gone that aren't.
func (r *reading) ended(under, at oid.OID, rows int, err error) (more []varbind, ended bool) {
	var f, after *failure
	if rows == 0 || !errors.As(err, &f) || f.wholeDevice {
		return nil, false
	}
	if r.expect > 0 {
		return nil, rows >= r.expect
	}
	if !r.peeks || !r.session.limits.exos.mayAsk(impossible) {
		return nil, false
	}
	tries := r.session.tries
	r.session.tries = 2
	defer func() { r.session.tries = tries }()
	_, err = r.session.after(r.ctx, under.Append(math.MaxUint32, math.MaxUint32))
	if !errors.As(err, &after) || after.wholeDevice || after.code != f.code {
		return nil, false
	}
	if !silent(err) {
		return nil, true
	}
	if r.session.probe(r.ctx, r.place) != nil {
		return nil, false
	}
	more, err = r.session.after(r.ctx, at)
	return more, len(more) == 0 && silent(err)
}

// firstLook reports whether this is only about which device it is. Then it's asked for nothing else: what a small device
// takes long for, or can't do, doesn't matter yet.
func (r *reading) firstLook() bool {
	return r.session != nil && r.session.limits != nil && r.session.limits.firstLook
}

// minor reads what a run is complete without. If a table can't be read to its end then, that's only
// worth a note. Otherwise a device that can't say how fast its ports are would never get to say who's
// on them. Whoever uses the rows finds out from the notes that something is missing.
func (r *reading) minor(read func()) {
	before := r.lenient
	r.lenient = true
	read()
	r.lenient = before
}

// each calls f with every row of a column. f returns false for a value that makes no sense.
// The result is whether the column was read to its end, and had any rows.
func (r *reading) each(t table, column uint32, f func(index oid.OID, v value) bool) (rows int, ok bool) {
	cells, ok := r.column(t, column)
	for _, c := range cells {
		if !f(c.index, c.value) {
			r.makesNoSense(t)
		}
	}
	return len(cells), ok
}

func (r *reading) makesNoSense(t table) {
	if r.odd == nil {
		r.odd = map[string]int{}
	}
	r.odd[t.name]++
}

// column reads a column. If it fails halfway, the rows until there are returned, with false.
func (r *reading) column(t table, column uint32) ([]cell, bool) {
	return r.walk(t, column, false)
}

// timedColumn reads a column of a table whose index starts with a time: the one at which the row last changed.
// Asking for time 0 is asking for everything, and the index in the cells doesn't have it any more.
//
// The standard has a device repeat all rows for every hundredth of a second since it started, which can be
// millions of them. Many devices list each row once, and some have an old one next to the new one. Then the one
// with the latest time counts. repetition tells these apart.
func (r *reading) timedColumn(t table, column uint32) ([]cell, bool) {
	return r.walk(t, column, true)
}

// repetition watches a table whose index starts with a time for where it only repeats itself.
type repetition struct {
	first, last uint32         // the times of the first row and of the latest one
	at          map[uint64]int // the cell of a row, or noCell if its value makes no sense
	again       int            // how many rows in a row were there before
}

const (
	noCell = -1
	// maxAgain is how many old rows there can be one after another before it's certain that nothing new comes. It
	// takes at least all of the rows that there are, because a table that repeats itself has all of them again.
	maxAgain = 100
)

// ends is whether the table ends before a row that was there before, at this time.
func (p *repetition) ends(mark uint32) bool {
	// Keeping to the standard, everything there is comes at the first tick, and then again at the next one.
	if p.first <= 1 && p.last == p.first && mark == p.first+1 {
		return true
	}
	p.again++
	return p.again > max(len(p.at), maxAgain)
}

// walk reads a column with GETBULKs. In a timed one, the index starts with a time, which isn't a part of what
// identifies the row.
func (r *reading) walk(t table, column uint32, timed bool) ([]cell, bool) {
	// Extreme's own table of a VLAN's ports is only read if it's needed.
	out, few := r.leftOut(t, column)
	if out && t.name != extremeVlanOpaqueTable.name {
		return nil, true
	}
	if r.few > 0 && (few == 0 || few > r.few) {
		few = r.few
	}
	under := t.entry.Append(column)
	seen := map[uint64]struct{}{} // whole indexes, whether or not they make sense
	marks := repetition{at: map[uint64]int{}}
	var cells []cell
	// The last column of ifXTable comes right before ENTITY-MIB. Where that mustn't be touched, it's asked for as many
	// rows as there are interfaces, and not for what comes after them.
	exactly := r.expect > 0 && t.name == ifXTable.name && !r.session.limits.exos.mayAsk(entPhysicalTree)
	r.session.most, r.session.column = few, key(under)
	defer func() { r.session.most, r.session.ahead, r.session.column = 0, 0, "" }()
	for at := under; ; {
		if r.over() {
			r.missed()
			return cells, false
		}
		if !r.goesOn() {
			return cells, false
		}
		if exactly {
			if len(cells) >= r.expect {
				return cells, true
			}
			r.session.most = uint32(r.expect - len(cells)) //nolint:gosec // it's positive
		}
		if r.few > 0 && !r.pause() {
			return cells, false
		}
		r.session.ahead = uint32(max(r.expect-len(cells), 0)) //nolint:gosec // it isn't negative
		vars, err := r.session.after(r.ctx, at)
		if err == nil && len(vars) == 0 {
			err = garbage()
		}
		if err != nil {
			more, ended := r.ended(under, at, len(cells), err)
			if ended {
				return cells, true
			}
			if len(more) == 0 {
				r.failed(t, err)
				return cells, false
			}
			vars = more
		}
		for _, v := range vars {
			if v.value.missing() || !v.oid.HasPrefix(under) || len(v.oid) == len(under) {
				return cells, true
			}
			index := v.oid[len(under):]
			// Some devices list rows out of order, which is fine as long as they come to an end.
			// SNMP::Info tells the difference in the same way.
			whole := digest(index)
			if _, again := seen[whole]; again {
				r.failed(t, &failure{
					code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER,
					msg:  "the device goes around in circles",
				})
				return cells, false
			}
			seen[whole] = struct{}{}
			if err := r.take(index, v.value); err != nil {
				return nil, false
			}
			tooLong := v.value.size() > maxValue
			if !timed {
				if tooLong {
					r.makesNoSense(t)
				} else {
					cells = append(cells, cell{index: index, value: v.value})
				}
				continue
			}
			if len(index) < 2 {
				r.makesNoSense(t)
				continue
			}
			when, id := index[0], index[1:]
			row := digest(id)
			known, again := marks.at[row]
			if again {
				if marks.ends(when) {
					for i := range cells { // from here on, it only repeats what was there
						cells[i].mark.ticks = true
					}
					return cells, true
				}
			} else {
				if len(marks.at) == 0 {
					marks.first = when
				}
				marks.again, known = 0, noCell
				marks.at[row] = noCell
			}
			marks.last = max(marks.last, when)
			switch {
			case tooLong:
				r.makesNoSense(t)
			case known == noCell:
				marks.at[row] = len(cells)
				cells = append(cells, cell{id, v.value, mark{at: when}})
			case cells[known].mark.at == 0 || when != 0 && earlier(cells[known].mark.at, when):
				cells[known].value, cells[known].mark.at = v.value, when
			}
		}
		at = vars[len(vars)-1].oid
	}
}

// take counts a value toward the run's budget. After an error, nothing more is read in the run.
func (r *reading) take(index oid.OID, v value) error {
	b := r.session.budget
	if b == nil {
		return nil
	}
	return r.spend(b.take(r.ctx, index, v))
}

// spend ends the run if the budget says so.
func (r *reading) spend(err error) error {
	switch {
	case r.session.budget.spent:
		r.closed = err
	case err != nil:
		r.stopped = err
	}
	return err
}

// failed records that a table wasn't read to its end. If it's because the device didn't
// answer, a quick question tells whether the device is gone, or only can't serve the table.
func (r *reading) failed(t table, err error) {
	var f *failure
	if !errors.As(err, &f) || f.wholeDevice || r.brittle || silent(err) && !r.session.answered {
		r.stopped = err
		return
	}
	if f.code == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH && r.place != (place{}) {
		// Whichever way it says so, that goes for everything in there.
		r.closed = f
		r.session.limits.refuse(r.place, f)
		return
	}
	if silent(err) && t.name == extremeEdpTable.name {
		// Asking whether it's still there can wait until something else is due.
		r.session.wentQuiet = true
		f = errQuiet
	} else if silent(err) {
		gone := err
		if !r.session.once {
			gone = r.session.probe(r.ctx, r.place)
		}
		if gone != nil {
			if r.place == (place{}) || r.session.probe(r.ctx, place{}) != nil {
				r.stopped = gone
				return
			}
			f = &failure{code: f.code, msg: errNoContext.msg}
			r.closed = f
			if r.session.once {
				r.session.limits.refuse(r.place, f)
			}
			return
		}
		f = &failure{code: f.code, msg: "the device answers, but not for this table"}
	}
	e := &envelopev1.SnapshotError{Code: f.code, Message: f.msg, Subject: &t.name}
	for _, b := range slices.Concat(r.broken, r.notes) {
		if proto.Equal(b, e) && (r.lenient || slices.Contains(r.broken, b)) {
			return // another column of the same table
		}
	}
	if r.lenient {
		r.notes = append(r.notes, e)
	} else {
		r.broken = append(r.broken, e)
	}
}

// over is whether there's no point in reading on.
func (r *reading) over() bool {
	return r.stopped != nil || r.closed != nil || r.session != nil && r.session.strain != nil && r.session.strain.cut != nil
}

// goesOn leaves the device alone for a moment if it's asked gently, and returns false if it's too much for it.
func (r *reading) goesOn() bool {
	if r.rushed {
		return true
	}
	if why := r.tooMuch(); why != nil {
		if r.stopped == nil {
			r.closed = why
		}
		return false
	}
	if r.few == 0 { // or else there's a pause before each question already
		r.ease()
	}
	return true
}

// missed notes that something isn't asked for because the run was cut off before that, in something that it's fine without. Without this
// one, it isn't whole.
func (r *reading) missed() {
	if r.stopped == nil && r.closed == nil {
		r.closed = r.session.strain.cut
	}
}

// scalars reads single values. The ones that the device doesn't have are missing, and so are those that it has answered something else for.
func (r *reading) scalars(t table, names ...oid.OID) []value {
	out := make([]value, len(names))
	for i := range out {
		out[i] = noValue
	}
	if r.over() {
		r.missed()
		return out
	}
	vars, err := r.session.get(r.ctx, names...)
	switch {
	case errors.Is(err, errOther) && len(names) > 1: // it can be about a single one that it doesn't have
		for i, name := range names {
			out[i] = r.scalars(t, name)[0]
		}
		return out
	case errors.Is(err, errOther):
		r.makesNoSense(t)
		return out
	case err != nil:
		r.failed(t, err)
		return out
	}
	for i, v := range vars {
		if v.value.size() > maxValue {
			r.makesNoSense(t)
			continue
		}
		out[i] = v.value
	}
	return out
}

// unsupported records that the device doesn't have a table, and no other that has the same.
func (r *reading) unsupported(t table) {
	r.notes = append(r.notes, &envelopev1.SnapshotError{
		Code:    envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED,
		Message: "the device doesn't have this table",
		Subject: &t.name,
	})
}

// snapshotError says in the contract's terms why a run stopped.
func snapshotError(err error) *envelopev1.SnapshotError {
	var f *failure
	switch {
	case errors.As(err, &f):
		e := &envelopev1.SnapshotError{Code: f.code, Message: f.msg}
		if f.subject != "" {
			e.Subject = &f.subject
		}
		return e
	case errors.Is(err, context.DeadlineExceeded):
		return &envelopev1.SnapshotError{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, Message: "the run reached its time limit"}
	case errors.Is(err, context.Canceled):
		return &envelopev1.SnapshotError{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED, Message: "the eye stopped the run"}
	}
	return &envelopev1.SnapshotError{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL, Message: "the eye couldn't do the run"}
}

// errors returns what went wrong. The first few say why the run is incomplete, if it is.
func (r *reading) errors() (all []*envelopev1.SnapshotError, complete bool) {
	if r.stopped != nil {
		all = append(all, snapshotError(r.stopped))
	}
	if r.closed != nil {
		all = append(all, snapshotError(r.closed))
	}
	all = append(all, r.broken...)
	complete = len(all) == 0
	all = append(all, r.notes...)
	names := make([]string, 0, len(r.odd))
	for name := range r.odd {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		all = append(all, &envelopev1.SnapshotError{
			Code:    envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER,
			Message: fmt.Sprintf(rules.LeftOut+"%d values that make no sense", r.odd[name]),
			Subject: &name,
		})
	}
	return all, complete
}

// A collector reads what one method is about, into rows that are there already.
type collector func(p profile, r *reading, chunk *envelopev1.SnapshotChunk)

var collectors = map[envelopev1.Method]collector{
	envelopev1.Method_METHOD_SNMP_SYSTEM:     readSystem,
	envelopev1.Method_METHOD_SNMP_INTERFACES: readInterfaces,
	envelopev1.Method_METHOD_SNMP_FDB:        readFDB,
	envelopev1.Method_METHOD_SNMP_NEIGHBORS:  readNeighbors,
	envelopev1.Method_METHOD_SNMP_LLDP:       readLLDP,
	envelopev1.Method_METHOD_SNMP_CDP:        readCDP,
	envelopev1.Method_METHOD_SNMP_EDP:        readEDP,
	envelopev1.Method_METHOD_SNMP_ADDRESSES:  readAddresses,
}

// emptyRows sets the rows of a run that read nothing.
func emptyRows(chunk *envelopev1.SnapshotChunk, m envelopev1.Method) {
	switch m {
	case envelopev1.Method_METHOD_SNMP_SYSTEM:
		chunk.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{}}
	case envelopev1.Method_METHOD_SNMP_INTERFACES:
		chunk.Rows = &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: &envelopev1.SnmpInterfacesRows{}}
	case envelopev1.Method_METHOD_SNMP_FDB:
		// The table is never left open, and this is the one that's tried last.
		rows := &envelopev1.SnmpFdbRows{Table: envelopev1.FdbTable_FDB_TABLE_BRIDGE}
		chunk.Rows = &envelopev1.SnapshotChunk_SnmpFdb{SnmpFdb: rows}
	case envelopev1.Method_METHOD_SNMP_NEIGHBORS:
		chunk.Rows = &envelopev1.SnapshotChunk_SnmpNeighbors{SnmpNeighbors: &envelopev1.SnmpNeighborsRows{}}
	case envelopev1.Method_METHOD_SNMP_LLDP:
		chunk.Rows = &envelopev1.SnapshotChunk_SnmpLldp{SnmpLldp: &envelopev1.SnmpLldpRows{}}
	case envelopev1.Method_METHOD_SNMP_CDP:
		chunk.Rows = &envelopev1.SnapshotChunk_SnmpCdp{SnmpCdp: &envelopev1.SnmpCdpRows{}}
	case envelopev1.Method_METHOD_SNMP_EDP:
		chunk.Rows = &envelopev1.SnapshotChunk_SnmpEdp{SnmpEdp: &envelopev1.SnmpEdpRows{}}
	case envelopev1.Method_METHOD_SNMP_ADDRESSES:
		chunk.Rows = &envelopev1.SnapshotChunk_SnmpAddresses{SnmpAddresses: &envelopev1.SnmpAddressesRows{}}
	}
}

// read does one run. There's a snapshot to report whatever happens.
func (s *session) read(ctx context.Context, m envelopev1.Method, p profile, at place) (*envelopev1.SnapshotChunk, *reading) {
	started := time.Now()
	r := s.reading(ctx, at)
	chunk := &envelopev1.SnapshotChunk{ChunkCount: 1}
	emptyRows(chunk, m)
	collectors[m](p, r, chunk)
	if s.budget.over() {
		emptyRows(chunk, m) // what's there is an arbitrary part of too much
	}
	all, complete := r.errors()
	chunk.Header = header(s.device, m, at, started, all, complete)
	chunk.Header.SnmpEngine = s.engine
	return chunk, r
}

func (s *session) reading(ctx context.Context, at place) *reading {
	s.enter(at)
	s.repeated, s.engine = 0, nil
	return &reading{ctx: ctx, session: s, place: at, started: time.Now(), waited: s.waited}
}

// errRestarted means that a device has started anew, and that its interfaces have to be read before
// its forwarding tables.
var errRestarted = errors.New("the device has restarted")

// tick is what an uptime is counted in.
const tick = 10 * time.Millisecond

// stillUp is given a device's uptime, right after it has said so. If it has started since its interfaces
// were read, they can have other numbers, so nothing more is read. Its map from bridge ports to
// interfaces doesn't always show that: the same numbers can be other ports.
//
// That its uptime is lower than the last time isn't enough to go by. It can have started twice, or long
// enough ago to have caught up. What counts is when it started. After 497 days, the uptime starts over,
// which looks the same, and only costs a reading of the interfaces.
func (r *reading) stillUp(uptime value) bool {
	up, ok := uptime.uint64()
	if !ok {
		return true // it doesn't say
	}
	l, now := r.session.limits, time.Now()
	last := l.uptime
	if up != last || l.uptimeAt.IsZero() {
		l.uptime, l.uptimeAt, l.repeated = up, now, 0
	} else if l.repeated++; l.repeated > 1 && now.Sub(l.uptimeAt) > 2*tick {
		return true // that's no clock. Twice can be a coincidence.
	}
	// It worked its answer out before that arrived, so it can't have started any later than this.
	started := now.Add(-time.Duration(min(up, math.MaxUint32)) * tick) //nolint:gosec // it's small enough
	again := up < last
	if !l.numbered.IsZero() {
		// If the host slept in between, the time that Go goes by has stood still, and only the clock on
		// the wall knows. And that can have been set. So it's again if either of them says so.
		again = started.After(l.numbered) || started.Round(0).After(l.numbered.Round(0))
	}
	if again {
		l.vlans, l.caches, r.stopped = nil, nil, errRestarted
		l.numbers, l.radios = nil, 0
		l.noIEEEVLANsAt, l.noIEEEFDBVLANsAt, l.noMEDAt = time.Time{}, time.Time{}, time.Time{}
		l.stpAt, l.noSTPAt, l.noMSTPAt = time.Time{}, time.Time{}, time.Time{} // its ports start anew, too
		r.session.health.asked()                                               // it has enough to do now, so that comes in an hour
		delete(l.extras, unitsExtra)                                           // it can have another version now, or another switch in its stack
	}
	return !again
}

// maxClosed is how many places in a row can turn out to be unreadable, before the others
// aren't tried any more. Each can take as long as a device that's gone.
const maxClosed = 3

// maxSilent is the same for a device whose VLANs take turns, whether or not they're in a row. It has just answered for one of
// them, so the others are worth a try, and one that says nothing is over quickly.
const maxSilent = 16

// collect does one method in every place on a device that has tables of its own for it, and
// reports a snapshot for each. It returns an error if there's no point in asking the device
// for anything else now.
func (s *session) collect(ctx context.Context, m envelopev1.Method, p profile, report func(*envelopev1.SnapshotChunk)) error {
	s.limits.knowEXOS(p)
	_, s.exos = p.(extremeEXOS)
	places := []place{{}}
	switch m {
	case envelopev1.Method_METHOD_SNMP_NEIGHBORS, envelopev1.Method_METHOD_SNMP_ADDRESSES:
		for i := range s.device.VRFs {
			places = append(places, place{vrf: &s.device.VRFs[i]})
		}
	case envelopev1.Method_METHOD_SNMP_FDB:
		started := time.Now()
		r := s.reading(ctx, place{})
		if own := p.fdbPlaces(r); len(own) > 0 {
			places = own
		}
		if errors.Is(r.stopped, errRestarted) {
			return errRestarted
		}
		if all, complete := r.errors(); !complete {
			// It isn't known which places there are. That's a failed run too.
			failed := &envelopev1.SnapshotChunk{Header: header(s.device, m, place{}, started, all, false), ChunkCount: 1}
			emptyRows(failed, m)
			report(failed)
			if r.stopped != nil || s.budget.over() || r.unsettled || s.strain != nil && s.strain.cut != nil {
				return r.stopped
			}
		}
	}
	if m == envelopev1.Method_METHOD_SNMP_FDB {
		// Neither waiting for others nor leaving it alone in between makes it a slow device.
		began, waited, paused := time.Now(), s.waited, s.paused
		defer func() { s.limits.fdbSlow = time.Since(began)-(s.waited-waited)-(s.paused-paused) > fdbSlowLimit }()
	}
	// The poller already keeps the chunks of a reading until it finishes. Give
	// each complete table the same count, even if a refusal comes last or the
	// reading stops early. Report errors too, in their original order.
	if len(places) > 1 && places[0].vlan != 0 {
		began, send := time.Now(), report
		var tables []*envelopev1.SnapshotChunk
		var complete uint32
		report = func(c *envelopev1.SnapshotChunk) {
			tables = append(tables, c)
			if c.GetHeader().GetComplete() {
				complete++
			}
		}
		defer func() {
			for _, c := range tables {
				if complete > 1 && c.GetHeader().GetComplete() {
					v := c.GetHeader().GetTarget().GetDevice().GetContext()
					v.VlanRound, v.VlanCount = timestamppb.New(began), complete
				}
				send(c)
			}
		}()
	}
	closed, turns := 0, s.inTurns(p)
	for _, at := range places {
		if why := s.limits.turnedDown(at); why != nil {
			// The others may be fine: some switches need a line in their configuration for each VLAN.
			skipped := &envelopev1.SnapshotChunk{Header: header(s.device, m, at, time.Now(), []*envelopev1.SnapshotError{snapshotError(why)}, false), ChunkCount: 1}
			emptyRows(skipped, m)
			report(skipped)
			continue
		}
		chunk, r := s.read(ctx, m, p, at)
		if errors.Is(r.stopped, errRestarted) {
			return errRestarted
		}
		if r.withheld && r.stopped == nil {
			continue
		}
		report(chunk)
		switch {
		case r.stopped != nil:
			return r.stopped
		case s.budget.over():
			return nil // the device is fine, and so may its other methods be
		case s.strain != nil && s.strain.cut != nil:
			return nil // it answers, but it's enough for now
		case r.closed == nil && turns:
		case r.closed == nil:
			closed = 0
		case s.limits.turnedDown(at) != nil && !turns: // it didn't take long to say so
		default:
			if closed++; closed == maxClosed && !turns || closed == maxSilent {
				return nil
			}
		}
	}
	return nil
}

// inTurns is whether the VLANs of a device take turns. Then a round can end early, and the others come first in the next one.
func (*session) inTurns(p profile) bool {
	_, is := p.(byVLANs)
	return is
}

func header(d *Device, m envelopev1.Method, at place, started time.Time, all []*envelopev1.SnapshotError, complete bool) *envelopev1.SnapshotHeader {
	return &envelopev1.SnapshotHeader{
		SnapshotId: ulid.MustNew(ulid.Timestamp(started), rand.Reader).String(),
		Method:     m,
		Target: &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{
			InfrastructureDeviceId: d.ID, Context: at.proto(),
		}}},
		StartedAt:   timestamppb.New(started),
		CompletedAt: timestamppb.New(time.Now()),
		Complete:    complete,
		Errors:      all,
	}
}
