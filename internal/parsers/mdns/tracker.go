package mdns

import (
	"cmp"
	"container/heap"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	// answerTime is how long after a question its answer can still come. Responders wait up
	// to half a second (RFC 6762, section 6), and the packets have to travel.
	answerTime = time.Second

	// burst is how long an announcement takes that's spread over several packets. A record
	// that replaces earlier ones doesn't replace those from its own burst (section 10.2).
	burst = time.Second

	// maxTTL is the longest that a record is believed for. Real ones last 75 minutes at
	// most, and a made-up one could stay for a century.
	maxTTL = 24 * time.Hour

	// maxTracked bounds the memory of a Tracker, by an estimate in bytes. It holds more than
	// 40,000 ordinary records.
	maxTracked = 32 << 20
	recordSize = 512 // what a record costs, besides its text

	// senderShare is the part of that which one sender can take up, so that nobody keeps the others'
	// services from being followed. A reflector speaks for whole networks, so there's room for about
	// 2,000 services.
	senderShare = 4

	// maxAsking is how many questions an hour the records of one sender can take, and twice that is
	// for all of them together. It's enough for 4,500 records that last for two minutes, which is
	// the shortest that hosts are meant to use (section 10). With shorter ones, a sender could have
	// the driver ask thousands of questions a second.
	maxAsking = 150 * 3600

	// maxAddrs is how many addresses of one type a host can have. Each SRV record that comes
	// or goes can touch all of its host's addresses.
	maxAddrs = 64
)

// marks are when a record is asked for again, in percent of its TTL (section 5.2).
var marks = [...]time.Duration{80, 85, 90, 95}

// Tracker follows the services announced on one link, so that one that leaves without a
// goodbye is noticed. It says when to ask for each of their records again, and which records
// nobody answered for.
//
// It has no clock and sends nothing. Its driver passes every mDNS message heard on the link
// to Heard, including the answers to its own questions, and calls Advance at the time that
// Next returns. If a call comes with an earlier time than the one before, it counts as made
// at the same time. The records tracked are those that describe a service: PTR, SRV, TXT, and
// the addresses of the host that an SRV record names.
//
// A tracker isn't safe for concurrent use. Messages passed to it must not change afterwards.
type Tracker struct {
	limit     int
	all       load
	senders   map[string]load // the part of it that's for each sender's records
	refused   uint64
	refusedOf string
	now       time.Time
	sets      map[setKey]*recordSet
	hosts     map[string]int // how many SRV records name each host
	due       queue
}

// load is what records take: room, in bytes, and questions an hour.
type load struct{ size, asking int }

func (l load) plus(o load) load  { return load{l.size + o.size, l.asking + o.asking} }
func (l load) minus(o load) load { return load{l.size - o.size, l.asking - o.asking} }

// setKey names a set of records that one question asks for.
type setKey struct {
	name string // as Key returns it
	typ  envelopev1.DnsRecordType
}

type recordSet struct {
	records map[string]*tracked // by their data, and never empty
	refused time.Time           // when there was last no room for another one
}

type tracked struct {
	set    setKey
	data   string
	record *envelopev1.MdnsRecord
	load   load
	sender string // who said it first

	heard time.Time
	ttl   time.Duration
	asked []time.Time // since it was heard
	next  int         // the next of the marks

	at    time.Time // when something has to be done about it
	index int       // in the queue
}

func (r *tracked) ends() time.Time { return r.heard.Add(r.ttl) }

// mark returns when the record reaches one of the marks. The division comes first, and is
// exact, because a TTL is in whole seconds.
func (r *tracked) mark(i int) time.Time { return r.heard.Add(r.ttl / 100 * marks[i]) }

// skip passes over the marks up to now.
func (r *tracked) skip(now time.Time) {
	for r.next < len(marks) && !r.mark(r.next).After(now) {
		r.next++
	}
}

// NewTracker returns an empty tracker.
func NewTracker() *Tracker { return newTracker(maxTracked) }

func newTracker(limit int) *Tracker {
	return &Tracker{limit: limit, senders: map[string]load{}, sets: map[setKey]*recordSet{}, hosts: map[string]int{}}
}

// Due is what Advance found to do.
type Due struct {
	// Ask are the questions to send now.
	Ask []*envelopev1.MdnsQuestion
	// Unanswered are the events to report. Everything is filled in but the interface.
	Unanswered []*envelopev1.PassiveEvent
}

// Next returns when to call Advance again. There's no such time if nothing is tracked, and it
// can change with every call to Heard.
func (t *Tracker) Next() (time.Time, bool) {
	if len(t.due) == 0 {
		return time.Time{}, false
	}
	return t.due[0].at, true
}

// Refused returns how many times a record wasn't tracked because there was no room for it.
// Nobody asks for such a record again, so silence never ends its service.
func (t *Tracker) Refused() uint64 { return t.refused }

// RefusedOf returns who sent the last one of those records.
func (t *Tracker) RefusedOf() string { return t.refusedOf }

// Instances returns the services that the tracker knows, as Assemble does.
func (t *Tracker) Instances() []*Instance {
	all := slices.Clone(t.due)
	slices.SortFunc(all, func(a, b *tracked) int { return cmp.Or(a.heard.Compare(b.heard), a.compare(b)) })
	records := make([]*envelopev1.MdnsRecord, len(all))
	for i, r := range all {
		records[i] = r.record
	}
	return Assemble(records)
}

// Heard takes in a message that arrived at now. Queries change nothing: they list what the
// sender has heard, not what's true.
func (t *Tracker) Heard(now time.Time, m *envelopev1.MdnsMessage) { t.HeardFrom(now, "", m) }

// HeardFrom is Heard for a driver that knows who has sent the message, by a MAC address for example.
// Then one sender only gets a part of the room.
func (t *Tracker) HeardFrom(now time.Time, sender string, m *envelopev1.MdnsMessage) {
	now = t.clock(now)
	claims := Claims(m)

	// First what the message ends, and then what it says is true, so that a record that's in
	// both parts stays.
	for _, instance := range Withdrawn(m) {
		if s, ok := parseService(instance); ok {
			t.remove(t.find(setKey{s.parent, envelopev1.DnsRecordType_DNS_RECORD_TYPE_PTR}, instance))
		}
		t.removeSet(setKey{instance, envelopev1.DnsRecordType_DNS_RECORD_TYPE_SRV}, now)
		t.removeSet(setKey{instance, envelopev1.DnsRecordType_DNS_RECORD_TYPE_TXT}, now)
	}
	flushed := map[setKey]bool{}
	for _, r := range claims {
		set := setKey{Key(r.GetName()), r.GetType()}
		switch {
		case r.GetTtlSeconds() == 0:
			t.remove(t.find(set, dataKey(r)))
		case r.GetCacheFlush() && !flushed[set]:
			flushed[set] = true
			t.removeSet(set, now.Add(-burst))
		}
	}
	for _, r := range claims {
		if r.GetTtlSeconds() > 0 && describesService(r) {
			t.keep(now, sender, r)
		}
	}
}

// Advance does what's due at now. It returns the questions to ask again, and the records that
// ran out although the driver asked for them at every mark.
//
// A record that ran out without all four questions isn't reported, because silence only means
// something if somebody was asking. That happens when Advance is called late, for example
// because the host was suspended.
func (t *Tracker) Advance(now time.Time) Due {
	now = t.clock(now)
	var due Due
	asked := map[setKey]bool{}
	for len(t.due) > 0 && !t.due[0].at.After(now) {
		r := t.due[0]
		if t.wanted(r) && r.next < len(marks) && now.Before(r.ends()) {
			r.asked = append(r.asked, now)
			r.skip(now)
			t.schedule(r)
			if !asked[r.set] {
				asked[r.set] = true
				due.Ask = append(due.Ask, &envelopev1.MdnsQuestion{Name: r.record.GetName(), Type: r.set.typ})
			}
			continue
		}
		set := t.sets[r.set]
		t.remove(r)
		// The event names a set, not one of its records. If another record is left, such as
		// another instance of the same type, somebody still answers for the set. That may also
		// be so if there was no room for one.
		if len(r.asked) == len(marks) && len(set.records) == 0 && !set.refused.After(r.heard) {
			due.Unanswered = append(due.Unanswered, r.unanswered())
		}
	}
	return due
}

// clock keeps time from running backwards.
func (t *Tracker) clock(now time.Time) time.Time {
	if now.After(t.now) {
		t.now = now
	}
	return t.now
}

// describesService reports whether a record can be a part of a service.
func describesService(r *envelopev1.MdnsRecord) bool {
	name := r.GetName()
	switch d := r.GetData().(type) {
	case *envelopev1.MdnsRecord_Ip:
		return true // the SRV record that names the host can come later
	case *envelopev1.MdnsRecord_Ptr:
		name = d.Ptr
	case *envelopev1.MdnsRecord_Srv, *envelopev1.MdnsRecord_Txt:
	default:
		return false
	}
	_, ok := parseService(name)
	return ok
}

// dataKey tells apart the records of one set. Names in the data ignore case, as they do
// everywhere.
func dataKey(r *envelopev1.MdnsRecord) string {
	switch d := r.GetData().(type) {
	case *envelopev1.MdnsRecord_Ip:
		return string(d.Ip)
	case *envelopev1.MdnsRecord_Ptr:
		return Key(d.Ptr)
	case *envelopev1.MdnsRecord_Srv:
		return fmt.Sprintf("%d %d %d %s", d.Srv.GetPriority(), d.Srv.GetWeight(), d.Srv.GetPort(), Key(d.Srv.GetTarget()))
	case *envelopev1.MdnsRecord_Txt:
		var b strings.Builder
		for _, e := range d.Txt.GetEntries() {
			fmt.Fprintf(&b, "%d %t %d %s%s", len(e.GetKey()), e.Value != nil, len(e.GetValue()), e.GetKey(), e.GetValue())
		}
		return b.String()
	}
	return ""
}

func (t *Tracker) find(key setKey, data string) *tracked {
	if set := t.sets[key]; set != nil {
		return set.records[data]
	}
	return nil
}

// room reports whether a sender's records can take so much more.
func (t *Tracker) room(sender string, more load) bool {
	all, own := t.all.plus(more), t.senders[sender].plus(more)
	if more.size > 0 && (all.size > t.limit || sender != "" && own.size > t.limit/senderShare) {
		return false
	}
	return more.asking <= 0 || sender == "" || all.asking <= 2*maxAsking && own.asking <= maxAsking
}

// resize notes what a record takes now.
func (t *Tracker) resize(r *tracked, to load) {
	more := to.minus(r.load)
	t.all = t.all.plus(more)
	if own := t.senders[r.sender].plus(more); own == (load{}) {
		delete(t.senders, r.sender)
	} else {
		t.senders[r.sender] = own
	}
	r.load = to
}

// keep starts a record's life, or starts it again.
func (t *Tracker) keep(now time.Time, sender string, record *envelopev1.MdnsRecord) {
	key, data := setKey{Key(record.GetName()), record.GetType()}, dataKey(record)
	ttl := min(time.Duration(record.GetTtlSeconds())*time.Second, maxTTL)
	takes := load{
		size:   recordSize + 2*(len(key.name)+len(data)), // once in the keys, and once in the record
		asking: len(marks) * int(time.Hour/ttl),
	}
	r, set := t.find(key, data), t.sets[key]
	known := r != nil
	more := takes
	if known {
		sender, more = r.sender, takes.minus(r.load)
	}
	if !t.room(sender, more) || !known && set != nil && record.GetIp() != nil && len(set.records) >= maxAddrs {
		t.refused, t.refusedOf = t.refused+1, sender
		if set != nil {
			set.refused = now
		}
		t.remove(r) // it would be asked for by what it said before
		return
	}
	if !known {
		if set == nil {
			set = &recordSet{records: map[string]*tracked{}}
			t.sets[key] = set
		}
		r = &tracked{set: key, data: data, sender: sender}
		set.records[data] = r
		heap.Push(&t.due, r)
	}
	t.resize(r, takes)
	r.record, r.heard, r.asked, r.next, r.ttl = record, now, nil, 0, ttl
	t.schedule(r)
	if !known && key.typ == envelopev1.DnsRecordType_DNS_RECORD_TYPE_SRV {
		t.refer(record, 1)
	}
}

// removeSet removes a set's records that were last heard up to a time.
func (t *Tracker) removeSet(key setKey, until time.Time) {
	set := t.sets[key]
	if set == nil {
		return
	}
	for _, r := range set.records {
		if !r.heard.After(until) {
			t.remove(r)
		}
	}
}

func (t *Tracker) remove(r *tracked) {
	if r == nil {
		return
	}
	heap.Remove(&t.due, r.index)
	t.resize(r, load{})
	set := t.sets[r.set]
	delete(set.records, r.data)
	if len(set.records) == 0 {
		delete(t.sets, r.set)
	}
	if r.set.typ == envelopev1.DnsRecordType_DNS_RECORD_TYPE_SRV {
		t.refer(r.record, -1)
	}
}

// refer counts an SRV record that names a host, or one that no longer does. When a host gets
// its first or loses its last, its addresses' marks start or stop to matter.
func (t *Tracker) refer(srv *envelopev1.MdnsRecord, by int) {
	host := Key(srv.GetSrv().GetTarget())
	was := t.hosts[host]
	t.hosts[host] = was + by
	if t.hosts[host] == 0 {
		delete(t.hosts, host)
	}
	if was > 0 && was+by > 0 {
		return
	}
	for _, typ := range []envelopev1.DnsRecordType{
		envelopev1.DnsRecordType_DNS_RECORD_TYPE_A, envelopev1.DnsRecordType_DNS_RECORD_TYPE_AAAA,
	} {
		set := t.sets[setKey{host, typ}]
		if set == nil {
			continue
		}
		for _, r := range set.records {
			if by > 0 {
				r.skip(t.now)
			}
			t.schedule(r)
		}
	}
}

// wanted reports whether a record describes a service. An address does if an SRV record names
// its host. Once it's been asked for, it's followed to the end, even if the SRV record goes
// first.
func (t *Tracker) wanted(r *tracked) bool {
	switch r.set.typ {
	case envelopev1.DnsRecordType_DNS_RECORD_TYPE_A, envelopev1.DnsRecordType_DNS_RECORD_TYPE_AAAA:
		return t.hosts[r.set.name] > 0 || len(r.asked) > 0
	}
	return true
}

// schedule works out when a record is due.
func (t *Tracker) schedule(r *tracked) {
	r.at = r.ends()
	if t.wanted(r) {
		if r.next < len(marks) {
			r.at = r.mark(r.next)
		} else if n := len(r.asked); n > 0 && r.asked[n-1].Add(answerTime).After(r.at) {
			// Its TTL can run out while the last answer is still on its way.
			r.at = r.asked[n-1].Add(answerTime)
		}
	}
	heap.Fix(&t.due, r.index)
}

func (r *tracked) unanswered() *envelopev1.PassiveEvent {
	u := &envelopev1.MdnsUnanswered{
		Name:        r.record.GetName(),
		Type:        r.set.typ,
		LastHeardAt: timestamppb.New(r.heard),
		TtlSeconds:  uint32(r.ttl / time.Second), // #nosec G115 -- a day at most
	}
	for _, at := range r.asked {
		u.QueriedAt = append(u.QueriedAt, timestamppb.New(at))
	}
	return &envelopev1.PassiveEvent{
		Protocol:   envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS,
		ObservedAt: timestamppb.New(r.ends()),
		Event: &envelopev1.PassiveEvent_Mdns{Mdns: &envelopev1.MdnsEvent{
			Report: &envelopev1.MdnsEvent_Unanswered{Unanswered: u},
		}},
	}
}

// compare gives records an order that doesn't depend on when they were heard.
func (r *tracked) compare(o *tracked) int {
	return cmp.Or(cmp.Compare(r.set.name, o.set.name), cmp.Compare(r.set.typ, o.set.typ), cmp.Compare(r.data, o.data))
}

// queue is a heap of all records, with the first one due on top.
type queue []*tracked

func (q queue) Len() int { return len(q) }
func (q queue) Less(i, j int) bool {
	return cmp.Or(q[i].at.Compare(q[j].at), q[i].compare(q[j])) < 0
}
func (q queue) Swap(i, j int) {
	q[i], q[j] = q[j], q[i]
	q[i].index, q[j].index = i, j
}
func (q *queue) Push(x any) {
	r := x.(*tracked)
	r.index = len(*q)
	*q = append(*q, r)
}
func (q *queue) Pop() any {
	old := *q
	r := old[len(old)-1]
	old[len(old)-1] = nil
	*q = old[:len(old)-1]
	return r
}
