package snmp

import (
	"regexp"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// An access point says what its Wi-Fi is called. The standard has room for one name on each interface, and many makers leave even
// that empty, so some have a table of their own. Its names count if it has any, since it knows all of them.
//
// Keys are not far from some of these columns. With a GETBULK or a GETNEXT, a device also sends whatever comes after the last name. So
// here's a rule: in these tables, there's never anything but a GET for exact addresses, each of them one of the columns below in one row.
// That takes knowing the rows before. TestOnlyTheNamesAreAskedFor holds everything in this package to it.

// Private Enterprise Numbers of who makes access points with such a table, besides MikroTik.
const (
	penUbiquiti    = 41112
	penUbiquitiOld = 10002 // what they had before that
	penNetSNMP     = 8072
)

const (
	typeRadio = 71 // ieee80211

	wifiExtra = "names of Wi-Fi"
	// wifiEvery is how often an access point is asked, at most. Its rounds aren't exactly an hour apart.
	wifiEvery = 55 * time.Minute
	// alone is how long nothing else may be due after that.
	alone = 30 * time.Second
	// noWiFiFor is for how long a device isn't asked for a table that has never had a row, and after so many tries. It's no whole day, or
	// else it would be asked at the same hour each time.
	noWiFiFor, emptyTries = 17 * time.Hour, 2
	// peace is for how long it isn't asked for any after maxExtraFailures that went wrong in a row.
	peace = 24 * time.Hour
	// maxWiFi is how many rows a device is asked for in each table. An access point has up to 16 names for each radio.
	maxWiFi = 64
	// atOnce is how many values are asked for in one request.
	atOnce = 16
	// maxSSID is how many bytes a name has at most, by IEEE 802.11, and maxPort is the same for the name of an interface.
	maxSSID, maxPort = 32, 64
	// noticeable is how much longer an answer has to take than before to say anything about the device. Below that, it's the network.
	noticeable = 250 * time.Millisecond
)

// wifiTable is where names are, by the numbers of the columns. up and iface are 0 if they aren't asked for.
type wifiTable struct {
	table
	ssid, iface, up uint32
	// rows are the ones that it can have. If it's indexed, they have the numbers of interfaces. Others count from 1, without a gap.
	rows    func(l *limits) []uint32
	indexed bool
	// partial says that it has room for one name on each interface, though there can be more.
	partial bool
}

// namesOfWiFi is what's known about asking a device for them.
type namesOfWiFi struct {
	asked, rest time.Time // when that was last, if only tried, and until when it's left alone with it
	failures    int       // in a row
	// had are the tables that have ever had a row. Those are asked for again even if there's no name now: some are off at night.
	had map[string]bool
	// empty is how often the others had none, and since when they're left alone.
	empty map[string]emptyTable
}

// saidNames are the names that a table has. more is whether there can be others, and any whether it has a row, if only one that's off or has
// no name.
type saidNames struct {
	names     []*envelopev1.WifiNameRow
	more, any bool
}

type emptyTable struct {
	times int
	at    time.Time
}

func radioRows(l *limits) []uint32     { return l.numbers[:min(l.radios, maxWiFi)] }
func interfaceRows(l *limits) []uint32 { return l.numbers[:min(len(l.numbers), maxWiFi)] }

func countedRows(*limits) []uint32 {
	rows := make([]uint32, maxWiFi)
	for i := range rows {
		rows[i] = uint32(i) + 1 //nolint:gosec // up to maxWiFi
	}
	return rows
}

var (
	// IEEE802dot11-MIB: dot11DesiredSSID.
	dot11Names = wifiTable{table: mib("dot11StationConfigTable", "1.2.840.10036.1.1.1"), ssid: 9, rows: radioRows, indexed: true, partial: true}
	// UBNT-UniFi-MIB: unifiVapEssId, unifiVapName and unifiVapUp. There's one for each name on each radio.
	unifiNames = wifiTable{table: mib("unifiVapTable", "1.3.6.1.4.1.41112.1.6.1.2.1"), ssid: 6, iface: 7, up: 22, rows: countedRows}
	// MIKROTIK-MIB: mtxrWlApSsid, and mtxrWifiInterfacesSsid and mtxrWifiInterfacesName of the newer driver. A router has one or the
	// other. The newer one has the name of the interface as well.
	mikrotikNames    = wifiTable{table: mib("mtxrWlApTable", "1.3.6.1.4.1.14988.1.1.1.3.1"), ssid: 4, rows: radioRows, indexed: true}
	mikrotikNewNames = wifiTable{table: mib("mtxrWifiInterfaces", "1.3.6.1.4.1.14988.1.1.21.5.1"), ssid: 3, iface: 2, rows: interfaceRows, indexed: true}
)

// calledUniFi fits how UniFi's access points describe themselves. Some of them don't say who made them.
var calledUniFi = regexp.MustCompile(`^(UAP|U6|U7|E7|UK|U-LTE)`)

// radioLike fits what Linux and others call a radio that sends out a name, for those that say that it's Ethernet like any other.
var radioLike = regexp.MustCompile(`(?i)^(ra|rai|rax|rae|ath|wl|wlan|wifi|phy[0-9]+-ap|dot11radio)[0-9]`)

// radiosFirst returns the numbers of a device's interfaces, those of radios first, and how many of them are radios, as far as that's to be
// seen.
func radiosFirst(chunks []*envelopev1.SnapshotChunk) (numbers []uint32, radios int) {
	var others []uint32
	for _, c := range chunks {
		for _, i := range c.GetSnmpInterfaces().GetInterfaces() {
			if i.GetIfType() == typeRadio || radioLike.MatchString(i.GetIfName()) || radioLike.MatchString(i.GetIfDescr()) {
				numbers = append(numbers, i.GetIfIndex())
			} else {
				others = append(others, i.GetIfIndex())
			}
		}
	}
	return append(numbers, others...), len(numbers)
}

// wifiTables are the ones to ask a device for now, the standard's first. A device without a radio isn't asked for that one, and one whose
// interfaces take it long, or haven't been read yet, for none.
func (l *limits) wifiTables() []wifiTable {
	if l.names == nil {
		l.names = &namesOfWiFi{had: map[string]bool{}, empty: map[string]emptyTable{}}
	}
	if !l.tried || l.strained || l.firstLook || time.Now().Before(l.names.rest) {
		return nil
	}
	list := []wifiTable{dot11Names}
	switch {
	case l.enterprise == penMikroTik: // it doesn't have the standard's
		list = []wifiTable{mikrotikNames, mikrotikNewNames}
	case l.enterprise == penUbiquiti, l.enterprise == penUbiquitiOld, l.enterprise == penNetSNMP && l.uniFi:
		list = append(list, unifiNames)
	}
	return slices.DeleteFunc(list, func(t wifiTable) bool {
		e := l.names.empty[t.name]
		return e.times >= emptyTries && time.Since(e.at) < noWiFiFor || len(t.rows(l)) == 0
	})
}

// wifi reads what the Wi-Fi of an access point is called. That's a few requests, after everything else. wantsNames sees to it that it's about
// once an hour.
//
// It fails if the device doesn't answer, or not at the first try, if it answers much slower than in the rest of the round, or with what
// can't be a name. Then what's known stays. If that happens twice in a row, the device has its peace for a day, also if somebody wants it
// read anew.
func (r *reading) wifi(rows *envelopev1.SnmpSystemRows) {
	s := r.session
	tables, known := s.limits.wifiTables(), s.limits.names
	if len(tables) == 0 {
		return
	}
	before, repeated := s.speed, s.repeated
	defer func() { s.speed = before }()
	r.extra(wifiExtra, maxExtra, func(x *reading) (ok bool) {
		defer func() {
			if ok {
				known.failures = 0
			} else if known.failures++; known.failures >= maxExtraFailures && r.ctx.Err() == nil {
				known.rest, known.failures = time.Now().Add(peace), maxExtraFailures-1 // the next one that goes wrong is one too many again
			}
		}()
		// With another boot, the interfaces can have other numbers. It's asked again once those are read.
		if !x.stillUp(x.scalars(system, sysUpTime)[0]) {
			return true
		}
		var standards, makers saidNames
		found := map[string]bool{}
		for _, t := range tables {
			said, ok := x.wifiNames(t)
			if !ok || x.over() || len(x.odd) > 0 {
				return false
			}
			switch found[t.name] = said.any; {
			case !said.any:
			case t.partial:
				standards = said
			default: // MikroTik has one for each driver, and a router can have both
				makers.names, makers.more = append(makers.names, said.names...), makers.more || said.more
			}
		}
		if s.repeated > repeated || s.speed.since(before).slowerThan(before) {
			return false
		}
		for name, any := range found {
			if any {
				known.had[name] = true
				delete(known.empty, name)
			} else if !known.had[name] {
				known.empty[name] = emptyTable{known.empty[name].times + 1, time.Now()}
			}
		}
		said := makers
		if len(said.names) == 0 {
			said = standards
		}
		rows.WifiNames, rows.MoreWifiNames = said.names, &said.more
		return true
	})
}

// wifiNames reads one table. ok is whether that was all of it: a part would say that the others are gone.
func (r *reading) wifiNames(t wifiTable) (said saidNames, ok bool) {
	var list []*envelopev1.WifiNameRow
	var at []uint32 // the rows that are there
	rows := t.rows(r.session.limits)
	last, gap := false, false
	for some := range slices.Chunk(rows, atOnce) {
		for i, v := range r.values(t.table, t.ssid, some) {
			if v.missing() {
				last = !t.indexed
				continue
			}
			gap = gap || last // then nobody knows how many there are
			ssid, ok := v.bytes()
			if !ok || len(ssid) > maxSSID {
				return saidNames{}, false
			}
			list, at = append(list, &envelopev1.WifiNameRow{Ssid: ssid}), append(at, some[i])
		}
		if last {
			break
		}
	}
	said.any, said.more = len(at) > 0, t.partial || gap || len(rows) == maxWiFi && !last
	down := make([]bool, len(list))
	if t.up != 0 {
		for i, v := range r.values(t.table, t.up, at) {
			n, ok := v.uint32()
			down[i] = ok && n == 2 // TruthValue
		}
	}
	if t.iface != 0 {
		for i, v := range r.values(t.table, t.iface, at) {
			name, _ := v.text()
			if len(name) > maxPort {
				return saidNames{}, false
			}
			list[i].Interface = name
		}
	}
	for i, row := range list {
		switch {
		case down[i]:
		case len(row.Ssid) == 0:
			said.more = true // it sends out something, and doesn't say what
		default:
			if t.iface == 0 {
				row.IfIndex = &at[i]
			}
			said.names = append(said.names, row)
		}
	}
	return said, !r.over()
}

// values asks for one column in some rows, and for nothing else. What isn't there is missing.
func (r *reading) values(t table, column uint32, rows []uint32) (out []value) {
	for some := range slices.Chunk(rows, atOnce) {
		names := make([]oid.OID, len(some))
		for i, row := range some {
			names[i] = t.entry.Append(column, row)
		}
		out = append(out, r.several(names...)...)
	}
	return out
}

// pace is how long a device has taken to answer.
type pace struct {
	answers int
	took    time.Duration
}

func (p pace) since(before pace) pace { return pace{p.answers - before.answers, p.took - before.took} }

// slowerThan says whether each answer has taken more than twice as long as before, and enough longer to be noticed.
func (p pace) slowerThan(before pace) bool {
	if p.answers == 0 || before.answers == 0 {
		return false
	}
	now, was := p.took/time.Duration(p.answers), before.took/time.Duration(before.answers)
	return now > 2*was && now-was > noticeable
}
