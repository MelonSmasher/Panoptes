//go:build integration

package ingest

import (
	"cmp"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/ingest/portlog"
)

// wired is an office whose switch access-1 can be read as often as a test likes, with other ports and hosts each time.
type wired struct {
	*world
	n     *lan
	i     *Ingest
	first map[envelopev1.Method]*envelopev1.Envelope
	ports map[string]func(*envelopev1.InterfaceRow)
	quiet map[string]bool // hosts that the switch doesn't have in its table
	deaf  bool            // it doesn't hear any neighbor right now, except on its uplink
}

func newWired(t *testing.T, cfg Config, build func(*lan)) *wired {
	t.Helper()
	w := &wired{world: newWorld(t), n: office(), first: map[envelopev1.Method]*envelopev1.Envelope{}, ports: map[string]func(*envelopev1.InterfaceRow){}, quiet: map[string]bool{}}
	w.onOneDay(11 * 60)
	if build != nil {
		build(w.n)
	}
	w.i = w.ingest(t, cfg)
	// A device that's seen is indexed again every 15 minutes anyway, for its last_seen. That would hide whether anything else has it done.
	var err error
	if w.i.engine, err = identity.New(identity.Config{NewID: db.NewID, ClockTolerance: clockTolerance, LastSeenStep: 1000 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	w.n.register(t, w.world, "core-1", "access-1")
	w.look(t)
	return w
}

// look has the eye read the switches for real. What it says is what the next readings are made of.
func (w *wired) look(t *testing.T) {
	t.Helper()
	for _, e := range w.n.read(t, w.world, w.at(0), "access-1") {
		w.first[e.GetSnapshot().GetHeader().GetMethod()] = e
	}
	w.one(t, w.i, w.n.read(t, w.world, w.at(0), "core-1")...)
}

func (w *wired) read(t *testing.T, m float64, methods ...envelopev1.Method) {
	t.Helper()
	for i, method := range methods {
		at := w.at(m).Add(time.Duration(i) * time.Second)
		env := w.message("east", envelopev1.Kind_KIND_SNAPSHOT, at.Add(time.Second))
		c := proto.CloneOf(w.first[method].GetSnapshot())
		c.Header.SnapshotId, c.Header.StartedAt, c.Header.CompletedAt = "s"+env.GetMessageId(), timestamppb.New(at), timestamppb.New(at.Add(time.Second))
		if rows := c.GetSnmpInterfaces(); rows != nil {
			rows.UpTime, rows.UpTimeReadAfter = proto.Uint32(uint32((m+100*24*60)*6000)), proto.Uint32(0)
			for _, r := range rows.Interfaces {
				if change := w.ports[r.GetIfName()]; change != nil {
					change(r)
				}
			}
		}
		if rows := c.GetSnmpFdb(); rows != nil {
			rows.Entries = slices.DeleteFunc(rows.Entries, func(e *envelopev1.FdbRow) bool { return w.quiet[fmt.Sprintf("%x", e.GetMac())] })
		}
		if rows := c.GetSnmpLldp(); rows != nil && w.deaf {
			rows.Neighbors = slices.DeleteFunc(rows.Neighbors, func(n *envelopev1.LldpNeighborRow) bool { return n.GetLocalPortNum() != 7 })
		}
		env.Payload = &envelopev1.Envelope_Snapshot{Snapshot: c}
		w.one(t, w.i, env)
	}
}

func (w *wired) hush(quiet bool, macs ...string) {
	for _, m := range macs {
		w.quiet[strings.ReplaceAll(m, ":", "")] = quiet
	}
}

// port says how a port is from now on.
func (w *wired) port(name string, oper envelopev1.InterfaceOperStatus, mbits uint64, mode envelopev1.InterfaceDuplex, alias string) {
	w.ports[name] = func(r *envelopev1.InterfaceRow) {
		r.OperStatus, r.SpeedBps, r.Duplex, r.IfAlias = oper.Enum(), proto.Uint64(mbits*1_000_000), mode.Enum(), proto.String(alias)
	}
}

const (
	half    = envelopev1.InterfaceDuplex_INTERFACE_DUPLEX_HALF
	full    = envelopev1.InterfaceDuplex_INTERFACE_DUPLEX_FULL
	unknown = envelopev1.InterfaceDuplex_INTERFACE_DUPLEX_UNKNOWN
)

type indexed struct {
	version int64
	doc     string
}

// index is what the search index says about how things run, as far as this package has a say in it, by MAC address or by the name
// of the switch.
func (w *wired) index(t *testing.T) map[string]indexed {
	t.Helper()
	rows := w.query(t, `SELECT device_id AS a, coalesce((SELECT i.name FROM infrastructure_devices i WHERE i.device_id = d.device_id), (SELECT min(m.mac::text) FROM device_macs m WHERE m.device_id = d.device_id)) AS b
		FROM devices d WHERE status NOT IN ('merged', 'retired')`)
	names, keys := map[string]string{}, []indexer.Key{}
	for _, r := range rows {
		id, name, _ := strings.Cut(r, " ")
		names[id], keys = name, append(keys, indexer.Key{OrgID: "acme", DeviceID: id})
	}
	devices, err := indexer.NewPostgres(w.pool).Devices(t.Context(), keys)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]indexed{}
	for _, d := range devices {
		doc := indexer.Project(d)
		var at []string
		for _, l := range doc.Locations {
			raw, _ := json.Marshal(l.Port)
			at = append(at, l.Switch.Port+" "+string(raw))
		}
		if doc.SNMP != nil && !doc.SNMP.StartedAt.IsZero() {
			at = append(at, "since "+strconv.FormatFloat(doc.SNMP.StartedAt.Sub(w.at(0)).Minutes(), 'f', 0, 64))
		}
		out[names[d.DeviceID]] = indexed{d.Version, strings.Join(at, ", ")}
	}
	return out
}

// whoHears says who has another version than before, by name.
func whoHears(before, after map[string]indexed) string {
	var list []string
	for name, x := range after {
		if x.version != before[name].version {
			list = append(list, name)
		}
	}
	slices.Sort(list)
	return strings.Join(list, " ")
}

func anyOf[T any](rnd *rand.Rand, list []T) T { return list[rnd.IntN(len(list))] }

var everyMethod = []envelopev1.Method{envelopev1.Method_METHOD_SNMP_SYSTEM, interfaces, envelopev1.Method_METHOD_SNMP_ADDRESSES, lldp, fdb}

// The index has how the port runs that a device is on. It hears of it if that changes, and otherwise of nothing at all.
func TestIntegrationHowPortsRunGetsIntoTheIndex(t *testing.T) {
	t.Parallel()
	w := newWired(t, Config{}, func(n *lan) {
		n.plug(printer, "access-1", 3, 30)
		n.boxes["ap"] = &box{name: "ap", number: 9, says: isAP}
		n.connect("access-1", 5, "ap", 1)
		n.plug("02:00:5e:09:00:00", "ap", 0, 30) // the access point's own address
		n.plug(mobile, "ap", 2, 30)
	})
	const ap = "02:00:5e:09:00:00"
	w.port("0/1", upNow, 1000, full, "Room 2.114")
	w.port("0/3", upNow, 10, half, "")
	w.port("0/5", upNow, 100, full, "Hall")
	w.read(t, 1, everyMethod...)
	w.read(t, 5, fdb)
	is := w.index(t)
	want := func(m float64, what string, who string, docs map[string]string) {
		t.Helper()
		now := w.index(t)
		if got := whoHears(is, now); got != who {
			t.Errorf("minute %v, %s: %q hear of it, want %q", m, what, got, who)
		}
		for name, doc := range docs {
			if now[name].doc != doc {
				t.Errorf("minute %v, %s: of %s, the index has %s, want %s", m, what, name, now[name].doc, doc)
			}
		}
		is = now
	}
	want(5, "at first", "", map[string]string{
		pc: `0/1 {"speed":1000,"duplex":"full","description":"Room 2.114"}`, printer: `0/3 {"speed":10,"duplex":"half"}`, pc2: `0/2 {"speed":1000}`,
		ap: `0/5 {"speed":100,"duplex":"full","description":"Hall"}`, mobile: `0/5 null`, "access-1": "since -144000",
	})
	w.read(t, 15, everyMethod...)
	w.read(t, 30, everyMethod...)
	want(30, "nothing has changed", "", nil)

	// It isn't asked about the mode every time, and a port that's as it was isn't news.
	w.ports["0/3"] = func(r *envelopev1.InterfaceRow) { r.SpeedBps = proto.Uint64(10_000_000) }
	w.read(t, 45, interfaces)
	want(45, "nobody asked about the mode", "", map[string]string{printer: `0/3 {"speed":10,"duplex":"half"}`})

	w.port("0/1", upNow, 100, half, "Room 2.115")
	w.read(t, 60, everyMethod...)
	want(60, "a slower port", pc, map[string]string{pc: `0/1 {"speed":100,"duplex":"half","description":"Room 2.115"}`})
	w.port("0/5", upNow, 1000, full, "Hall")
	w.read(t, 75, interfaces)
	want(75, "an access point's port", strings.Join([]string{mobile, ap}, " "), map[string]string{ap: `0/5 {"speed":1000,"duplex":"full","description":"Hall"}`, mobile: `0/5 null`})

	// A printer says something once an hour. That's no news either way.
	for m := 80.0; m < 120; m += 10 {
		w.hush(true, printer)
		w.read(t, m, fdb)
		want(m, "it's quiet", "", map[string]string{printer: `0/3 {"speed":10,"duplex":"half"}`})
		w.hush(false, printer)
		w.read(t, m+5, fdb)
		want(m+5, "it says something", "", nil)
	}

	// It's unplugged. The switch still says how fast the port could be.
	w.hush(true, printer)
	w.port("0/3", downNow, 1000, unknown, "Copy room")
	w.read(t, 130, interfaces, fdb)
	want(130, "it's unplugged", printer, map[string]string{printer: `0/3 {"description":"Copy room"}`})
	w.port("0/3", downNow, 10, unknown, "Copy room")
	w.read(t, 145, interfaces, fdb)
	want(145, "a port that's down says something else", "", nil)

	// Something else is there now.
	w.n.plug(pc3, "access-1", 3, 30)
	w.look(t)
	w.port("0/3", upNow, 2500, full, "Copy room")
	w.read(t, 160, interfaces)
	is = w.index(t)
	if got := is[printer].doc; got != `0/3 {"description":"Copy room"}` {
		t.Errorf("somebody else is on its port, and the printer's is %s", got)
	}
	w.read(t, 165, fdb)
	w.read(t, 180, interfaces, fdb)
	is = w.index(t)
	want(180, "somebody else is there", "", map[string]string{printer: `0/3 {"description":"Copy room"}`, pc3: `0/3 {"speed":2500,"duplex":"full","description":"Copy room"}`})
	// They take turns, on a small switch that nobody sees.
	w.hush(false, printer)
	w.read(t, 185, fdb)
	want(185, "the printer is back", printer, map[string]string{printer: `0/3 {"speed":2500,"duplex":"full","description":"Copy room"}`})

	// The cable was out for a moment, and only one of them has said something since.
	w.hush(true, printer)
	w.read(t, 190, fdb)
	want(190, "it's quiet again", "", nil)
	w.ports["0/3"] = func(r *envelopev1.InterfaceRow) {
		r.OperStatus, r.SpeedBps, r.Duplex, r.IfAlias, r.LastChange = upNow.Enum(), proto.Uint64(2_500_000_000), full.Enum(), proto.String("Copy room"), proto.Uint32(uint32((200+100*24*60)*6000))
	}
	w.read(t, 210, interfaces, fdb)
	want(210, "the link has come up again", printer, map[string]string{printer: `0/3 {"description":"Copy room"}`, pc3: `0/3 {"speed":2500,"duplex":"full","description":"Copy room"}`})
	w.read(t, 225, interfaces, fdb)
	want(225, "nothing after that", "", nil)

	// There's a small switch in between now that nobody reads. How the port runs is about that one.
	w.n.boxes["shelf"] = &box{name: "shelf", number: 10, says: isSwitch}
	w.n.connect("access-1", 1, "shelf", 1)
	w.n.plug(pc, "shelf", 2, 30)
	w.look(t)
	w.read(t, 240, lldp, fdb)
	want(240, "a switch is in between", pc, map[string]string{pc: "0/1 null"})
	w.read(t, 255, everyMethod...)
	want(255, "it's still there", "", map[string]string{pc: "0/1 null"})

	// A phone gets there while that's so. When the switch is taken away, the PC is known to have been plugged in there itself
	// before. Of the phone, nobody knows that until it's back after a while.
	w.n.plug(desk, "shelf", 3, 30)
	w.look(t)
	w.read(t, 270, everyMethod...)
	w.read(t, 285, everyMethod...)
	delete(w.n.boxes, "shelf")
	w.n.cables = w.n.cables[:len(w.n.cables)-1]
	w.n.plug(pc, "access-1", 1, 30)
	w.n.plug(desk, "access-1", 1, 30)
	w.look(t)
	w.hush(true, desk)
	for m := 300.0; m <= 420; m += 15 {
		w.read(t, m, everyMethod...)
	}
	w.want(t, "the port", `SELECT leads_on AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name = '0/1'`, "false")
	const runs = `0/1 {"speed":100,"duplex":"half","description":"Room 2.115"}`
	if is = w.index(t); is[pc].doc != runs || is[desk].doc != "0/1 null" {
		t.Errorf("without the switch, the index has %s of the PC, and %s of the phone", is[pc].doc, is[desk].doc)
	}
	w.hush(false, desk)
	w.read(t, 435, fdb)
	want(435, "the phone is plugged in there itself now", desk, map[string]string{pc: runs, desk: runs})

	// Out of service, nobody knows how long it's been running. It's a device like any other then, on a port of the other switch.
	w.exec(t, `UPDATE infrastructure_devices SET out_of_service_at = $1 WHERE infrastructure_device_id = 'access-1'`, w.at(436))
	for _, m := range []float64{437, 438} {
		if err := w.i.reviewSwitches(t.Context(), "acme", w.at(m)); err != nil {
			t.Fatal(err)
		}
	}
	if got := w.index(t)["access-1"]; got.doc != `0/8 {"speed":1000}` || got.version == is["access-1"].version {
		t.Errorf("out of service, the switch is %s, at version %d, and it was at %d", got.doc, got.version, is["access-1"].version)
	}
}

// The index has how many errors a port had in the last days. It hears of new ones, and of those that are too old by now, and only for whoever
// is plugged in there.
func TestIntegrationErrorsGetIntoTheIndex(t *testing.T) {
	t.Parallel()
	w := newWired(t, Config{}, func(n *lan) {
		n.plug(printer, "access-1", 3, 30)
		n.boxes["ap"] = &box{name: "ap", number: 9, says: isAP}
		n.connect("access-1", 5, "ap", 1)
		n.plug("02:00:5e:09:00:00", "ap", 0, 30) // the access point's own address
		n.plug(mobile, "ap", 2, 30)
	})
	const ap = "02:00:5e:09:00:00"
	count := map[string]uint32{"0/1": 5_000, "0/3": 7, "0/5": 0}
	for name := range count {
		w.ports[name] = func(r *envelopev1.InterfaceRow) {
			r.OperStatus, r.SpeedBps, r.Duplex = upNow.Enum(), proto.Uint64(1_000_000_000), full.Enum()
			r.InErrors, r.OutErrors = proto.Uint32(count[name]), proto.Uint32(0)
		}
	}
	w.read(t, 1, everyMethod...)
	w.read(t, 5, fdb)
	is := w.index(t)
	want := func(what, who string, docs map[string]string) {
		t.Helper()
		now := w.index(t)
		if got := whoHears(is, now); got != who {
			t.Errorf("%s: %q hear of it, want %q", what, got, who)
		}
		for name, doc := range docs {
			if now[name].doc != doc {
				t.Errorf("%s: of %s, the index has %s, want %s", what, name, now[name].doc, doc)
			}
		}
		is = now
	}
	const plain = ` {"speed":1000,"duplex":"full"}`
	want("nobody knows yet since when", "", map[string]string{pc: "0/1" + plain, printer: "0/3" + plain, ap: "0/5" + plain, mobile: "0/5 null"})
	w.read(t, 61, everyMethod...)
	want("no new ones", "", nil)
	count["0/1"] += 1_240
	w.read(t, 121, interfaces)
	want("a worn cable", pc, map[string]string{pc: `0/1 {"speed":1000,"duplex":"full","errors":1240}`, printer: "0/3" + plain})
	w.read(t, 181, interfaces)
	want("nothing more", "", nil)
	count["0/1"], count["0/5"] = count["0/1"]+10, 30
	w.read(t, 241, interfaces)
	want("two of them, and one is an access point's", strings.Join([]string{pc, ap}, " "), map[string]string{pc: `0/1 {"speed":1000,"duplex":"full","errors":1250}`, ap: `0/5 {"speed":1000,"duplex":"full","errors":30}`, mobile: "0/5 null"})

	// Every day, one drops out. Nothing else happens then.
	age := func(m float64) {
		t.Helper()
		if err := w.i.ageErrors(t.Context(), "acme", w.at(m)); err != nil {
			t.Fatal(err)
		}
	}
	age(242) // after the start, with nothing that's old
	want("none is too old", "", nil)
	w.exec(t, `UPDATE port_errors SET day = day - 7 WHERE port = '0/1'`)
	w.i.aged = nil
	age(243)
	want("those of one port are too old", pc, map[string]string{pc: "0/1" + plain, ap: `0/5 {"speed":1000,"duplex":"full","errors":30}`})
	age(244)
	want("once a day is enough", "", nil)
	// It hasn't run for two days. What dropped out on either of them counts: the access point's yesterday, and the PC's today.
	w.exec(t, `UPDATE port_errors SET day = day - 8 WHERE port = '0/5'`)
	w.i.aged["acme"] = w.at(245).UTC().Truncate(daily).AddDate(0, 0, -2)
	age(245)
	want("after two days without it", strings.Join([]string{pc, ap}, " "), map[string]string{ap: "0/5" + plain})
}

// Whatever happens on a switch, no device has something in the index that isn't so any more: if its document is another one, it
// has another version.
func TestIntegrationPropertyHowPortsRun(t *testing.T) {
	t.Parallel()
	seed := uint64(time.Now().UnixNano()) //nolint:gosec // any number will do
	if s := os.Getenv("PANOPTES_SEED"); s != "" {
		seed, _ = strconv.ParseUint(s, 10, 64)
	}
	rnd := rand.New(rand.NewPCG(seed, 1)) //nolint:gosec // not a secret
	hosts := []string{pc, pc2, pc3, printer, desk, mobile}
	w := newWired(t, Config{}, func(n *lan) {
		n.boxes["access-1"].lag = []int{5, 6}
		n.hosts = map[string]*plugged{}
		for i, h := range hosts {
			n.plug(h, "access-1", 1+i%5, 30)
		}
		// Two of them are behind a switch that nobody reads, and that only announces itself at times.
		n.boxes["shelf"] = &box{name: "shelf", number: 10, says: isSwitch}
		n.connect("access-1", 4, "shelf", 1)
		n.plug(printer, "shelf", 2, 30)
		n.plug(mobile2, "shelf", 3, 30)
	})
	hosts = append(hosts, mobile2)
	w.read(t, 1, everyMethod...)
	w.read(t, 2, fdb)
	before, needless, readings := w.index(t), 0, 0
	changed := map[string]float64{}
	for m := 10.0; m < 600; m += 5 {
		name := anyOf(rnd, []string{"0/1", "0/2", "0/3", "0/4", "0/5", "0/6", "lag1"})
		if rnd.IntN(3) == 0 {
			oper, mbits, mode, alias := anyOf(rnd, []envelopev1.InterfaceOperStatus{upNow, upNow, downNow}), anyOf(rnd, []uint64{0, 10, 100, 1000}), anyOf(rnd, []envelopev1.InterfaceDuplex{unknown, half, full}), anyOf(rnd, []string{"", "Hall", "Lab"})
			if rnd.IntN(2) == 0 {
				changed[name] = m - 5*rnd.Float64()
			}
			at := changed[name]
			w.ports[name] = func(r *envelopev1.InterfaceRow) {
				r.OperStatus, r.SpeedBps, r.IfAlias = oper.Enum(), proto.Uint64(mbits*1_000_000), proto.String(alias)
				if r.Duplex = nil; mbits != 100 {
					r.Duplex = mode.Enum()
				}
				if at > 0 {
					r.LastChange = proto.Uint32(uint32((at + 100*24*60) * 6000))
				}
			}
		}
		w.hush(rnd.IntN(2) == 0, anyOf(rnd, hosts))
		w.deaf = w.deaf != (rnd.IntN(8) == 0)
		w.read(t, m, anyOf(rnd, [][]envelopev1.Method{{interfaces}, {fdb}, {fdb}, {interfaces, fdb}, {fdb, interfaces}, {lldp}, {lldp, fdb}})...)
		readings++
		after := w.index(t)
		for who, x := range after {
			switch b := before[who]; {
			case x.version == b.version && x.doc != b.doc:
				t.Fatalf("seed %d, minute %v: the index still has\n%s\nof %s, and it's\n%s", seed, m, b.doc, who, x.doc)
			case x.version != b.version && x.doc == b.doc:
				needless++
			}
		}
		before = after
	}
	// The members of a LAG, and who's only passing, can't always be told apart from news.
	if most := readings / 2; needless > most {
		t.Errorf("seed %d: %d times, a device was indexed again and nothing was different, in %d readings", seed, needless, readings)
	}
}

// A counter that starts over after 497 days isn't a switch that does.
func TestIntegrationUptimeGoesOn(t *testing.T) {
	t.Parallel()
	w := newWired(t, Config{}, nil)
	read := func(m float64, ticks uint32, engine *uint32) {
		t.Helper()
		env := w.message("east", envelopev1.Kind_KIND_SNAPSHOT, w.at(m).Add(time.Second))
		c := proto.CloneOf(w.first[interfaces].GetSnapshot())
		c.Header.SnapshotId, c.Header.StartedAt, c.Header.CompletedAt = "s"+env.GetMessageId(), timestamppb.New(w.at(m)), timestamppb.New(w.at(m).Add(time.Second))
		c.GetSnmpInterfaces().UpTime, c.GetSnmpInterfaces().UpTimeReadAfter, c.GetSnmpInterfaces().EngineTime = &ticks, proto.Uint32(0), engine
		env.Payload = &envelopev1.Envelope_Snapshot{Snapshot: c}
		w.one(t, w.i, env)
	}
	w.read(t, 1, everyMethod...)
	version := w.index(t)["access-1"].version
	since := func(what, want string, news bool) {
		t.Helper()
		is := w.index(t)["access-1"]
		if is.doc != want {
			t.Errorf("%s: %s, want %s", what, is.doc, want)
		}
		if heard := is.version != version; heard != news {
			t.Errorf("%s: that it's indexed again is %t, want %t", what, heard, news)
		}
		version = is.version
	}
	const perMinute = 6000
	start := strconv.FormatFloat(15-float64(1<<32)/perMinute, 'f', 0, 64) // 497 days ago
	read(10, 1<<32-5*perMinute, nil)
	since("shortly before", "since "+start, true)
	read(20, 5*perMinute, nil)
	since("shortly after", "since "+start, false)
	read(35, 20*perMinute, nil)
	since("a while later", "since "+start, false)
	read(50, 3*perMinute, proto.Uint32(3*60))
	since("a restart, by both of its clocks", "since 47", true)
	if d := portlog.ReadClock(&envelopev1.SnmpInterfacesRows{}, w.at(0), w.at(0)); !d.Started().IsZero() || d.SameStart(w.at(0)) {
		t.Error("a switch that doesn't say has a start")
	}
}

// Thousands of ports are read every hour, and nothing about them has changed: then nobody hears of anything. It says how long a
// reading takes, for comparing it with one from before.
func TestIntegrationManyPortsWithoutNews(t *testing.T) {
	t.Parallel()
	w := newWired(t, Config{}, nil)
	const ports = 500
	base := w.first[interfaces].GetSnapshot().GetSnmpInterfaces()
	table := w.first[fdb].GetSnapshot().GetSnmpFdb()
	one, entry := proto.CloneOf(base.Interfaces[0]), proto.CloneOf(table.Entries[0])
	for n := range ports {
		row := proto.CloneOf(one)
		row.IfIndex, row.IfName, row.Mac = uint32(1000+n), proto.String(fmt.Sprintf("1/%d", n)), []byte{2, 0, 0x5e, 7, byte(n >> 8), byte(n)}
		row.SpeedBps, row.Duplex, row.IfAlias = proto.Uint64(cmp.Or(uint64(n%3)*10, 1000)*1_000_000), full.Enum(), proto.String(fmt.Sprintf("Room %d", n))
		base.Interfaces = append(base.Interfaces, row)
		table.BridgePorts = append(table.BridgePorts, &envelopev1.BridgePortRow{BridgePort: uint32(1000 + n), IfIndex: uint32(1000 + n)})
		e := proto.CloneOf(entry)
		e.Mac, e.BridgePort = []byte{0, 0, 0x5e, 0, byte(0x60 + n>>8), byte(n)}, proto.Uint32(uint32(1000+n))
		table.Entries = append(table.Entries, e)
	}
	w.read(t, 1, everyMethod...)
	w.read(t, 5, fdb)
	w.read(t, 10, everyMethod...)
	count := `SELECT count(*) AS a FROM outbox WHERE subject LIKE 'idx.%'`
	was := w.query(t, count)
	began := time.Now()
	const readings = 10
	for n := range readings {
		w.read(t, float64(20+n), interfaces)
	}
	t.Logf("%d readings of %d ports: %v each", readings, ports, time.Since(began)/readings)
	if is := w.query(t, count); !slices.Equal(was, is) {
		t.Errorf("without any news, %s triggers became %s", was, is)
	}
	if n := w.query(t, `SELECT count(*) AS a FROM locations WHERE port LIKE '1/%'`)[0]; n != strconv.Itoa(ports) {
		t.Fatalf("%s hosts are on the ports", n)
	}
	// Nor does anybody hear of ports that have as many errors as before.
	errors := func(n string, count uint32) {
		w.ports[n] = func(r *envelopev1.InterfaceRow) { r.InErrors, r.OutErrors = proto.Uint32(count), proto.Uint32(0) }
	}
	for n := range ports {
		errors(fmt.Sprintf("1/%d", n), 70)
	}
	for _, m := range []float64{30, 90, 150} {
		w.read(t, m, interfaces)
	}
	if is := w.query(t, count); !slices.Equal(was, is) {
		t.Errorf("without any new errors, %s triggers became %s", was, is)
	}
	errors("1/9", 75)
	w.read(t, 210, interfaces)
	if is := w.query(t, `SELECT count(*) - `+was[0]+` AS a FROM outbox WHERE subject LIKE 'idx.%'`); !slices.Equal(is, []string{"1"}) {
		t.Errorf("one port has new errors, and %s devices are indexed again", is)
	}
	was = w.query(t, count)
	w.port("1/7", upNow, 10, half, "Room 7")
	w.read(t, 220, interfaces)
	if is := w.query(t, `SELECT count(*) - `+was[0]+` AS a FROM outbox WHERE subject LIKE 'idx.%'`); !slices.Equal(is, []string{"1"}) {
		t.Errorf("one port runs differently, and %s devices are indexed again", is)
	}
}
