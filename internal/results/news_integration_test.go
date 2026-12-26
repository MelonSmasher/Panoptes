//go:build integration

package results

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

// These tests are about what people hear of, and what they don't: which services are news.

const (
	home   = "192.0.2.10"
	office = "192.0.2.20"
	v6     = "2001:db8::10"
)

// ports is what's open at an address.
type ports = map[uint16]*enrichv1.Service

var (
	redis  = &enrichv1.Service{Protocol: "redis", Access: enrichv1.Access_ACCESS_OPEN}
	telnet = &enrichv1.Service{Protocol: "telnet"}
	// probed are the ports that look asks about: two common ones, a database, and one that's unusual.
	probed = []uint16{22, 443, 6379, 23}
	// asleep is what's open at an address whose host doesn't answer anything.
	asleep = ports{0: nil}
)

// look looks at all addresses of a device, and applies what that found. A complete look says of the
// probed ports that aren't open that they're closed. The worker doesn't get to the addresses in refused.
func (w *world) look(device string, outcome enrichv1.JobOutcome, open map[string]ports, refused ...string) {
	w.t.Helper()
	w.step(time.Minute)
	j := w.ask(device, "lan")
	w.step(time.Minute)
	var res *contract.Result
	for i, t := range j.GetTargets() {
		addr, _ := contract.Addr(t.GetIp())
		there := open[addr.String()]
		var closed, silent []uint16
		if _, ok := there[0]; ok {
			there, silent = nil, probed
		}
		for _, p := range probed {
			if outcome == complete && silent == nil && there[p] == nil {
				closed = append(closed, p)
			}
		}
		one := w.found(j, i, outcome, there, closed, silent)
		if slices.Contains(refused, addr.String()) {
			one.Targets[0] = &enrichv1.TargetResult{Ip: t.GetIp(), Generation: t.GetGeneration(), Refusal: enrichv1.TargetRefusal_TARGET_REFUSAL_UNREACHABLE}
		}
		if res == nil {
			res = one
		} else {
			res.Targets = append(res.Targets, one.GetTargets()...)
		}
	}
	w.apply(res)
	w.clean()
}

// move takes all addresses from a device, and gives it these. It's there for a while then.
func (w *world) move(device string, to ...string) {
	w.t.Helper()
	w.step(time.Minute)
	w.exec(`UPDATE bindings SET closed_at = $2, close_reason = 'absent', relevant_until = $2 WHERE org_id = 'acme' AND device_id = $1 AND closed_at IS NULL`, device, w.now)
	for _, ip := range to {
		w.bind(device, "lan", ip)
	}
	w.clean()
	w.step(booted)
}

// ear hears each event about a service once.
type ear struct {
	w     *world
	heard []string
}

// news returns what's new about the services of a device since the last time, without what's baseline.
func (e *ear) news(device string) (list []string) {
	e.w.t.Helper()
	e.w.tellClosings()
	rows, _ := e.w.pool.Query(e.w.t.Context(), `SELECT event_id, type, event FROM events
		WHERE device_id = $1 AND type LIKE 'service.%' AND NOT baseline AND NOT event_id = ANY($2)`, device, append([]string{}, e.heard...))
	var id, typ string
	var b []byte
	if _, err := pgx.ForEachRow(rows, []any{&id, &typ, &b}, func() error {
		ev := &eventsv1.Event{}
		if err := proto.Unmarshal(b, ev); err != nil {
			return err
		}
		var about interface {
			GetIp() []byte
			GetPort() uint32
		}
		switch d := ev.GetDetail().(type) {
		case *eventsv1.Event_ServiceOpened:
			about = d.ServiceOpened
		case *eventsv1.Event_ServiceClosed:
			about = d.ServiceClosed
		case *eventsv1.Event_ServiceUncommon:
			about = d.ServiceUncommon
		case *eventsv1.Event_ServiceDatabaseOpen:
			about = d.ServiceDatabaseOpen
		case *eventsv1.Event_ServiceCertExpiring:
			about = d.ServiceCertExpiring
		case *eventsv1.Event_ServiceCertChanged:
			about = d.ServiceCertChanged
		case *eventsv1.Event_ServiceHostkeyChanged:
			about = d.ServiceHostkeyChanged
		default:
			return fmt.Errorf("an event that the test doesn't know: %s", typ)
		}
		addr, _ := contract.Addr(about.GetIp())
		e.heard, list = append(e.heard, id), append(list, fmt.Sprintf("%s %s %d", typ[len("service."):], addr, about.GetPort()))
		return nil
	}); err != nil {
		e.w.t.Fatal(err)
	}
	slices.Sort(list)
	return list
}

func (e *ear) want(what, device string, want ...string) {
	e.w.t.Helper()
	if got := e.news(device); !slices.Equal(got, want) {
		e.w.t.Errorf("%s: heard %q, want %q", what, got, want)
	}
}

// newcomer adds a device that has been plugged in a while ago.
func (w *world) newcomer(id string, addresses ...string) *ear {
	w.t.Helper()
	w.device(id)
	w.arrives(id, false)
	for _, ip := range addresses {
		w.bind(id, "lan", ip)
	}
	w.step(booted)
	return &ear{w: w}
}

// A device that goes back and forth between two addresses isn't new at each of them again and again.
func TestIntegrationBetweenTwoAddresses(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	e := w.newcomer("d1", home)
	has := ports{22: ssh("9.6"), 443: secure(w, 1, 5*day), 6379: redis}
	both := map[string]ports{home: has, office: has}
	w.look("d1", complete, both)
	e.want("a new device", "d1", "database_open "+home+" 6379")
	for i := range 3 {
		w.move("d1", office)
		w.look("d1", complete, both)
		e.want(fmt.Sprintf("at the office, time %d", i+1), "d1")
		w.move("d1", home)
		w.look("d1", complete, both)
		e.want(fmt.Sprintf("back home, time %d", i+1), "d1")
	}
	w.want("since when", `SELECT port, first_seen < now - interval '10 minutes', device_id FROM active_services, (SELECT max(last_seen) AS now FROM active_services) n ORDER BY port`,
		"22 true d1", "443 true d1", "6379 true d1")
	if list := w.told("d1", "service.cert_expiring"); len(list) != 2 || !list[0].GetFirstScan() || !list[1].GetBaseline() || list[1].GetFirstScan() {
		t.Errorf("want one warning for each address, and only the one from home from the first scan: %v", list)
	}

	// Only what has really changed is news.
	w.move("d1", office)
	w.look("d1", complete, both)
	w.move("d1", home)
	changed := map[string]ports{home: {443: secure(w, 2, 300*day), 6379: redis, 23: telnet}, office: has}
	w.look("d1", complete, changed)
	e.want("changed while it was away", "d1", "cert_changed "+home+" 443", "closed "+home+" 22", "opened "+home+" 23", "uncommon "+home+" 23")
	w.move("d1", office)
	w.look("d1", complete, changed)
	w.move("d1", home)
	w.look("d1", complete, changed)
	e.want("and back once more", "d1")
}

// While a device is away, someone else has its address.
func TestIntegrationSomeoneElseInBetween(t *testing.T) {
	t.Parallel()
	for name, meanwhile := range map[string]func(*world){
		"nobody looks":  func(*world) {},
		"a look":        func(w *world) { w.look("d2", complete, map[string]ports{home: {22: ssh("8.0"), 443: {}}}) },
		"half a look":   func(w *world) { w.look("d2", cutShort, map[string]ports{home: {22: ssh("8.0")}}) },
		"a silent host": func(w *world) { w.look("d2", complete, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			e := w.newcomer("d1", home)
			w.look("d1", complete, map[string]ports{home: {22: ssh("9.6"), 443: secure(w, 1, 5*day)}})
			w.move("d1")
			w.newcomer("d2", home)
			w.clean()
			meanwhile(w)
			e.want("so far", "d1")
			w.move("d2")
			w.move("d1", home)
			w.look("d1", complete, map[string]ports{home: {22: ssh("9.6"), 443: secure(w, 1, 5*day), 23: telnet}})
			e.want("a port that opened while it was away", "d1", "opened "+home+" 23", "uncommon "+home+" 23")
			w.look("d1", complete, map[string]ports{home: {22: ssh("9.6"), 23: telnet}})
			e.want("another one that closed", "d1", "closed "+home+" 443")
		})
	}

	// Nobody has ever looked at the device completely, so that's still to come.
	w := newWorld(t, Config{})
	e := w.newcomer("d1", home)
	w.look("d1", cutShort, map[string]ports{home: {22: ssh("9.6")}})
	w.move("d1")
	w.newcomer("d2", home)
	w.look("d2", complete, nil)
	w.move("d2")
	w.move("d1", home)
	w.look("d1", complete, map[string]ports{home: {22: ssh("9.6"), 23: telnet}})
	e.want("the first complete look", "d1")
}

// A device with two addresses loses one for a while.
func TestIntegrationAnAddressThatComesAndGoes(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	e := w.newcomer("d1", home, v6)
	open := map[string]ports{home: {22: ssh("9.6"), 6379: redis}, v6: {22: ssh("9.6"), 6379: redis}}
	w.look("d1", complete, open)
	e.want("one database, at two addresses", "d1", "database_open "+v6+" 6379")
	for range 2 {
		w.step(time.Minute)
		w.unbind("lan", home)
		w.clean()
		w.look("d1", complete, open)
		w.want("what's left", `SELECT host(ip), port FROM active_services ORDER BY port`, v6+" 22", v6+" 6379")
		w.bind("d1", "lan", home)
		w.look("d1", complete, open)
		w.want("all of it", `SELECT count(*) FROM active_services`, "4")
		e.want("nothing has changed", "d1")
	}
}

// A database that's open to anyone is news if its device is, whichever address it's found at. But it's
// news only once.
func TestIntegrationADatabaseOnANewDevice(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	db := ports{22: ssh("9.6"), 6379: redis}

	e := w.newcomer("d1", v6)
	w.look("d1", complete, map[string]ports{v6: {22: ssh("9.6")}})
	w.bind("d1", "lan", home)
	w.look("d1", complete, map[string]ports{v6: {22: ssh("9.6")}, home: db})
	e.want("only at the address that was found later", "d1", "database_open "+home+" 6379")
	w.move("d1", office)
	w.look("d1", complete, map[string]ports{office: db})
	e.want("a known one at a new address", "d1")
	mongo := &enrichv1.Service{Protocol: "mongodb", Access: enrichv1.Access_ACCESS_OPEN}
	w.move("d1", "192.0.2.30")
	w.look("d1", complete, map[string]ports{"192.0.2.30": {6379: redis, 27017: mongo}})
	e.want("another one at a new address", "d1", "database_open 192.0.2.30 27017")

	e = w.newcomer("d2", "192.0.2.40")
	w.look("d2", complete, nil, "192.0.2.40")
	w.look("d2", complete, map[string]ports{"192.0.2.40": db})
	e.want("the first time that the worker gets there", "d2", "database_open 192.0.2.40 6379")

	w.device("d3")
	w.arrives("d3", true)
	w.bind("d3", "lan", "192.0.2.50")
	w.look("d3", complete, map[string]ports{"192.0.2.50": {22: ssh("9.6"), 27017: mongo}})
	e.want("a device that was there from the start", "d3")
	w.move("d3", "192.0.2.51")
	w.look("d3", complete, map[string]ports{"192.0.2.51": {22: ssh("9.6"), 27017: mongo, 6379: redis}})
	e.want("its first redis, at a new address", "d3", "database_open 192.0.2.51 6379")
}

// Something that has just been plugged in is scanned at once, perhaps before it has booted. So there's
// another look soon, and what that one finds was there from the start as well.
func TestIntegrationADeviceThatBoots(t *testing.T) {
	t.Parallel()
	const (
		first = `SELECT first_looked_at IS NOT NULL FROM enriched_addresses ORDER BY ip DESC LIMIT 1`
		due   = `SELECT due_at - max(opened_at) FROM enrichment_schedule, bindings WHERE closed_at IS NULL GROUP BY due_at`
	)
	up := ports{22: ssh("9.6"), 23: telnet, 6379: redis}
	open := func(p ports) map[string]ports { return map[string]ports{home: p, office: p} }
	for name, tt := range map[string]struct {
		before  func(*world) // d1 has just got an address after this
		early   ports        // what's open at the first look
		wait    bool         // there's another look after 15 minutes
		at      string
		first   []string // what people hear of the first look, and of the second
		second  []string
		changed []string // if port 443 opens after that
	}{
		"a new device": {
			before: func(w *world) { w.arrives("d1", false); w.bind("d1", "lan", home) }, wait: true, at: home,
			second: []string{"database_open " + home + " 6379"}, changed: []string{"opened " + home + " 443"},
		},
		"with a database that's up already": {
			before: func(w *world) { w.arrives("d1", false); w.bind("d1", "lan", home) }, early: ports{6379: redis}, wait: true, at: home,
			first: []string{"database_open " + home + " 6379"}, changed: []string{"opened " + home + " 443"},
		},
		"it doesn't answer at all yet": {
			before: func(w *world) { w.arrives("d1", false); w.bind("d1", "lan", home) }, early: asleep, wait: true, at: home,
			second: []string{"database_open " + home + " 6379"}, changed: []string{"opened " + home + " 443"},
		},
		"a known one at another address": {
			before: func(w *world) {
				w.arrives("d1", true)
				w.bind("d1", "lan", home)
				w.look("d1", complete, open(ports{22: ssh("9.6")}))
				w.move("d1")
				w.bind("d1", "lan", office)
			}, wait: true, at: office,
			second: []string{"database_open " + office + " 6379"}, changed: []string{"opened " + office + " 443"},
		},
		"on the first day": {
			before: func(w *world) { w.arrives("d1", true); w.bind("d1", "lan", home) }, early: up, at: home,
			changed: []string{"opened " + home + " 443"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{Every: 24 * time.Hour})
			w.device("d1")
			tt.before(w)
			e := &ear{w: w}
			e.news("d1")
			w.look("d1", complete, open(tt.early))
			e.want("the first look", "d1", tt.first...)
			w.want("whether that was it", first, strconv.FormatBool(!tt.wait))
			if tt.wait {
				w.want("when the next one is due", due, "{900000000 0 0 true}")
				w.look("d1", complete, open(tt.early)) // somebody can't wait
				e.want("nothing new", "d1")
				w.want("when the next one is due then", due, "{900000000 0 0 true}")
			}
			w.step(booted)
			w.look("d1", complete, open(up))
			e.want("the second look", "d1", tt.second...)
			w.want("now it's over", first, "true")
			w.want("the next one", `SELECT due_at > finished_at + interval '20 hours' FROM enrichment_schedule`, "true")
			w.look("d1", complete, open(ports{22: ssh("9.6"), 23: telnet, 6379: redis, 443: {}}))
			e.want("after that", "d1", tt.changed...)
		})
	}
}

// A device that was gone for so long that it was retired is still no new one when it comes back.
func TestIntegrationARetiredDeviceComesBack(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	e := w.newcomer("d1", home)
	w.look("d1", complete, map[string]ports{home: {22: ssh("9.6")}})
	w.move("d1")
	w.exec(`UPDATE devices SET status = 'retired' WHERE device_id = 'd1'`)
	w.step(100 * day)
	w.clean()
	w.want("it isn't due", `SELECT count(*) FROM enrichment_schedule WHERE due_at <= '`+w.now.Format(time.RFC3339)+`' AND EXISTS (SELECT 1 FROM bindings WHERE closed_at IS NULL)`, "0")
	if jobs := w.issue(); len(jobs) != 0 {
		t.Errorf("there are jobs for it: %v", jobs)
	}
	w.exec(`UPDATE devices SET status = 'active' WHERE device_id = 'd1'`)
	w.move("d1", office)
	w.look("d1", complete, map[string]ports{office: {22: ssh("9.6")}})
	for i, ev := range w.told("d1", "service.opened") {
		if ev.GetFirstScan() != (i == 0) {
			t.Errorf("the first scan was the one at home: %v", ev)
		}
	}
	e.want("its port isn't news", "d1")
}

// withKey is an SSH server with a host key.
func withKey(key string) *enrichv1.Service {
	s := ssh("9.6")
	s.Ssh = &enrichv1.Ssh{Type: "ssh-ed25519", Fingerprint: "SHA256:" + key}
	return s
}

// A new host key or certificate is news once, and not at every address that a device goes back to.
func TestIntegrationANewKeyIsNewsOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	e := w.newcomer("d1", home)
	at := func(ip string, key string, serial byte) map[string]ports {
		return map[string]ports{ip: {22: withKey(key), 443: secure(w, serial, 300*day)}}
	}
	change := func(ip string) []string {
		return []string{"cert_changed " + ip + " 443", "hostkey_changed " + ip + " 22"}
	}
	w.look("d1", complete, at(home, "a", 1))
	w.move("d1", office)
	w.look("d1", complete, at(office, "a", 1))
	w.look("d1", complete, at(office, "b", 2))
	e.want("a new key", "d1", change(office)...)
	w.step(60 * day)
	w.move("d1", home)
	w.look("d1", complete, at(home, "b", 2))
	e.want("back home with it", "d1")
	w.look("d1", complete, at(home, "a", 1))
	e.want("the old one again", "d1", change(home)...)
	w.look("d1", complete, at(home, "b", 2))
	e.want("and the new one", "d1", change(home)...)

	// At an address that nobody had looked at yet, there was nothing to compare the key with, so nobody
	// has heard of it.
	w.move("d1", "192.0.2.30")
	w.look("d1", complete, at("192.0.2.30", "c", 3))
	e.want("changed on the way to a new address", "d1")
	w.move("d1", home)
	w.look("d1", complete, at(home, "c", 3))
	e.want("then it's news back home", "d1", change(home)...)

	// Two addresses at once are one device too.
	e = w.newcomer("d2", office, v6)
	both := func(key string, serial byte) map[string]ports {
		return map[string]ports{office: at("", key, serial)[""], v6: at("", key, serial)[""]}
	}
	w.look("d2", complete, both("x", 4))
	w.look("d2", complete, both("y", 5))
	e.want("once for both", "d2", change(v6)...)
}

// Even if two looks in a row couldn't tell what's there, the next one is compared with what was.
func TestIntegrationANewKeyAfterVagueLooks(t *testing.T) {
	t.Parallel()
	for _, looks := range []int{0, 1, 2, 5} {
		t.Run(strconv.Itoa(looks), func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			e := w.newcomer("d1", home)
			vague := map[string]ports{home: {22: {Unfinished: true}, 443: {Unfinished: true}}}
			w.look("d1", complete, map[string]ports{home: {22: withKey("a"), 443: secure(w, 1, 300*day)}})
			for range looks {
				w.look("d1", complete, vague)
			}
			w.look("d1", complete, map[string]ports{home: {22: withKey("a"), 443: secure(w, 1, 300*day)}})
			e.want("the same as before", "d1")
			for range looks {
				w.look("d1", complete, vague)
			}
			w.look("d1", complete, map[string]ports{home: {22: withKey("b"), 443: secure(w, 2, 300*day)}})
			e.want("others", "d1", "cert_changed "+home+" 443", "hostkey_changed "+home+" 22")
			if list := w.told("d1", "service.hostkey_changed"); len(list) != 1 || list[0].GetServiceHostkeyChanged().GetOldFingerprint() != "SHA256:a" {
				t.Errorf("the event doesn't say what the key was: %v", list)
			}
			w.look("d1", complete, map[string]ports{home: {}})
			w.look("d1", complete, map[string]ports{home: {22: {Unfinished: true}, 443: {Unfinished: true}}})
			e.news("d1")
			w.look("d1", complete, map[string]ports{home: {22: withKey("c"), 443: secure(w, 3, 300*day)}})
			e.want("on ports that were closed, it's something else", "d1")
		})
	}
}

// Port 139 had only ever been asked for a web page. Now that it's asked what it's for, it's still the same service, and nothing about
// it has changed for anybody to hear of.
func TestIntegrationABetterQuestionIsNoNews(t *testing.T) {
	t.Parallel()
	smb := &enrichv1.Service{Protocol: "smb", Product: "Microsoft Windows SMB", Os: "Windows 10.0.22631", Data: "SMB 3.1.1\nsigning: optional\nSMB 1: on",
		Smb: &enrichv1.Smb{Versions: []string{"1", "3.1.1"}, Signing: enrichv1.SmbSigning_SMB_SIGNING_OPTIONAL}}
	for protocol, now := range map[string]*enrichv1.Service{
		"smb":         smb,
		"netbios-ssn": {Protocol: "netbios-ssn", Data: "SMB over NetBIOS\nrefused: it gave no reason"},
	} {
		t.Run(protocol, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			e := w.newcomer("d1", home)
			w.look("d1", complete, map[string]ports{home: {139: {Data: `\x83\x00\x00\x01\x8f`}, 445: smb}})
			w.look("d1", complete, map[string]ports{home: {139: now, 445: smb}})
			w.look("d1", complete, map[string]ports{home: {139: now, 445: smb}})
			e.want("a better question", "d1")
			w.want("what it is", `SELECT protocol, since = first_seen FROM active_services WHERE port = 139`, protocol+" true")
			w.want("what it was", `SELECT count(*) FROM active_service_history`, "0")
		})
	}
}

// With some devices, every look is cut short. The second one in a row is as good as a first complete one. But the ports that
// neither got to may have been open all along, so nobody hears that they've opened. An open database is worth saying anyway.
func TestIntegrationNeverACompleteLook(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	e := w.newcomer("d1", home)
	w.look("d1", cutShort, map[string]ports{home: {22: ssh("9.6")}})
	w.look("d1", cutShort, nil, home) // which doesn't say anything about the device
	w.want("not looked at yet", `SELECT first_complete_at IS NULL FROM enrichment_schedule`, "true")
	w.step(2 * time.Minute)
	w.apply(w.found(w.ask("d1", "lan"), 0, cutShort, ports{443: {}}, []uint16{23}, nil))
	w.clean()
	w.want("looked at", `SELECT first_complete_at IS NOT NULL FROM enrichment_schedule`, "true")
	e.want("the first looks", "d1")
	for _, ev := range w.told("d1", "service.opened") {
		if !ev.GetFirstScan() {
			t.Errorf("it isn't from the first scan: %v", ev)
		}
	}
	w.look("d1", cutShort, map[string]ports{home: {23: telnet, 6379: redis}})
	e.want("after that", "d1", "database_open "+home+" 6379", "opened "+home+" 23", "uncommon "+home+" 23")
}

// A laptop that's asleep when it's first scanned has the same ports as before once it's awake.
func TestIntegrationAsleepAtTheFirstLook(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	const first = `SELECT host(ip), first_looked_at IS NOT NULL, silent_since IS NOT NULL FROM enriched_addresses ORDER BY ip`
	e := w.newcomer("d1", home, office)
	awake := ports{22: ssh("9.6"), 443: secure(w, 1, 5*day), 6379: redis}
	w.look("d1", complete, map[string]ports{home: asleep, office: asleep})
	w.step(day)
	w.look("d1", complete, map[string]ports{home: asleep, office: asleep})
	w.want("it hasn't answered", first, home+" false true", office+" false true")
	w.want("nobody has seen it yet", `SELECT outcome, first_complete_at IS NULL FROM enrichment_schedule`, "complete true")
	w.step(day)
	w.look("d1", complete, map[string]ports{home: awake, office: asleep})
	e.want("it's awake", "d1", "database_open "+home+" 6379")
	for _, typ := range []string{"service.opened", "service.cert_expiring"} {
		for _, ev := range w.told("d1", typ) {
			if !ev.GetFirstScan() {
				t.Errorf("it isn't from the first scan: %v", ev)
			}
		}
	}
	w.want("only one address has answered", first, home+" true false", office+" false true")
	w.want("somebody has seen it", `SELECT first_complete_at IS NULL FROM enrichment_schedule`, "false")
	awake[23] = telnet
	w.look("d1", complete, map[string]ports{home: awake, office: awake})
	e.want("what opens after that", "d1", "opened "+home+" 23", "uncommon "+home+" 23")
}

// If a week of looks brings no answer, that's how the host is, and a port that opens is news.
func TestIntegrationAWeekOfSilence(t *testing.T) {
	t.Parallel()
	const first = `SELECT first_looked_at IS NOT NULL FROM enriched_addresses`
	open := map[string]ports{home: {22: ssh("9.6")}}
	silent := map[string]ports{home: asleep}
	for name, tt := range map[string]struct {
		days   int
		after  func(*world) // the last silent look
		normal bool
	}{
		"six days":   {days: 6},
		"seven days": {days: 7, normal: true},
		"someone else has the address for a while": {days: 7, after: func(w *world) {
			w.move("d1")
			w.newcomer("d2", home)
			w.look("d2", complete, silent)
			w.move("d2")
			w.move("d1", home)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			e := w.newcomer("d1", home)
			w.look("d1", complete, silent)
			for range tt.days {
				w.step(day)
				w.want("until then", first, "false")
				w.look("d1", complete, silent)
			}
			if tt.after != nil {
				tt.after(w)
			}
			w.want("whether it's how the host is", first, strconv.FormatBool(tt.normal))
			w.look("d1", complete, open)
			var want []string
			if tt.normal {
				want = []string{"opened " + home + " 22"}
			}
			e.want("a port that opens", "d1", want...)
		})
	}

	// An answer starts the week again, even if the look was cut short.
	w := newWorld(t, Config{})
	e := w.newcomer("d1", home)
	w.look("d1", complete, silent)
	w.step(6 * day)
	w.look("d1", cutShort, map[string]ports{home: {443: {}}})
	w.step(2 * day)
	w.look("d1", complete, silent)
	w.want("two days after an answer", first, "false")
	w.look("d1", complete, map[string]ports{home: {22: ssh("9.6"), 443: {}}})
	e.want("the first look that it answers completely", "d1")
}

// A job that's complete says nothing about the addresses that it didn't get to.
func TestIntegrationLookedAtByAnotherJob(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	e := w.newcomer("d1", home, office)
	w.look("d1", cutShort, map[string]ports{home: {22: ssh("9.6")}, office: {22: ssh("9.6")}})
	w.look("d1", complete, map[string]ports{office: {22: ssh("9.6")}}, home)
	w.want("the first looks", `SELECT host(ip), first_looked_at IS NOT NULL FROM enriched_addresses ORDER BY ip`, home+" false", office+" true")
	w.look("d1", complete, map[string]ports{home: {22: ssh("9.6"), 23: telnet}, office: {22: ssh("9.6"), 23: telnet}})
	e.want("the first complete look at one of them", "d1", "opened "+office+" 23", "uncommon "+office+" 23")
}

// A run has one end, and nothing comes after it.
func TestIntegrationPartsThatDontFit(t *testing.T) {
	t.Parallel()
	const job = `SELECT coalesce(outcome, 'open') FROM enrichment_jobs ORDER BY issued_at DESC LIMIT 1`
	w := newWorld(t, Config{})
	w.newcomer("d1", home)
	parts := func() []*contract.Result {
		w.step(time.Minute)
		return inParts(w.found(w.ask("d1", "lan"), 0, complete, ports{22: ssh("9.6"), 443: {}}, nil, nil), []uint16{22}, []uint16{443})
	}
	at := func(res *contract.Result, part uint32) *contract.Result {
		again := &contract.Result{Worker: res.Worker, SentAt: res.SentAt, Result: proto.CloneOf(res.Result)}
		again.Part = part
		return again
	}
	refused := func(what string, res *contract.Result) {
		t.Helper()
		if err := w.r.apply(t.Context(), res, w.now); err == nil || err.Error()[:len("malformed")] != "malformed" {
			t.Errorf("%s: %v", what, err)
		}
	}
	p := parts()
	w.apply(p[0])
	w.apply(p[2])
	refused("a second end", at(p[2], 1))
	refused("a second end, further on", at(p[2], 3))
	refused("a part after the end", at(p[1], 3))
	w.want("with a part missing", job, "open")
	w.apply(p[1])
	w.want("with all of them", job, "complete")

	p = parts()
	w.apply(at(p[1], 5))
	refused("an end before a part that's there", p[2])
	w.want("without an end", job, "open")
}

// A part that can't be used doesn't keep its job from ending. But the job isn't complete.
func TestIntegrationAPartThatCantBeUsed(t *testing.T) {
	t.Parallel()
	const job = `SELECT coalesce(outcome, 'open') FROM enrichment_jobs ORDER BY issued_at DESC LIMIT 1`
	w := newWorld(t, Config{})
	owner, err := pgx.Connect(t.Context(), w.ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(context.Background()) }()
	if _, err := owner.Exec(t.Context(), `
		CREATE FUNCTION public.fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'a test' USING ERRCODE = '22021'; END $$;
		CREATE TRIGGER fail BEFORE INSERT ON active_services FOR EACH ROW WHEN (NEW.port = 443) EXECUTE FUNCTION public.fail()`); err != nil {
		t.Fatal(err)
	}
	w.newcomer("d1", home)
	for _, tt := range []struct {
		what, settled string
		bad           int // which part it is
		change        func(*contract.Result)
		attempts      int
	}{
		{"one that nobody asked for", "not_asked_for", 1, func(res *contract.Result) { res.GetTargets()[0].Ip = []byte{192, 0, 2, 99} }, 0},
		{"one that always fails", "it fails every time", 1, func(res *contract.Result) {
			t := res.GetTargets()[0]
			t.Services[0].Port, t.Tcp = 443, &enrichv1.Attempts{Attempted: contract.Ports(443).Ranges()}
		}, 0},
		{"one that brings down the program", "work on it never ends", 1, func(*contract.Result) {}, 3},
		{"an end that does", "work on it never ends", 2, func(*contract.Result) {}, 3},
	} {
		for _, order := range [][]int{{0, 1, 2}, {2, 1, 0}} {
			w.step(time.Minute)
			parts := inParts(w.found(w.ask("d1", "lan"), 0, complete, ports{22: ssh("9.6"), 80: {}}, nil, nil), []uint16{22}, []uint16{80})
			for n, i := range order {
				if n == 2 {
					w.want(tt.what+", before the last part", job, "open")
				}
				res, times := parts[i], uint64(1)
				if i == tt.bad {
					tt.change(res)
					times = maxDeliveries
					if tt.attempts > 0 {
						w.exec(`INSERT INTO bus_attempts (org_id, stream, seq, started, last_started_at) VALUES ('acme', 'RESULTS', 7, $1, now())`, tt.attempts)
					}
				}
				_, data, err := res.Wrap(res.Result)
				if err != nil {
					t.Fatal(err)
				}
				m := &comeback{subject: res.ResultSubject(), data: data, times: times}
				w.r.take(t.Context(), m)
				want := "ack"
				if i == tt.bad {
					want = tt.settled
				}
				if m.settled != want {
					t.Errorf("%s: %q, want %q", tt.what, m.settled, want)
				}
			}
			w.want(tt.what, job, "cut_short")
		}
	}
}

// If there's no time to find out what a service is, it's most likely what it was. The second time in a
// row, nobody knows any more.
func TestIntegrationDetailsAreKeptOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	const what = `SELECT protocol, kept_looks FROM active_services`
	e := w.newcomer("d1", home)
	full, vague := map[string]ports{home: {6379: redis}}, map[string]ports{home: {6379: {Unfinished: true}}}
	w.look("d1", complete, full)
	e.want("a new device", "d1", "database_open "+home+" 6379")
	w.look("d1", complete, vague)
	w.want("once", what, "redis 1")
	w.look("d1", complete, full)
	w.want("a look with all of it", what, "redis 0")
	w.look("d1", complete, vague)
	w.look("d1", complete, vague)
	w.want("twice in a row", what, " 0")
	w.want("what it was", `SELECT protocol, end_reason FROM active_service_history`, "redis changed")
	w.look("d1", complete, vague)
	w.look("d1", complete, full)
	w.want("it's back", what, "redis 0")
	e.want("it's no other database", "d1")
	w.look("d1", complete, map[string]ports{home: {6379: {Protocol: "redis", Access: enrichv1.Access_ACCESS_LOGIN}}})
	w.look("d1", complete, full)
	e.want("it has lost its password", "d1", "database_open "+home+" 6379")
}

// A part that's sent early has what the last one has again. That's still one look, and not two in a row.
func TestIntegrationOneLookInTwoParts(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	const what = `SELECT protocol, kept_looks FROM active_services`
	w.newcomer("d1", home)
	w.look("d1", complete, map[string]ports{home: {6379: redis}})
	w.step(day)
	w.now = w.now.Add(1234 * time.Nanosecond) // the database keeps microseconds
	for _, p := range inParts(w.found(w.ask("d1", "lan"), 0, complete, ports{6379: {Unfinished: true}}, nil, nil), []uint16{6379}, []uint16{6379}) {
		w.apply(p)
	}
	w.want("after one look", what, "redis 1")
	w.look("d1", complete, map[string]ports{home: {6379: {Unfinished: true}}})
	w.want("after the second", what, " 0")
}

// A database that was closed and opens again is a new one to worry about, also if the first look at it
// can't tell what it is.
func TestIntegrationADatabaseThatOpensAgain(t *testing.T) {
	t.Parallel()
	db, unknown := ports{22: ssh("9.6"), 6379: redis}, ports{22: ssh("9.6"), 6379: {Unfinished: true}}
	at := func(ip string, p ports) map[string]ports { return map[string]ports{ip: p} }
	const again = "database_open " + home + " 6379"
	for name, tt := range map[string]struct {
		between func(*world) // the database was there before, and after this, somebody recognizes it at home
		want    []string
	}{
		"it couldn't be recognized for a while": {between: func(w *world) {
			w.look("d1", complete, at(home, unknown))
			w.look("d1", complete, at(home, unknown))
		}},
		"closed": {between: func(w *world) {
			w.look("d1", complete, at(home, ports{22: ssh("9.6")}))
			w.look("d1", complete, at(home, unknown))
		}, want: []string{again}},
		"filtered": {between: func(w *world) {
			for range silentLooks {
				w.step(time.Minute)
				w.apply(w.found(w.ask("d1", "lan"), 0, complete, ports{22: ssh("9.6")}, nil, []uint16{6379}))
			}
			w.look("d1", complete, at(home, unknown))
		}, want: []string{again}},
		"it was at another address meanwhile": {between: func(w *world) {
			w.move("d1", office)
			w.look("d1", complete, at(office, db))
			w.move("d1", home)
			w.look("d1", complete, at(home, unknown))
			w.look("d1", complete, at(home, unknown))
		}},
		"closed, and then at another address": {between: func(w *world) {
			w.look("d1", complete, at(home, unknown))
			w.look("d1", complete, at(home, unknown))
			w.move("d1", office)
			w.look("d1", complete, at(office, db))
			w.look("d1", complete, at(office, ports{22: ssh("9.6")}))
			w.move("d1", home)
			w.look("d1", complete, at(home, ports{22: ssh("9.6")}))
		}, want: []string{again}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			e := w.newcomer("d1", home)
			w.look("d1", complete, at(home, db))
			e.want("a new device", "d1", again)
			tt.between(w)
			e.news("d1") // the port itself is news, as always
			w.look("d1", complete, at(home, db))
			got := slices.DeleteFunc(e.news("d1"), func(s string) bool { return s[:len("database")] != "database" })
			if !slices.Equal(got, tt.want) {
				t.Errorf("heard %q, want %q", got, tt.want)
			}
		})
	}

	// The first look at another address can't tell what's there. The second one can.
	w := newWorld(t, Config{})
	e := w.newcomer("d1", home)
	w.look("d1", complete, at(home, db))
	w.move("d1", office)
	w.look("d1", complete, at(office, unknown))
	e.news("d1")
	w.look("d1", complete, at(office, db))
	e.want("a known one at a new address", "d1")
	w.look("d1", complete, at(office, ports{22: ssh("9.6")}))
	e.want("it closes", "d1", "closed "+office+" 6379")
	w.move("d1", "192.0.2.30")
	w.look("d1", complete, at("192.0.2.30", db))
	e.want("it opens at the next address", "d1", "database_open 192.0.2.30 6379")
}

// What comes back with a device has to be found again, even if the device is asleep.
func TestIntegrationBackInTheIndex(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.newcomer("d1", home)
	w.look("d1", complete, map[string]ports{home: {22: ssh("9.6")}})
	w.move("d1", office)
	w.look("d1", complete, map[string]ports{office: {443: {}}})
	w.want("while it's away", `SELECT port FROM active_services`, "443")
	w.move("d1", home)
	w.exec(`DELETE FROM outbox`)
	w.look("d1", complete, map[string]ports{home: asleep})
	w.want("its ports are back", `SELECT port FROM active_services`, "22")
	w.want("the trigger for the index", `SELECT subject FROM outbox WHERE subject LIKE 'idx.%'`, "idx.acme.d1")
}

// Devices move, come back, have several addresses, open and close ports and sleep, for days if need be, and
// some looks are cut short, don't get there or can't tell what a database is. What people hear of has to be what somebody would tell them who remembers
// everything. They get new host keys, and hosts that have just got an address may not have booted. The
// environment can set the seed and the number of rounds.
func TestIntegrationWhatIsNews(t *testing.T) {
	t.Parallel()
	number := func(name string, def uint64) uint64 {
		if n, err := strconv.ParseUint(os.Getenv(name), 10, 64); err == nil {
			return n
		}
		return def
	}
	seed, rounds := number("PANOPTES_TEST_SEED", 0), number("PANOPTES_TEST_ROUNDS", 15)
	w := newWorld(t, Config{Every: 10000 * time.Hour})
	kinds := ports{443: {}, 23: telnet, 6379: redis}
	type place struct{ device, address int }
	type memory struct {
		open   map[uint16]bool
		looked bool      // it has been looked at there completely, or as completely as it gets, and has answered
		silent time.Time // when the first of the looks ended that it hasn't answered there, or zero
		// What's known of the database, if the port is open.
		database  bool            // it has been recognized since the port opened
		fromFirst bool            // the port was there at the first look
		clear     map[uint16]bool // nobody has said otherwise since; one look that can't tell doesn't count
		doubt     map[uint16]bool // the last look couldn't tell
		key       int             // the SSH server's last key since the port opened, or zero
		keySeen   time.Time
		gone      time.Time // when the device left the address, or zero
	}
	for i := range rounds {
		rng := rand.New(rand.NewPCG(seed+i, 4))
		var story []string // what happens, for whoever has to find out why it fails
		names, addresses, news := make([]string, 2), make([]string, 3), make([]bool, 2)
		for d := range names {
			names[d] = fmt.Sprintf("d%d-%d", i, d)
			w.device(names[d])
			if arrival := rng.IntN(4); arrival < 3 {
				w.arrives(names[d], arrival == 2)
				news[d] = arrival < 2
			}
			story = append(story, fmt.Sprintf("%s's arrival is news: %v", names[d], news[d]))
		}
		for a := range addresses {
			addresses[a] = netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 12: byte(i >> 16), 13: byte(i >> 8), 14: byte(i), 15: byte(a + 1)}).String()
		}
		reality, known, last, holder := map[place]map[uint16]bool{}, map[place]*memory{}, map[int]int{}, map[int]int{}
		for d := range names {
			for a := range addresses {
				reality[place{d, a}], known[place{d, a}] = map[uint16]bool{}, &memory{open: map[uint16]bool{}, clear: map[uint16]bool{}, doubt: map[uint16]bool{}}
				for _, p := range probed {
					reality[place{d, a}][p] = rng.IntN(2) == 0
				}
			}
		}
		scanned, short := make([]bool, 2), make([]int, 2)
		opened, keys := make([]time.Time, 3), []int{1, 1} // when each address got its device, and the devices' host keys
		told := map[[2]int]time.Time{}                    // when people last heard of a device's key
		closed := make([]time.Time, 2)                    // when the database's port was last closed, at any address
		// has says whether a device has a database already: at an address where it is, or at one that it had
		// left after the port was last closed.
		has := func(d int) bool {
			for a := range addresses {
				if m := known[place{d, a}]; m.open[6379] && m.database && (m.gone.IsZero() || m.gone.After(closed[d])) {
					return true
				}
			}
			return false
		}
		// left notes which addresses belong to somebody else now, or to nobody while their device has others.
		left := func() {
			for p, m := range known {
				at, held := holder[p.address]
				elsewhere := slices.Contains(slices.Collect(maps.Values(holder)), p.device)
				if m.gone.IsZero() && (held && at != p.device || !held && elsewhere) {
					m.gone, m.doubt = w.now, map[uint16]bool{}
				}
			}
		}
		e := &ear{w: w}
		// Some rounds are mostly about one device, which hardly ever answers while days pass. Otherwise,
		// there'd be next to no weeks of silence.
		// Others are about one that goes back and forth between two addresses, and often gets a new key.
		kind, steps := rng.IntN(4), 60
		sleepy, restless := kind == 0, kind == 1
		if !sleepy && !restless {
			steps = 25
		}
		if sleepy {
			w.bind(names[0], "lan", addresses[0])
			holder[0], opened[0] = 0, w.now
			story = append(story, names[0]+" gets address 0")
		}
		for range steps {
			d, a := rng.IntN(len(names)), rng.IntN(len(addresses))
			w.step(time.Duration(1+rng.IntN(2)*rng.IntN(20)) * time.Minute) // hosts take up to 15 minutes to boot
			what := rng.IntN(9)
			if sleepy && rng.IntN(6) > 0 {
				d, a, what = 0, 0, 3+rng.IntN(4) // a port, days, or a look
			}
			if restless && rng.IntN(10) > 0 {
				d, a, what = 0, rng.IntN(2), []int{0, 3, 5, 5, 5}[rng.IntN(5)]
				reality[place{0, a}][22] = true
				w.step(10 * time.Minute) // it's hardly ever still booting
			}
			switch what {
			case 0, 1:
				if had, ok := holder[a]; ok && had == d {
					break
				}
				w.bind(names[d], "lan", addresses[a])
				holder[a], opened[a] = d, w.now
				story = append(story, fmt.Sprintf("%s gets address %d", names[d], a))
				if b := rng.IntN(len(addresses)); b != a && holder[b] == d {
					w.unbind("lan", addresses[b])
					delete(holder, b)
					story = append(story, fmt.Sprintf("nobody has address %d", b))
				}
				left()
				w.clean()
				continue
			case 2:
				w.unbind("lan", addresses[a])
				delete(holder, a)
				story = append(story, fmt.Sprintf("nobody has address %d", a))
				left()
				w.clean()
				continue
			case 3:
				if restless || rng.IntN(3) == 0 {
					keys[d]++
					story = append(story, fmt.Sprintf("%s has the host key %d", names[d], keys[d]))
					continue
				}
				p := probed[rng.IntN(len(probed))]
				reality[place{d, a}][p] = !reality[place{d, a}][p]
				story = append(story, fmt.Sprintf("port %d of %s at address %d: %v", p, names[d], a, reality[place{d, a}][p]))
				continue
			case 4:
				days := 1 + rng.IntN(5)
				w.step(time.Duration(days) * day)
				story = append(story, fmt.Sprintf("%d days pass", days))
				continue
			}
			var mine []int
			for _, a := range slices.Sorted(maps.Keys(holder)) {
				if holder[a] == d {
					mine = append(mine, a)
				}
			}
			if len(mine) == 0 {
				continue
			}
			outcome, tried := complete, probed
			if rng.IntN(3) == 0 {
				outcome, tried = cutShort, nil
				for _, p := range probed {
					if rng.IntN(2) == 0 {
						tried = append(tried, p)
					}
				}
			}
			open, refused, want := map[string]ports{}, []string{}, []string{}
			var there []*memory
			answers, early := map[*memory]bool{}, map[*memory]bool{}
			at := w.now.Add(2 * time.Minute) // as look does it
			for _, a := range mine {
				if rng.IntN(5) == 0 {
					refused = append(refused, addresses[a])
					continue
				}
				m, found := known[place{d, a}], ports{}
				if before, ok := last[a]; ok && before != d {
					// Panoptes only remembers the ports, so it can't tell if there weren't any.
					m.looked, m.silent = len(m.open) > 0 && scanned[d], time.Time{}
					m.fromFirst = m.looked // it can't tell that apart any more either
				}
				m.gone = time.Time{}
				last[a], there = d, append(there, m)
				early[m] = (news[d] || scanned[d]) && at.Add(-time.Minute).Sub(opened[a]) < 15*time.Minute
				tell := func(typ string, p uint16) { want = append(want, fmt.Sprintf("%s %s %d", typ, addresses[a], p)) }
				if n := rng.IntN(6); n < 2 || sleepy && n < 4 {
					open[addresses[a]] = asleep
					continue
				}
				for _, p := range tried {
					switch is := reality[place{d, a}][p]; {
					case is:
						found[p] = kinds[p]
						if p == 22 {
							found[p] = withKey(strconv.Itoa(keys[d]))
						}
						vague := (p == 6379 || p == 22) && (rng.IntN(3) == 0 || restless && rng.IntN(3) == 0)
						if vague {
							found[p] = &enrichv1.Service{Unfinished: true}
						}
						was := m.clear[p]
						if m.clear[p], m.doubt[p] = !vague || m.open[p] && was && !m.doubt[p], vague && m.open[p] && was && !m.doubt[p]; p == 22 && m.clear[p] {
							if !vague {
								if m.open[p] && m.key > 0 && m.key != keys[d] && m.looked && !told[[2]int{d, keys[d]}].After(m.keySeen) {
									tell("hostkey_changed", p)
									told[[2]int{d, keys[d]}] = at
								}
								m.key = keys[d]
							}
							m.keySeen = at
						}
						if m.open[p] {
							if p == 6379 && !vague {
								if again := m.database || m.fromFirst && has(d); !was && !again && (m.looked || news[d] || scanned[d]) {
									tell("database_open", p)
								}
								m.database = true
							}
							break
						}
						m.open[p] = true
						if m.looked {
							tell("opened", p)
							if p != 22 && p != 443 {
								tell("uncommon", p)
							}
						}
						if p == 6379 {
							if !vague && (m.looked || (news[d] || scanned[d]) && !has(d)) {
								tell("database_open", p)
							}
							m.database, m.fromFirst = !vague, !m.looked
						}
					case m.open[p] && outcome == complete:
						delete(m.open, p)
						switch p {
						case 6379:
							closed[d] = w.now
						case 22:
							m.key = 0
						}
						if m.looked {
							tell("closed", p)
						}
					}
				}
				open[addresses[a]] = found
				if outcome == complete || len(found) > 0 { // else it was over before the host could say anything
					answers[m], m.silent = true, time.Time{}
				}
			}
			story = append(story, fmt.Sprintf("a look at %s, %s: %v, but not at %v", names[d], outcome, slices.Sorted(maps.Keys(open)), refused))
			for ip, p := range open {
				story = append(story, fmt.Sprintf("  %s: %v", ip, slices.Sorted(maps.Keys(p))))
				for _, n := range []uint16{22, 6379} {
					if p[n].GetUnfinished() {
						story = append(story, fmt.Sprintf("  nobody can tell what %d is", n))
					}
				}
			}
			w.exec(`DELETE FROM outbox`)
			const now = `SELECT coalesce(string_agg(host(ip) || ' ' || port || ' ' || protocol, ', ' ORDER BY ip, port), '') FROM active_services WHERE device_id = $1`
			var before, after string
			var indexed bool
			if err := w.pool.QueryRow(t.Context(), now, names[d]).Scan(&before); err != nil {
				t.Fatal(err)
			}
			w.look(names[d], outcome, open, refused...)
			if err := w.pool.QueryRow(t.Context(), `SELECT (`+now+`), EXISTS (SELECT 1 FROM outbox WHERE subject = 'idx.acme.' || $1)`, names[d]).Scan(&after, &indexed); err != nil {
				t.Fatal(err)
			}
			if before != after && !indexed {
				t.Fatalf("seed %d: the index doesn't hear that %q became %q, after this:\n%s", seed+i, before, after, lines(story))
			}
			if outcome == complete {
				short[d] = 0
			} else {
				short[d]++
			}
			if outcome == complete || short[d] >= 2 {
				for _, m := range there {
					if m.silent.IsZero() && !answers[m] {
						m.silent = w.now
					}
					m.looked = m.looked || answers[m] && !early[m] || !m.silent.IsZero() && w.now.Sub(m.silent) >= 7*day
				}
				scanned[d] = scanned[d] || slices.ContainsFunc(there, func(m *memory) bool { return m.looked })
			}
			slices.Sort(want)
			if got := e.news(names[d]); !slices.Equal(got, want) {
				t.Fatalf("seed %d: heard %q, want %q, after this:\n%s", seed+i, got, want, lines(story))
			}
			for _, a := range mine {
				if slices.Contains(refused, addresses[a]) {
					continue // what it had there before it was away isn't back yet
				}
				rows, _ := w.pool.Query(t.Context(), `SELECT port FROM active_services WHERE ip = $1 AND device_id = $2 ORDER BY port`, addresses[a], names[d])
				got, err := pgx.CollectRows(rows, pgx.RowTo[int32])
				if err != nil {
					t.Fatal(err)
				}
				var has []int32
				for p := range known[place{d, a}].open {
					has = append(has, int32(p))
				}
				slices.Sort(has)
				if !slices.Equal(got, has) {
					t.Fatalf("seed %d: address %d has the ports %v, want %v, after this:\n%s", seed+i, a, got, has, lines(story))
				}
			}
		}
		// Or else each round is slower than the one before: all of its devices are due every now and then.
		w.exec(`UPDATE bindings SET closed_at = $2, close_reason = 'absent', relevant_until = $2 WHERE device_id = ANY($1) AND closed_at IS NULL`, names, w.now)
		w.exec(`DELETE FROM enrichment_schedule WHERE device_id = ANY($1)`, names)
		w.exec(`DELETE FROM active_services WHERE device_id = ANY($1)`, names)
	}
}

func lines(list []string) (s string) {
	for _, l := range list {
		s += l + "\n"
	}
	return cmp.Or(s, "nothing")
}
