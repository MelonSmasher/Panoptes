//go:build integration

package results

import (
	"fmt"
	"slices"
	"testing"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/profile"
)

// announces has a device announce a service over mDNS, or over UPnP if it's a location. If it has announced
// one of that name on another port, that one is over.
func (w *world) announces(device, space, service, instance string, port int) {
	w.t.Helper()
	w.exec(`WITH over AS (DELETE FROM passive_services WHERE device_id = $1 AND instance = $2 RETURNING *)
		INSERT INTO passive_service_history (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, fields, reporter, first_seen, last_seen, ended_at, end_reason)
		SELECT org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, fields, reporter, first_seen, last_seen, $3, 'goodbye' FROM over`, device, instance, w.now)
	protocol, transport, field := "mdns", "tcp", "service"
	switch {
	case service[0] != '_':
		protocol, transport, field = "upnp", "udp", "location"
	case service[len(service)-4:] == "_udp":
		transport = "udp"
	}
	w.exec(`INSERT INTO passive_services (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, fields, reporter, first_seen, last_seen)
		VALUES ('acme', $1, $2, $3, $4, $5, $6, '192.0.2.10', '', jsonb_build_object($7::text, $8::text), 'eye', $9, $9)`,
		device, protocol, transport, port, instance, space, field, service, w.now)
}

// extra returns the TCP ports that a job has besides the usual ones.
func extra(t *testing.T, j *enrichv1.Job) (list []uint16) {
	t.Helper()
	if err := contract.CheckJob(j); err != nil {
		t.Errorf("no worker takes the job: %v", err)
	}
	ports, err := contract.PortsIn(j.GetProfile().GetTcpPorts())
	if err != nil {
		t.Fatal(err)
	}
	if !usual().tcp.Within(ports) {
		t.Error("the job lacks usual ports")
	}
	for _, p := range ports.List() {
		if !usual().tcp.Has(p) {
			list = append(list, p)
		}
	}
	return list
}

func wantExtra(t *testing.T, what string, j *enrichv1.Job, want ...uint16) {
	t.Helper()
	if got := extra(t, j); !slices.Equal(got, want) {
		t.Errorf("%s: besides the usual ports, the job has %v, want %v", what, got, want)
	}
}

// Somebody tries every port once, and what that finds is looked after from then on.
func TestIntegrationKnownPortsAreTriedAgain(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	e := w.newcomer("d1", home)
	w.exec(`INSERT INTO enrichment_settings (org_id, device_id, profile) VALUES ('acme', 'd1', 'full')`)
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, ports{22: ssh("9.6"), 41235: {Protocol: "http"}, 41236: {}}, nil, nil))
	w.exec(`DELETE FROM enrichment_settings`)
	w.step(day)
	j := w.ask("d1", "lan")
	wantExtra(t, "after it was found", j, 41235, 41236)
	w.apply(w.found(j, 0, complete, ports{22: ssh("9.6"), 41236: {}}, []uint16{41235}, nil))
	w.want("it's closed", services, home+":22 OpenSSH 9.6 1 d1", home+":41236   1 d1")
	e.want("that it closed", "d1", "closed "+home+" 41235")

	w.step(29 * day)
	j = w.ask("d1", "lan")
	wantExtra(t, "it was open until lately", j, 41235, 41236)
	w.apply(w.found(j, 0, complete, ports{22: ssh("9.6"), 41235: {Protocol: "http"}, 41236: {}}, nil, nil))
	e.want("the same service is there again", "d1")
	closes := func() {
		t.Helper()
		w.step(time.Hour)
		w.apply(w.found(w.ask("d1", "lan"), 0, complete, ports{41236: {}}, []uint16{41235}, nil))
		e.want("it closes", "d1", "closed "+home+" 41235")
		w.step(time.Hour)
	}
	closes()
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, ports{41235: telnet, 41236: {}}, nil, nil))
	e.want("another one", "d1", "opened "+home+" 41235", "uncommon "+home+" 41235")
	closes()
	w.step(31 * day)
	wantExtra(t, "it hasn't been open for long", w.ask("d1", "lan"), 41236)

	// Even something that takes every connection can't make a job longer and longer.
	w.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, version, cpes, os, data, access, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', '192.0.2.10', 'tcp', p, 1, 'd1', '', '', '', '{}', '', '', '', '', 'w1', $1::timestamptz - interval '1 day', $1::timestamptz - interval '1 day', $1::timestamptz - p * interval '1 second' FROM generate_series(50001, 53000) p`, w.now)
	w.step(time.Hour)
	list := extra(t, w.ask("d1", "lan"))
	if len(list) != maxKnown || list[len(list)-1] != 53000 {
		t.Errorf("it tries %d ports, up to %d", len(list), list[len(list)-1])
	}
}

func TestIntegrationAnnouncedPortsAreTried(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.newcomer("d1", home)
	w.newcomer("d2", office)
	w.announces("d1", "lan", "_http._tcp.", "none", 0) // it isn't offered
	w.announces("d1", "lan", "_airplay._tcp", "tv", 49170)
	w.announces("d1", "lan", "_http._tcp", "web", 80)
	w.announces("d1", "lan", "_sleep-proxy._udp", "proxy", 49171)
	w.announces("d1", "lab", "_http._tcp", "elsewhere", 49172)
	w.announces("d1", "lan", "http://192.0.2.10:49180/desc.xml", "uuid:1", 1900)
	w.announces("d1", "lan", "http://[2001:db8::10]:49181/desc.xml", "uuid:2", 1900)
	w.announces("d1", "lan", "http://192.0.2.10/desc.xml", "uuid:3", 1900)
	w.announces("d1", "lan", "http://192.0.2.10:99999/desc.xml", "uuid:4", 1900)
	w.announces("d1", "lan", "nonsense:%zz", "uuid:5", 1900)
	// What's sent to these ends up on paper, or in a machine, and only the usual ports are known for that.
	w.announces("d1", "lan", "_pdl-datastream._tcp", "raw", 49190)
	w.announces("d1", "lan", "_http._tcp", "the same port", 49190)
	w.announces("d1", "lan", "_dicom._tcp", "scanner", 49191)
	w.announces("d1", "lan", "_printer._tcp", "lpd", 9105)
	j := w.ask("d1", "lan")
	wantExtra(t, "a device that announces some", j, 9105, 49170, 49180, 49181)
	if len(j.GetTargets()) != 1 || !slices.Equal(j.GetTargets()[0].GetIp(), []byte{192, 0, 2, 10}) {
		t.Errorf("the job has the targets %v", j.GetTargets())
	}
	wantExtra(t, "another device", w.ask("d2", "lan"))

	// It can announce anything, but that doesn't push out what was there.
	for i := range 300 {
		w.step(time.Second)
		w.announces("d2", "lan", "_http._tcp", fmt.Sprint(i), 60400-i)
	}
	w.step(time.Hour)
	list := extra(t, w.ask("d2", "lan"))
	if len(list) != maxAnnounced || list[0] != 60400-maxAnnounced+1 || list[len(list)-1] != 60400 {
		t.Errorf("it tries %v", list)
	}

	// Nobody connects to what's excluded, whatever it announces.
	w.exec(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x1', NULL, '192.0.2.10')`)
	w.exec(`UPDATE enrichment_schedule SET due_at = $1`, w.now)
	for _, j := range w.issue() {
		if j.GetDeviceId() == "d1" {
			t.Errorf("there's a job for an excluded device: %v", j)
		}
	}
}

// What's open at the first try may have been open for years.
func TestIntegrationTheFirstTryIsNoNews(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	e := w.newcomer("d1", home)
	look := func(open ports, closed, silent []uint16) {
		t.Helper()
		w.step(day)
		w.apply(w.found(w.ask("d1", "lan"), 0, complete, open, closed, silent))
		w.clean()
	}
	look(ports{22: {}}, nil, nil)
	e.want("the first scan", "d1")
	// It was scanned before anybody wrote down what was tried.
	w.exec(`DELETE FROM tried_ports`)

	w.announces("d1", "lan", "_airplay._tcp", "tv", 49170)
	w.announces("d1", "lan", "_http._tcp", "web", 49180)
	w.announces("d1", "lan", "_http._tcp", "off", 49190)
	w.announces("d1", "lan", "_http._tcp", "filtered", 49191)
	w.announces("d1", "lan", "_redis._tcp", "db", 49200)
	open := ports{22: {}, 49170: {Protocol: "http"}, 49180: secure(w, 1, 5*day), 49200: redis}
	look(open, []uint16{49190}, []uint16{49191})
	e.want("the first try", "d1", "database_open "+home+" 49200")
	w.want("not even in a digest", `SELECT type, baseline FROM events WHERE type LIKE 'service.%' AND event_id NOT IN (SELECT event_id FROM events WHERE NOT baseline)`, "service.opened true")
	w.want("what was tried", `SELECT array_agg(p) FROM tried_ports, unnest(ARRAY[49169, 49170, 49180, 49190, 49191, 49200, 443]) p WHERE tcp @> p`, "49170 49180 49190 49191 49200 443")

	open[49190], open[49191], open[23] = &enrichv1.Service{}, &enrichv1.Service{}, telnet
	look(open, nil, nil)
	e.want("what has been tried before", "d1", "opened "+home+" 23", "opened "+home+" 49190", "opened "+home+" 49191",
		"uncommon "+home+" 23", "uncommon "+home+" 49190", "uncommon "+home+" 49191")

	// It restarts again and again, and its service has another port each time.
	for i := range 3 {
		w.step(time.Hour)
		w.announces("d1", "lan", "_airplay._tcp", "tv", 50001+i)
		old := uint16(50000 + i) //nolint:gosec // a port
		if i == 0 {
			old = 49170
		}
		delete(open, old)
		open[uint16(50001+i)] = secure(w, byte(10+i), 5*day) //nolint:gosec // likewise
		look(open, []uint16{old}, nil)
		e.want("a restart", "d1")
	}
	// The next port is one that every device is asked for, and it was closed until now.
	w.announces("d1", "lan", "_airplay._tcp", "tv", 49152)
	delete(open, 50003)
	open[49152] = &enrichv1.Service{Protocol: "http"}
	look(open, []uint16{50003}, nil)
	e.want("a restart that ends up on a usual port", "d1")
	// A second web server isn't the first one on another port, and one that's over is news.
	w.announces("d1", "lan", "_http._tcp", "second", 49153)
	open[49153] = &enrichv1.Service{Protocol: "http"}
	look(open, nil, nil)
	e.want("another service of the same kind", "d1", "opened "+home+" 49153", "uncommon "+home+" 49153")
	w.exec(`WITH over AS (DELETE FROM passive_services WHERE instance = 'second' RETURNING *)
		INSERT INTO passive_service_history SELECT org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, fields, reporter, first_seen, last_seen, $1, 'goodbye' FROM over`, w.now)
	delete(open, 49153)
	look(open, []uint16{49153}, nil)
	e.want("it's over", "d1", "closed "+home+" 49153")

	// The same if it doesn't even refuse connections to the old one.
	w.announces("d1", "lan", "_airplay._tcp", "tv", 50010)
	delete(open, 49152)
	open[50010] = &enrichv1.Service{}
	for range silentLooks {
		look(open, nil, []uint16{49152})
	}
	e.want("a restart that leaves a silent port", "d1")
	w.want("it's gone", `SELECT count(*) FROM active_services WHERE port = 49152`, "0")
}

// A host that sleeps says nothing about its ports, and another device's are its own.
func TestIntegrationWhoseTriesCount(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	e := w.newcomer("d1", home)
	look := func(device string, outcome enrichv1.JobOutcome, open ports, silent ...uint16) {
		t.Helper()
		w.step(day)
		w.apply(w.found(w.ask(device, "lan"), 0, outcome, open, nil, silent))
		w.clean()
	}
	const count = `SELECT device_id, tcp @> 49170, tcp @> 443 FROM tried_ports ORDER BY device_id`
	look("d1", complete, ports{22: {}})
	w.announces("d1", "lan", "_airplay._tcp", "tv", 49170)
	look("d1", complete, nil, 22, 49170)
	w.want("it's asleep", count, "d1 false true")
	look("d1", complete, ports{22: {}, 49170: {}})
	e.want("it's awake", "d1")
	w.want("it has answered", count, "d1 true true")

	w.move("d1", office)
	d2 := w.newcomer("d2", home)
	look("d2", complete, ports{22: {}})
	w.announces("d2", "lan", "_airplay._tcp", "radio", 49170)
	look("d2", complete, ports{22: {}, 49170: {}})
	d2.want("somebody else", "d2")
	w.move("d2")
	w.move("d1", home)
	look("d1", complete, ports{22: {}, 49170: {}, 23: telnet})
	e.want("it's back, and only what's new there is news", "d1", "opened "+home+" 23", "uncommon "+home+" 23")

	w.want("both are kept", `SELECT count(*) FROM tried_ports WHERE ip = '192.0.2.10'`, "2")
	w.step(triedKept - day)
	look("d1", complete, ports{22: {}})
	w.want("but not for ever", `SELECT device_id FROM tried_ports WHERE ip = '192.0.2.10'`, "d1")
}

// inTwoParts returns what a worker sends about a target if some ports come first: those of them that are open, then
// everything, and then the end.
func inTwoParts(res *contract.Result, first ...uint16) []*contract.Result {
	every := make([]uint16, 65535)
	for i := range every {
		every[i] = uint16(i + 1) //nolint:gosec // a port
	}
	list := inParts(res, first, every)
	t := list[0].GetTargets()[0]
	open := &contract.PortSet{}
	for _, s := range t.GetServices() {
		open.Add(uint16(s.GetPort())) //nolint:gosec // a port
	}
	t.Tcp = &enrichv1.Attempts{Attempted: open.Ranges()}
	return list
}

// What's open among the ports that come first is there at once, and is told once. Everything else waits for the
// last part: that a port has closed, or stays silent, and that the look is over.
func TestIntegrationSomePortsFirst(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	e := w.newcomer("d1", home)
	look := func(open ports, closed, silent []uint16) []*contract.Result {
		t.Helper()
		w.step(day)
		return inTwoParts(w.found(w.ask("d1", "lan"), 0, complete, open, closed, silent), 22, 80, 443, 6379)
	}
	parts := look(ports{22: ssh("9.6"), 6379: redis, 9000: {}}, []uint16{80}, []uint16{443})
	w.apply(parts[0])
	w.want("at once", services, home+":22 OpenSSH 9.6 1 d1", home+":6379   1 d1")
	w.want("the job goes on", `SELECT finished_at IS NULL FROM enrichment_jobs`, "true")
	w.want("and so does the first look", `SELECT first_looked_at IS NULL FROM enriched_addresses`, "true")
	w.want("what has been tried", `SELECT tcp::text FROM tried_ports`, "{[22,23),[6379,6380)}")
	e.want("a database can't wait", "d1", "database_open "+home+" 6379")
	w.apply(parts[1])
	w.apply(parts[2])
	w.want("in the end", `SELECT port FROM active_services ORDER BY port`, "22", "6379", "9000")
	w.want("the job is over", `SELECT outcome FROM enrichment_jobs`, "complete")
	e.want("nothing is told twice", "d1")

	// Later, somebody asks for another look. One port has opened, one has closed, and one doesn't answer any more.
	for i := range silentLooks {
		parts = look(ports{22: ssh("9.6"), 80: {Protocol: "http"}}, []uint16{9000}, []uint16{6379})
		w.apply(parts[0])
		if i == 0 {
			e.want("what has opened", "d1", "opened "+home+" 80")
			w.want("nothing has closed yet", `SELECT port FROM active_services ORDER BY port`, "22", "80", "6379", "9000")
		}
		w.apply(parts[1])
		w.apply(parts[2])
		switch i {
		case 0:
			e.want("what has closed", "d1", "closed "+home+" 9000")
		case silentLooks - 1:
			e.want("the silent one", "d1", "closed "+home+" 6379")
		default:
			e.want("nothing new", "d1")
		}
	}
}

// Whoever waits for a look gets the most common ports first, and those that the device announces.
func TestIntegrationWhichPortsComeFirst(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("d1")
	w.bind("d1", "lan", home)
	w.announces("d1", "lan", "_airplay._tcp", "tv", 49170)
	w.announces("d1", "lan", "_pdl-datastream._tcp", "raw", 49171)
	first := func(reason string) []uint16 {
		t.Helper()
		w.exec(`DELETE FROM enrichment_schedule`)
		w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) VALUES ('acme', 'd1', 'lan', $1, $2)`, w.now, reason)
		jobs := w.issue()
		if len(jobs) != 1 {
			t.Fatalf("%d jobs", len(jobs))
		}
		if err := contract.CheckJob(jobs[0]); err != nil {
			t.Fatal(err)
		}
		set, err := contract.PortsIn(jobs[0].GetProfile().GetFirstTcpPorts())
		if err != nil {
			t.Fatal(err)
		}
		return set.List()
	}
	want := append(profile.First(), 49170)
	slices.Sort(want)
	for _, reason := range []string{"new_device", "address_changed", "requested"} {
		if got := first(reason); !slices.Equal(got, want) {
			t.Errorf("%s: these come first: %v, want %v", reason, got, want)
		}
	}
	if got := first("scheduled"); len(got) != 0 {
		t.Errorf("nobody waits for it, and these come first: %v", got)
	}
}
