//go:build integration

package results

import (
	"crypto/rand"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oklog/ulid/v2"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

// routersDNS is what a router says for every address behind it.
var routersDNS = &enrichv1.Service{Protocol: "dns", Data: "DNS server\nversion.bind: REFUSED"}

// swept has an eye have looked everywhere in a network, so that it's known who isn't there.
func (w *world) swept(cidr string) {
	w.exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, address_space_id, cidr, since, last_started_at, last_completed_at, last_ok,
			first_ok_started_at, first_ok_completed_at, last_ok_started_at, last_ok_completed_at)
		VALUES ('acme', $1, 'ip_sweep', 'range', $2, 'lan', $2::text::cidr, $3, $3, $3, true, $3, $3, $3, $3)
		ON CONFLICT (org_id, eye_id, method, target_kind, target) DO UPDATE SET last_ok_completed_at = $3`, w.eye(), cidr, w.now)
}

// eye returns an eye's ID, and makes it if there's none.
func (w *world) eye() string {
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'site', 'Site', 'lan') ON CONFLICT DO NOTHING`)
	w.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'eye', 'site', 'Eye', 'lan') ON CONFLICT DO NOTHING`)
	return "eye"
}

// standsIn has a result say that something else answered on some TCP ports. Zero is for every one without words.
func standsIn(res *contract.Result, s *enrichv1.Service, ports ...uint16) *contract.Result {
	t := res.GetTargets()[0]
	ip, _ := contract.Addr(t.GetIp())
	for _, p := range ports {
		answer := contract.Likeness(s, ip)
		if p == 0 {
			answer = contract.Silent()
		}
		in := &enrichv1.StandIn{Transport: enrichv1.Transport_TRANSPORT_TCP, Port: uint32(p), ObservedAt: timestamppb.New(res.SentAt), Answer: answer, Protocol: s.GetProtocol()}
		if p == 0 {
			open := &contract.PortSet{}
			for _, s := range t.GetServices() {
				open.Add(uint16(s.GetPort())) //nolint:gosec // a port
			}
			in.Except = open.Ranges()
		}
		t.StandIns = append(t.StandIns, in)
	}
	return res
}

// ownPorts has a result say that these ports were compared, and are the device's.
func ownPorts(res *contract.Result, ports ...uint16) *contract.Result {
	for _, s := range res.GetTargets()[0].GetServices() {
		s.Compared = slices.Contains(ports, uint16(s.GetPort()))
	}
	return res
}

// behindARouter is a world with one device, in a network where nobody has most of the addresses.
func behindARouter(t *testing.T) *world {
	w := newWorld(t, Config{})
	w.swept("192.0.2.0/24")
	w.newcomer("d1", home)
	return w
}

// scan has a worker look at the device.
func (w *world) scan(change func(*contract.Result) *contract.Result, open ports, closed, silent []uint16) {
	w.t.Helper()
	w.step(time.Minute)
	w.swept("192.0.2.0/24")
	res := w.found(w.ask("d1", "lan"), 0, complete, open, closed, silent)
	if change != nil {
		res = change(res)
	}
	w.apply(res)
}

// A router answers DNS for every address behind it, and so for a host that's asleep. That's no answer from the
// host: its ports aren't gone, and what it has when it wakes up is what it was found with.
func TestIntegrationARouterAnswersForAHostThatSleeps(t *testing.T) {
	t.Parallel()
	dns := func(res *contract.Result) *contract.Result { return standsIn(res, routersDNS, 53) }
	t.Run("its ports aren't gone", func(t *testing.T) {
		w := behindARouter(t)
		w.scan(dns, ports{22: ssh("9.6")}, []uint16{80}, nil)
		for range silentLooks + 1 {
			w.step(day)
			w.scan(dns, nil, nil, []uint16{22, 80})
		}
		w.want("the ports that are gone", history)
		w.want("the ports", services, "192.0.2.10:22 OpenSSH 9.6 1 d1")
		if n := len(w.told("d1", "service.closed")); n != 0 {
			t.Errorf("people heard of %d ports that are gone, while the host was asleep", n)
		}
	})
	t.Run("what it has isn't new", func(t *testing.T) {
		w := behindARouter(t)
		w.scan(dns, nil, nil, []uint16{22})
		w.step(day)
		w.scan(dns, ports{22: ssh("9.6")}, []uint16{80}, nil)
		if list := w.told("d1", "service.opened"); len(list) != 1 || !list[0].GetBaseline() {
			t.Errorf("people heard of %v, although nobody had seen the host awake before", list)
		}
	})
}

// What was stored before anybody knew goes without any news, and only when the device's own look says so.
func TestIntegrationWhatNeverWasTheDevices(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		before func(w *world)
		look   func(*contract.Result) *contract.Result
		stays  bool
	}{
		"as it was found":         {before: func(w *world) { w.scan(nil, ports{53: routersDNS}, []uint16{80}, nil) }},
		"only the port was known": {before: func(w *world) { w.scan(nil, ports{53: {}}, []uint16{80}, nil) }},
		"compared once, by mistake": {before: func(w *world) {
			w.scan(func(r *contract.Result) *contract.Result { return ownPorts(r, 53) }, ports{53: routersDNS}, []uint16{80}, nil)
		}},
		"found to be its own twice": {stays: true, before: func(w *world) {
			for range ownLooks {
				w.scan(func(r *contract.Result) *contract.Result { return ownPorts(r, 53) }, ports{53: routersDNS}, []uint16{80}, nil)
			}
		}},
		"another server until now": {stays: true, before: func(w *world) {
			w.scan(nil, ports{53: {Protocol: "dns", Data: "DNS server\nversion.bind: dnsmasq"}}, []uint16{80}, nil)
		}},
		"seen by another worker": {stays: true, before: func(w *world) {
			w.scan(nil, ports{53: routersDNS}, []uint16{80}, nil)
			w.exec(`UPDATE active_services SET worker_id = 'w2'`)
			w.secondWorker()
		}},
		"seen by one that's gone since": {before: func(w *world) {
			w.scan(nil, ports{53: routersDNS}, []uint16{80}, nil)
			w.exec(`UPDATE active_services SET worker_id = 'w2'`)
			w.secondWorker()
			w.exec(`UPDATE worker_keys SET revoked_at = $1 WHERE worker_id = 'w2'`, w.now)
		}},
		"its own, and back with the device": {stays: true, before: func(w *world) {
			for range ownLooks {
				w.scan(func(r *contract.Result) *contract.Result { return ownPorts(r, 53) }, ports{53: routersDNS}, []uint16{80}, nil)
			}
			w.awayAndBack()
		}},
		"another worker's, and back with the device": {stays: true, before: func(w *world) {
			w.scan(nil, ports{53: routersDNS}, []uint16{80}, nil)
			w.exec(`UPDATE active_services SET worker_id = 'w2'`)
			w.secondWorker()
			w.awayAndBack()
		}},
		"only remembered": {stays: true, before: func(w *world) { w.scan(nil, ports{53: routersDNS}, []uint16{80}, nil) },
			look: func(r *contract.Result) *contract.Result {
				r = standsIn(r, routersDNS, 53)
				r.GetTargets()[0].GetStandIns()[0].Remembered = true
				return r
			}},
		"came back with the device": {before: func(w *world) {
			w.scan(nil, ports{53: routersDNS}, []uint16{80}, nil)
			w.awayAndBack()
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := behindARouter(t)
			if name == "only remembered" { // by what was found at another address
				w.exec(`INSERT INTO stand_ins (org_id, address_space_id, ip, transport, port, worker_id, answer, first_at, last_at) VALUES ('acme', 'lan', '192.0.2.99', 'tcp', 53, 'w1', $1, $2, $2)`,
					contract.Likeness(routersDNS, netip.MustParseAddr(home)), w.now)
			}
			c.before(w)
			w.exec(`DELETE FROM events`)
			w.exec(`DELETE FROM classify_queue`)
			w.step(day)
			look := c.look
			if look == nil {
				look = func(r *contract.Result) *contract.Result { return standsIn(r, routersDNS, 53) }
			}
			w.scan(look, nil, []uint16{80}, nil)
			got := w.lines(`SELECT host(ip) || ':' || port FROM active_services`)
			ended := w.lines(`SELECT end_reason FROM active_service_history WHERE port = 53 AND end_reason = 'stand_in'`)
			if c.stays && (len(got) != 1 || len(ended) != 0) || !c.stays && (len(got) != 0 || len(ended) != 1) {
				t.Errorf("open: %q, ended: %q, and it stays: %v", got, ended, c.stays)
			}
			w.want("the events", events)
			if news := w.lines(`SELECT device_id FROM classify_queue WHERE NOT baseline`); !c.stays && len(news) != 0 {
				t.Errorf("another type for %q would be news", news)
			}
			w.want("what isn't the device's", `SELECT host(ip), transport, port, worker_id, protocol, over_job IS NULL FROM stand_ins WHERE ip = '192.0.2.10'`, "192.0.2.10 tcp 53 w1 dns true")
		})
	}
}

// awayAndBack has another device take the address for a while.
func (w *world) awayAndBack() {
	w.unbind("lan", home)
	w.device("d2")
	w.bind("d2", "lan", home)
	w.clean()
	w.unbind("lan", home)
	w.bind("d1", "lan", home)
	w.clean()
}

// secondWorker lets w2 scan the same network.
func (w *world) secondWorker() {
	w.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w2', 'lan')`)
	w.exec(`INSERT INTO worker_keys (org_id, worker_id, nkey) VALUES ('acme', 'w2', 'U' || repeat('B', 55))`)
	w.exec(`UPDATE workers SET places = 100, checked_at = 'infinity' WHERE worker_id = 'w2'`)
}

// remembered has a result say that it couldn't compare, and only goes by what it remembers.
func remembered(r *contract.Result) *contract.Result {
	for _, s := range r.GetTargets()[0].GetStandIns() {
		s.Remembered = true
	}
	return r
}

// What's remembered is as old as its last proof. Otherwise a redirect that has ended would hide a port for good, if
// nobody can compare any more.
func TestIntegrationWhatIsRememberedGetsOld(t *testing.T) {
	t.Parallel()
	w := behindARouter(t)
	dns := func(r *contract.Result) *contract.Result { return standsIn(r, routersDNS, 53) }
	w.scan(dns, ports{22: ssh("9.6")}, nil, nil)
	w.device("d2")
	w.bind("d2", "lan", "192.0.2.22")
	times := `SELECT host(ip), last_at = (SELECT min(last_at) FROM stand_ins), over_job IS NULL FROM stand_ins ORDER BY ip`
	for days := time.Duration(1); days <= 14; days++ {
		w.step(day)
		inPlace := w.ask("d1", "lan").GetTargets()[0].GetInPlace()
		if days == 14 {
			if len(inPlace) != 0 {
				t.Fatalf("two weeks after the last proof, it still remembers %v", inPlace)
			}
			break
		}
		if len(inPlace) != 1 {
			t.Fatalf("on day %d, it remembers %v", days, inPlace)
		}
		w.scan(func(r *contract.Result) *contract.Result { return remembered(dns(r)) }, ports{22: ssh("9.6")}, nil, nil)
		w.apply(remembered(dns(w.found(w.ask("d2", "lan"), 0, complete, ports{22: ssh("9.6")}, nil, nil))))
		w.want("since when that's known", times, "192.0.2.10 true true", "192.0.2.22 true true")
	}
	// Then the port counts, and that's no alert.
	w.scan(nil, ports{22: ssh("9.6"), 53: routersDNS}, nil, nil)
	w.want("the ports", `SELECT port FROM active_services WHERE device_id = 'd1' ORDER BY port`, "22", "53")
	for _, ev := range w.told("d1", "service.opened") {
		if !ev.GetBaseline() {
			t.Errorf("port %d is news", ev.GetServiceOpened().GetPort())
		}
	}
}

// A port that's left out because of what's remembered is never just missing: the page says that nobody knows whose it is,
// even if the redirect is over everywhere else by then.
func TestIntegrationWhatIsLeftOutIsSaid(t *testing.T) {
	t.Parallel()
	for name, elsewhere := range map[string]string{"it's over at the others": `UPDATE stand_ins SET over_job = 'later'`, "nothing is left of it": `DELETE FROM stand_ins`} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := behindARouter(t)
			dns := func(r *contract.Result) *contract.Result { return standsIn(r, routersDNS, 53) }
			w.device("d2")
			w.bind("d2", "lan", "192.0.2.22")
			w.step(time.Minute)
			w.apply(dns(w.found(w.ask("d2", "lan"), 0, complete, ports{22: ssh("9.6")}, nil, nil)))
			w.step(time.Hour)
			j := w.ask("d1", "lan")
			w.exec(elsewhere)
			w.step(time.Minute)
			w.apply(remembered(dns(w.found(j, 0, complete, ports{22: ssh("9.6")}, nil, nil))))
			list, err := AnswersInPlace(t.Context(), w.pool, "acme", "d1")
			if err != nil || len(list) != 1 || list[0].Port != 53 || list[0].Listed {
				t.Fatalf("the page says %+v, %v", list, err)
			}
			w.want("the ports", `SELECT port FROM active_services WHERE device_id = 'd1'`, "22")
			// It doesn't keep the memory alive.
			w.step(standInsRemembered)
			if got := w.ask("d1", "lan").GetTargets()[0].GetInPlace(); len(got) != 0 {
				t.Errorf("two weeks later, it still remembers %v", got)
			}
		})
	}
}

// A printer's port 9100 says nothing. If it was open while a port that nobody uses wasn't, it's the printer's, whatever
// takes every connection later.
func TestIntegrationAPortWithoutWords(t *testing.T) {
	t.Parallel()
	for looks, want := range map[int][]string{1: {"22"}, ownLooks: {"22", "9100"}} {
		w := behindARouter(t)
		for range looks {
			w.scan(func(r *contract.Result) *contract.Result { return ownPorts(r, 9100) }, ports{22: ssh("9.6"), 9100: {}}, nil, nil)
		}
		w.exec(`DELETE FROM events`)
		w.step(day)
		w.scan(func(r *contract.Result) *contract.Result { return standsIn(r, &enrichv1.Service{}, 0) }, ports{22: ssh("9.6")}, nil, nil)
		w.want(fmt.Sprintf("the ports, after %d scans before the firewall", looks), `SELECT port FROM active_services ORDER BY port`, want...)
		w.want("the events", events)
	}
}

// One worker has found that something else answers. Another one that can't compare finds the port open: that isn't news.
func TestIntegrationASecondWorkerDoesntCompare(t *testing.T) {
	t.Parallel()
	news := func(change func(*contract.Result) *contract.Result, before ...string) int {
		w := behindARouter(t)
		w.secondWorker()
		w.scan(func(r *contract.Result) *contract.Result { return standsIn(r, routersDNS, 53) }, ports{22: ssh("9.6")}, []uint16{80}, nil)
		w.step(day)
		for _, sql := range before {
			w.exec(sql)
		}
		w.scan(func(r *contract.Result) *contract.Result {
			r.WorkerID = "w2"
			return change(r)
		}, ports{22: ssh("9.6"), 53: routersDNS}, []uint16{80}, nil)
		n := 0
		for _, ev := range w.told("d1", "service.opened") {
			if !ev.GetBaseline() {
				n++
			}
		}
		return n
	}
	if n := news(func(r *contract.Result) *contract.Result { return r }); n != 0 {
		t.Errorf("%d alerts", n)
	}
	if n := news(func(r *contract.Result) *contract.Result { return ownPorts(r, 53) }); n != 1 {
		t.Errorf("%d alerts for one that turned out to be its own, want 1", n)
	}
	same := func(r *contract.Result) *contract.Result { return r }
	if n := news(same, `UPDATE worker_keys SET revoked_at = now() WHERE worker_id = 'w1'`); n != 1 {
		t.Errorf("%d alerts, though the first worker is gone, want 1", n)
	}
	if n := news(same, `UPDATE stand_ins SET first_at = last_at - interval '15 days', last_at = last_at - interval '15 days'`); n != 1 {
		t.Errorf("%d alerts, though the proof is two weeks old, want 1", n)
	}
}

// Something takes every connection. That says nothing about a port without words that somebody has said is the device's
// own, or about one that says something this time. However the result is split, they stay as they were.
func TestIntegrationAPortThatSomebodyVouchesFor(t *testing.T) {
	t.Parallel()
	everything := func(r *contract.Result) *contract.Result { return standsIn(r, &enrichv1.Service{}, 0) }
	for name, c := range map[string]struct {
		own  bool
		says *enrichv1.Service
		open bool
	}{
		"somebody vouches for it":                  {own: true, says: &enrichv1.Service{}, open: true},
		"somebody vouches for it, and it's silent": {own: true},
		"it says something":                        {says: &enrichv1.Service{Protocol: "ipp", Data: "a printer"}, open: true},
	} {
		for how, groups := range map[string][][]uint16{"in one part": nil, "in two": {{22}, {9100}}, "in two, the other way": {{9100}, {22}}} {
			t.Run(name+", "+how, func(t *testing.T) {
				t.Parallel()
				w := behindARouter(t)
				if c.own {
					w.exec(`INSERT INTO own_ports (org_id, device_id, transport, port, said_by, said_at) VALUES ('acme', 'd1', 'tcp', 9100, 'u1', $1)`, w.now)
				}
				w.scan(nil, ports{22: ssh("9.6"), 9100: {}}, nil, nil)
				first := w.lines(`SELECT port, first_seen, since FROM active_services ORDER BY port`)
				w.exec(`DELETE FROM events`)
				for range 2 {
					w.step(day)
					w.swept("192.0.2.0/24")
					open := ports{22: ssh("9.6")}
					if c.open {
						open[9100] = c.says
					}
					res := everything(w.found(w.ask("d1", "lan"), 0, complete, open, nil, nil))
					parts := []*contract.Result{res}
					if groups != nil {
						parts = inParts(res, groups...)
					}
					for _, p := range parts {
						w.apply(p)
					}
					w.want("what's answered in its place", `SELECT port, over_job IS NULL FROM stand_ins`, "0 true")
					w.want("what has ended", `SELECT port, end_reason FROM active_service_history WHERE end_reason <> 'changed'`)
					w.want("the events", events)
					if now := w.lines(`SELECT port, first_seen, since FROM active_services ORDER BY port`); !slices.Equal(now, first) {
						t.Errorf("the ports are %q, and were %q", now, first)
					}
				}
			})
		}
	}
}

// Somebody vouches for a port while a scan is on its way. The job didn't know that yet.
func TestIntegrationVouchedForMeanwhile(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		port uint16
		is   *enrichv1.Service
	}{"without words": {9100, &enrichv1.Service{}}, "DNS": {53, routersDNS}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := behindARouter(t)
			w.scan(nil, ports{22: ssh("9.6"), c.port: c.is}, nil, nil)
			w.step(day)
			w.swept("192.0.2.0/24")
			j := w.ask("d1", "lan")
			w.exec(`INSERT INTO own_ports (org_id, device_id, transport, port, said_by, said_at) VALUES ('acme', 'd1', 'tcp', $1, 'u1', $2)`, c.port, w.now)
			w.step(time.Minute)
			port := c.port
			if c.is.GetProtocol() == "" {
				port = 0 // every one without words
			}
			w.apply(standsIn(w.found(j, 0, complete, ports{22: ssh("9.6")}, nil, nil), c.is, port))
			w.want("the ports", `SELECT port FROM active_services ORDER BY port`, "22", fmt.Sprint(c.port))
			w.want("what has ended", `SELECT port FROM active_service_history`)
		})
	}
}

// Two workers do the same job, one after the other, and the first one's clock is 10 s ahead. So the IDs of its runs look
// later. The bus knows better. If one of them is too old to say how often it was given out, that's all there is.
func TestIntegrationTwoWorkersClocks(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		first, second uint32
		over          bool
	}{"both say it": {1, 2, true}, "an old worker first": {0, 2, false}, "an old worker second": {1, 0, false}} {
		for _, late := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, the first is late: %v", name, late), func(t *testing.T) {
				t.Parallel()
				w := behindARouter(t)
				w.secondWorker()
				w.scan(func(r *contract.Result) *contract.Result { r.WorkerID = "w2"; return standsIn(r, routersDNS, 53) }, ports{22: ssh("9.6")}, nil, nil)
				w.step(day)
				w.swept("192.0.2.0/24")
				j := w.ask("d1", "lan")
				w.step(time.Minute)
				first := w.found(j, 0, enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT, ports{22: ssh("9.6")}, nil, nil)
				second := w.found(j, 0, complete, ports{22: ssh("9.6")}, []uint16{53}, nil)
				first.RunId = ulid.MustNew(ulid.Timestamp(time.Now().Add(10*time.Second)), rand.Reader).String()
				first.Delivery, second.Delivery, second.WorkerID = c.first, c.second, "w2"
				runs := []*contract.Result{first, second}
				if late {
					slices.Reverse(runs)
				}
				for _, r := range runs {
					w.step(time.Second)
					w.apply(r)
				}
				// Only the second worker knows about it, and in the wrong order it's not believed.
				w.want("whether it's over", `SELECT over_job IS NOT NULL FROM stand_ins`, fmt.Sprint(c.over || late))
			})
		}
	}
}

// A job was refused after a run of it had started. The refusal says nothing about ports, so what the run found counts.
func TestIntegrationARefusalAfterARun(t *testing.T) {
	t.Parallel()
	w := behindARouter(t)
	j := w.ask("d1", "lan")
	w.step(time.Minute)
	first := standsIn(w.found(j, 0, enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT, ports{22: ssh("9.6")}, nil, nil), routersDNS, 53)
	refused := w.found(j, 0, enrichv1.JobOutcome_JOB_OUTCOME_REFUSED, nil, nil, nil)
	refused.Targets, first.Delivery, refused.Delivery = nil, 1, 2
	w.apply(refused)
	w.apply(first)
	w.want("what's answered in its place", `SELECT port FROM stand_ins`, "53")
}

// Two runs of one job: the first says that something else answers, and the second that it's over and the port is there.
// Whichever arrives last, and whatever the worker's clock says, the second is right.
func TestIntegrationTwoRunsOfAJob(t *testing.T) {
	t.Parallel()
	for _, late := range []bool{false, true} {
		for name, ahead := range map[string]time.Duration{"right": 0, "fast": time.Hour, "slow": -time.Hour} {
			for what, open := range map[string]ports{"closed": {22: ssh("9.6")}, "open": {22: ssh("9.6"), 53: routersDNS}} {
				t.Run(fmt.Sprintf("the port is %s, the clock is %s, the first is late: %v", what, name, late), func(t *testing.T) {
					t.Parallel()
					w := behindARouter(t)
					w.scan(func(r *contract.Result) *contract.Result { return standsIn(r, routersDNS, 53) }, ports{22: ssh("9.6")}, nil, nil)
					w.step(day)
					w.swept("192.0.2.0/24")
					j := w.ask("d1", "lan")
					w.step(time.Minute)
					first := standsIn(w.found(j, 0, enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT, ports{22: ssh("9.6")}, nil, nil), routersDNS, 53)
					w.step(time.Minute)
					closed := []uint16{53}
					if what == "open" {
						closed = nil
					}
					second := w.found(j, 0, complete, open, closed, nil)
					// These runs have no delivery numbers, so their IDs must sort by the worker's clock.
					// The fixture advances a minute between them even if the test runs in one millisecond.
					first.RunId = ulid.MustNew(ulid.Timestamp(first.SentAt.Add(ahead)), nil).String()
					second.RunId = ulid.MustNew(ulid.Timestamp(second.SentAt.Add(ahead)), nil).String()
					runs := []*contract.Result{first, second}
					if late {
						slices.Reverse(runs)
					}
					for _, r := range runs {
						w.step(time.Minute)
						w.apply(byAClock(r, ahead))
					}
					w.want("whether it's over", `SELECT port, over_job IS NOT NULL FROM stand_ins`, "53 true")
					want := []string{"22"}
					if what == "open" {
						want = append(want, "53")
					}
					w.want("the ports", `SELECT port FROM active_services ORDER BY port`, want...)
				})
			}
		}
	}
}

// Of two runs, the first finds the port open, and the second that something else answers. If the first is late, its
// port doesn't come back.
func TestIntegrationARunThatWasOvertaken(t *testing.T) {
	t.Parallel()
	w := behindARouter(t)
	j := w.ask("d1", "lan")
	w.step(time.Minute)
	first := w.found(j, 0, enrichv1.JobOutcome_JOB_OUTCOME_CUT_SHORT, ports{53: routersDNS}, nil, nil)
	w.step(time.Minute)
	second := standsIn(w.found(j, 0, complete, ports{22: ssh("9.6")}, nil, nil), routersDNS, 53)
	w.apply(second)
	w.apply(first)
	w.want("the ports", `SELECT port FROM active_services ORDER BY port`, "22")
}

// byAClock has a result say what it says by a clock that's wrong.
func byAClock(r *contract.Result, ahead time.Duration) *contract.Result {
	r = &contract.Result{Worker: r.Worker, SentAt: r.SentAt, Result: proto.CloneOf(r.Result)}
	move := func(at **timestamppb.Timestamp) { *at = timestamppb.New((*at).AsTime().Add(ahead)) }
	for _, t := range r.GetTargets() {
		move(&t.StartedAt)
		move(&t.FinishedAt)
		for _, s := range t.GetServices() {
			move(&s.ObservedAt)
		}
		for _, s := range t.GetStandIns() {
			move(&s.ObservedAt)
		}
	}
	return r
}

// A device is back, and its result comes in parts. The one that arrives first already knows what isn't the device's.
func TestIntegrationPartsOfADeviceThatIsBack(t *testing.T) {
	t.Parallel()
	w := behindARouter(t)
	w.scan(nil, ports{22: ssh("9.6"), 53: routersDNS}, nil, nil)
	w.awayAndBack()
	w.exec(`DELETE FROM classify_queue`)
	w.step(day)
	w.swept("192.0.2.0/24")
	res := standsIn(w.found(w.ask("d1", "lan"), 0, complete, ports{22: ssh("9.6"), 443: {Protocol: "http"}}, nil, nil), routersDNS, 53)
	parts := inParts(res, []uint16{22}, []uint16{443})
	slices.Reverse(parts)
	for _, p := range parts {
		w.apply(p)
	}
	w.want("the ports", `SELECT port FROM active_services ORDER BY port`, "22", "443")
	w.want("what became of the other one", `SELECT end_reason FROM active_service_history WHERE port = 53 ORDER BY ended_at DESC LIMIT 1`, "stand_in")
}

// lines returns what a query returns, one line for each row.
func (w *world) lines(sql string) (list []string) {
	w.t.Helper()
	rows, err := w.pool.Query(w.t.Context(), sql)
	if err != nil {
		w.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		v, err := rows.Values()
		if err != nil {
			w.t.Fatal(err)
		}
		list = append(list, strings.Trim(fmt.Sprint(v), "[]"))
	}
	return list
}

// A port that people had counted silent twice stays at two while something else answers on it.
func TestIntegrationSilenceBehindAStandIn(t *testing.T) {
	t.Parallel()
	w := behindARouter(t)
	twice := func(r *contract.Result) *contract.Result { return ownPorts(r, 53) }
	w.scan(twice, ports{22: ssh("9.6"), 53: routersDNS}, nil, nil)
	w.scan(twice, ports{22: ssh("9.6"), 53: routersDNS}, nil, nil)
	silent := `SELECT port, silent_looks FROM active_services ORDER BY port`
	w.scan(nil, ports{22: ssh("9.6")}, nil, []uint16{53})
	w.scan(nil, ports{22: ssh("9.6")}, nil, []uint16{53})
	w.want("two silent looks", silent, "22 0", "53 2")
	w.scan(func(r *contract.Result) *contract.Result { return standsIn(r, routersDNS, 53) }, ports{22: ssh("9.6")}, nil, nil)
	w.want("one that says nothing about it", silent, "22 0", "53 2")
	w.scan(nil, ports{22: ssh("9.6")}, nil, []uint16{53})
	w.want("the third", history, "53  filtered")
}

// When nothing answers in place of the device any more, what's on the port may have been there all along. That's no news,
// but only the first time: what opens later is.
func TestIntegrationARedirectEnds(t *testing.T) {
	t.Parallel()
	dns := func(r *contract.Result) *contract.Result { return standsIn(r, routersDNS, 53) }
	own := func(r *contract.Result) *contract.Result { return ownPorts(r, 53) }
	news := func(w *world) (n int) {
		for _, ev := range w.told("d1", "service.opened") {
			if !ev.GetBaseline() && ev.GetServiceOpened().GetPort() == 53 {
				n++
			}
		}
		return n
	}
	t.Run("and the device has it", func(t *testing.T) {
		w := behindARouter(t)
		w.scan(dns, ports{22: ssh("9.6")}, []uint16{80}, nil)
		w.step(day)
		w.scan(own, ports{22: ssh("9.6"), 53: routersDNS}, []uint16{80}, nil)
		w.want("the ports", services, "192.0.2.10:22 OpenSSH 9.6 1 d1", "192.0.2.10:53   1 d1")
		if n := news(w); n != 0 {
			t.Errorf("%d alerts", n)
		}
	})
	t.Run("and it gets one later", func(t *testing.T) {
		w := behindARouter(t)
		w.scan(dns, ports{22: ssh("9.6")}, []uint16{80}, nil)
		w.step(day)
		w.scan(nil, ports{22: ssh("9.6")}, []uint16{53, 80}, nil)
		w.step(day)
		w.scan(own, ports{22: ssh("9.6"), 53: routersDNS}, []uint16{80}, nil)
		if n := news(w); n != 1 {
			t.Errorf("%d alerts, want 1", n)
		}
		w.want("what's answered in its place", `SELECT count(*) FROM stand_ins`, "0")
	})
	t.Run("in several parts, in any order", func(t *testing.T) {
		w := behindARouter(t)
		w.scan(func(r *contract.Result) *contract.Result { return standsIn(r, &enrichv1.Service{}, 0) }, ports{22: ssh("9.6")}, nil, nil)
		w.step(day)
		w.swept("192.0.2.0/24")
		res := w.found(w.ask("d1", "lan"), 0, complete, ports{22: ssh("9.6"), 9100: {}, 9200: {}}, []uint16{80}, nil)
		parts := inParts(res, []uint16{22, 80}, []uint16{9100}, []uint16{9200})
		slices.Reverse(parts)
		for _, p := range parts {
			w.apply(p)
		}
		for _, ev := range w.told("d1", "service.opened") {
			if !ev.GetBaseline() {
				t.Errorf("port %d is news", ev.GetServiceOpened().GetPort())
			}
		}
	})
}

// What a job says about the addresses around its target.
func TestIntegrationControls(t *testing.T) {
	t.Parallel()
	target := func(w *world) *enrichv1.Target {
		w.exec(`DELETE FROM enrichment_jobs`) // only a few can wait at once
		return w.ask("d1", "lan").GetTargets()[0]
	}
	ips := func(list []*enrichv1.Control) (out []string) {
		for _, c := range list {
			ip, _ := contract.Addr(c.GetIp())
			out = append(out, fmt.Sprint(ip, " ", c.GetNobodyCanHave()))
		}
		return out
	}
	free := func(w *world, what string, taken func(ip string) bool) []string {
		w.t.Helper()
		got := target(w).GetControls()
		if len(got) != 2 {
			w.t.Fatalf("%s: the controls are %v", what, ips(got))
		}
		for _, c := range got {
			ip, _ := contract.Addr(c.GetIp())
			if c.GetNobodyCanHave() || !netip.MustParsePrefix("192.0.2.0/24").Contains(ip) || taken != nil && taken(ip.String()) {
				w.t.Errorf("%s: %s is a control", what, ip)
			}
		}
		return ips(got)
	}
	polled := func(w *world, device string, addresses ...string) {
		w.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id) VALUES ('acme', $1, $1, '192.0.2.1', 'site', 'lan', $2, $1)`, device, w.eye())
		for i, a := range addresses {
			p := netip.MustParsePrefix(a)
			w.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ('acme', $1, 'lan', $2, $3, $4)`, device, p.Addr(), i, p.Bits())
		}
	}

	t.Run("two that nobody has", func(t *testing.T) {
		w := behindARouter(t)
		w.exec(`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x', '192.0.2.128/25')`)
		for n := 13; n < 127; n++ { // these are left: 1, 2, 5, 6 and 9, and the device has 10
			if n%4 == 1 || n%4 == 2 {
				w.exec(`INSERT INTO address_probes (org_id, address_space_id, ip, tcp_port, answered_at) VALUES ('acme', 'lan', $1, 0, $2)`, netip.MustParseAddr(fmt.Sprint("192.0.2.", n)), w.now)
			}
		}
		seen := map[string]bool{}
		for range 30 {
			w.step(time.Minute)
			for _, ip := range free(w, "few are left", func(ip string) bool {
				return !slices.Contains([]string{"192.0.2.1", "192.0.2.2", "192.0.2.5", "192.0.2.6", "192.0.2.9"}, ip)
			}) {
				seen[ip] = true
			}
		}
		if len(seen) < 4 { // each pair out of five has the same chance
			t.Errorf("in 30 jobs, only %d addresses were controls", len(seen))
		}
	})
	t.Run("two networks in one /24", func(t *testing.T) {
		in := func(w *world, device, net string) *enrichv1.Target {
			t.Helper()
			w.exec(`DELETE FROM enrichment_jobs`)
			got := w.ask(device, "lan").GetTargets()[0]
			if len(got.GetControls()) != 2 {
				t.Fatalf("%s has the controls %v", device, ips(got.GetControls()))
			}
			for _, c := range got.GetControls() {
				if ip, _ := contract.Addr(c.GetIp()); !netip.MustParsePrefix(net).Contains(ip) {
					t.Errorf("%s in %s is compared with %s", device, net, ip)
				}
			}
			return got
		}
		w := behindARouter(t)
		w.device("sw1")
		polled(w, "sw1", "192.0.2.62/26")
		w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor) VALUES ('acme', 'guests', 'site', 'lan', 'eye', 'routed', '192.0.2.192/26', '192.0.2.193')`)
		w.device("d2")
		w.bind("d2", "lan", "192.0.2.200")
		w.device("d3")
		w.bind("d3", "lan", "192.0.2.100") // in neither
		for range 5 {                      // they vary
			w.step(time.Hour)
			w.swept("192.0.2.0/24")
			in(w, "d1", "192.0.2.0/26")
			in(w, "d2", "192.0.2.192/26")
			for _, c := range in(w, "d3", "192.0.2.0/24").GetControls() {
				if ip, _ := contract.Addr(c.GetIp()); netip.MustParsePrefix("192.0.2.0/26").Contains(ip) || netip.MustParsePrefix("192.0.2.192/26").Contains(ip) {
					t.Errorf("d3 is in neither network, and is compared with %s", ip)
				}
			}
		}
		// What's answered for the guests isn't remembered for the servers.
		w.step(time.Minute)
		w.apply(standsIn(w.found(w.ask("d2", "lan"), 0, complete, ports{22: ssh("9.6")}, nil, nil), routersDNS, 53))
		if n := len(in(w, "d2", "192.0.2.192/26").GetInPlace()); n != 1 {
			t.Errorf("the guests' network remembers %d ports", n)
		}
		if n := len(in(w, "d1", "192.0.2.0/26").GetInPlace()); n != 0 {
			t.Errorf("the servers' network remembers %d ports", n)
		}
		w.step(2 * day) // nobody has swept it since
		if got, want := ips(target(w).GetControls()), []string{"192.0.2.0 true"}; !slices.Equal(got, want) {
			t.Errorf("without free addresses: %q, want %q", got, want)
		}
		if got := w.ask("d2", "lan").GetTargets()[0].GetControls(); len(got) != 0 {
			t.Errorf("nobody has said where the guests' network starts, and it's compared with %q", ips(got))
		}
	})
	t.Run("nobody has looked", func(t *testing.T) {
		w := newWorld(t, Config{})
		w.newcomer("d1", home)
		if got := target(w); len(got.GetControls()) != 0 {
			t.Errorf("the controls are %v", ips(got.GetControls()))
		}
		w.device("sw1")
		polled(w, "sw1", "192.0.2.2/23")
		if got, want := ips(target(w).GetControls()), []string{"192.0.2.0 true"}; !slices.Equal(got, want) {
			t.Errorf("a switch says where the network starts: %q, want %q", got, want)
		}
	})
	t.Run("IPv6", func(t *testing.T) {
		w := newWorld(t, Config{})
		w.newcomer("d1", "fd00:1:2:3::10")
		sorted := func(list []string) []string { slices.Sort(list); return list }
		first := sorted(ips(target(w).GetControls()))
		if len(first) != 2 || !strings.HasPrefix(first[0], "fd00:1:2:3:") || first[0] == first[1] {
			t.Errorf("the controls are %q", first)
		}
		if again := sorted(ips(target(w).GetControls())); !slices.Equal(first, again) {
			t.Errorf("the controls were %q, and are %q", first, again)
		}
	})
	t.Run("a router", func(t *testing.T) {
		for name, is := range map[string]func(w *world){
			"an eye's gateway": func(w *world) {
				w.exec(`INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, said_at, device_id) VALUES ('acme', $1, 'eth0', '192.0.2.10', '00:00:5e:00:53:01', $2, 'd1')`, w.eye(), w.now)
			},
			"shared by several": func(w *world) { w.exec(`UPDATE bindings SET mac = '00:00:5e:00:01:07'`) },
			"it knows hosts in networks": func(w *world) {
				polled(w, "d1", "192.0.2.10/24", "198.51.100.1/24")
				for i, ip := range []string{"192.0.2.77", "198.51.100.77"} {
					w.exec(`INSERT INTO router_listings (org_id, listing_id, infrastructure_device_id, address_space_id, ip, mac, first_at, poll_interval) VALUES ('acme', $1, 'd1', 'lan', $2, '00:00:5e:00:53:77', $3, '5 minutes')`,
						fmt.Sprint("l", i), netip.MustParseAddr(ip), w.now)
				}
			},
		} {
			w := behindARouter(t)
			is(w)
			if got := target(w); len(got.GetControls())+len(got.GetInPlace()) != 0 {
				t.Errorf("%s is compared with %v", name, ips(got.GetControls()))
			}
		}
		w := behindARouter(t)
		polled(w, "d1", "192.0.2.10/24", "198.51.100.1/24")
		free(w, "a switch with two addresses", nil)
	})
	t.Run("ports of its own", func(t *testing.T) {
		w := behindARouter(t)
		w.exec(`INSERT INTO named_dns_servers (org_id, address_space_id, ip, named_at) VALUES ('acme', 'lan', $1, $2)`, netip.MustParseAddr(home), w.now)
		w.exec(`INSERT INTO own_ports (org_id, device_id, transport, port, said_by, said_at) VALUES ('acme', 'd1', 'tcp', 54, 'u1', $1)`, w.now)
		got := target(w)
		if len(got.GetControls()) != 2 || !proto.Equal(&enrichv1.Target{OwnTcp: got.GetOwnTcp(), OwnUdp: got.GetOwnUdp()}, &enrichv1.Target{OwnTcp: contract.Ports(53, 54).Ranges(), OwnUdp: contract.Ports(53).Ranges()}) {
			t.Errorf("its own ports are %v and %v", got.GetOwnTcp(), got.GetOwnUdp())
		}
	})
	t.Run("what's remembered", func(t *testing.T) {
		w := behindARouter(t)
		w.scan(func(r *contract.Result) *contract.Result { return standsIn(r, routersDNS, 53) }, ports{9000: {Protocol: "agent", Data: "agent 1"}}, []uint16{80}, nil)
		for _, d := range []string{"d2", "d3"} {
			w.device(d)
			w.bind(d, "lan", "192.0.2.2"+d[1:])
			w.step(time.Minute)
			w.apply(w.found(w.ask(d, "lan"), 0, complete, ports{9000: {Protocol: "agent", Data: "agent 1"}, 9001: {Protocol: "agent", Data: "agent " + d}}, nil, nil))
		}
		got := target(w).GetInPlace()
		want := []*enrichv1.InPlace{
			{WorkerId: "w1", Transport: enrichv1.Transport_TRANSPORT_TCP, Port: 53, Answers: [][]byte{contract.Likeness(routersDNS, netip.MustParseAddr(home))}},
			{Transport: enrichv1.Transport_TRANSPORT_TCP, Port: 9000},
		}
		if !slices.EqualFunc(got, want, func(a, b *enrichv1.InPlace) bool { return proto.Equal(a, b) }) {
			t.Errorf("it remembers %v, want %v", got, want)
		}
		w.step(standInsRemembered + day)
		w.swept("192.0.2.0/24")
		if got := target(w).GetInPlace(); len(got) != 1 || got[0].GetPort() != 9000 {
			t.Errorf("after a long time, it remembers %v", got)
		}
	})
}

// If some ports come first, what something else answers is only in the last part. Until then nobody says anything
// about that port, and the device's own ports are there all the same.
func TestIntegrationStandInsComeWithTheLastPart(t *testing.T) {
	t.Parallel()
	for _, before := range []ports{nil, {22: ssh("9.6")}, {22: ssh("9.6"), 53: routersDNS}} {
		w := behindARouter(t)
		if before != nil {
			w.scan(nil, before, []uint16{80}, nil)
			w.step(day)
		}
		known := len(w.told("d1", "service.opened"))
		w.swept("192.0.2.0/24")
		parts := inTwoParts(standsIn(w.found(w.ask("d1", "lan"), 0, complete, ports{22: ssh("9.6")}, []uint16{80}, nil), routersDNS, 53), 22, 53, 80)
		parts[0].GetTargets()[0].StandIns = nil
		w.apply(parts[0])
		w.want("its own port is there", `SELECT count(*) FROM active_services WHERE port = 22`, "1")
		w.apply(parts[1])
		w.apply(parts[2])
		w.want("in the end", `SELECT port FROM active_services ORDER BY port`, "22")
		w.want("what answers in its place", `SELECT port, over_job IS NULL FROM stand_ins`, "53 true")
		if n := len(w.told("d1", "service.closed")); n != 0 {
			t.Errorf("after %v, people heard of %d ports that are gone", before, n)
		}
		if n := len(w.told("d1", "service.opened")) - known; before != nil && n != 0 {
			t.Errorf("after %v, people heard of %d ports that have opened", before, n)
		}
	}
}

// A device is back at its address, where a router's DNS server was taken for its own. The first part of a scan can't say
// that yet, so it leaves that port alone.
func TestIntegrationADeviceIsBackAndSomePortsComeFirst(t *testing.T) {
	t.Parallel()
	w := behindARouter(t)
	w.scan(nil, ports{22: ssh("9.6"), 53: routersDNS, 9000: {}}, nil, nil)
	w.awayAndBack()
	w.step(day)
	w.swept("192.0.2.0/24")
	known := len(w.told("d1", "service.opened"))
	res := standsIn(w.found(w.ask("d1", "lan"), 0, complete, ports{22: ssh("9.6"), 443: {Protocol: "http"}, 9000: {}}, []uint16{80}, nil), routersDNS, 53)
	parts := inTwoParts(res, 22, 53, 80, 443)
	parts[0].GetTargets()[0].StandIns = nil
	w.apply(parts[0])
	w.want("at first", `SELECT port FROM active_services ORDER BY port`, "22", "443")
	w.apply(parts[1])
	w.apply(parts[2])
	w.want("in the end", `SELECT port FROM active_services ORDER BY port`, "22", "443", "9000")
	w.want("what became of the router's", `SELECT end_reason FROM active_service_history WHERE port = 53 ORDER BY ended_at DESC LIMIT 1`, "stand_in")
	if list := w.told("d1", "service.opened")[known:]; len(list) != 1 || list[0].GetServiceOpened().GetPort() != 443 || list[0].GetBaseline() {
		t.Errorf("only port 443 is news, and people heard of %v", list)
	}
}
