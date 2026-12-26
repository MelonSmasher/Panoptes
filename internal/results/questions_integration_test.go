//go:build integration

package results

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enrich/about"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/profile"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

func TestTheRulesForMachinesAreThere(t *testing.T) {
	t.Parallel()
	for _, id := range machineRules {
		if !slices.ContainsFunc(classify.Default().Rules(), func(r classify.Rule) bool { return r.ID == id }) {
			t.Errorf("the classifier has no rule %q, so machines would get questions", id)
		}
	}
}

// classified says of devices that the classifier has seen them, and that nothing waits for it.
func (w *world) classified(devices ...string) {
	w.t.Helper()
	w.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at)
		SELECT 'acme', d, '', 0, '', '[]', 1, $2 FROM unnest($1::text[]) d ON CONFLICT DO NOTHING`, devices, w.now)
	w.exec(`DELETE FROM classify_queue WHERE device_id = ANY ($1)`, devices)
}

// Machines and medical devices get no questions, and nobody gets one again that they wanted a login for.
func TestIntegrationWhoMayBeAsked(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	all := len(about.Default().Questions())
	asked := func(device string) []string {
		t.Helper()
		j := w.ask(device, "lan")
		if err := contract.CheckJob(j); err != nil {
			t.Errorf("no worker takes the job: %v", err)
		}
		return j.GetQuestions()
	}
	devices := []string{"lamp", "plc", "was-plc", "scanner", "siemens", "printer", "moved-plc", "heard-plc", "udp-plc", "print-server", "new", "waits", "excluded", "contested", "elsewhere", "link-local", "moxa", "medical", "was-medical"}
	for i, d := range devices {
		w.device(d)
		w.bind(d, "lan", fmt.Sprintf("192.0.2.%d", 10+i))
	}
	open := func(device string, port uint16) {
		w.apply(w.found(w.ask(device, "lan"), 0, complete, map[uint16]*enrichv1.Service{port: {}}, nil, nil))
	}
	open("plc", 502)
	open("printer", 9100)
	open("was-plc", 102)
	w.exec(`INSERT INTO active_service_history (org_id, address_space_id, ip, transport, port, device_id, protocol, product, version, data, service, worker_id, since, last_seen, ended_at, end_reason)
		SELECT org_id, address_space_id, ip, transport, port, device_id, protocol, product, version, data, service, worker_id, since, last_seen, $1, 'closed' FROM active_services WHERE device_id = 'was-plc'`, w.now)
	w.exec(`DELETE FROM active_services WHERE device_id = 'was-plc'`)
	// Only the port identifies these machines, even after the announcement is gone.
	w.announces("medical", "lan", "_http._tcp", "a", 104)
	w.announces("was-medical", "lan", "_http._tcp", "a", 104)
	w.announces("was-medical", "lan", "_http._tcp", "a", 80)
	w.announces("scanner", "lan", "_dicom._tcp", "a", 104)
	// Somebody knew better what it is, and it's still made by a maker of machines.
	w.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at)
		VALUES ('acme', 'siemens', 'general purpose', 0.95, 'x', '[{"rule": "x"}, {"rule": "industry-vendor", "overruled": true}]', 1, $1)`, w.now)
	w.announces("moved-plc", "lan", "_modbus._tcp", "a", 5020)
	w.announces("heard-plc", "lan", "_Modbus._tcp", "a", 5020)
	w.announces("heard-plc", "lan", "_http._tcp", "a", 80) // the other one is over
	w.announces("udp-plc", "lan", "_bacnet._udp", "a", 5021)
	w.announces("print-server", "lan", "_pdl-datastream._tcp", "a", 5022)
	w.bind("excluded", "lan", "192.0.2.200")
	w.exec(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x1', 'lan', '192.0.2.200/32')`)
	w.bind("contested", "lan", "192.0.2.201")
	w.exec(`UPDATE bindings SET contested = true WHERE ip = '192.0.2.201'`)
	w.bind("elsewhere", "lab", fmt.Sprintf("192.0.2.%d", 10+slices.Index(devices, "elsewhere"))) // the same one, in another network
	w.bind("link-local", "lan", "fe80::1")
	w.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at)
		VALUES ('acme', 'moxa', 'terminal server', 0.7, 'serial-server-vendor', '[{"rule": "serial-server-vendor"}]', 1, $1)`, w.now)
	w.classified(devices...)
	w.exec(`DELETE FROM device_types WHERE device_id = 'new'`)
	w.exec(`INSERT INTO classify_queue (org_id, device_id, baseline) VALUES ('acme', 'waits', false)`)
	for device, want := range map[string]int{
		"lamp": all, "printer": all, "print-server": all, "plc": 0, "was-plc": 0, "scanner": 0, "siemens": 0, "moved-plc": 0, "heard-plc": 0, "udp-plc": 0,
		"new": 0, "waits": 0, "excluded": 0, "contested": 0, "elsewhere": 0, "link-local": all, "moxa": 0, "medical": 0, "was-medical": 0,
	} {
		if got := asked(device); len(got) != want {
			t.Errorf("%s may be asked %v, want %d", device, got, want)
		}
	}

	w.want("why not", `SELECT device_id, withheld, host(withheld_ip) FROM enrichment_schedule WHERE withheld IS NOT NULL ORDER BY 1`,
		"contested address 192.0.2.201", fmt.Sprintf("elsewhere address 192.0.2.%d", 10+slices.Index(devices, "elsewhere")), "excluded address 192.0.2.200", "heard-plc machine <nil>",
		"medical machine <nil>", "moved-plc machine <nil>", "moxa machine <nil>", "new unclassified <nil>", "plc machine <nil>", "scanner machine <nil>", "siemens machine <nil>", "udp-plc machine <nil>", "waits unclassified <nil>", "was-medical machine <nil>", "was-plc machine <nil>")
	if list, err := Scans(t.Context(), dbtest.AppOf(w.pool), "acme", "excluded", w.now); err != nil || len(list) != 1 || list[0].Withheld != WithheldAddress || list[0].WithheldIP.String() != "192.0.2.200" {
		t.Errorf("the page gets %+v, %v", list, err)
	}

	s := &enrichv1.Service{Protocol: "http", Asked: []*enrichv1.Asked{
		{Rule: "hue-bridge", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_LOGIN_WANTED}, {Rule: "roku", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER},
	}}
	j := w.ask("lamp", "lan")
	for range 2 { // two runs of one job
		w.apply(w.found(j, 0, complete, map[uint16]*enrichv1.Service{80: s}, nil, nil))
	}
	w.classified(devices...)
	if got := asked("lamp"); slices.Contains(got, "hue-bridge") || !slices.Contains(got, "roku") || len(got) != all-1 {
		t.Errorf("after it wanted a login, it may be asked %v", got)
	}
	// Another one has become part of it, and still knows who wanted a login.
	w.exec(`UPDATE devices SET status = 'merged', merged_into = 'printer' WHERE device_id = 'lamp'`)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'lamp', 'printer', now())`)
	if got := asked("printer"); slices.Contains(got, "hue-bridge") {
		t.Errorf("the device that it's part of now may be asked %v", got)
	}
}

// Nobody is asked for a version that's known without that, and neither are printers and visitors. What only an answer has said is asked
// again, or else nobody would hear of the next version.
func TestIntegrationWhoIsAskedForAVersion(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	devices := []string{"new", "heard", "answered", "guessed", "overruled", "firmware", "printer", "visitor", "unknown"}
	for i, d := range devices {
		w.device(d)
		w.bind(d, "lan", fmt.Sprintf("192.0.2.%d", 10+i))
	}
	w.classified(devices...)
	fact := func(device, fact, version, reasons string) {
		w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, version, clue, rule, reasons) VALUES ('acme', $1, $2, 'x', 0.95, false, $3, 'scan', '', $4)`, device, fact, version, reasons)
	}
	fact("heard", "os", "98.7", `[{"rule": "mac-by-answer", "version": "98.7"}, {"rule": "mac-version-by-airplay", "version": "98.7"}]`)
	fact("answered", "os", "11 23H2", `[{"rule": "windows-by-dhcp"}, {"rule": "windows-by-winrm", "version": "11 23H2"}]`)
	fact("guessed", "os", "", `[{"rule": "windows-by-dhcp"}]`)
	fact("overruled", "os", "", `[{"rule": "esxi-runs", "version": "9.8.7-build-12345678", "overruled": true}]`)
	fact("firmware", "firmware", "", `[{"rule": "tells-its-switch-its-firmware", "says": "1.2.3"}]`)
	w.exec(`UPDATE device_types SET type = 'printer', confidence = 0.95 WHERE device_id = 'printer'`)
	w.exec(`UPDATE devices SET visitor_since = $1 WHERE device_id = 'visitor'`, w.now)
	w.exec(`UPDATE devices SET untold = true WHERE device_id = 'unknown'`)
	w.classified(devices...)
	usual := w.ask("new", "lan")
	const all = "esxi winrm airplay chromecast"
	for device, want := range map[string]string{
		"new": all, "heard": "chromecast", "answered": all, "guessed": all, "overruled": all, "firmware": "esxi winrm airplay", "printer": "", "visitor": "", "unknown": "",
	} {
		j := proto.CloneOf(usual)
		j.DeviceId, j.Questions = device, nil
		j.Targets[0].Ip = netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", 10+slices.Index(devices, device))).AsSlice()
		if why, err := addQuestions(t.Context(), w.pool, j, w.now); err != nil || why.why != "" {
			t.Fatalf("%s: %+v, %v", device, why, err)
		}
		var got []string
		for _, q := range about.Default().Questions() {
			if asked := slices.Contains(j.GetQuestions(), q.ID); asked && q.Tells != "" {
				got = append(got, q.ID)
			} else if !asked && q.Tells == "" {
				t.Errorf("%s isn't asked %s any more", device, q.ID)
			}
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("%s is asked %q, want %q", device, s, want)
		}
	}
}

// Where nobody scans ports, there's no job, and so there's nobody to ask anything.
func TestIntegrationNoQuestionsWithoutAScan(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'office', 'Office', 'lan')`)
	w.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'e1', 'office', 'One', 'lan')`)
	w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, port_scan) VALUES ('acme', 'doors', 'office', 'lan', 'e1', 'attached', '192.0.2.0/27', 'eth5', false)`)
	for device, ip := range map[string]string{"door": "192.0.2.10", "lamp": "192.0.2.40"} {
		w.device(device)
		w.bind(device, "lan", ip)
	}
	w.classified("door", "lamp")
	w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) SELECT 'acme', device_id, 'lan', $1, 'scheduled' FROM devices ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET due_at = $1`, w.now)
	jobs := w.issue()
	if len(jobs) != 1 || jobs[0].GetDeviceId() != "lamp" || !slices.Contains(jobs[0].GetQuestions(), "winrm") {
		t.Errorf("there are the jobs %v, want one for the lamp with questions", jobs)
	}
}

// Each answer has its own time, and goes by itself.
func TestIntegrationAnswersAreKept(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("nas")
	w.bind("nas", "lan", "192.0.2.10")
	w.classified("nas")
	const day = 24 * time.Hour
	const answered, else_, login, none = enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED, enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE, enrichv1.AskedOutcome_ASKED_OUTCOME_LOGIN_WANTED, enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER
	about := func(rule, version string) *enrichv1.About {
		return &enrichv1.About{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION, Rule: rule, Revision: 1, Name: "Nextcloud", Version: version, ObservedAt: timestamppb.New(w.now)}
	}
	// look is a scan in which the page is recognized or isn't, and the question for its version had an outcome.
	look := func(page bool, outcome enrichv1.AskedOutcome, version string) {
		t.Helper()
		s := &enrichv1.Service{Protocol: "http", Product: "nginx", Http: &enrichv1.Http{Status: 200}, AboutLooked: true}
		if page {
			s.About = append(s.About, about("nextcloud", ""))
		}
		if outcome != 0 {
			s.Asked = []*enrichv1.Asked{{Rule: "wled", Outcome: outcome}}
		}
		if outcome == answered {
			s.About = append(s.About, about("wled", version))
		}
		w.exec(`DELETE FROM questions_asked`) // or it's never asked again after it wanted a login
		w.classified("nas")
		w.apply(w.found(w.ask("nas", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: s}, nil, nil))
	}
	known := func(what, want string) {
		t.Helper()
		var b []byte
		if err := w.pool.QueryRow(t.Context(), `SELECT service FROM active_services`).Scan(&b); err != nil {
			t.Fatal(err)
		}
		s := &enrichv1.Service{}
		if err := proto.Unmarshal(b, s); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, a := range s.GetAbout() {
			got = append(got, strings.TrimSpace(fmt.Sprintf("%s %s", a.GetRule(), a.GetVersion()))+fmt.Sprintf(" %dd", int(w.now.Sub(a.GetObservedAt().AsTime())/day)))
		}
		if g := strings.Join(got, ", "); g != want || len(s.GetAsked()) > 0 {
			t.Errorf("%s: %s, want %s; asked %v", what, g, want, s.GetAsked())
		}
		w.now = w.now.Add(day)
	}
	look(true, answered, "28.0.14")
	known("at first", "nextcloud 0d, wled 28.0.14 0d")
	look(true, none, "")
	known("no answer this time", "nextcloud 0d, wled 28.0.14 1d")
	look(true, 0, "")
	known("nobody asked", "nextcloud 0d, wled 28.0.14 2d")
	look(true, login, "")
	known("it wants a login by now", "nextcloud 0d, wled 28.0.14 3d")
	w.now = w.now.Add(5 * day)
	look(true, 0, "")
	known("after more than a week", "nextcloud 0d")
	look(true, answered, "29.0.1")
	known("answered again", "nextcloud 0d, wled 29.0.1 0d")
	look(true, else_, "")
	known("something else answered", "nextcloud 0d")
	look(true, answered, "29.0.1")
	known("and again", "nextcloud 0d, wled 29.0.1 0d")
	look(false, 0, "")
	known("the page isn't one any more, and nobody asked", "wled 29.0.1 1d")
}

// undone says of a job that a test only wanted to see that nobody has done it, and so nothing was asked. Otherwise it's one
// whose worker is gone.
func (w *world) undone(j *enrichv1.Job) *enrichv1.Job {
	w.t.Helper()
	w.exec(`UPDATE enrichment_jobs SET finished_at = $2, outcome = 'refused' WHERE job_id = $1`, j.GetJobId(), w.now)
	return j
}

// scheduled returns the questions of a job that nobody has asked for.
func (w *world) scheduled(device string) []string {
	w.t.Helper()
	w.classified(device)
	w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) VALUES ('acme', $1, 'lan', $2, 'scheduled')
		ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET due_at = $2, reason = 'scheduled', asked_at = NULL`, device, w.now)
	for _, j := range w.issue() {
		if j.GetDeviceId() == device {
			return w.undone(j).GetQuestions()
		}
	}
	w.t.Fatalf("there's no job for %s", device)
	return nil
}

// An older answer arriving late must not erase a login request or move the last attempt back.
func TestIntegrationOlderAnswerArrivesLast(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("lamp")
	w.bind("lamp", "lan", "192.0.2.10")
	w.classified("lamp")
	j := w.ask("lamp", "lan")
	s := &enrichv1.Service{Protocol: "http", Asked: []*enrichv1.Asked{{Rule: "wled", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER}}}
	late := w.found(j, 0, complete, map[uint16]*enrichv1.Service{80: s}, nil, nil)
	w.exec(`INSERT INTO questions_asked (org_id,device_id,question,asked_at,login_at) VALUES ('acme','lamp','wled',$1,$1)`, w.now.Add(time.Minute))
	w.apply(late)
	w.want("last answer", `SELECT question FROM questions_asked WHERE asked_at = login_at AND device_id='lamp'`, "wled")
}

// A question comes once a day at most, whatever came of it. Whoever wants a scan now gets all of it.
func TestIntegrationOnceADay(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Every: time.Hour})
	w.device("lamp")
	w.bind("lamp", "lan", "192.0.2.10")
	w.classified("lamp")
	s := &enrichv1.Service{Protocol: "http", Asked: []*enrichv1.Asked{{Rule: "wled", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER}}}
	w.apply(w.found(w.ask("lamp", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: s}, nil, nil))
	for _, tt := range []struct {
		after time.Duration
		want  bool
	}{{time.Hour, false}, {18 * time.Hour, false}, {4 * time.Hour, true}} {
		w.step(tt.after)
		if got := w.scheduled("lamp"); slices.Contains(got, "wled") != tt.want || !slices.Contains(got, "roku") {
			t.Errorf("%v later, it may be asked %v", tt.after, got)
		}
		w.classified("lamp")
		if got := w.undone(w.ask("lamp", "lan")).GetQuestions(); !slices.Contains(got, "wled") {
			t.Errorf("somebody wants a scan now, and it may be asked %v", got)
		}
	}
}

// That a device wants a login is never forgotten because of what becomes of its address, or of the result. But it has to
// be the device that said so.
func TestIntegrationWhoWantedALogin(t *testing.T) {
	t.Parallel()
	const login = `SELECT device_id, question FROM questions_asked WHERE login_at IS NOT NULL`
	for name, tt := range map[string]struct {
		change   func(w *world)
		compared bool
		want     []string
	}{
		"nothing happens":          {func(*world) {}, false, []string{"lamp wled"}},
		"its address is contested": {func(w *world) { w.exec(`UPDATE bindings SET contested = true`) }, false, []string{"lamp wled"}},
		"somebody else has it":     {func(w *world) { w.device("other"); w.bind("other", "lan", "192.0.2.10") }, false, []string{"lamp wled"}},
		"there's a later look at it": {func(w *world) {
			w.step(time.Minute)
			w.apply(w.found(w.ask("lamp", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: {Protocol: "http"}}, nil, nil))
			w.now = w.now.Add(-time.Minute)
		}, false, []string{"lamp wled"}},
		"something answers in its place": {func(w *world) {
			w.exec(`INSERT INTO stand_ins (org_id, address_space_id, ip, transport, port, worker_id, answer, first_at, last_at) VALUES ('acme', 'lan', '192.0.2.10', 'tcp', 80, 'w1', $2, $1, $1)`, w.now, make([]byte, 32))
		}, false, nil},
		"it did until now, and this is the device": {func(w *world) {
			w.exec(`INSERT INTO stand_ins (org_id, address_space_id, ip, transport, port, worker_id, answer, first_at, last_at) VALUES ('acme', 'lan', '192.0.2.10', 'tcp', 80, 'w1', $2, $1, $1)`, w.now, make([]byte, 32))
		}, true, []string{"lamp wled"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			w.swept("192.0.2.0/24") // so that a job says what to compare with
			w.device("lamp")
			w.bind("lamp", "lan", "192.0.2.10")
			w.classified("lamp")
			s := &enrichv1.Service{Protocol: "http", Compared: tt.compared, Asked: []*enrichv1.Asked{{Rule: "wled", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_LOGIN_WANTED}}}
			late := w.found(w.ask("lamp", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: s}, nil, nil)
			tt.change(w)
			w.apply(late)
			w.want("who wanted a login", login, tt.want...)
		})
	}
}

// A worker has a job with questions, and nobody ever hears of it again. It can have asked them all, so none comes again on the
// same day.
func TestIntegrationQuestionsOfALostJob(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("pc")
	w.bind("pc", "lan", "192.0.2.10")
	w.apply(w.found(w.ask("pc", "lan"), 0, complete, ports{4000: {}}, nil, nil))
	w.step(2 * day)
	next := func() (questions, silent int) {
		t.Helper()
		w.kind("pc", classify.General, 0.95)
		w.exec(`DELETE FROM classify_queue`)
		list := w.issue()
		if len(list) != 1 {
			t.Fatalf("the jobs are %v", list)
		}
		for _, k := range list[0].GetKnownPorts() {
			silent += len(k.GetQuestions())
		}
		return len(list[0].GetQuestions()), silent
	}
	if q, s := next(); q == 0 || s != len(portQuestions) {
		t.Fatalf("at first, it has %d questions, and %d for the silent port", q, s)
	}
	for _, c := range []struct {
		after time.Duration
		asks  bool
	}{{3 * time.Hour, false}, {3 * time.Hour, false}, {15 * time.Hour, true}} {
		w.step(c.after)
		if q, s := next(); q > 0 != c.asks || s != 0 {
			t.Errorf("%v later, there are %d questions, and %d for the silent port", c.after, q, s)
		}
	}
	for _, column := range []string{"block_only", "phase1_done"} {
		w.exec(`UPDATE enrichment_jobs SET ` + column + ` = true WHERE finished_at IS NULL`)
		w.step(3 * time.Hour)
		if q, s := next(); q == 0 || s != len(portQuestions) {
			t.Errorf("no job that's lost has asked anything untold (%s), and there are %d questions, and %d for the silent port", column, q, s)
		}
		w.exec(`UPDATE enrichment_jobs SET ` + column + ` = false`)
	}
}

// Somebody has pressed Scan now once, and that's one scan. If its job is lost, the one that replaces it is like any other, and
// asks nothing that has been asked today.
func TestIntegrationALostRequest(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("lamp")
	w.bind("lamp", "lan", "192.0.2.10")
	w.classified("lamp")
	s := &enrichv1.Service{Protocol: "http", Asked: []*enrichv1.Asked{{Rule: "wled", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER}}}
	w.apply(inParts(w.found(w.ask("lamp", "lan"), 0, complete, ports{80: s}, nil, nil), []uint16{80})[0]) // the rest never comes
	for range 6 {
		w.classified("lamp")
		w.step(3 * time.Hour)
		list := w.issue()
		if len(list) != 1 || list[0].GetReason() != enrichv1.JobReason_JOB_REASON_SCHEDULED || slices.Contains(list[0].GetQuestions(), "wled") {
			t.Fatalf("a lost job is replaced by %v", list)
		}
	}
	w.classified("lamp")
	if err := w.request("lamp"); err != nil {
		t.Fatal(err)
	}
	w.step(3 * time.Hour)
	if list := w.issue(); len(list) != 1 || list[0].GetReason() != enrichv1.JobReason_JOB_REASON_REQUESTED || !slices.Contains(list[0].GetQuestions(), "wled") {
		t.Errorf("somebody has asked again meanwhile, and gets %v", list)
	}
}

// One worker is behind a router that answers for everybody, and the other one is next to the device. What that one hears is
// from the device, and it isn't asked again at every scan.
func TestIntegrationALoginThatOnlyOneWorkerHears(t *testing.T) {
	t.Parallel()
	w := behindARouter(t)
	w.secondWorker()
	page := &enrichv1.Service{Protocol: "http", Data: "HTTP/1.1 200 OK", Http: &enrichv1.Http{Status: 200}}
	w.scan(func(r *contract.Result) *contract.Result { return standsIn(r, page, 80) }, ports{22: ssh("9.6")}, nil, nil)
	w.step(day)
	w.classified("d1")
	r := w.found(w.ask("d1", "lan"), 0, complete, ports{80: {Protocol: "http", Asked: []*enrichv1.Asked{{Rule: "hue-bridge", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_LOGIN_WANTED}}}}, nil, nil)
	r.WorkerID = "w2"
	w.apply(r)
	w.step(day)
	if got := w.scheduled("d1"); slices.Contains(got, "hue-bridge") {
		t.Errorf("it wanted a login, and may be asked %v", got)
	}
}

// Two devices that were one know both what they were asked, and that somebody wanted a login.
func TestIntegrationQuestionsAfterASplit(t *testing.T) {
	t.Parallel()
	for name, rec := range map[string]*inventory.Record{"split off": nil, "a merge undone": {}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			w.device("lamp")
			w.device("part")
			w.bind("lamp", "lan", "192.0.2.10")
			w.classified("lamp")
			s := &enrichv1.Service{Protocol: "http", Asked: []*enrichv1.Asked{
				{Rule: "hue-bridge", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_LOGIN_WANTED}, {Rule: "wled", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER},
			}}
			w.apply(w.found(w.ask("lamp", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: s}, nil, nil))
			w.exec(`INSERT INTO port_questions (org_id, device_id, port, question, asked_at) VALUES ('acme', 'lamp', 81, 'QUESTION_RDP', $1), ('acme', 'part', 82, 'QUESTION_RDP', $1)`, w.now)
			w.exec(`INSERT INTO questions_asked (org_id, device_id, question, asked_at, login_at) VALUES ('acme', 'part', 'wled', $1::timestamptz - interval '9 days', $1::timestamptz - interval '9 days')`, w.now)
			w.exec(`UPDATE bindings SET device_id = 'part'`)
			if err := w.r.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
				return Parted(ctx, tx, "acme", "lamp", "part", rec)
			}); err != nil {
				t.Fatal(err)
			}
			w.want("what silent ports were asked", `SELECT device_id, port FROM port_questions ORDER BY 1, 2`, "lamp 81", "part 81", "part 82")
			w.step(time.Hour)
			if got := w.scheduled("part"); slices.Contains(got, "hue-bridge") || slices.Contains(got, "wled") || !slices.Contains(got, "roku") {
				t.Errorf("an hour later, it may be asked %v", got)
			}
			w.step(30 * day)
			if got := w.scheduled("part"); slices.Contains(got, "hue-bridge") || slices.Contains(got, "wled") {
				t.Errorf("it wanted a login, and may be asked %v", got)
			}
		})
	}
}

// A job for some of the ports doesn't find out whether a device is a machine, so it has no questions.
func TestIntegrationSomePortsAreNotEnough(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("lamp")
	w.bind("lamp", "lan", "192.0.2.10")
	w.classified("lamp")
	j := w.ask("lamp", "lan")
	if len(j.GetQuestions()) == 0 {
		t.Fatal("not even the usual job has questions")
	}
	for name, ranges := range map[string][]*enrichv1.PortRange{
		"a slice":             {{First: 1, Last: 10_000}},
		"the first ports":     contract.Ports(profile.First()...).Ranges(),
		"all but Modbus":      {{First: 1, Last: 501}, {First: 503, Last: 65535}},
		"all but DICOM":       {{First: 1, Last: 11111}, {First: 11113, Last: 65535}},
		"every port, at once": {{First: 1, Last: 65535}},
	} {
		some := proto.CloneOf(j)
		some.Questions, some.Profile.TcpPorts = nil, ranges
		why, err := addQuestions(t.Context(), w.pool, some, w.now)
		if err != nil {
			t.Fatal(err)
		}
		if (why.why == WithheldPorts) != (name != "every port, at once") {
			t.Errorf("%s: the reason is %q", name, why.why)
		}
		if asks := len(some.GetQuestions()) > 0; asks != (name == "every port, at once") {
			t.Errorf("%s: the questions are %v", name, some.GetQuestions())
		}
	}
}

// A router's own address on the internet doesn't keep it from being asked, if we know by its login that it's one.
// Anybody else's does.
func TestIntegrationAGatewaysOwnAddress(t *testing.T) {
	t.Parallel()
	const public = "198.51.100.7"
	for name, tt := range map[string]struct {
		change func(w *world)
		asked  bool
	}{
		"a polled router": {func(*world) {}, true},
		"one with addresses on the internet by IPv6 too": {func(w *world) {
			w.exec(`DELETE FROM owned_networks WHERE family(cidr) = 6`)
			for i := range 10 {
				w.bind("gateway", "lan", fmt.Sprintf("192.0.2.%d", 100+i))
			}
			w.bind("gateway", "lan", "2001:db8:ffff::7")
			w.bind("gateway", "lan", "2001:db8:fffe::7")
			w.bind("gateway", "lan", "fe80::1")
			w.device("part")
			w.exec(`UPDATE devices SET status = 'merged', merged_into = 'gateway' WHERE device_id = 'part'`)
			w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'part', 'gateway', now())`)
		}, true},
		"the installation stays away from the internet": {func(w *world) {
			w.r.cfg.Never = []netip.Prefix{netip.MustParsePrefix("128.0.0.0/2"), netip.MustParsePrefix("192.0.3.0/24"), netip.MustParsePrefix("198.0.0.0/8")}
		}, true},
		"it isn't polled":       {func(w *world) { w.exec(`DELETE FROM infrastructure_devices`) }, false},
		"it has never answered": {func(w *world) { w.exec(`DELETE FROM infrastructure_state`) }, false},
		"it hasn't answered for weeks": {func(w *world) {
			w.exec(`UPDATE infrastructure_state SET answered_at = $1`, w.now.Add(-15*24*time.Hour))
		}, false},
		"another device is polled": {func(w *world) { w.device("switch"); w.exec(`UPDATE infrastructure_devices SET device_id = 'switch'`) }, false},
		"the address is excluded": {func(w *world) {
			w.exec(`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x1', 'lan', '198.51.100.7/32')`)
		}, false},
		"the address is contested": {func(w *world) { w.exec(`UPDATE bindings SET contested = true WHERE ip = '198.51.100.7'`) }, false},
		"another address is contested": {func(w *world) {
			w.bind("gateway", "lan", "192.0.2.77")
			w.exec(`UPDATE bindings SET contested = true WHERE ip = '192.0.2.77'`)
		}, false},
		"a public one of ours isn't in the job": {func(w *world) {
			w.exec(`INSERT INTO owned_networks (org_id, cidr) VALUES ('acme', '203.0.113.0/24') ON CONFLICT DO NOTHING`)
			w.bind("gateway", "lan", "203.0.113.9")
			w.exec(`UPDATE bindings SET generation = 0 WHERE ip = '203.0.113.9'`)
		}, false},
		"a private one isn't in the job": {func(w *world) {
			w.bind("gateway", "lan", "10.1.0.7")
			w.r.cfg.Never = []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")}
		}, false},
		"another one is in another network": {func(w *world) { w.bind("gateway", "lab", "198.51.100.8") }, false},
		"one that providers share":          {func(w *world) { w.bind("gateway", "lan", "100.64.0.7") }, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			w.exec(`DELETE FROM owned_networks WHERE cidr >>= $1 OR cidr >>= '100.64.0.7'`, public)
			w.exec(`DELETE FROM ranges WHERE cidr >>= $1`, public)
			w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'site', 'Site', 'lan') ON CONFLICT DO NOTHING`)
			w.device("gateway")
			w.bind("gateway", "lan", "192.0.2.1")
			w.bind("gateway", "lan", public)
			w.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ('acme', 'gw', 'gw', '192.0.2.1', 'site', 'lan', 'gateway')`)
			w.exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) VALUES ('acme', 'gw', $1)`, w.now)
			tt.change(w)
			w.classified("gateway")
			j := w.ask("gateway", "lan")
			for _, at := range contract.Targets(j) {
				if ip, _ := contract.Addr(at.GetIp()); ip.String() == public {
					t.Fatal("the job has the address, so it isn't what this is about")
				}
			}
			if asked := len(j.GetQuestions()) > 0; asked != tt.asked {
				t.Errorf("it's asked: %v, want %v", asked, tt.asked)
			}
		})
	}
}

// A port that answered as something else is skipped on the next day's job so the worker tries the next candidate port;
// once none is left, the skipped list holds for 30 days and then starts again.
func TestIntegrationWrongPortsAndMonthReset(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{Every: time.Hour})
	w.device("cam")
	w.bind("cam", "lan", "192.0.2.12")
	w.classified("cam")
	const day = 24 * time.Hour

	skipped := func(j *enrichv1.Job, rule string) []uint16 {
		t.Helper()
		if err := contract.CheckJob(j); err != nil {
			t.Fatalf("bad job: %v", err)
		}
		for _, sp := range j.GetSkippedPorts() {
			if sp.GetQuestion() == rule {
				set, err := contract.PortsIn(sp.GetPorts())
				if err != nil {
					t.Fatal(err)
				}
				return set.List()
			}
		}
		return nil
	}
	scheduledJob := func() *enrichv1.Job {
		t.Helper()
		w.classified("cam")
		w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) VALUES ('acme', 'cam', 'lan', $1, 'scheduled')
			ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET due_at = $1, reason = 'scheduled', asked_at = NULL`, w.now)
		for _, j := range w.issue() {
			if j.GetDeviceId() == "cam" {
				return j
			}
		}
		t.Fatal("no scheduled job for cam")
		return nil
	}

	// Day 1: port 8000 answers SOMETHING_ELSE.
	w.apply(w.found(w.ask("cam", "lan"), 0, complete, map[uint16]*enrichv1.Service{
		8000: {Protocol: "http", Asked: []*enrichv1.Asked{{Rule: "onvif-camera", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE}}},
	}, nil, nil))
	// Within the same day, the question is not asked again ("one question a day stays").
	w.step(2 * time.Hour)
	if j := scheduledJob(); slices.Contains(j.GetQuestions(), "onvif-camera") {
		t.Fatalf("asked again after 2h: %v", j.GetQuestions())
	}
	// Day 2: asked again, with port 8000 skipped.
	w.step(day)
	j := scheduledJob()
	if !slices.Contains(j.GetQuestions(), "onvif-camera") {
		t.Fatalf("not asked on day 2: %v", j.GetQuestions())
	}
	if got := skipped(j, "onvif-camera"); !slices.Equal(got, []uint16{8000}) {
		t.Fatalf("day 2 skipped=%v, want [8000]", got)
	}
	// Day 2: port 80 also answers SOMETHING_ELSE -> both 80 and 8000 are skipped.
	w.apply(w.found(j, 0, complete, map[uint16]*enrichv1.Service{
		80: {Protocol: "http", Asked: []*enrichv1.Asked{{Rule: "onvif-camera", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE}}},
	}, nil, nil))
	w.step(day)
	j = scheduledJob()
	if got := skipped(j, "onvif-camera"); !slices.Equal(got, []uint16{80, 8000}) {
		t.Fatalf("day 3 skipped=%v, want [80 8000]", got)
	}
	// Day 29: still skipped (so the worker sends nothing when no candidate ports remain).
	w.step(26 * day)
	j = scheduledJob()
	if got := skipped(j, "onvif-camera"); !slices.Equal(got, []uint16{80, 8000}) {
		t.Fatalf("day 29 skipped=%v, want [80 8000]", got)
	}
	// Day 33 (> 30 days after day 2): skipped list resets so it starts again.
	w.step(4 * day)
	j = scheduledJob()
	if got := skipped(j, "onvif-camera"); len(got) != 0 {
		t.Fatalf("day 33 skipped=%v, want empty after 30-day wait", got)
	}
	// Fresh cycle: 8000 fails, then 80 answers -> 8000 stays skipped so subsequent days go straight to 80.
	w.apply(w.found(j, 0, complete, map[uint16]*enrichv1.Service{
		8000: {Protocol: "http", Asked: []*enrichv1.Asked{{Rule: "onvif-camera", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE}}},
	}, nil, nil))
	w.step(day)
	j = scheduledJob()
	if got := skipped(j, "onvif-camera"); !slices.Equal(got, []uint16{8000}) {
		t.Fatalf("fresh cycle skipped=%v, want [8000]", got)
	}
	w.apply(w.found(j, 0, complete, map[uint16]*enrichv1.Service{
		80: {Protocol: "http", Asked: []*enrichv1.Asked{{Rule: "onvif-camera", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED}}},
	}, nil, nil))
	w.step(day)
	j = scheduledJob()
	if got := skipped(j, "onvif-camera"); !slices.Equal(got, []uint16{8000}) {
		t.Fatalf("after port 80 answered, skipped=%v, want [8000] to stay skipped", got)
	}
}

// Covers the four wrong_ports edge cases: late scans, 30-day reset before NO_ANSWER/ANSWERED,
// requested scans ("Scan now") resetting an already-skipped port, and alias cleanup after merge.
func TestIntegrationWrongPortsEdgeCases(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour

	skipped := func(t *testing.T, j *enrichv1.Job, rule string) []uint16 {
		t.Helper()
		for _, sp := range j.GetSkippedPorts() {
			if sp.GetQuestion() == rule {
				set, err := contract.PortsIn(sp.GetPorts())
				if err != nil {
					t.Fatal(err)
				}
				return set.List()
			}
		}
		return nil
	}
	scheduledJob := func(w *world, dev string) *enrichv1.Job {
		w.t.Helper()
		w.classified(dev)
		w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) VALUES ('acme', $1, 'lan', $2, 'scheduled')
			ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET due_at = $2, reason = 'scheduled', asked_at = NULL`, dev, w.now)
		for _, j := range w.issue() {
			if j.GetDeviceId() == dev {
				return j
			}
		}
		w.t.Fatalf("no scheduled job for %s", dev)
		return nil
	}

	t.Run("late scan changes nothing", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t, Config{Every: time.Hour})
		w.device("cam")
		w.bind("cam", "lan", "192.0.2.21")
		w.classified("cam")
		// Day 1 job runs and produces SOMETHING_ELSE on 80, but arrives late (after Day 2 ANSWERED on 80).
		day1Job := w.ask("cam", "lan")
		lateElse := w.found(day1Job, 0, complete, map[uint16]*enrichv1.Service{
			80: {Protocol: "http", Asked: []*enrichv1.Asked{{Rule: "onvif-camera", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE}}},
		}, nil, nil)
		w.step(day)
		day2Job := scheduledJob(w, "cam")
		w.apply(w.found(day2Job, 0, complete, map[uint16]*enrichv1.Service{
			80: {Protocol: "http", Asked: []*enrichv1.Asked{{Rule: "onvif-camera", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED}}},
		}, nil, nil))
		// Now the stale Day 1 SOMETHING_ELSE arrives: must not append 80 to wrong_ports.
		w.apply(lateElse)
		w.step(day)
		if got := skipped(t, scheduledJob(w, "cam"), "onvif-camera"); len(got) != 0 {
			t.Fatalf("late SOMETHING_ELSE corrupted wrong_ports: got %v, want empty", got)
		}
	})

	t.Run("30-day reset happens before NO_ANSWER or ANSWERED", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t, Config{Every: time.Hour})
		w.device("cam")
		w.bind("cam", "lan", "192.0.2.22")
		w.classified("cam")
		// Day 1: 8000 fails; Day 2: 80 fails -> wrong_ports = {8000, 80}.
		w.apply(w.found(w.ask("cam", "lan"), 0, complete, map[uint16]*enrichv1.Service{
			8000: {Protocol: "http", Asked: []*enrichv1.Asked{{Rule: "onvif-camera", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE}}},
		}, nil, nil))
		w.step(day)
		w.apply(w.found(scheduledJob(w, "cam"), 0, complete, map[uint16]*enrichv1.Service{
			80: {Protocol: "http", Asked: []*enrichv1.Asked{{Rule: "onvif-camera", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE}}},
		}, nil, nil))
		// Day 33 (> 30 days later): addQuestions omits SkippedPorts, worker retries 8000 and gets NO_ANSWER.
		w.step(31 * day)
		j := scheduledJob(w, "cam")
		if got := skipped(t, j, "onvif-camera"); len(got) != 0 {
			t.Fatalf("day 33 skipped=%v, want empty", got)
		}
		w.apply(w.found(j, 0, complete, map[uint16]*enrichv1.Service{
			8000: {Protocol: "http", Asked: []*enrichv1.Asked{{Rule: "onvif-camera", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER}}},
		}, nil, nil))
		// Day 34: stale {80, 8000} must NOT be resurrected.
		w.step(day)
		if got := skipped(t, scheduledJob(w, "cam"), "onvif-camera"); len(got) != 0 {
			t.Fatalf("day 34 after NO_ANSWER resurrected stale wrong_ports: got %v, want empty", got)
		}
	})

	t.Run("requested scan resets already-skipped port", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t, Config{Every: time.Hour})
		w.device("cam")
		w.bind("cam", "lan", "192.0.2.23")
		w.classified("cam")
		// Day 1: 8000 fails; Day 2: 80 fails -> wrong_ports = {8000, 80}.
		w.apply(w.found(w.ask("cam", "lan"), 0, complete, map[uint16]*enrichv1.Service{
			8000: {Protocol: "http", Asked: []*enrichv1.Asked{{Rule: "onvif-camera", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE}}},
		}, nil, nil))
		w.step(day)
		w.apply(w.found(scheduledJob(w, "cam"), 0, complete, map[uint16]*enrichv1.Service{
			80: {Protocol: "http", Asked: []*enrichv1.Asked{{Rule: "onvif-camera", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE}}},
		}, nil, nil))
		// Day 3: user clicks "Scan now" (JOB_REASON_REQUESTED); worker re-tests 8000 and gets SOMETHING_ELSE.
		w.step(day)
		w.classified("cam")
		reqJob := w.ask("cam", "lan")
		w.apply(w.found(reqJob, 0, complete, map[uint16]*enrichv1.Service{
			8000: {Protocol: "http", Asked: []*enrichv1.Asked{{Rule: "onvif-camera", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE}}},
		}, nil, nil))
		// Day 4: wrong_ports should be reset to [8000] so port 80 gets a turn again.
		w.step(day)
		if got := skipped(t, scheduledJob(w, "cam"), "onvif-camera"); !slices.Equal(got, []uint16{8000}) {
			t.Fatalf("day 4 after requested re-test of 8000: skipped=%v, want [8000]", got)
		}
	})

	t.Run("answering clears wrong_ports on merged device aliases", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t, Config{Every: time.Hour})
		w.device("d1")
		w.bind("d1", "lan", "192.0.2.24")
		w.classified("d1")
		w.apply(w.found(w.ask("d1", "lan"), 0, complete, map[uint16]*enrichv1.Service{
			80: {Protocol: "http", Asked: []*enrichv1.Asked{{Rule: "onvif-camera", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE}}},
		}, nil, nil))
		// Merge d1 into d2 (reassigning d1's binding to d2 as merge does).
		w.device("d2")
		w.exec(`UPDATE bindings SET device_id = 'd2' WHERE org_id = 'acme' AND device_id = 'd1'`)
		w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'd1', 'd2', $1)`, w.now)
		w.step(day)
		// d2 gets ANSWERED on port 80 (both d2 and merged alias d1 are classified).
		w.classified("d1")
		w.classified("d2")
		w.apply(w.found(w.ask("d2", "lan"), 0, complete, map[uint16]*enrichv1.Service{
			80: {Protocol: "http", Asked: []*enrichv1.Asked{{Rule: "onvif-camera", Outcome: enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED}}},
		}, nil, nil))
		// Next day: d2 must NOT still skip port 80 because of d1's stale row.
		w.step(day)
		if got := skipped(t, scheduledJob(w, "d2"), "onvif-camera"); len(got) != 0 {
			t.Fatalf("merged alias kept stale wrong_ports after ANSWERED: got %v, want empty", got)
		}
	})
}
