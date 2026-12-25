//go:build integration

package results

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/probe"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

var vncServer = &enrichv1.Service{Protocol: "vnc", Data: "RFB 003.008"}

const (
	vncShown = `SELECT port, screenshot_id IS NOT NULL FROM active_services WHERE protocol = 'vnc' ORDER BY port`
	vncLooks = `SELECT port, outcome, viewed, still_there FROM screen_looks ORDER BY port`
)

// allowScreens is somebody with a device's page open.
func (w *world) allowScreens(allowed bool, devices ...string) []identity.DeviceID {
	w.t.Helper()
	var ids, changed []identity.DeviceID
	for _, d := range devices {
		ids = append(ids, identity.DeviceID(d))
	}
	if err := w.r.store.Update(w.t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) (err error) {
		changed, err = AllowScreens(ctx, tx, "acme", ids, allowed, "u1", w.now)
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
	return changed
}

// withVNC is a gallery whose device has a VNC server that has been found, and nobody has looked at.
func withVNC(t *testing.T) gallery {
	w := newGallery(t)
	w.r.cfg.Screens = true
	w.apply(w.found(w.ask("nas", "lan"), 0, complete, ports{22: ssh("9.6"), 5900: vncServer}, nil, nil))
	w.step(day)
	return w
}

// places are the ports that a job lets a worker look at.
func places(j *enrichv1.Job) (out []uint32) {
	for _, s := range j.GetScreens() {
		out = append(out, s.GetPort())
	}
	return out
}

// looked has a result say what came of a look at port 5900. With a picture, it's stored.
func (w gallery) looked(j *enrichv1.Job, outcome enrichv1.ScreenOutcome, viewed bool, open ports) *contract.Result {
	w.t.Helper()
	r := w.found(j, 0, complete, open, nil, nil)
	r.Targets[0].Screens = []*enrichv1.ScreenLook{{Port: 5900, Outcome: outcome, Viewed: viewed, LookedAt: timestamppb.New(w.now)}}
	if outcome == enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN {
		u := j.GetScreens()[0].GetUpload()
		for _, s := range r.Targets[0].GetServices() {
			if s.GetPort() == 5900 {
				file := photo(w.t, 640, 480)
				w.upload(u.GetUploadId(), file)
				s.Screenshot = &enrichv1.Screenshot{UploadId: u.GetUploadId(), TakenAt: timestamppb.New(w.now), OcrText: "a letter to somebody", Hash: probe.Hash([]byte(file))}
			}
		}
	}
	return r
}

func TestIntegrationWhoAllowsAScreen(t *testing.T) {
	t.Parallel()
	w := withVNC(t)
	w.device("d2")
	w.bind("d2", "lan", "192.0.2.22")
	if got := places(w.ask("nas", "lan")); len(got) != 0 {
		t.Fatalf("nobody has allowed it, and the job has %v", got)
	}
	// For several devices at once. One of them doesn't exist, and that's no reason to fail for the others.
	if got := w.allowScreens(true, "nas", "d2", "nobody"); !slices.Equal(got, []identity.DeviceID{"d2", "nas"}) {
		t.Errorf("it changes %v", got)
	}
	if got := w.allowScreens(true, "nas"); len(got) != 0 {
		t.Errorf("a second time, it changes %v", got)
	}
	j := w.ask("nas", "lan")
	if got := places(j); !slices.Equal(got, []uint32{5900}) {
		t.Fatalf("the job has %v", got)
	}
	if n := len(j.GetUploads()); n != w.r.cfg.Pictures {
		t.Errorf("there are %d places for web pages, want %d", n, w.r.cfg.Pictures)
	}
	w.want("the secret", `SELECT count(*) FROM enrichment_jobs WHERE position(convert_to('`+j.GetScreens()[0].GetUpload().GetSecret()+`', 'UTF8') IN job) > 0`, "0")
	w.r.cfg.Screens = false
	if got := places(w.ask("nas", "lan")); len(got) != 0 {
		t.Errorf("it's switched off for the installation, and the job has %v", got)
	}
	w.r.cfg.Screens = true
	w.allowScreens(false, "nas")
	if got := places(w.ask("nas", "lan")); len(got) != 0 {
		t.Errorf("somebody has taken it back, and the job has %v", got)
	}
}

// One look a day, whatever comes of it.
func TestIntegrationALookADay(t *testing.T) {
	t.Parallel()
	for outcome, name := range screenOutcomes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := withVNC(t)
			w.allowScreens(true, "nas")
			open := ports{22: ssh("9.6"), 5900: vncServer}
			w.receive(w.looked(w.ask("nas", "lan"), outcome, true, open))
			w.want("the look", vncLooks, fmt.Sprintf("5900 %s true <nil>", name))
			w.want("the picture", vncShown, fmt.Sprint("5900 ", outcome == enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN))
			w.step(time.Hour)
			j := w.ask("nas", "lan")
			if got := places(j); len(got) != 0 {
				t.Errorf("an hour later, the job has %v", got)
			}
			w.apply(w.found(j, 0, complete, open, nil, nil))
			w.want("it's still there", vncLooks, fmt.Sprintf("5900 %s true true", name))
			w.step(day)
			if got := places(w.ask("nas", "lan")); !slices.Equal(got, []uint32{5900}) {
				t.Errorf("a day later, the job has %v", got)
			}
		})
	}
}

// Some servers end when a viewer leaves. Then nobody looks again until a person says so.
func TestIntegrationGoneAfterALook(t *testing.T) {
	t.Parallel()
	const seen, away = enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN, enrichv1.ScreenOutcome_SCREEN_OUTCOME_TURNED_AWAY
	open := ports{22: ssh("9.6"), 5900: vncServer}
	for name, c := range map[string]struct {
		outcome enrichv1.ScreenOutcome
		viewed  bool
		next    func(w gallery)
		gone    string
	}{
		"closed":                    {seen, true, func(w gallery) { w.scanned(ports{22: ssh("9.6")}, []uint16{5900}, nil) }, "false"},
		"silent":                    {seen, true, func(w gallery) { w.scanned(ports{22: ssh("9.6")}, nil, []uint16{5900}) }, "false"},
		"closed, without a picture": {away, true, func(w gallery) { w.scanned(ports{22: ssh("9.6")}, []uint16{5900}, nil) }, "false"},
		"it never noticed us":       {enrichv1.ScreenOutcome_SCREEN_OUTCOME_PASSWORD, false, func(w gallery) { w.scanned(ports{22: ssh("9.6")}, []uint16{5900}, nil) }, "<nil>"},
		"the host sleeps":           {seen, true, func(w gallery) { w.scanned(nil, nil, []uint16{22, 5900}) }, "<nil>"},
		"closed, but only later":    {seen, true, func(w gallery) { w.scanned(open, nil, nil); w.scanned(ports{22: ssh("9.6")}, []uint16{5900}, nil) }, "true"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := withVNC(t)
			w.allowScreens(true, "nas")
			w.receive(w.looked(w.ask("nas", "lan"), c.outcome, c.viewed, open))
			c.next(w)
			w.want("what became of it", `SELECT still_there FROM screen_looks`, c.gone)
			w.scanned(open, nil, nil) // it's back
			w.step(2 * day)
			if got := len(places(w.ask("nas", "lan"))) > 0; got != (c.gone != "false") {
				t.Errorf("somebody looks again: %v", got)
			}
			if c.gone == "false" {
				if got := w.allowScreens(true, "nas"); len(got) != 1 {
					t.Error("saying yes again changes nothing")
				}
				if got := places(w.ask("nas", "lan")); !slices.Equal(got, []uint32{5900}) {
					t.Errorf("somebody says yes again, and the job has %v", got)
				}
			}
		})
	}
}

// So it is if the device has another address by then. If it still has others, all of them have a say.
func TestIntegrationGoneAtAnotherAddress(t *testing.T) {
	t.Parallel()
	open := ports{22: ssh("9.6"), 5900: vncServer}
	for name, c := range map[string]struct {
		next func(w gallery)
		gone string
	}{
		"closed":          {func(w gallery) { w.scanned(ports{22: ssh("9.6")}, []uint16{5900}, nil) }, "false"},
		"still there":     {func(w gallery) { w.scanned(open, nil, nil) }, "true"},
		"the host sleeps": {func(w gallery) { w.scanned(nil, nil, []uint16{22, 5900}) }, "<nil>"},
		"open at one of two": {func(w gallery) {
			w.bind("nas", "lan", "2001:db8::11")
			w.step(time.Hour)
			j := w.ask("nas", "lan")
			for i, target := range j.GetTargets() {
				r := w.found(j, i, more, open, nil, nil)
				if len(target.GetIp()) == 4 {
					r = w.found(j, i, more, ports{22: ssh("9.6")}, []uint16{5900}, nil)
				}
				w.apply(r)
			}
		}, "true"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := withVNC(t)
			w.allowScreens(true, "nas")
			w.receive(w.looked(w.ask("nas", "lan"), enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN, true, open))
			w.unbind("lan", "192.0.2.10")
			w.bind("nas", "lan", "192.0.2.11")
			c.next(w)
			w.want("what became of it", `SELECT still_there FROM screen_looks`, c.gone)
			w.scanned(open, nil, nil) // it's back
			w.step(2 * day)
			if got := len(places(w.ask("nas", "lan"))) > 0; got != (c.gone != "false") {
				t.Errorf("somebody looks again: %v", got)
			}
		})
	}
}

// So it is if it has moved while somebody was looking, and the result comes too late for its picture.
func TestIntegrationMovedDuringALook(t *testing.T) {
	t.Parallel()
	w := withVNC(t)
	w.allowScreens(true, "nas")
	late := w.looked(w.ask("nas", "lan"), enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN, true, ports{22: ssh("9.6"), 5900: vncServer})
	w.device("other")
	w.bind("other", "lan", "192.0.2.10")
	w.bind("nas", "lan", "192.0.2.11")
	w.receive(late)
	w.want("the look", `SELECT device_id, outcome, viewed FROM screen_looks`, "nas failed true")
	w.scanned(ports{22: ssh("9.6")}, []uint16{5900}, nil)
	w.scanned(ports{22: ssh("9.6"), 5900: vncServer}, nil, nil) // it's back
	w.step(2 * day)
	if got := places(w.ask("nas", "lan")); len(got) > 0 {
		t.Errorf("it was gone after the look, and somebody looks again: %v", got)
	}
}

// scanned is another scan an hour later, without a look.
func (w gallery) scanned(open ports, closed, silent []uint16) {
	w.t.Helper()
	w.step(time.Hour)
	w.apply(w.found(w.ask("nas", "lan"), 0, complete, open, closed, silent))
}

// A picture is there for as long as everybody can see the screen, and somebody allows it.
func TestIntegrationAPictureThatHasToGo(t *testing.T) {
	t.Parallel()
	open := ports{22: ssh("9.6"), 5900: vncServer}
	for name, c := range map[string]struct {
		then  func(w gallery)
		stays bool
	}{
		"another scan": {func(w gallery) { w.scanned(open, nil, nil) }, true},
		"somebody watches": {func(w gallery) {
			w.step(day)
			w.receive(w.looked(w.ask("nas", "lan"), enrichv1.ScreenOutcome_SCREEN_OUTCOME_TURNED_AWAY, true, open))
		}, true},
		"a password": {func(w gallery) {
			w.step(day)
			w.receive(w.looked(w.ask("nas", "lan"), enrichv1.ScreenOutcome_SCREEN_OUTCOME_PASSWORD, false, open))
		}, false},
		"taken back": {func(w gallery) { w.allowScreens(false, "nas") }, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := withVNC(t)
			w.allowScreens(true, "nas")
			w.receive(w.looked(w.ask("nas", "lan"), enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN, true, open))
			w.want("at first", vncShown, "5900 true")
			c.then(w)
			w.want("the picture", vncShown, fmt.Sprint("5900 ", c.stays))
			var b []byte
			if err := w.pool.QueryRow(t.Context(), `SELECT service FROM active_services WHERE port = 5900`).Scan(&b); err != nil {
				t.Fatal(err)
			}
			if has := bytes.Contains(b, []byte("a letter to somebody")); has != c.stays {
				t.Errorf("the text of the picture is there: %v", has)
			}
		})
	}
}

func TestIntegrationRegrantDoesNotAdmitPendingScreen(t *testing.T) {
	t.Parallel()
	w := withVNC(t)
	w.allowScreens(true, "nas")
	r := w.looked(w.ask("nas", "lan"), enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN, true, ports{5900: vncServer})
	w.allowScreens(false, "nas")
	w.allowScreens(true, "nas")
	w.receive(r)
	w.want("old grant", vncShown, "5900 false")
	w.want("no look", "SELECT count(*) FROM screen_looks", "0")
}

func TestIntegrationPasswordClearsAllAddresses(t *testing.T) {
	t.Parallel()
	w := withVNC(t)
	w.allowScreens(true, "nas")
	open := ports{5900: vncServer}
	w.receive(w.looked(w.ask("nas", "lan"), enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN, true, open))
	w.bind("nas", "lan", "192.0.2.11")
	w.step(day)
	j := w.ask("nas", "lan")
	if bytes.Equal(j.Targets[0].Ip, []byte{192, 0, 2, 10}) {
		j.Targets[0], j.Targets[1] = j.Targets[1], j.Targets[0]
	}
	w.receive(w.looked(j, enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN, true, open))
	w.want("two pictures", vncShown, "5900 true", "5900 true")
	w.step(day)
	r := w.looked(w.ask("nas", "lan"), enrichv1.ScreenOutcome_SCREEN_OUTCOME_PASSWORD, false, ports{22: ssh("9")})
	w.exec(`UPDATE active_services SET last_seen = $1 WHERE port = 5900`, w.now.Add(time.Hour))
	w.receive(r)
	w.want("password without a service", vncShown, "5900 false", "5900 false")
}

func TestIntegrationLostJobReservesScreen(t *testing.T) {
	t.Parallel()
	w := withVNC(t)
	w.allowScreens(true, "nas")
	if len(w.ask("nas", "lan").GetScreens()) != 1 {
		t.Fatal("no initial reservation")
	}
	w.step(19 * time.Hour)
	if len(w.ask("nas", "lan").GetScreens()) != 0 {
		t.Fatal("lost job let a second viewer in")
	}
	w.want("no invented outcome", "SELECT count(*) FROM screen_looks", "0")
	w.step(time.Hour)
	if len(w.ask("nas", "lan").GetScreens()) != 1 {
		t.Fatal("reservation did not expire")
	}
}

func TestIntegrationRepeatedPartKeepsScreenFinding(t *testing.T) {
	t.Parallel()
	w := withVNC(t)
	w.allowScreens(true, "nas")
	r := w.looked(w.ask("nas", "lan"), enrichv1.ScreenOutcome_SCREEN_OUTCOME_TURNED_AWAY, true, ports{5900: vncServer, 22: ssh("9")})
	parts := inParts(r, []uint16{5900}, []uint16{22})
	w.receive(parts[0])
	w.scanned(ports{22: ssh("9")}, []uint16{5900}, nil)
	w.receive(parts[1])
	w.want("late part", "SELECT still_there FROM screen_looks", "false")
	w.device("alias")
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'alias', 'nas', now())`)
	w.exec(`INSERT INTO screen_looks (org_id, device_id, address_space_id, port, ip, outcome, viewed, looked_at, job_id)
		SELECT org_id, 'alias', address_space_id, port, ip, outcome, viewed, looked_at, job_id FROM screen_looks`)
	w.scanned(ports{5900: vncServer}, nil, nil)
	w.want("only the unresolved look", "SELECT device_id, still_there FROM screen_looks ORDER BY device_id", "alias true", "nas false")
}

func TestIntegrationOldLooksKeepBlocks(t *testing.T) {
	t.Parallel()
	w := newWorldOn(t, dbtest.New(t), Config{})
	w.device("nas")
	w.exec(`INSERT INTO screen_looks (org_id, device_id, address_space_id, port, ip, outcome, viewed, looked_at, job_id, still_there)
		VALUES ('acme', 'nas', 'lan', 5900, '192.0.2.10', 'seen', true, $1, 'j', false),
			('acme', 'nas', 'lan', 5901, '192.0.2.10', 'seen', true, $1, 'j', true),
			('acme', 'nas', 'lan', 5902, '192.0.2.10', 'password', false, $1, 'j', NULL)`, w.now)
	w.exec(`INSERT INTO camera_looks (org_id, device_id, address_space_id, port, outcome, looked_at)
		VALUES ('acme', 'nas', 'lan', 554, 'login', $1), ('acme', 'nas', 'lan', 555, 'failed', $1)`, w.now)
	w.step(91 * day)
	if err := w.r.forgetLooks(t.Context(), w.now); err != nil {
		t.Fatal(err)
	}
	w.want("screen blocks", "SELECT port FROM screen_looks ORDER BY port", "5900", "5902")
	w.want("camera block", "SELECT port FROM camera_looks", "554")
}

// Check the bytes that go into the index, not just the screenshot_id used to serve the picture.
func TestIntegrationScreenTextAfterRefusal(t *testing.T) {
	t.Parallel()
	w := withVNC(t)
	const words = "a letter to somebody"
	projected := func() bool {
		t.Helper()
		devices, err := indexer.NewPostgres(w.pool).Devices(t.Context(), []indexer.Key{{OrgID: "acme", DeviceID: "nas"}})
		if err != nil || len(devices) != 1 {
			t.Fatalf("reading index input: %d devices, %v", len(devices), err)
		}
		doc, err := json.Marshal(indexer.Project(devices[0]))
		if err != nil {
			t.Fatal(err)
		}
		return bytes.Contains(doc, []byte(words))
	}
	open := ports{22: ssh("9.6"), 5900: vncServer}
	capture := func() {
		t.Helper()
		w.allowScreens(true, "nas")
		w.receive(w.looked(w.ask("nas", "lan"), enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN, true, open))
		if !projected() {
			t.Fatal("the screen text never reached the index input")
		}
	}
	capture()
	w.scanned(ports{22: ssh("9.6")}, []uint16{5900}, nil)
	w.want("a real history row", "SELECT count(*) FROM active_service_history WHERE port = 5900", "1")
	w.scanned(open, nil, nil)
	w.step(2 * day)
	capture()
	w.allowScreens(false, "nas")
	for _, store := range []string{"active_services", "active_service_history", "events"} {
		column := "service"
		if store == "events" {
			column = "event"
		}
		w.want(store, fmt.Sprintf(`SELECT count(*) > 0, count(*) FILTER (WHERE position(convert_to('%s','UTF8') in %s) > 0) FROM %s`, words, column, store), "true 0")
	}
	if projected() {
		t.Error("the search document still contains screen text")
	}
}
