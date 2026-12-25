//go:build integration

package results

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/probe"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	cameraShown = `SELECT device_id, screenshot_id IS NOT NULL FROM active_services WHERE protocol = 'rtsp' ORDER BY device_id`
	cameraSeen  = enrichv1.CameraOutcome_CAMERA_OUTCOME_SEEN
)

// withCameras is a gallery with two devices whose cameras have been found, and nobody has asked for a picture.
func withCameras(t *testing.T) gallery {
	w := newGallery(t)
	w.r.cfg.Cameras = true
	w.device("door")
	w.bind("door", "lan", "192.0.2.22")
	for _, d := range []string{"nas", "door"} {
		w.apply(w.found(w.ask(d, "lan"), 0, complete, cameraOpen, nil, nil))
	}
	// Only issue the explicitly requested job. A second due device would reserve
	// its port too, even though ask discards the other jobs in the batch.
	w.exec(`UPDATE enrichment_schedule SET due_at = 'infinity'`)
	w.step(day)
	return w
}

var cameraOpen = ports{23: {Protocol: "telnet"}, 554: {Protocol: "rtsp", Data: "RTSP/1.0 200 OK"}}

func (w gallery) allowAll(allowed bool) (changed bool, gone []identity.DeviceID) {
	w.t.Helper()
	if err := w.r.store.Update(w.t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) (err error) {
		changed, gone, err = AllowAllCameras(ctx, tx, "acme", allowed, "u1", w.now)
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
	return changed, gone
}

func (w gallery) allowCamera(allowed bool, device identity.DeviceID) (changed []identity.DeviceID) {
	w.t.Helper()
	if err := w.r.store.Update(w.t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) (err error) {
		changed, err = AllowCameras(ctx, tx, "acme", []identity.DeviceID{device}, allowed, "u1", w.now)
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
	return changed
}

// may reports whether a job of a device lets a worker ask its camera.
func (w gallery) may(device string) bool {
	w.t.Helper()
	list := w.ask(device, "lan").GetCameras()
	return len(list) == 1 && list[0].GetPort() == 554
}

// watched has a worker ask a camera, with this outcome.
func (w gallery) watched(device string, outcome enrichv1.CameraOutcome) {
	w.t.Helper()
	w.receive(w.cameraResult(device, outcome))
}

func (w gallery) cameraResult(device string, outcome enrichv1.CameraOutcome) *contract.Result {
	w.t.Helper()
	j := w.ask(device, "lan")
	if len(j.GetCameras()) != 1 {
		w.t.Fatalf("the job for %s has the cameras %v", device, j.GetCameras())
	}
	r := w.found(j, 0, complete, cameraOpen, nil, nil)
	r.Targets[0].Cameras = []*enrichv1.CameraLook{{Port: 554, Outcome: outcome, LookedAt: timestamppb.New(w.now)}}
	if outcome == cameraSeen {
		u, file := j.GetCameras()[0].GetUpload(), photo(w.t, 640, 480)
		w.upload(u.GetUploadId(), file)
		for _, s := range r.Targets[0].GetServices() {
			if s.GetPort() == 554 {
				s.Screenshot = &enrichv1.Screenshot{UploadId: u.GetUploadId(), TakenAt: timestamppb.New(w.now), Hash: probe.Hash([]byte(file))}
			}
		}
	}
	if err := contract.CheckAnswers(j, r.Result); err != nil {
		w.t.Fatal(err)
	}
	return r
}

// A camera can say over mDNS where its video is. Nobody guesses, and an address with a login in it isn't used.
func TestIntegrationWhereACameraHasItsVideo(t *testing.T) {
	t.Parallel()
	w := withCameras(t)
	w.allowAll(true)
	about := func(service, attributes string) string {
		return "Front door\nService: " + service + "\nHost: door.local\nPort: 554" + attributes
	}
	for _, c := range []struct {
		name, service, attributes string
		port                      int
		want                      string
	}{
		{"nothing", "_rtsp._tcp", "", 554, ""},
		{"a path", "_rtsp._tcp", "\nmodel=O3\npath=/stream1", 554, "/stream1"},
		{"in capitals", "_RTSP._tcp", "\nPath=/stream1", 554, "/stream1"},
		{"without a slash", "_rtsp._tcp", "\npath=live/ch0", 554, "/live/ch0"},
		{"with a question", "_rtsp._tcp", "\npath=/cam?channel=1&subtype=0", 554, "/cam?channel=1&subtype=0"},
		{"on another port", "_rtsp._tcp", "\npath=/stream1", 8554, ""},
		{"of another service", "_http._tcp", "\npath=/index.html", 554, ""},
		{"with a login", "_rtsp._tcp", "\npath=/user=admin_password=admin_channel=1", 554, ""},
		{"with a login in short", "_rtsp._tcp", "\npath=/live?usr=a&pwd=b", 554, ""},
		{"with a one-letter login", "_rtsp._tcp", "\npath=/live?u=bob&p=1234", 554, ""},
		{"with pw", "_rtsp._tcp", "\npath=/live?pw=1234", 554, ""},
		{"with uid and sid", "_rtsp._tcp", "\npath=/live?uid=1&sid=abc", 554, ""},
		{"with admin", "_rtsp._tcp", "\npath=/admin/1234/ch1", 554, ""},
		{"with percent encoding", "_rtsp._tcp", "\npath=/%70ass=1234", 554, ""},
		{"with uname", "_rtsp._tcp", "\npath=/live?uname=bob", 554, ""},
		{"with account", "_rtsp._tcp", "\npath=/live?account=bob", 554, ""},
		{"with session", "_rtsp._tcp", "\npath=/live?session=abc", 554, ""},
		{"with cookie", "_rtsp._tcp", "\npath=/live?cookie=abc", 554, ""},
		{"with pin", "_rtsp._tcp", "\npath=/live?pin=1234", 554, ""},
		{"a word with pin inside", "_rtsp._tcp", "\npath=/mapping/ch0", 554, "/mapping/ch0"},
		{"a bare path flag before the real one", "_rtsp._tcp", "\npath\npath=/stream1", 554, "/stream1"},
		{"at another host", "_rtsp._tcp", "\npath=//a:b@192.0.2.9/", 554, ""},
		{"with a line break", "_rtsp._tcp", "\npath=/a\r\tb", 554, ""},
	} {
		w.step(day) // Each issued job reserves the port.
		w.exec(`DELETE FROM passive_services`)
		w.announces("door", "lan", c.service, "front", c.port)
		w.exec(`UPDATE passive_services SET data = $1`, about(c.service, c.attributes))
		list := w.ask("door", "lan").GetCameras()
		if len(list) != 1 || list[0].GetPath() != c.want {
			t.Errorf("%s: got %v, want the path %q", c.name, list, c.want)
		}
	}
	// What one camera says is nothing to another.
	w.exec(`UPDATE passive_services SET fields = '{"service": "_rtsp._tcp"}', data = $1`, about("_rtsp._tcp", "\npath=/stream1"))
	if list := w.ask("nas", "lan").GetCameras(); len(list) != 1 || list[0].GetPath() != "" {
		t.Errorf("the other one: got %v", list)
	}
}

// What's said about a device counts, and else what's said for all of them, which is no at first.
func TestIntegrationWhoAllowsACamera(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		all, device *bool
		want        bool
	}{
		{nil, nil, false}, {new(true), nil, true}, {new(false), nil, false}, {nil, new(true), true}, {new(false), new(true), true}, {new(true), new(false), false},
	} {
		show := func(b *bool) string {
			if b == nil {
				return "nothing"
			}
			return fmt.Sprint(*b)
		}
		t.Run(fmt.Sprintf("for all %s, for the device %s", show(c.all), show(c.device)), func(t *testing.T) {
			t.Parallel()
			w := withCameras(t)
			if c.all != nil {
				w.allowAll(*c.all)
			}
			if c.device != nil {
				w.allowCamera(*c.device, "nas")
			}
			if got := w.may("nas"); got != c.want {
				t.Errorf("it's asked: %v", got)
			}
			if got := w.may("door"); got != (c.all != nil && *c.all) {
				t.Errorf("the other one is asked: %v", got)
			}
			w.r.cfg.Cameras = false
			if w.may("nas") {
				t.Error("it's switched off for the installation, and asked")
			}
		})
	}
}

// One look a day, whatever comes of it, and none after a login until a person says so.
func TestIntegrationACameraADay(t *testing.T) {
	t.Parallel()
	for outcome, name := range cameraOutcomes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := withCameras(t)
			w.allowAll(true)
			w.watched("nas", outcome)
			w.want("what came of it", `SELECT port, outcome FROM camera_looks`, "554 "+name)
			w.step(time.Hour)
			if w.may("nas") {
				t.Error("an hour later, it's asked again")
			}
			w.step(day)
			if got := w.may("nas"); got != (name != "login") {
				t.Errorf("a day later, it's asked again: %v", got)
			}
			if name != "login" {
				return
			}
			if got := w.allowCamera(true, "nas"); len(got) != 1 {
				t.Error("saying yes to this one changes nothing")
			}
			if !w.may("nas") {
				t.Error("somebody has said yes, and it isn't asked")
			}
		})
	}
}

// A picture is there for as long as everybody can see it, and somebody allows it.
func TestIntegrationACamerasPictureThatHasToGo(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		then  func(w gallery) []identity.DeviceID // which returns what has to be indexed again
		gone  []identity.DeviceID
		shown []string
	}{
		"another scan": {func(w gallery) []identity.DeviceID {
			w.apply(w.found(w.ask("nas", "lan"), 0, complete, cameraOpen, nil, nil))
			return nil
		}, nil, []string{"door true", "nas true"}},
		"a login": {func(w gallery) []identity.DeviceID {
			w.step(day)
			w.watched("nas", enrichv1.CameraOutcome_CAMERA_OUTCOME_LOGIN)
			return nil
		}, nil, []string{"door true", "nas false"}},
		"off for one":      {func(w gallery) []identity.DeviceID { return w.allowCamera(false, "nas") }, []identity.DeviceID{"nas"}, []string{"door true", "nas false"}},
		"off for all":      {func(w gallery) []identity.DeviceID { _, d := w.allowAll(false); return d }, []identity.DeviceID{"door", "nas"}, []string{"door false", "nas false"}},
		"off, but for one": {func(w gallery) []identity.DeviceID { w.allowCamera(true, "nas"); _, d := w.allowAll(false); return d }, []identity.DeviceID{"door"}, []string{"door false", "nas true"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := withCameras(t)
			if changed, _ := w.allowAll(true); !changed {
				t.Fatal("a yes for all changes nothing")
			}
			if changed, _ := w.allowAll(true); changed {
				t.Error("the second yes changes something")
			}
			w.watched("nas", cameraSeen)
			w.watched("door", cameraSeen)
			w.want("at first", cameraShown, "door true", "nas true")
			if gone := c.then(w); !slices.Equal(gone, c.gone) {
				t.Errorf("to be indexed again: %v, want %v", gone, c.gone)
			}
			w.want("the pictures", cameraShown, c.shown...)
		})
	}
}

func TestIntegrationCameraDefaultRevokedDuringJob(t *testing.T) {
	t.Parallel()
	w := withCameras(t)
	w.allowAll(true)
	j := w.ask("nas", "lan")
	r := w.found(j, 0, complete, cameraOpen, nil, nil)
	r.Targets[0].Cameras = []*enrichv1.CameraLook{{Port: 554, Outcome: cameraSeen, LookedAt: timestamppb.New(w.now)}}
	w.allowAll(false)
	w.allowAll(true)
	w.receive(r)
	w.want("old camera grant", "SELECT count(*) FROM camera_looks", "0")
}

func TestIntegrationPictureDecisionsFollowParts(t *testing.T) {
	t.Parallel()
	w := withCameras(t)
	w.allowCamera(false, "door")
	w.step(time.Hour)
	w.allowCamera(true, "nas")
	w.watched("nas", cameraSeen)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'door', 'nas', now())`)
	if err := w.r.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		return tx.ReconcilePictures(ctx, "nas")
	}); err != nil {
		t.Fatal(err)
	}
	w.want("older no wins", cameraShown, "door false", "nas false")
	w.allowCamera(true, "nas")
	w.allowCamera(false, "nas")
	w.exec(`DELETE FROM device_aliases WHERE old_device_id = 'door'`)
	w.want("no survives undo", "SELECT device_id, allowed FROM picture_choices ORDER BY device_id", "door false", "nas false")
	w.device("split")
	w.allowCamera(true, "nas")
	w.step(day)
	w.watched("nas", enrichv1.CameraOutcome_CAMERA_OUTCOME_LOGIN)
	w.exec(`UPDATE active_services SET device_id = 'split' WHERE device_id = 'nas' AND port = 554`)
	if err := w.r.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		return partPictures(ctx, tx, "acme", "nas", "split", true)
	}); err != nil {
		t.Fatal(err)
	}
	w.want("permission follows port", "SELECT allowed FROM picture_choices WHERE device_id = 'split'", "true")
	w.want("login follows port", "SELECT outcome FROM camera_looks WHERE device_id = 'split'", "login")
}

func TestIntegrationMergeNeedsEveryGrant(t *testing.T) {
	t.Parallel()
	for _, byDefault := range []bool{false, true} {
		w := withCameras(t)
		w.allowAll(byDefault)
		w.allowCamera(true, "nas")
		w.allowScreens(true, "nas")
		w.watched("nas", cameraSeen)
		w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme','door','nas',now())`)
		if err := w.r.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			return tx.ReconcilePictures(ctx, "nas")
		}); err != nil {
			t.Fatal(err)
		}
		w.want("no screen grant", "SELECT device_id FROM picture_choices WHERE kind = 'vnc'")
		if byDefault {
			w.want("both allowed", cameraShown, "door false", "nas true")
			w.allowAll(false)
			w.want("the other part needed the default", cameraShown, "door false", "nas false")
		} else {
			w.want("no camera grant", "SELECT device_id FROM picture_choices WHERE kind = 'camera'")
			w.want("no picture", cameraShown, "door false", "nas false")
		}
	}
}

func TestIntegrationLatePictureAfterLogin(t *testing.T) {
	t.Parallel()
	t.Run("password", func(t *testing.T) {
		w := withVNC(t)
		w.allowScreens(true, "nas")
		r := w.looked(w.ask("nas", "lan"), enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN, true, ports{5900: vncServer})
		w.step(time.Minute)
		w.exec(`INSERT INTO screen_looks (org_id, device_id, address_space_id, port, ip, outcome, viewed, looked_at, job_id)
			VALUES ('acme','nas','lan',5900,'2001:db8::1','password',false,$1,'newer')`, w.now)
		w.receive(r)
		w.want("no delayed screen", vncShown, "5900 false")
	})
	t.Run("login", func(t *testing.T) {
		w := withCameras(t)
		w.allowCamera(true, "nas")
		r := w.cameraResult("nas", cameraSeen)
		w.step(time.Minute)
		w.exec(`INSERT INTO camera_looks (org_id, device_id, address_space_id, port, outcome, looked_at)
			VALUES ('acme','nas','lan',554,'login',$1)`, w.now)
		w.receive(r)
		w.want("no delayed camera", cameraShown, "door false", "nas false")
	})
}

func TestIntegrationClosedPicturePortsFollowSplit(t *testing.T) {
	t.Parallel()
	for _, camera := range []bool{false, true} {
		var w gallery
		if camera {
			w = withCameras(t)
			w.allowCamera(true, "nas")
			w.watched("nas", enrichv1.CameraOutcome_CAMERA_OUTCOME_LOGIN)
			w.scanned(ports{22: ssh("9")}, []uint16{554}, nil)
		} else {
			w = withVNC(t)
			w.allowScreens(true, "nas")
			w.receive(w.looked(w.ask("nas", "lan"), enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN, true, ports{5900: vncServer}))
			w.scanned(ports{22: ssh("9")}, []uint16{5900}, nil)
		}
		w.device("part")
		w.exec(`UPDATE bindings SET device_id = 'part' WHERE device_id = 'nas'`)
		if err := w.r.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			return Parted(ctx, tx, "acme", "nas", "part", nil)
		}); err != nil {
			t.Fatal(err)
		}
		w.want("closed", "SELECT port FROM active_services WHERE device_id = 'part' AND port IN (554,5900)")
		if camera {
			w.want("login follows the closed port", "SELECT outcome FROM camera_looks WHERE device_id = 'part'", "login")
		} else {
			w.want("disappearance follows the closed port", "SELECT still_there FROM screen_looks WHERE device_id = 'part'", "false")
		}
	}
}

// When issuing is blocked on a picture decision it must not hold a schedule
// row. Nor may a later device in C order be locked before an earlier one.
func TestIntegrationPictureIssueOrder(t *testing.T) {
	t.Parallel()
	for _, first := range []string{"organization", "device", "configure"} {
		t.Run(first, func(t *testing.T) {
			w := withCameras(t)
			ctx := t.Context()
			w.exec(`UPDATE enrichment_schedule SET due_at=$1::timestamptz - CASE WHEN device_id='nas' THEN interval '2 hours' ELSE interval '1 hour' END`, w.now)
			tx, err := w.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			hold, probe := `SELECT pg_advisory_xact_lock(hashtextextended('pictures acme',0))`, `SELECT FROM enrichment_schedule WHERE org_id='acme' FOR UPDATE NOWAIT`
			if first == "configure" {
				// Configure holds the device while it updates the schedule.
				hold = `SELECT FROM devices WHERE device_id='door' FOR NO KEY UPDATE`
			}
			if first == "device" {
				hold, probe = `SELECT FROM devices WHERE device_id='door' FOR UPDATE`, `SELECT FROM devices WHERE device_id='nas' FOR UPDATE NOWAIT`
			}
			if _, err := tx.Exec(ctx, hold); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- w.r.issue(ctx) }()
			for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
				select {
				case err := <-done:
					t.Fatalf("issued without waiting: %v", err)
				default:
				}
				var waits bool
				if err := w.pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, int32(tx.Conn().PgConn().PID())).Scan(&waits); err != nil {
					t.Fatal(err)
				}
				if waits {
					break
				}
				if time.Since(start) > 15*time.Second {
					t.Fatal("never blocked")
				}
			}
			if _, err := tx.Exec(ctx, probe); err != nil {
				t.Errorf("issued in the wrong order: %v", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestIntegrationSplitNeedsEveryGrant(t *testing.T) {
	t.Parallel()
	w := withCameras(t)
	ctx := t.Context()
	w.allowAll(true)
	w.allowCamera(true, "nas")
	w.allowScreens(false, "nas")
	w.device("part")
	w.exec(`INSERT INTO device_aliases(org_id,old_device_id,new_device_id,merged_at) VALUES ('acme','door','nas',now())`)
	// A stop requested during the split must wait for it, then see the
	// new device without an override inherited from just one part.
	done := make(chan error, 1)
	if err := w.r.store.Update(ctx, "acme", func(ctx context.Context, tx *inventory.Tx) error {
		if err := tx.ReconcilePictures(ctx, "nas"); err != nil {
			return err
		}
		if err := Parted(ctx, tx, "acme", "nas", "part", nil); err != nil {
			return err
		}
		go func() {
			done <- pgx.BeginFunc(ctx, w.r.pool, func(other pgx.Tx) error {
				_, _, err := AllowAllCameras(ctx, other, "acme", false, "u1", w.now)
				return err
			})
		}()
		for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
			select {
			case err := <-done:
				return fmt.Errorf("stop passed the split: %w", err)
			default:
			}
			var waits bool
			if err := w.pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, int32(tx.Conn().PgConn().PID())).Scan(&waits); err != nil {
				return err
			}
			if waits {
				return nil
			}
			if time.Since(start) > 15*time.Second {
				return fmt.Errorf("stop never waited")
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	w.want("only the refusal follows the split", `SELECT kind,allowed FROM picture_choices WHERE device_id='part' ORDER BY kind`, "vnc false")
}

// A sequence survives rollback. Abort only the first job insert, just as
// PostgreSQL does when it chooses the scheduler as the deadlock victim.
func TestIntegrationPictureIssueRetries(t *testing.T) {
	t.Parallel()
	w := withCameras(t)
	ctx := t.Context()
	owner, err := pgx.Connect(ctx, w.ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(ctx) }()
	if _, err := owner.Exec(ctx, `CREATE SEQUENCE issue_attempt;
		CREATE FUNCTION public.fail_once() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
		BEGIN
			IF nextval('public.issue_attempt') = 1 THEN RAISE EXCEPTION 'first attempt' USING ERRCODE = '40P01'; END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER fail_once BEFORE INSERT ON enrichment_jobs FOR EACH ROW EXECUTE FUNCTION public.fail_once()`); err != nil {
		t.Fatal(err)
	}
	w.ask("nas", "lan")
	var tries int
	if err := owner.QueryRow(ctx, `SELECT last_value FROM issue_attempt`).Scan(&tries); err != nil || tries != 2 {
		t.Fatalf("issue attempts %d: %v", tries, err)
	}
}

// A camera that wanted a login isn't asked again, whatever has become of its device or its address since, and whatever else
// somebody hears of it. Only a person can change that.
func TestIntegrationALoginOfACameraStays(t *testing.T) {
	t.Parallel()
	const login, failed = enrichv1.CameraOutcome_CAMERA_OUTCOME_LOGIN, enrichv1.CameraOutcome_CAMERA_OUTCOME_FAILED
	for name, loginLast := range map[string]bool{"the login first": false, "the login last": true} {
		t.Run("two devices turn out to be one, "+name, func(t *testing.T) {
			t.Parallel()
			w := withCameras(t)
			w.allowAll(true)
			one, other := w.cameraResult("nas", login), w.cameraResult("door", failed)
			w.exec(`UPDATE devices SET status = 'merged', merged_into = 'nas' WHERE device_id = 'door'`)
			w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'door', 'nas', now())`)
			w.exec(`UPDATE bindings SET device_id = 'nas' WHERE device_id = 'door'`)
			w.step(time.Second) // the camera was busy with the first one
			other.SentAt, other.Targets[0].Cameras[0].LookedAt = w.now, timestamppb.New(w.now)
			if loginLast {
				one, other = other, one
			}
			w.receive(one)
			w.receive(other)
			w.want("what came of it", `SELECT outcome FROM camera_looks`, "login")
			w.step(2 * day)
			if w.may("nas") {
				t.Error("it's asked again")
			}
		})
	}
	for name, c := range map[string]struct {
		change func(w gallery)
		want   []string
	}{
		"somebody else has its address": {func(w gallery) { w.device("other"); w.bind("other", "lan", "192.0.2.10") }, []string{"nas login"}},
		"it's part of another one": {func(w gallery) {
			w.exec(`UPDATE devices SET status = 'merged', merged_into = 'door' WHERE device_id = 'nas'`)
			w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'nas', 'door', now())`)
			w.unbind("lan", "192.0.2.10")
		}, []string{"door login"}},
		"the permission was taken back": {func(w gallery) { w.unbind("lan", "192.0.2.10"); w.allowAll(false) }, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := withCameras(t)
			w.allowAll(true)
			late := w.cameraResult("nas", login)
			c.change(w)
			w.receive(late)
			w.want("what came of it", `SELECT device_id, outcome FROM camera_looks`, c.want...)
		})
	}
	w := withCameras(t)
	w.allowAll(true)
	late := w.cameraResult("nas", failed)
	w.unbind("lan", "192.0.2.10")
	w.receive(late)
	w.want("anything else is about the address", `SELECT outcome FROM camera_looks`)
}
