//go:build integration

package results

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/blob"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/probe"
)

func photo(t *testing.T, w, h int) string {
	t.Helper()
	var b bytes.Buffer
	if err := jpeg.Encode(&b, image.NewGray(image.Rect(0, 0, w, h)), nil); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// gallery is a world with somewhere to keep pictures.
type gallery struct{ *world }

func newGallery(t *testing.T) gallery {
	t.Helper()
	disk := func() blob.Store {
		d, err := blob.NewDisk(t.TempDir(), 1)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	w := gallery{newWorld(t, Config{Blobs: disk(), Inbox: disk(), Pictures: 2})}
	w.device("nas")
	w.bind("nas", "lan", "192.0.2.10")
	return w
}

// file puts a file into the inbox.
func (w gallery) file(id, file string) {
	w.t.Helper()
	if _, err := w.r.cfg.Inbox.Put(w.t.Context(), blob.Key{OrgID: "acme", ID: id}, strings.NewReader(file), 2<<20); err != nil {
		w.t.Error(err)
	}
}

// upload does what the enrollment service does with a file.
func (w gallery) upload(id, file string) {
	w.t.Helper()
	w.file(id, file)
	w.exec(`UPDATE enrichment_uploads SET uploaded_at = $2 WHERE upload_id = $1`, id, w.now)
}

func (w gallery) kept(s blob.Store, id string) string {
	w.t.Helper()
	f, err := s.Open(w.t.Context(), blob.Key{OrgID: "acme", ID: id})
	if errors.Is(err, blob.ErrNotFound) {
		return ""
	}
	if err != nil {
		w.t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	b, _ := io.ReadAll(f)
	return string(b)
}

// page is a web page on port 80, with a picture unless id is "".
func (w gallery) page(j *enrichv1.Job, version, id, file string) *contract.Result {
	s := &enrichv1.Service{Protocol: "http", Product: "nginx", Version: version, Data: "HTTP/1.1 200 OK", Http: &enrichv1.Http{Status: 200}}
	if id != "" {
		s.Screenshot = &enrichv1.Screenshot{UploadId: id, TakenAt: timestamppb.New(w.now), OcrText: "Sign in", Hash: probe.Hash([]byte(file))}
	}
	return w.found(j, 0, complete, map[uint16]*enrichv1.Service{80: s}, nil, nil)
}

func (w gallery) receive(res *contract.Result) {
	w.t.Helper()
	res = &contract.Result{Worker: res.Worker, SentAt: res.SentAt, Result: proto.CloneOf(res.Result)}
	if err := w.r.collect(w.t.Context(), res); err != nil {
		w.t.Fatal(err)
	}
	w.apply(res)
}

const shown = `SELECT coalesce(screenshot_id, '-') FROM active_services ORDER BY port`

func TestIntegrationJobsAllowPictures(t *testing.T) {
	t.Parallel()
	w := newGallery(t)
	j := w.ask("nas", "lan")
	if len(j.GetUploads()) != 2 || contract.CheckJob(j) != nil {
		t.Fatalf("the job's uploads are %v", j.GetUploads())
	}
	for _, u := range j.GetUploads() {
		// The secret is only in what the worker gets.
		w.want("the upload", `SELECT u.job_id = '`+j.GetJobId()+`', u.secret_hash = sha256('`+u.GetSecret()+`'), u.expires_at > e.start_before,
			position(convert_to('`+u.GetSecret()+`', 'UTF8') IN e.job) FROM enrichment_uploads u JOIN enrichment_jobs e USING (org_id, job_id)
			WHERE upload_id = '`+u.GetUploadId()+`'`, "true true true 0")
	}
	plain := newWorld(t, Config{})
	plain.device("nas")
	plain.bind("nas", "lan", "192.0.2.10")
	if j := plain.ask("nas", "lan"); len(j.GetUploads()) != 0 {
		t.Errorf("without somewhere to keep them, there are %d uploads", len(j.GetUploads()))
	}
}

// Web pages have their pictures taken once a day, however often the device is scanned. Whoever wants a scan now gets them, and
// so does a web server that's only there since the last ones.
func TestIntegrationWebPicturesOnceADay(t *testing.T) {
	t.Parallel()
	w := newGallery(t)
	next := func(what string, reason string, after time.Duration, want bool, open ports, outcome enrichv1.JobOutcome) {
		t.Helper()
		w.step(after)
		w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) VALUES ('acme', 'nas', 'lan', $1, $2)
			ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET due_at = $1, reason = $2, asked_at = CASE WHEN $2 = 'requested' THEN $1::timestamptz END`, w.now, reason)
		jobs := w.issue()
		if len(jobs) == 0 {
			t.Fatalf("%s: there's no job", what)
		}
		if got := len(jobs[0].GetUploads()) > 0; got != want {
			t.Errorf("%s: it's for pictures: %v, want %v", what, got, want)
		}
		w.step(time.Minute)
		w.apply(w.found(jobs[0], 0, outcome, open, nil, nil))
	}
	web := ports{22: ssh("9.6"), 80: {Protocol: "http"}}
	next("at first", "new_device", 0, true, ports{22: ssh("9.6")}, refused)
	next("nobody got there", "new_device", time.Hour, true, ports{22: ssh("9.6")}, complete)
	next("it was still starting", "scheduled", time.Hour, false, web, complete)
	next("there's a web server now", "scheduled", time.Hour, true, web, complete)
	for range 18 {
		next("the same day", "scheduled", time.Hour, false, web, complete)
	}
	next("the next day", "scheduled", 2*time.Hour, true, web, complete)
	next("an hour later", "scheduled", time.Hour, false, web, complete)
	next("somebody wants it now", "requested", time.Hour, true, web, complete)
}

// A page of a machine or a medical device can be made to do something, and a browser asks it for a lot at once. So there are
// no pictures of those at all, not even if somebody has allowed them.
func TestIntegrationNoPicturesOfMachines(t *testing.T) {
	t.Parallel()
	w := newGallery(t)
	w.r.cfg.Screens, w.r.cfg.Cameras = true, true
	w.allowScreens(true, "nas")
	open := ports{80: {Protocol: "http"}, 554: {Protocol: "rtsp"}, 5900: vncServer}
	w.apply(w.found(w.ask("nas", "lan"), 0, complete, open, nil, nil))
	w.step(2 * day)
	w.exec(`INSERT INTO picture_settings (org_id, kind, allowed, said_by, said_at) VALUES ('acme', 'camera', true, 'u1', $1)`, w.now)
	pictures := func() string {
		j := w.ask("nas", "lan")
		if err := contract.CheckJob(j); err != nil {
			t.Error(err)
		}
		return fmt.Sprint(len(j.GetUploads()), len(j.GetScreens()), len(j.GetCameras()))
	}
	if got := pictures(); got != "2 1 1" {
		t.Fatalf("the job of a computer allows %s", got)
	}
	open[502] = &enrichv1.Service{}
	w.apply(w.found(w.ask("nas", "lan"), 0, complete, open, nil, nil))
	w.step(2 * day)
	if got := pictures(); got != "0 0 0" {
		t.Errorf("the job of a machine allows %s", got)
	}
}

func TestIntegrationPicturesAreKept(t *testing.T) {
	t.Parallel()
	w := newGallery(t)
	first := w.ask("nas", "lan")
	id := first.GetUploads()[0].GetUploadId()
	good := photo(t, 1280, 800)
	w.upload(id, good)
	for range 2 { // a result can come twice
		w.receive(w.page(first, "1.0", id, good))
		w.want("the picture", shown, id)
	}
	if w.kept(w.r.cfg.Blobs, id) != good || w.kept(w.r.cfg.Inbox, id) != "" {
		t.Error("the picture wasn't moved")
	}
	w.want("the upload", `SELECT taken_at IS NOT NULL FROM enrichment_uploads WHERE upload_id = '`+id+`'`, "true")

	// No picture this time, so the last one stays. One is still shown long after its upload has run
	// out, too.
	w.now = w.now.Add(24 * time.Hour)
	w.receive(w.page(w.ask("nas", "lan"), "1.0", "", ""))
	w.want("the picture after a look without one", shown, id)
	clean := func() {
		t.Helper()
		if err := errors.Join(w.r.forgetUploads(t.Context(), w.now), w.r.sweep(t.Context(), time.Now().Add(48*time.Hour))); err != nil {
			t.Fatal(err)
		}
	}
	clean()
	if w.kept(w.r.cfg.Blobs, id) != good {
		t.Error("a picture is gone that's still shown")
	}

	// A new one takes its place, and the old file goes.
	w.now = w.now.Add(24 * time.Hour)
	third := w.ask("nas", "lan")
	next := third.GetUploads()[1].GetUploadId()
	w.upload(next, good)
	w.receive(w.page(third, "1.0", next, good))
	w.want("the new picture", shown, next)
	clean()
	if w.kept(w.r.cfg.Blobs, id) != "" || w.kept(w.r.cfg.Blobs, next) != good {
		t.Error("the old picture stays, or the new one doesn't")
	}

	// Another service on the port has nothing to do with the old picture.
	w.now = w.now.Add(24 * time.Hour)
	w.receive(w.page(w.ask("nas", "lan"), "2.0", "", ""))
	w.want("the picture of another service", shown, "-")
	clean()
	if w.kept(w.r.cfg.Blobs, next) != "" {
		t.Error("a picture of something that's gone is still there")
	}
	w.want("what's left of the old uploads", `SELECT count(*) FROM enrichment_uploads WHERE upload_id IN ('`+id+`', '`+next+`')`, "0")
}

func TestIntegrationPicturesThatWontDo(t *testing.T) {
	t.Parallel()
	w := newGallery(t)
	big := photo(t, 1280, 800) + strings.Repeat("x", 1<<20)
	for what, file := range map[string]string{
		"HTML": "<html><script>alert(1)</script>", "half of one": photo(t, 1280, 800)[:2000], "too many pixels": photo(t, 5000, 10), "too many bytes": big, "nothing that arrived": "",
	} {
		w.now = w.now.Add(24 * time.Hour)
		j := w.ask("nas", "lan")
		id := j.GetUploads()[0].GetUploadId()
		if file != "" {
			w.upload(id, file)
		}
		w.receive(w.page(j, "1.0", id, file))
		// The rest of the result counts all the same.
		w.want(what, `SELECT version, coalesce(screenshot_id, '-') FROM active_services`, "1.0 -")
		if w.kept(w.r.cfg.Blobs, id) != "" || w.kept(w.r.cfg.Inbox, id) != "" {
			t.Errorf("%s was kept", what)
		}
	}

	// One that belongs to another job.
	w.device("other")
	w.bind("other", "lan", "192.0.2.11")
	theirs := w.ask("other", "lan").GetUploads()[0].GetUploadId()
	w.upload(theirs, photo(t, 1280, 800))
	w.now = w.now.Add(24 * time.Hour)
	j := w.ask("nas", "lan")
	res := w.page(j, "1.0", theirs, photo(t, 1280, 800))
	if r, ok := errors.AsType[*refusal](w.r.collect(t.Context(), res)); !ok || r.reason != "not_asked_for" {
		t.Errorf("another job's picture is taken for this one's: %v", r)
	}
	if w.kept(w.r.cfg.Inbox, theirs) == "" {
		t.Error("the other job has lost its picture")
	}

	// Files that the database has never heard of.
	stray := blob.Key{OrgID: "acme", ID: "01JHKZ0000000000000000AB01"}
	for _, s := range []blob.Store{w.r.cfg.Blobs, w.r.cfg.Inbox} {
		if _, err := s.Put(t.Context(), stray, strings.NewReader("x"), 10); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.r.sweep(t.Context(), time.Now()); err != nil || w.kept(w.r.cfg.Blobs, stray.ID) == "" {
		t.Errorf("a fresh file was swept away, %v", err)
	}
	if err := w.r.sweep(t.Context(), time.Now().Add(48*time.Hour)); err != nil || w.kept(w.r.cfg.Blobs, stray.ID)+w.kept(w.r.cfg.Inbox, stray.ID) != "" {
		t.Errorf("a stray file is still there, %v", err)
	}
}

// A job can be done twice, and then both runs have the same uploads. Whichever result comes first, a
// service only gets the picture that belongs to it, and never the one with the other's words.
func TestIntegrationPicturesOfTwoRuns(t *testing.T) {
	t.Parallel()
	one, two := photo(t, 1280, 800), photo(t, 1280, 801)
	run := func(res *contract.Result, id string) *contract.Result {
		res.RunId = id
		return res
	}
	t.Run("the second one's result comes last", func(t *testing.T) {
		t.Parallel()
		w := newGallery(t)
		j := w.ask("nas", "lan")
		id := j.GetUploads()[0].GetUploadId()
		w.upload(id, one)
		w.upload(id, two) // over the other one
		first, second := run(w.page(j, "1.0", id, one), "r1"), run(w.page(j, "1.0", id, two), "r2")
		w.receive(first)
		w.want("the first one's picture, which is gone", shown, "-")
		if w.kept(w.r.cfg.Inbox, id) != two {
			t.Fatal("the second one has lost its picture")
		}
		w.receive(second)
		w.want("the second one's picture", shown, id)
		if w.kept(w.r.cfg.Blobs, id) != two || w.kept(w.r.cfg.Inbox, id) != "" {
			t.Error("the second one's picture wasn't moved")
		}
	})
	t.Run("the second one's result comes first", func(t *testing.T) {
		t.Parallel()
		w := newGallery(t)
		j := w.ask("nas", "lan")
		id := j.GetUploads()[0].GetUploadId()
		w.upload(id, one)
		w.upload(id, two)
		w.receive(run(w.page(j, "1.0", id, two), "r2"))
		late := run(w.page(j, "1.0", id, one), "r1")
		if err := w.r.collect(t.Context(), late); err != nil || late.GetTargets()[0].GetServices()[0].GetScreenshot() != nil {
			t.Errorf("the first one's words go with the second one's picture: %v", err)
		}
		if w.want("the picture", shown, id); w.kept(w.r.cfg.Blobs, id) != two {
			t.Error("the second one's picture isn't there any more")
		}
	})
	t.Run("the first one is taken before the second one uploads", func(t *testing.T) {
		t.Parallel()
		w := newGallery(t)
		j := w.ask("nas", "lan")
		id := j.GetUploads()[0].GetUploadId()
		w.upload(id, one)
		w.receive(run(w.page(j, "1.0", id, one), "r1"))
		w.file(id, two) // it was already on its way
		w.receive(run(w.page(j, "1.0", id, two), "r2"))
		if w.want("the picture", shown, id); w.kept(w.r.cfg.Blobs, id) != one {
			t.Error("the first one's picture was replaced")
		}
		if err := w.r.sweep(t.Context(), time.Now().Add(48*time.Hour)); err != nil || w.kept(w.r.cfg.Inbox, id) != "" || w.kept(w.r.cfg.Blobs, id) != one {
			t.Errorf("the file that came too late is still there, or the good one isn't, %v", err)
		}
	})
	t.Run("both at once", func(t *testing.T) {
		t.Parallel()
		w := newGallery(t)
		for range 20 {
			w.now = w.now.Add(24 * time.Hour)
			j := w.ask("nas", "lan")
			id := j.GetUploads()[0].GetUploadId()
			w.upload(id, one)
			results := []*contract.Result{run(w.page(j, "1.0", id, one), "r1"), run(w.page(j, "1.0", id, two), "r2")}
			var wg sync.WaitGroup
			for _, res := range results {
				wg.Go(func() {
					if err := w.r.collect(t.Context(), res); err != nil {
						t.Error(err)
					}
				})
			}
			wg.Go(func() { w.file(id, two) })
			wg.Wait()
			has := func(i int) bool { return results[i].GetTargets()[0].GetServices()[0].GetScreenshot() != nil }
			kept := w.kept(w.r.cfg.Blobs, id)
			if has(0) && has(1) || has(0) != (kept == one) || has(1) != (kept == two) {
				t.Fatalf("the first one has a picture: %v, the second one: %v, and what's kept is the first one's: %v, the second one's: %v", has(0), has(1), kept == one, kept == two)
			}
		}
	})
}

// A process can stop between moving a picture and writing that down.
func TestIntegrationPicturesTakenHalfway(t *testing.T) {
	t.Parallel()
	w := newGallery(t)
	j := w.ask("nas", "lan")
	id, file := j.GetUploads()[0].GetUploadId(), photo(t, 1280, 800)
	w.exec(`UPDATE enrichment_uploads SET uploaded_at = $2 WHERE upload_id = $1`, id, w.now)
	if _, err := w.r.cfg.Blobs.Put(t.Context(), blob.Key{OrgID: "acme", ID: id}, strings.NewReader(file), 2<<20); err != nil {
		t.Fatal(err)
	}
	w.receive(w.page(j, "1.0", id, file))
	w.want("the picture", shown, id)
	w.want("the upload", `SELECT taken_at IS NOT NULL FROM enrichment_uploads WHERE upload_id = '`+id+`'`, "true")
}

// A result that can't be used takes no picture either: it's still there for the one that can.
func TestIntegrationPicturesOfRefusedResults(t *testing.T) {
	t.Parallel()
	w := newGallery(t)
	w.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'elsewhere', 'Elsewhere')`)
	j := w.ask("nas", "lan")
	id, file := j.GetUploads()[0].GetUploadId(), photo(t, 1280, 800)
	w.upload(id, file)
	for reason, change := range map[string]func(*contract.Result){
		"unassigned":    func(res *contract.Result) { res.WorkerID = "somebody" },
		"unknown_job":   func(res *contract.Result) { res.JobId = "another" },
		"not_asked_for": func(res *contract.Result) { res.Targets[0].Ip = []byte{192, 0, 2, 99} },
		"malformed":     func(res *contract.Result) { res.RunId = "" },
	} {
		res := w.page(j, "1.0", id, file)
		change(res)
		if err := w.r.collect(t.Context(), res); err == nil || !strings.HasPrefix(err.Error(), reason+": ") {
			t.Errorf("%s: %v", reason, err)
		}
		if w.kept(w.r.cfg.Inbox, id) != file || w.kept(w.r.cfg.Blobs, id) != "" {
			t.Fatalf("%s: the picture was taken all the same", reason)
		}
	}
	w.receive(w.page(j, "1.0", id, file))
	w.want("the picture of a good one", shown, id)
}

// A result can come so late that its upload has run out by then.
func TestIntegrationPicturesThatWereJustTaken(t *testing.T) {
	t.Parallel()
	w := newGallery(t)
	j := w.ask("nas", "lan")
	id, file := j.GetUploads()[0].GetUploadId(), photo(t, 1280, 800)
	w.upload(id, file)
	w.now = w.now.Add(3 * 24 * time.Hour)
	res := w.page(j, "1.0", id, file)
	if err := w.r.collect(t.Context(), res); err != nil || res.GetTargets()[0].GetServices()[0].GetScreenshot() == nil {
		t.Fatalf("it has no picture, %v", err)
	}
	if err := w.r.forgetUploads(t.Context(), w.now.Add(time.Minute)); err != nil || w.kept(w.r.cfg.Blobs, id) != file {
		t.Errorf("the picture is gone before its service is there, %v", err)
	}
	if err := w.r.forgetUploads(t.Context(), w.now.Add(2*time.Hour)); err != nil || w.kept(w.r.cfg.Blobs, id) != "" {
		t.Errorf("a picture that nobody shows is still there, %v", err)
	}
}

// moody is a store that fails when it likes to, for one file or for all.
type moody struct {
	blob.Store
	put, open error
	only      string
}

func (m *moody) Put(ctx context.Context, k blob.Key, r io.Reader, limit int64) (int64, error) {
	if m.put != nil && (m.only == "" || m.only == k.ID) {
		return 0, m.put
	}
	return m.Store.Put(ctx, k, r, limit)
}

func (m *moody) Open(ctx context.Context, k blob.Key) (blob.File, error) {
	if m.open != nil && (m.only == "" || m.only == k.ID) {
		return nil, m.open
	}
	return m.Store.Open(ctx, k)
}

// If something fails for a moment, the picture isn't lost: the result comes again. But it doesn't wait
// for a picture for ever.
func TestIntegrationPicturesWithBadLuck(t *testing.T) {
	t.Parallel()
	w := newGallery(t)
	store, inbox := &moody{Store: w.r.cfg.Blobs}, &moody{Store: w.r.cfg.Inbox}
	w.r.cfg.Blobs, w.r.cfg.Inbox = store, inbox
	owner, err := pgx.Connect(t.Context(), w.ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(context.Background()) }()
	do := func(sql string) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	do(`CREATE FUNCTION public.fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'a test' USING ERRCODE = '53100'; END $$`)
	file := photo(t, 1280, 800)
	// look returns what brings a result with pictures of two services, and their uploads.
	look := func() (take func() string, first, second string) {
		t.Helper()
		w.now = w.now.Add(24 * time.Hour)
		j := w.ask("nas", "lan")
		first, second = j.GetUploads()[0].GetUploadId(), j.GetUploads()[1].GetUploadId()
		w.upload(first, file)
		w.upload(second, file)
		open := map[uint16]*enrichv1.Service{}
		for port, id := range map[uint16]string{80: first, 81: second} {
			open[port] = &enrichv1.Service{
				Protocol: "http", Version: j.GetJobId(), Http: &enrichv1.Http{Status: 200},
				Screenshot: &enrichv1.Screenshot{UploadId: id, TakenAt: timestamppb.New(w.now), Hash: probe.Hash([]byte(file))},
			}
		}
		res := w.found(j, 0, complete, open, nil, nil)
		_, data, err := res.Wrap(res.Result)
		if err != nil {
			t.Fatal(err)
		}
		return func() string {
			// It's been delivered often, because of something else.
			m := &comeback{subject: res.ResultSubject(), data: data, times: 5000}
			w.r.take(t.Context(), m)
			return m.settled
		}, first, second
	}
	for what, mood := range map[string]struct{ begin, end func() }{
		"the store can't be written": {func() { store.put = errors.New("input/output error") }, func() { store.put = nil }},
		"the store can't be read":    {func() { store.open = errors.New("input/output error") }, func() { store.open = nil }},
		"the inbox can't be read":    {func() { inbox.open = errors.New("input/output error") }, func() { inbox.open = nil }},
		"the disk is full for a bit": {func() { store.put = blob.ErrFull }, func() { store.put = nil }},
		"the database fails for once": {func() {
			do(`CREATE TRIGGER fail BEFORE UPDATE ON enrichment_uploads FOR EACH ROW EXECUTE FUNCTION public.fail()`)
		}, func() { do(`DROP TRIGGER fail ON enrichment_uploads`) }},
	} {
		take, first, second := look()
		mood.begin()
		if got := take(); got != "nak" {
			t.Errorf("%s: %q, want it to come again", what, got)
		}
		w.now = w.now.Add(10 * time.Minute)
		if got := take(); got != "nak" {
			t.Errorf("%s, 10 minutes later: %q", what, got)
		}
		mood.end()
		if got := take(); got != "ack" {
			t.Errorf("%s, and then it doesn't: %q", what, got)
		}
		w.want(what, shown, first, second)
	}

	// If it goes on, the rest of the result is what counts.
	take, first, _ := look()
	store.put = blob.ErrFull
	for range 3 {
		if got := take(); got != "nak" {
			t.Errorf("with a full disk: %q", got)
		}
		w.now = w.now.Add(5 * time.Minute)
	}
	if got := take(); got != "ack" {
		t.Errorf("with a full disk after 15 minutes: %q", got)
	}
	w.want("the services without pictures", `SELECT port, version = (SELECT job_id FROM enrichment_uploads WHERE upload_id = '`+first+`'), coalesce(screenshot_id, '-')
		FROM active_services ORDER BY port`, "80 true -", "81 true -")
	// Each picture has its own 15 minutes. One that fails for the first time when another one's are over
	// isn't lost.
	store.put = nil
	var second string
	take, first, second = look()
	store.put, store.only = blob.ErrFull, first
	for _, minutes := range []time.Duration{0, 7, 7} {
		w.now = w.now.Add(minutes * time.Minute)
		if got := take(); got != "nak" {
			t.Errorf("with a problem with the first one: %q", got)
		}
	}
	w.now = w.now.Add(2 * time.Minute)
	store.put, store.open, store.only = nil, errors.New("input/output error"), second
	if got := take(); got != "nak" {
		t.Errorf("when it's the second one that fails: %q, want it to come again", got)
	}
	w.now = w.now.Add(10 * time.Minute)
	store.open = nil
	if got := take(); got != "ack" {
		t.Errorf("once both work: %q", got)
	}
	w.want("both pictures", shown, first, second)

	// And one that goes on failing doesn't take the other with it.
	take, first, second = look()
	store.put, store.only = blob.ErrFull, first
	for range 3 {
		if got := take(); got != "nak" {
			t.Errorf("with a problem with one of them: %q", got)
		}
		w.now = w.now.Add(5 * time.Minute)
	}
	if got := take(); got != "ack" {
		t.Errorf("after 15 minutes of that: %q", got)
	}
	w.want("the other picture", shown, "-", second)
	store.put, store.only = blob.ErrFull, ""
	if n := len(w.r.unlucky.first); n != 0 {
		t.Errorf("%d results are still remembered", n)
	}
	// The next one has its own 15 minutes.
	take, _, _ = look()
	if got := take(); got != "nak" {
		t.Errorf("the next result with a full disk: %q", got)
	}
}

// While the results role is down, results wait on the bus. Their pictures wait too, for as long as the
// results can still be applied.
func TestIntegrationPicturesWaitForTheirResults(t *testing.T) {
	t.Parallel()
	w := newGallery(t)
	j := w.ask("nas", "lan")
	id, unused, file := j.GetUploads()[0].GetUploadId(), j.GetUploads()[1].GetUploadId(), photo(t, 1280, 800)
	w.upload(id, file)
	res := w.page(j, "1.0", id, file)
	w.now = w.now.Add(6 * 24 * time.Hour)
	w.clean() // which is the first thing that it does
	w.want("the uploads", `SELECT upload_id FROM enrichment_uploads WHERE job_id = '`+j.GetJobId()+`'`, id)
	w.receive(res)
	w.want("the picture", shown, id)
	if unused == id {
		t.Error("that's the same upload")
	}

	// Without a result, it goes when that couldn't be applied any more.
	j = w.ask("nas", "lan")
	id = j.GetUploads()[0].GetUploadId()
	w.upload(id, file)
	w.now = w.now.Add(jobsKept + 6*time.Hour)
	w.clean()
	if w.kept(w.r.cfg.Inbox, id) != "" {
		t.Error("a picture that nobody will ever ask for is still there")
	}
}

// A result can come again long after its picture was taken, and then still has to be applied.
func TestIntegrationPicturesTakenLongAgo(t *testing.T) {
	t.Parallel()
	w := newGallery(t)
	j := w.ask("nas", "lan")
	id, file := j.GetUploads()[0].GetUploadId(), photo(t, 1280, 800)
	w.upload(id, file)
	res := w.page(j, "1.0", id, file)
	for range 2 {
		if err := w.r.collect(t.Context(), res); err != nil || res.GetTargets()[0].GetServices()[0].GetScreenshot() == nil {
			t.Fatalf("it has no picture, %v", err)
		}
		w.now = w.now.Add(3 * 24 * time.Hour)
	}
	w.now = w.now.Add(-3 * 24 * time.Hour)
	if err := w.r.forgetUploads(t.Context(), w.now.Add(time.Minute)); err != nil || w.kept(w.r.cfg.Blobs, id) != file {
		t.Errorf("the picture is gone before its service is there, %v", err)
	}
}

// The words in a picture don't go into the history. Everything else does.
func TestIntegrationHistoryHasNoWords(t *testing.T) {
	t.Parallel()
	w := newGallery(t)
	file := photo(t, 1280, 800)
	look := func(version string) {
		t.Helper()
		w.now = w.now.Add(24 * time.Hour)
		j := w.ask("nas", "lan")
		id := j.GetUploads()[0].GetUploadId()
		w.upload(id, file)
		w.receive(w.page(j, version, id, file))
	}
	look("1.0")
	look("2.0") // another version
	w.now = w.now.Add(24 * time.Hour)
	w.receive(w.found(w.ask("nas", "lan"), 0, complete, nil, []uint16{80}, nil))
	w.want("the history", `SELECT version, end_reason, position('Sign in'::bytea IN service), position('HTTP/1.1 200 OK'::bytea IN service) > 0, data
		FROM active_service_history ORDER BY ended_at`, "1.0 changed 0 true HTTP/1.1 200 OK", "2.0 closed 0 true HTTP/1.1 200 OK")
}

func TestIntegrationPicturesAcrossPageChange(t *testing.T) {
	w := newGallery(t)
	read := func(title string, picture bool) string {
		job := w.ask("nas", "lan")
		var id, file string
		if picture {
			id = job.GetUploads()[0].GetUploadId()
			file = photo(t, 1280, 800)
			w.upload(id, file)
		}
		res := w.page(job, "1.0", id, file)
		res.GetTargets()[0].GetServices()[0].Http.Title = &title
		if title == "Files" && picture {
			parts := inParts(res, []uint16{80})
			w.receive(parts[0])
			w.step(2 * time.Hour)
			if err := errors.Join(w.r.forgetPages(t.Context(), w.now), w.r.forgetUploads(t.Context(), w.now)); err != nil {
				t.Fatal(err)
			}
			w.want("the previous picture between parts", `SELECT count(*) FROM web_pages WHERE screenshot_id IS NOT NULL`, "1")
			w.receive(parts[1])
		} else {
			w.receive(res)
		}
		w.step(24 * time.Hour)
		return id
	}
	old := read("Home", true)
	first := read("Files", true)
	read("Files", false)
	if err := w.r.forgetUploads(t.Context(), w.now); err != nil {
		t.Fatal(err)
	}
	w.want("the change and both pictures", `SELECT before_shot_id,screenshot_id FROM web_pages p JOIN events e ON p.before_event_id=e.event_id AND p.org_id=e.org_id WHERE e.type='service.page_changed'`, old+" "+first)
	if w.kept(w.r.cfg.Blobs, old) == "" || w.kept(w.r.cfg.Blobs, first) == "" {
		t.Error("one of the pictures was swept")
	}
}

func TestIntegrationPagePictureLifetime(t *testing.T) {
	w := newGallery(t)
	w.exec(`INSERT INTO web_pages(org_id,address_space_id,ip,port,device_id,page,since,last_seen,screenshot_id,before_shot_id,changed_at,other,other_at,other_shot_id,other_job_id)
		VALUES('acme','lan','192.0.2.10',80,'nas','{}',$1,$1,'previous','old',$2,'{}',$1,'candidate','job'),
		('acme','lan','192.0.2.10',81,'nas','{}',$1,$1,'unused','recent',$1,NULL,NULL,NULL,NULL)`, w.now, w.now.Add(-pagesKept))
	clean := func() {
		t.Helper()
		if err := w.r.forgetPages(t.Context(), w.now); err != nil {
			t.Fatal(err)
		}
	}
	clean()
	w.want("a change is waiting, another is over", `SELECT port,coalesce(screenshot_id,'-'),coalesce(before_shot_id,'-'),coalesce(other_shot_id,'-') FROM web_pages ORDER BY port`, "80 previous - candidate", "81 - recent -")
	w.step(30 * 24 * time.Hour)
	clean()
	w.want("an expired candidate keeps no picture", `SELECT count(*) FROM web_pages WHERE screenshot_id IS NOT NULL OR other_shot_id IS NOT NULL`, "0")
	w.step(60 * 24 * time.Hour)
	w.exec(`UPDATE web_pages SET last_seen=$1`, w.now)
	clean()
	w.want("a fresh page keeps no expired picture", `SELECT count(*) FROM web_pages WHERE before_shot_id IS NULL`, "2")
}
