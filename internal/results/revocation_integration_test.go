//go:build integration

package results

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/relay"
)

func TestPictureProtocols(t *testing.T) {
	t.Parallel()
	for _, protocol := range []string{"vnc", "rtsp"} {
		s := site("title", "", false)
		s.Protocol = protocol
		s.ObservedAt = timestamppb.Now()
		if contract.CheckService(s) == nil {
			t.Errorf("%s accepted an HTTP response", protocol)
		}
		if pageOf(s) != nil {
			t.Errorf("%s kept as a page", protocol)
		}
		s.Http = nil
		s.Unfinished = true
		s.Screenshot = &enrichv1.Screenshot{UploadId: "sample", TakenAt: timestamppb.Now()}
		if contract.CheckService(s) == nil {
			t.Error("unfinished service accepted a picture")
		}
		if saysLess(site("old", "", false), s) {
			t.Errorf("%s reused an HTTP service", protocol)
		}
	}
}

// Look through every table, including future ones, for the ID and the words.
// PostgreSQL renders bytea (including protobuf messages) in hex in JSON.
func checkPictureStores(t *testing.T, w gallery, id, words string, expired bool) {
	t.Helper()
	owner, err := pgx.Connect(t.Context(), w.ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(t.Context()) }()
	rows, _ := owner.Query(t.Context(), `SELECT relname FROM pg_class WHERE relnamespace='public'::regnamespace AND relkind IN ('r','p') AND NOT relispartition`)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range tables {
		if !expired && (name == "enrichment_jobs" || name == "enrichment_uploads") {
			continue
		}
		var found bool
		if err := owner.QueryRow(t.Context(), `SELECT EXISTS(SELECT FROM `+pgx.Identifier{name}.Sanitize()+` t WHERE
				position($1 in to_jsonb(t)::text)>0 OR				position($2 in to_jsonb(t)::text)>0 OR
				position(encode(convert_to($1,'UTF8'),'hex') in to_jsonb(t)::text)>0 OR
				position(encode(convert_to($2,'UTF8'),'hex') in to_jsonb(t)::text)>0)`, id, words).Scan(&found); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if found {
			t.Errorf("%s still has the upload ID or text", name)
		}
	}
}

func TestIntegrationRevokedPictureStores(t *testing.T) {
	t.Parallel()
	for _, protocol := range []string{"vnc", "rtsp"} {
		t.Run(protocol, func(t *testing.T) {
			t.Parallel()
			var w gallery
			var capture func() *contract.Result
			var revoke func()
			open := cameraOpen
			if protocol == "vnc" {
				w = withVNC(t)
				open = ports{5900: vncServer}
				w.allowScreens(true, "nas")
				capture = func() *contract.Result {
					return w.looked(w.ask("nas", "lan"), enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN, true, open)
				}
				revoke = func() { w.allowScreens(false, "nas") }
			} else {
				w = withCameras(t)
				w.allowCamera(true, "nas")
				capture = func() *contract.Result { return w.cameraResult("nas", cameraSeen) }
				revoke = func() { w.allowCamera(false, "nas") }
			}
			res := capture()
			w.receive(res)
			var id string
			var port uint16
			if err := w.pool.QueryRow(t.Context(), `SELECT screenshot_id,port FROM active_services WHERE device_id='nas' AND protocol=$1`, protocol).Scan(&id, &port); err != nil {
				t.Fatal(err)
			}
			if id == "" || w.kept(w.r.cfg.Blobs, id) == "" {
				t.Fatal("no picture stored")
			}
			const words = "a letter to somebody"
			old := id
			// An ordinary page can take over exactly the same port. Its
			// picture has an independent lifetime.
			w.step(time.Hour)
			job := w.ask("nas", "lan")
			webID, file := job.GetUploads()[0].GetUploadId(), photo(t, 320, 240)
			w.upload(webID, file)
			web := w.page(job, "1.0", webID, file).GetTargets()[0].GetServices()[0]
			w.receive(w.found(job, 0, complete, ports{port: web}, nil, nil))
			w.want("web page before revocation", `SELECT screenshot_id FROM web_pages`, webID)
			w.want("history", `SELECT count(*) FROM active_service_history WHERE protocol IN ('vnc','rtsp')`, "1")
			w.scanned(open, nil, nil)
			w.step(2 * day)
			res = capture()
			w.receive(res)
			if err := w.pool.QueryRow(t.Context(), `SELECT screenshot_id FROM active_services WHERE device_id='nas' AND protocol=$1`, protocol).Scan(&id); err != nil {
				t.Fatal(err)
			}
			indexed := pictureIndex(t, w)
			text := ""
			if protocol == "vnc" {
				text = words
			}
			indexed(id, text, true)
			// A repeated failure may put the original delivery aside, even after
			// the service has been handled. The diagnostic copy has no permission.
			_, data, err := res.Wrap(res.Result)
			if err != nil {
				t.Fatal(err)
			}
			w.exec(`INSERT INTO bus_attempts(org_id,stream,seq,started,last_started_at) VALUES ('acme',$1,7,3,now())`, relay.StreamResults)
			msg := &comeback{subject: res.ResultSubject(), data: data}
			w.r.take(t.Context(), msg)
			var saved []byte
			if err := w.pool.QueryRow(t.Context(), `SELECT data FROM bus_set_aside WHERE org_id='acme'`).Scan(&saved); err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(saved, []byte(res.GetJobId())) || !bytes.Contains(msg.Data(), []byte(id)) {
				t.Fatal("lost diagnostic metadata or changed the delivery")
			}
			revoke()
			w.want("web page after revocation", `SELECT screenshot_id FROM web_pages`, webID)
			// The caller of AllowScreens or AllowCameras requests a new document.
			if err := w.r.store.Update(t.Context(), "acme", func(_ context.Context, tx *inventory.Tx) error { tx.Touch("nas"); return nil }); err != nil {
				t.Fatal(err)
			}
			for _, upload := range []string{old, id} {
				checkPictureStores(t, w, upload, words, false)
			}
			w.step(jobsKept + day)
			w.clean()
			for _, upload := range []string{old, id} {
				if w.kept(w.r.cfg.Blobs, upload) != "" || w.kept(w.r.cfg.Inbox, upload) != "" {
					t.Error("picture still on disk")
				}
				checkPictureStores(t, w, upload, words, true)
			}
			indexed(id, text, false)
		})
	}
}

// Run the real projection and delivery path. Seeing a document without the
// picture only counts after the same index has served the picture.
func pictureIndex(t *testing.T, w gallery) func(string, string, bool) {
	t.Helper()
	url := os.Getenv("PANOPTES_TEST_OS")
	if url == "" {
		t.Fatal("integration tests need PANOPTES_TEST_OS")
	}
	client, err := opensearch.New(opensearch.Config{URLs: []string{url}})
	if err != nil {
		t.Fatal(err)
	}
	alias := strings.ToLower("panoptes_test_picture_" + rand.Text())
	bus := natstest.Start(t)
	nc := bus.Service(t, permissions.Relay)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	if err = relay.EnsureStreams(t.Context(), js, 1); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(t.Output(), nil))
	r, err := relay.New(w.r.pool, nc, relay.Config{Poll: 10 * time.Millisecond}, log)
	if err != nil {
		t.Fatal(err)
	}
	x, err := indexer.New(indexer.NewPostgres(w.r.pool), w.r.pool, client, bus.Service(t, permissions.Indexer), indexer.Config{Alias: alias, Check: 100 * time.Millisecond}, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 2)
	go func() { done <- x.Run(ctx) }()
	go func() { done <- r.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		for range 2 {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
		cleanup, stop := context.WithTimeout(context.Background(), time.Minute)
		defer stop()
		if err := client.Do(cleanup, http.MethodDelete, "/"+alias+"-v*", nil, nil); err != nil && !opensearch.NotFound(err) {
			t.Error(err)
		}
	})
	return func(id, words string, want bool) {
		t.Helper()
		until := time.Now().Add(30 * time.Second)
		for {
			var hit struct {
				Source json.RawMessage `json:"_source"`
			}
			err := client.Do(ctx, http.MethodGet, "/"+alias+"/_doc/acme.nas", nil, &hit)
			if err == nil && len(hit.Source) > 0 && bytes.Contains(hit.Source, []byte(id)) == want && (words == "" || bytes.Contains(hit.Source, []byte(words)) == want) {
				return
			}
			if time.Now().After(until) {
				t.Fatalf("indexed picture present, want %t: %v", want, err)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}
