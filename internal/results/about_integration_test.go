//go:build integration

package results

import (
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// What a page belongs to stays known while nobody could ask again, and no longer than a week. Whoever has it in a filter
// would see the device come and go otherwise.
func TestIntegrationWhatAPageBelongsToIsKept(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("nas")
	w.bind("nas", "lan", "192.0.2.10")
	const day = 24 * time.Hour
	grafana := func(version string, read time.Time) *enrichv1.About {
		return &enrichv1.About{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION, Rule: "grafana", Revision: 1, Name: "Grafana", Version: version, ObservedAt: timestamppb.New(read)}
	}
	look := func(status uint32, server string, looked bool, about ...*enrichv1.About) {
		t.Helper()
		s := &enrichv1.Service{Protocol: "http", Product: server, Data: "HTTP/1.1", Http: &enrichv1.Http{Status: status}, About: about, AboutLooked: looked}
		w.apply(w.found(w.ask("nas", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: s}, nil, nil))
	}
	// known is what's stored: the version, and how long ago that was read.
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
		got := "nothing"
		if a := s.GetAbout(); len(a) > 0 {
			got = fmt.Sprintf("%s, %d days", a[0].GetVersion(), int(w.now.Sub(a[0].GetObservedAt().AsTime())/day))
		}
		if got != want {
			t.Errorf("%s: %s, want %s", what, got, want)
		}
	}
	look(200, "nginx", true, grafana("13.4.1", w.now))
	known("at first", "13.4.1, 0 days")

	w.now = w.now.Add(day)
	look(502, "nginx", false)
	known("while it's being updated", "13.4.1, 1 days")
	w.now = w.now.Add(day)
	look(200, "nginx", false)
	known("a worker looked that doesn't know the question", "13.4.1, 2 days")
	w.now = w.now.Add(5 * day)
	look(502, "nginx", false)
	known("after a week", "13.4.1, 7 days")
	w.now = w.now.Add(day)
	look(502, "nginx", false)
	known("after more than a week", "nothing")

	// The worker's clock is a year ahead.
	look(200, "nginx", true, grafana("13.4.2", w.now.Add(365*day)))
	known("it's back", "13.4.2, 0 days")
	w.now = w.now.Add(day)
	look(200, "nginx", true)
	known("somebody looked, and it's another page", "nothing")

	look(200, "nginx", true, grafana("13.4.2", w.now))
	w.now = w.now.Add(day)
	look(502, "", false)
	known("a proxy's own error page doesn't name the server behind it", "13.4.2, 1 days")
	look(200, "Apache httpd", false)
	known("another server is there now", "nothing")

	// A server from before there was this has kept a time that was a year ahead.
	look(200, "nginx", true, grafana("13.4.2", w.now))
	var b []byte
	if err := w.pool.QueryRow(t.Context(), `SELECT service FROM active_services`).Scan(&b); err != nil {
		t.Fatal(err)
	}
	s := &enrichv1.Service{}
	if err := proto.Unmarshal(b, s); err != nil {
		t.Fatal(err)
	}
	s.About[0].ObservedAt = timestamppb.New(w.now.Add(365 * day))
	if b, err := proto.Marshal(s); err != nil {
		t.Fatal(err)
	} else {
		w.exec(`UPDATE active_services SET service = $1`, b)
	}
	w.now = w.now.Add(day)
	look(502, "nginx", false)
	known("it was read in the future", "nothing")
}

// An application on a page gets the name that the NVD has for it, and keeps it through an error page. If it had told its version before
// Panoptes knew that name, that's no news. Another version is.
func TestIntegrationNamesOfApplications(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("nas")
	w.bind("nas", "lan", "192.0.2.10")
	look := func(status uint32, version string) {
		t.Helper()
		s := &enrichv1.Service{Protocol: "http", Product: "nginx", Data: "HTTP/1.1", Cpes: []string{"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}, Http: &enrichv1.Http{Status: status}}
		if version != "" {
			s.AboutLooked = true
			s.About = []*enrichv1.About{{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION, Rule: "grafana", Revision: 1, Name: "Grafana", Version: version, ObservedAt: timestamppb.New(w.now)}}
		}
		w.apply(w.found(w.ask("nas", "lan"), 0, complete, map[uint16]*enrichv1.Service{80: s}, nil, nil))
	}
	exec := func(sql string) {
		t.Helper()
		if _, err := w.pool.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	// Another answer than the last one also changes what the device was last known to run, which is never news.
	const queue = `SELECT 'learned: ' || coalesce(bool_or(renewed), false) || ', news: ' || (SELECT count(*) FROM vuln_news) FROM vuln_queue`
	want := func(what, sql, want string) {
		t.Helper()
		var got string
		if err := w.pool.QueryRow(t.Context(), sql).Scan(&got); err != nil || got != want {
			t.Errorf("%s: %s (%v), want %s", what, got, err, want)
		}
	}
	const named = `SELECT coalesce(substring(cpes::text FROM 'grafana:grafana:[0-9.]+'), 'no name') || (SELECT CASE WHEN position('grafana:grafana'::bytea in service) > 0 THEN ', twice' ELSE '' END) FROM active_services`
	look(200, "13.4.1")
	want("at first", named, "grafana:grafana:13.4.1, twice")

	// As if a version of Panoptes had stored it that didn't know the name.
	var b []byte
	if err := w.pool.QueryRow(t.Context(), `SELECT service FROM active_services`).Scan(&b); err != nil {
		t.Fatal(err)
	}
	old := &enrichv1.Service{}
	if err := proto.Unmarshal(b, old); err != nil {
		t.Fatal(err)
	}
	old.Cpes = old.GetCpes()[:1]
	b, err := proto.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.pool.Exec(t.Context(), `UPDATE active_services SET cpes = $1, service = $2`, old.GetCpes(), b); err != nil {
		t.Fatal(err)
	}
	exec(`DELETE FROM vuln_news`)
	exec(`DELETE FROM vuln_queue`)

	w.now = w.now.Add(time.Hour)
	look(502, "")
	want("with an error page", named, "grafana:grafana:13.4.1, twice")
	want("the queue, for a name that's new to Panoptes", queue, "learned: true, news: 0")
	exec(`DELETE FROM vuln_queue`)

	w.now = w.now.Add(time.Hour)
	look(200, "13.4.1")
	want("the queue, for the same", queue, "learned: false, news: 0")
	w.now = w.now.Add(time.Hour)
	look(200, "13.4.2")
	want("after an update of the application", named, "grafana:grafana:13.4.2, twice")
	want("the queue, for another version", queue, "learned: false, news: 1")
}
