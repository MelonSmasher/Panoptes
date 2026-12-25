package opensearch

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/roles"
)

// shared is a value that a test and its server's handlers both use.
type shared[T any] struct {
	mu sync.Mutex
	v  T
}

func (s *shared[T]) set(v T) { s.update(func(T) T { return v }) }

func (s *shared[T]) update(f func(T) T) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v = f(s.v)
}

func (s *shared[T]) get() T {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.v
}

func serve(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func client(t *testing.T, cfg Config) *Client {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDo(t *testing.T) {
	t.Parallel()
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		user, password, _ := r.BasicAuth()
		_ = json.NewEncoder(w).Encode([]string{r.Method, r.URL.String(), r.Header.Get("Content-Type"), user, password, string(body)})
	})
	c := client(t, Config{URLs: []string{srv.URL + "/"}, Username: "panoptes", Password: "pass:word"})
	for _, tt := range []struct {
		body any
		want []string
	}{
		{nil, []string{"POST", "/x?y=1", "", "panoptes", "pass:word", ""}},
		{map[string]int{"a": 1}, []string{"POST", "/x?y=1", "application/json", "panoptes", "pass:word", `{"a":1}`}},
		{[]byte("raw\n"), []string{"POST", "/x?y=1", "application/json", "panoptes", "pass:word", "raw\n"}},
	} {
		var got []string
		if err := c.Do(t.Context(), http.MethodPost, "/x?y=1", tt.body, &got); err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(tt.want, got); diff != "" {
			t.Errorf("the server got (-want +got):\n%s", diff)
		}
	}
	if err := c.Do(t.Context(), http.MethodGet, "/", nil, nil); err != nil {
		t.Errorf("ignoring the answer: %v", err)
	}
}

func TestErrors(t *testing.T) {
	t.Parallel()
	type answer struct {
		status int
		body   string
	}
	var next shared[answer]
	srv := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		a := next.get()
		w.WriteHeader(a.status)
		_, _ = io.WriteString(w, a.body)
	})
	c := client(t, Config{URLs: []string{srv.URL}})
	for _, tt := range []struct {
		status   int
		body     string
		want     string
		notFound bool
	}{
		{404, `{"error":{"root_cause":[{"type":"x","reason":"y"}],"type":"index_not_found_exception","reason":"no such index [hosts]"},"status":404}`,
			"opensearch: GET /hosts: 404 index_not_found_exception: no such index [hosts]", true},
		{404, `{"error":"alias [hosts] missing","status":404}`, "opensearch: GET /hosts: 404: alias [hosts] missing", true},
		{503, `{"error":{"root_cause":[{"type":"too_many_buckets_exception","reason":"why"}],"type":"search_phase_execution_exception","reason":"all shards failed"}}`,
			"opensearch: GET /hosts: 503 too_many_buckets_exception: why", false},
		{502, "<html>Bad gateway</html>", "opensearch: GET /hosts: 502", false},
	} {
		next.set(answer{tt.status, tt.body})
		err := c.Do(t.Context(), http.MethodGet, "/hosts", nil, nil)
		if err == nil || err.Error() != tt.want {
			t.Errorf("the error is %v, want %s", err, tt.want)
		}
		if NotFound(err) != tt.notFound || Refused(err) {
			t.Errorf("%v: NotFound is %v and Refused %v", err, NotFound(err), Refused(err))
		}
	}
	next.set(answer{200, "{"})
	if err := c.Do(t.Context(), http.MethodGet, "/hosts", nil, &struct{}{}); err == nil {
		t.Error("half an answer is accepted")
	}
}

func TestGoesOnToTheNextAddress(t *testing.T) {
	t.Parallel()
	down := httptest.NewServer(nil)
	down.Close()
	var calls shared[int]
	up := serve(t, func(w http.ResponseWriter, r *http.Request) {
		calls.update(func(n int) int { return n + 1 })
		if r.URL.Path == "/hang-up" {
			panic(http.ErrAbortHandler)
		}
		_, _ = io.WriteString(w, `"hello"`)
	})
	c := client(t, Config{URLs: []string{down.URL, up.URL}})
	for range 4 { // whichever address it starts with
		var got string
		if err := c.Do(t.Context(), http.MethodPost, "/", nil, &got); err != nil || got != "hello" {
			t.Fatalf("got %q, and the error %v", got, err)
		}
	}
	// A request that arrived might have had an effect, so it isn't sent again.
	both := client(t, Config{URLs: []string{up.URL, up.URL}})
	calls.set(0)
	if err := both.Do(t.Context(), http.MethodPost, "/hang-up", nil, nil); err == nil || calls.get() != 1 {
		t.Errorf("sent %d times, and the error is %v", calls.get(), err)
	}
	if err := client(t, Config{URLs: []string{down.URL}}).Do(t.Context(), http.MethodGet, "/", nil, nil); err == nil {
		t.Error("no error although nothing is there")
	}
}

func TestDoStopsWithItsContext(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	srv := serve(t, func(http.ResponseWriter, *http.Request) { <-release })
	defer close(release)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	err := client(t, Config{URLs: []string{srv.URL}}).Do(ctx, http.MethodGet, "/", nil, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the error is %v", err)
	}
}

func TestBulk(t *testing.T) {
	t.Parallel()
	var got, reply shared[string]
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got.set(r.URL.Path + "\n" + string(body))
		_, _ = io.WriteString(w, reply.get())
	})
	c := client(t, Config{URLs: []string{srv.URL}})
	writes := []Write{
		{Index: "hosts-v1", ID: "acme.a", Version: 3, Doc: []byte(`{"a":1}`)},
		{Index: "hosts-v1", ID: "acme.b", Version: 4},
		{Index: "hosts-v1", ID: "acme.c", Version: 5, Doc: []byte(`{}`)},
		{Index: "hosts-v2", ID: "acme.d", Version: 6, Doc: []byte(`{}`)},
		{Index: "hosts-v2", ID: "acme.e", Version: 7},
		{Index: "hosts-v3", ID: "acme.f", Version: 8},
	}
	reply.set(`{"errors":true,"items":[
		{"index":{"status":201}},
		{"delete":{"status":404,"result":"not_found"}},
		{"index":{"status":409,"error":{"type":"version_conflict_engine_exception","reason":"newer"}}},
		{"index":{"status":400,"error":{"type":"mapper_parsing_exception","reason":"failed to parse","caused_by":{"reason":"not a number"}}}},
		{"delete":{"status":429,"error":{"type":"rejected_execution_exception","reason":"busy"}}},
		{"delete":{"status":400,"error":{"type":"index_closed_exception","reason":"closed"}}}]}`)
	errs := c.Bulk(t.Context(), writes)
	want := `/_bulk
{"index":{"_index":"hosts-v1","_id":"acme.a","version":3,"version_type":"external"}}
{"a":1}
{"delete":{"_index":"hosts-v1","_id":"acme.b","version":4,"version_type":"external"}}
{"index":{"_index":"hosts-v1","_id":"acme.c","version":5,"version_type":"external"}}
{}
{"index":{"_index":"hosts-v2","_id":"acme.d","version":6,"version_type":"external"}}
{}
{"delete":{"_index":"hosts-v2","_id":"acme.e","version":7,"version_type":"external"}}
{"delete":{"_index":"hosts-v3","_id":"acme.f","version":8,"version_type":"external"}}
`
	if diff := cmp.Diff(want, got.get()); diff != "" {
		t.Errorf("wrong request (-want +got):\n%s", diff)
	}
	if errs[0] != nil || errs[1] != nil || errs[2] != nil {
		t.Errorf("writes that worked, or that something newer made pointless, have the errors %v", errs[:3])
	}
	if !Refused(errs[3]) || !strings.HasSuffix(errs[3].Error(), "failed to parse: not a number") {
		t.Errorf("the refused document's error is %v", errs[3])
	}
	for _, err := range errs[4:] {
		if err == nil || Refused(err) {
			t.Errorf("a document is blamed for what isn't about it: %v", err)
		}
	}

	// A request that fails as a whole says nothing about any one document.
	reply.set(`{"items":[]}`)
	for i, err := range c.Bulk(t.Context(), writes) {
		if err == nil || Refused(err) {
			t.Errorf("write %d has the error %v", i, err)
		}
	}
	if errs := c.Bulk(t.Context(), nil); len(errs) != 0 {
		t.Errorf("%d results for no writes", len(errs))
	}
}

func TestBulkRequestRefused(t *testing.T) {
	t.Parallel()
	srv := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":{"type":"illegal_argument_exception","reason":"malformed"}}`)
	})
	errs := client(t, Config{URLs: []string{srv.URL}}).Bulk(t.Context(), []Write{{Index: "x", ID: "y", Version: 1}})
	if errs[0] == nil || Refused(errs[0]) {
		t.Errorf("the document is blamed for the request: %v", errs[0])
	}
}

func TestBulkSplitsLargeRequests(t *testing.T) {
	t.Parallel()
	var sizes shared[[]int]
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		n := strings.Count(string(body), `"_index"`)
		sizes.update(func(all []int) []int { return append(all, n) })
		// The last one of each request fails, to see that results stay with their writes.
		items := strings.Repeat(`{"index":{"status":201}},`, n-1) + `{"index":{"status":503,"error":{"type":"x"}}}`
		_, _ = io.WriteString(w, `{"items":[`+items+`]}`)
	})
	doc := []byte(`"` + strings.Repeat("x", maxBulk/3) + `"`)
	huge := []byte(`"` + strings.Repeat("x", maxBulk+1) + `"`)
	writes := []Write{{Doc: doc}, {Doc: doc}, {Doc: doc}, {Doc: huge}, {Doc: doc}}
	errs := client(t, Config{URLs: []string{srv.URL}}).Bulk(t.Context(), writes)
	if diff := cmp.Diff([]int{2, 1, 1, 1}, sizes.get()); diff != "" {
		t.Errorf("writes in each request (-want +got):\n%s", diff)
	}
	if errs[0] != nil || errs[1] == nil || errs[2] == nil || errs[3] == nil || errs[4] == nil {
		t.Errorf("results ended up with other writes: %v", errs)
	}
}

func TestFromSettings(t *testing.T) {
	t.Parallel()
	settings := func(env map[string]string) *roles.Settings {
		return roles.NewSettings(func(name string) (string, bool) { v, ok := env[name]; return v, ok })
	}
	if c, err := FromSettings(settings(nil)); c != nil || err != nil {
		t.Errorf("without an address: %v, %v", c, err)
	}
	c, err := FromSettings(settings(map[string]string{
		"PANOPTES_OPENSEARCH_URL": "http://a:9200, http://b:9200/", "PANOPTES_OPENSEARCH_USERNAME": "u", "PANOPTES_OPENSEARCH_PASSWORD": "p",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(Config{URLs: []string{"http://a:9200", "http://b:9200"}, Username: "u", Password: "p"}, c.cfg); diff != "" {
		t.Errorf("wrong settings (-want +got):\n%s", diff)
	}
	for _, env := range []map[string]string{
		{"PANOPTES_OPENSEARCH_URL": "opensearch:9200"},
		{"PANOPTES_OPENSEARCH_URL": "http://user:hunter2@a:9200"},
		{"PANOPTES_OPENSEARCH_URL": "https://a:9200", "PANOPTES_OPENSEARCH_CA": "hunter2"},
	} {
		if _, err := FromSettings(settings(env)); err == nil {
			t.Errorf("%v is accepted", env)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("the error repeats a secret: %v", err)
		}
	}
}

func TestPing(t *testing.T) {
	t.Parallel()
	var health shared[string]
	srv := serve(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, health.get()) })
	c := client(t, Config{URLs: []string{srv.URL}})
	for status, ok := range map[string]bool{"green": true, "yellow": true, "red": false} {
		health.set(`{"status":"` + status + `"}`)
		if err := c.Ping(t.Context()); (err == nil) != ok {
			t.Errorf("%s: %v", status, err)
		}
	}
}
