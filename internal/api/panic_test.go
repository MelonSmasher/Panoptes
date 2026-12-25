package api

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
)

// broken is a service with a mistake in one of its calls.
type broken struct {
	apiv1connect.UnimplementedSessionServiceHandler
}

func (broken) GetSession(context.Context, *connect.Request[apiv1.GetSessionRequest]) (*connect.Response[apiv1.GetSessionResponse], error) {
	var names map[string]string
	names["x"] = "y" //nolint:staticcheck // that's the mistake
	return connect.NewResponse(&apiv1.GetSessionResponse{}), nil
}

// A mistake in one call mustn't take anything else along, and the log has to say where it is.
func TestPanicsStayInTheirCall(t *testing.T) {
	t.Parallel()
	var log strings.Builder
	s := &Server{log: slog.New(slog.NewTextHandler(&log, nil)), calls: calls} // without debug messages, as usual
	mux := http.NewServeMux()
	mux.Handle(apiv1connect.NewSessionServiceHandler(broken{}, s.options()...))
	mux.HandleFunc("/before", func(http.ResponseWriter, *http.Request) { panic("before") })
	mux.HandleFunc("/halfway", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("some of it ", 10_000))
		panic("halfway")
	})
	mux.HandleFunc("/fine", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "fine") })
	srv := httptest.NewTLSServer(s.survive(mux))
	client := apiv1connect.NewSessionServiceClient(srv.Client(), srv.URL)
	get := func(path string) (code int, body string, err error) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+path+"?key=hunter2", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			return 0, "", err
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		return resp.StatusCode, string(raw), err
	}

	for range 2 {
		_, err := client.GetSession(t.Context(), connect.NewRequest(&apiv1.GetSessionRequest{}))
		if connect.CodeOf(err) != connect.CodeInternal || !strings.Contains(err.Error(), "went wrong") || strings.Contains(err.Error(), "nil map") {
			t.Errorf("the broken call: %v, want an error that keeps to itself what happened", err)
		}
		if _, err := client.SignOut(t.Context(), connect.NewRequest(&apiv1.SignOutRequest{})); connect.CodeOf(err) != connect.CodeUnimplemented {
			t.Errorf("another call after it: %v", err)
		}
		if code, body, err := get("/before"); err != nil || code != http.StatusInternalServerError || strings.Contains(body, "before") {
			t.Errorf("a panic before the answer: %d, %q, %v", code, body, err)
		}
		if _, body, err := get("/halfway"); err == nil {
			t.Errorf("a panic in the middle of the answer: %d bytes look like all of it", len(body))
		}
		if code, body, err := get("/fine"); err != nil || code != http.StatusOK || body != "fine" {
			t.Errorf("and then: %d, %q, %v", code, body, err)
		}
	}
	srv.Close() // so that nobody writes to the log any more
	for _, want := range []string{"level=ERROR", "a call panicked", "nil map", "GetSession", "panic_test.go", "panic=before", "panic=halfway", `call="GET /halfway"`} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the log doesn't have %q:\n%s", want, log.String())
		}
	}
	if strings.Contains(log.String(), "hunter2") {
		t.Error("the log has a request's parameters")
	}
}
