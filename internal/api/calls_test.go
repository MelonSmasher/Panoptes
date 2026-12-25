package api

import (
	"context"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
)

func TestTableOfCalls(t *testing.T) {
	t.Parallel()
	s, err := New(Config{Log: slog.New(slog.DiscardHandler), argon2: cheap})
	if err != nil {
		t.Fatal(err) // the table and the contract don't agree
	}
	all, routes := procedures(), slices.Collect(maps.Keys(s.routes()))
	without := func(name string) map[string]rule {
		m := maps.Clone(calls)
		delete(m, name)
		return m
	}
	for _, name := range []string{all[0], apiv1connect.DeviceServiceGetDeviceProcedure, exportPattern, lookupManyPattern} {
		if err := checkCalls(without(name), all, routes); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("without %s: %v", name, err)
		}
	}
	undecided := maps.Clone(calls)
	undecided[exportPattern] = rule{changes: true}
	if err := checkCalls(undecided, all, routes); err == nil || !strings.Contains(err.Error(), exportPattern) {
		t.Errorf("with one that nobody has decided about: %v", err)
	}
	if err := checkCalls(calls, all[1:], routes); err == nil || !strings.Contains(err.Error(), all[0]) {
		t.Errorf("with one that there isn't: %v", err)
	}
	for name, c := range calls {
		if c.changes && c.least <= programs {
			t.Errorf("anybody may change something with %s", name)
		}
	}
}

func TestLevels(t *testing.T) {
	t.Parallel()
	for role, may := range map[string]level{"": nobody, "nonsense": nobody, "Admin": nobody, roleMember: editors, roleAdmin: admins} {
		for _, l := range []level{viewers, editors, admins} {
			if got := (user{role: role}).may(l); got != (may >= l) {
				t.Errorf("the role %q may do what takes level %d: %v", role, l, got)
			}
		}
		if (user{role: role}).may(nobody) {
			t.Errorf("the role %q may do what nobody may", role)
		}
	}
}

// Without a database, whoever gets as far as asking who they are causes a panic. So these are the ones
// that don't.
func TestCallsThatNobodyDecidedAbout(t *testing.T) {
	t.Parallel()
	s, err := New(Config{Log: slog.New(slog.DiscardHandler), argon2: cheap})
	if err != nil {
		t.Fatal(err)
	}
	const forgotten = "/panoptes.api.v1.DeviceService/Forgotten"
	reached := false
	mux := http.NewServeMux()
	mux.Handle(forgotten, connect.NewServerStreamHandler(forgotten, func(context.Context, *connect.Request[apiv1.GetDeviceRequest], *connect.ServerStream[apiv1.GetDeviceResponse]) error {
		reached = true
		return nil
	}, s.options()...))
	mux.Handle(forgotten+"Too", connect.NewUnaryHandler(forgotten+"Too", func(context.Context, *connect.Request[apiv1.GetDeviceRequest]) (*connect.Response[apiv1.GetDeviceResponse], error) {
		reached = true
		return connect.NewResponse(&apiv1.GetDeviceResponse{}), nil
	}, s.options()...))
	mux.Handle("/plain", s.guarded("GET /plain", func(http.ResponseWriter, *http.Request) { reached = true }))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	stream, err := connect.NewClient[apiv1.GetDeviceRequest, apiv1.GetDeviceResponse](server.Client(), server.URL+forgotten).CallServerStream(t.Context(), connect.NewRequest(&apiv1.GetDeviceRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	for stream.Receive() {
		t.Error("a stream that isn't in the table answers")
	}
	if code := connect.CodeOf(stream.Err()); code != connect.CodeUnimplemented {
		t.Errorf("a stream that isn't in the table: %v", stream.Err())
	}
	_, err = connect.NewClient[apiv1.GetDeviceRequest, apiv1.GetDeviceResponse](server.Client(), server.URL+forgotten+"Too").CallUnary(t.Context(), connect.NewRequest(&apiv1.GetDeviceRequest{}))
	if connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Errorf("a call that isn't in the table: %v", err)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/plain", nil)
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound || reached {
		t.Errorf("a route that isn't in the table: %d, and it was reached: %v", resp.StatusCode, reached)
	}

	// Once it's in the table, it takes somebody who's signed in, and the cookie comes with the first request.
	s.calls = maps.Clone(calls)
	s.calls[forgotten] = rule{least: viewers}
	stream, err = connect.NewClient[apiv1.GetDeviceRequest, apiv1.GetDeviceResponse](server.Client(), server.URL+forgotten).CallServerStream(t.Context(), connect.NewRequest(&apiv1.GetDeviceRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if stream.Receive() || connect.CodeOf(stream.Err()) != connect.CodeUnauthenticated || reached {
		t.Errorf("a stream without a session: %v, and it was reached: %v", stream.Err(), reached)
	}
}

// Whoever adds an action says what it's called on the page with the log of changes. Five of them had no words.
func TestEveryActionHasWords(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"../../web/src/pages/settings/changes/words.ts", "../../web/src/pages/settings/data/sample/changes.ts"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, action := range auditActions {
			if !strings.Contains(string(raw), `"`+action+`"`) {
				t.Errorf("%s doesn't have %s", path, action)
			}
		}
	}
}
