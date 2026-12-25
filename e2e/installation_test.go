//go:build e2e

package e2e

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
)

// installation is the stack, as a browser that's signed in sees it.
type installation struct {
	url      string
	http     *http.Client
	session  apiv1connect.SessionServiceClient
	settings apiv1connect.SettingsServiceClient
	eyes     apiv1connect.EyeServiceClient
	search   apiv1connect.SearchServiceClient
	devices  apiv1connect.DeviceServiceClient
	events   apiv1connect.EventServiceClient
	alerts   apiv1connect.NotificationServiceClient
	workers  apiv1connect.WorkerServiceClient
	scans    apiv1connect.ScanServiceClient
	same     apiv1connect.SameDeviceServiceClient

	infrastructure apiv1connect.InfrastructureServiceClient
	keys           apiv1connect.LookupKeyServiceClient

	site, eye, office string // IDs
}

func env(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Fatalf("%s isn't set; tools/e2e/run.sh runs these tests", name)
	}
	return v
}

func connectTo(t *testing.T) *installation {
	t.Helper()
	pem, err := os.ReadFile(env(t, "E2E_CA_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("the authority's file has no certificate")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{
		Jar: jar, Timeout: 30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true},
	}
	url := env(t, "E2E_URL")
	return &installation{
		url: url, http: c,
		session:  apiv1connect.NewSessionServiceClient(c, url),
		settings: apiv1connect.NewSettingsServiceClient(c, url),
		eyes:     apiv1connect.NewEyeServiceClient(c, url),
		search:   apiv1connect.NewSearchServiceClient(c, url),
		devices:  apiv1connect.NewDeviceServiceClient(c, url),
		events:   apiv1connect.NewEventServiceClient(c, url),
		alerts:   apiv1connect.NewNotificationServiceClient(c, url),
		workers:  apiv1connect.NewWorkerServiceClient(c, url),
		scans:    apiv1connect.NewScanServiceClient(c, url),
		same:     apiv1connect.NewSameDeviceServiceClient(c, url),

		infrastructure: apiv1connect.NewInfrastructureServiceClient(c, url),
		keys:           apiv1connect.NewLookupKeyServiceClient(c, url),
	}
}

// call makes a call that has to work.
func call[Req, Resp any](t *testing.T, f func(context.Context, *connect.Request[Req]) (*connect.Response[Resp], error), req *Req) *Resp {
	t.Helper()
	resp, err := f(t.Context(), connect.NewRequest(req))
	if err != nil {
		t.Fatalf("%T: %v", req, err)
	}
	return resp.Msg
}

// sure makes a call that takes somebody who has just confirmed who they are. The tests can take longer than that
// counts for, and they share one session.
func sure[Req, Resp any](t *testing.T, i *installation, f func(context.Context, *connect.Request[Req]) (*connect.Response[Resp], error), req *Req) *Resp {
	t.Helper()
	for range 3 {
		if resp, err := f(t.Context(), connect.NewRequest(req)); err == nil {
			return resp.Msg
		} else if connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("%T: %v", req, err)
		}
		call(t, i.session.Confirm, &apiv1.ConfirmRequest{CurrentPassword: "a long enough password"})
	}
	return call(t, f, req)
}

// eventually waits until check has nothing to complain about any more.
func eventually(t *testing.T, what string, within time.Duration, check func() error) {
	t.Helper()
	start := time.Now()
	for {
		err := check()
		if err == nil {
			t.Logf("%s, after %s", what, time.Since(start).Round(100*time.Millisecond))
			return
		}
		if time.Since(start) > within {
			t.Fatalf("not within %s: %s: %v", within, what, err)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// setUp makes a new installation usable, the way its first administrator does.
func (i *installation) setUp(t *testing.T) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, i.url+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	page, err := i.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(page.Body)
	_ = page.Body.Close()
	if err != nil || page.StatusCode != http.StatusOK || !strings.Contains(string(body), `<div id="root">`) {
		t.Fatalf("the web UI isn't there: %s, %v\n%s", page.Status, err, body)
	}
	if got := call(t, i.session.GetSession, &apiv1.GetSessionRequest{}); !got.GetSetupNeeded() {
		t.Fatalf("a new installation doesn't ask to be set up: %v", got)
	}
	call(t, i.session.SetUp, &apiv1.SetUpRequest{
		Code: env(t, "E2E_SETUP_CODE"), Organization: "Example", Username: "sam", Password: "a long enough password",
	})
	if got := call(t, i.session.GetSession, &apiv1.GetSessionRequest{}); got.GetSession().GetUsername() != "sam" {
		t.Fatalf("nobody is signed in after setting up: %v", got)
	} else if version := got.GetSession().GetRelease().GetVersion(); version != env(t, "E2E_VERSION") {
		t.Errorf("the central services say they're version %q, want %q", version, env(t, "E2E_VERSION"))
	}
	i.site = call(t, i.settings.CreateSite, &apiv1.CreateSiteRequest{Name: "Home"}).GetSite().GetSiteId()
}

// enroll lets an eye in, with a token, and the command that's run on an eye's host. dir is where
// the eye keeps its state. It returns the eye's ID.
func (i *installation) enroll(t *testing.T, name, site, dir string) (id string) {
	t.Helper()
	token := sure(t, i, i.eyes.CreateEnrollmentToken, &apiv1.CreateEnrollmentTokenRequest{
		For: &apiv1.CreateEnrollmentTokenRequest_SiteId{SiteId: site},
	})
	if token.GetServerUrl() == "" {
		t.Fatal("the installation doesn't say where eyes enroll")
	}
	// The eye is running already, and looks every now and then whether it has enrolled.
	eventually(t, "the eye has enrolled", 30*time.Second, func() error {
		cmd := exec.CommandContext(t.Context(), "panoptes-eye", "enroll", "--server", token.GetServerUrl(), "--token", "-", "--name", name)
		cmd.Env = append(os.Environ(), "PANOPTES_STATE_DIR="+dir)
		cmd.Stdin = strings.NewReader(token.GetSecret() + "\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	})
	eventually(t, "the eye is online", time.Minute, func() error {
		for _, eye := range call(t, i.eyes.ListEyes, &apiv1.ListEyesRequest{}).GetEyes() {
			if eye.GetName() != name {
				continue
			}
			// Without a range it has nothing to look after, and then it doesn't matter that no
			// guard is in place.
			if s := eye.GetState(); s != apiv1.EyeState_EYE_STATE_ONLINE && s != apiv1.EyeState_EYE_STATE_DEGRADED {
				return fmt.Errorf("the eye is %v", eye)
			}
			id = eye.GetEyeId()
			return nil
		}
		return errors.New("there's no such eye")
	})
	return id
}

// collect has the eye do everything now that it would do later.
func (i *installation) collect(t *testing.T) {
	t.Helper()
	resp, err := i.eyes.CollectNow(t.Context(), connect.NewRequest(&apiv1.CollectNowRequest{EyeId: i.eye}))
	if connect.CodeOf(err) == connect.CodeUnavailable {
		return // it's reconnecting, and will do it by itself
	}
	if connect.CodeOf(err) == connect.CodeDeadlineExceeded {
		t.Logf("nobody has said within half a minute whether the eye collects: %v", err)
		return // on a busy machine; whoever waits for what it finds asks again, and has a limit
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the eye has started %d runs, and %d were running", resp.Msg.GetStarted(), resp.Msg.GetAlreadyRunning())
}

// find returns the only device that a query finds.
func (i *installation) find(t *testing.T, query string) (*apiv1.Hit, error) {
	t.Helper()
	resp, err := i.search.Search(t.Context(), connect.NewRequest(&apiv1.SearchRequest{Query: query}))
	if connect.CodeOf(err) == connect.CodeUnavailable {
		return nil, err // the index is still being built
	}
	if err != nil {
		t.Fatalf("the query %q: %v", query, err)
	}
	got := resp.Msg
	if problems := got.GetQuery().GetErrors(); len(problems) > 0 {
		t.Fatalf("the query %q: %v", query, problems)
	}
	if n := len(got.GetHits()); n != 1 {
		return nil, fmt.Errorf("%s finds %d devices, want one", query, n)
	}
	return got.GetHits()[0], nil
}

// tell gives one of the lab's hosts an order. See e2e/lab.
func tell(t *testing.T, host, order string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+host+":8099/"+order, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent {
		body, err := io.ReadAll(resp.Body)
		t.Fatalf("%s didn't do %s: %s: %s", host, order, resp.Status, errors.Join(err, errors.New(string(body))))
	}
}
