//go:build integration

package notifier

import (
	"bytes"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nats-io/nats.go"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/notifier/chat"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

// Slack and Teams, except that both are a server in here. The URLs, which are all that it takes to
// post, are only ever in the requests.
func TestIntegrationSlackAndTeams(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	var got []string
	status := http.StatusAccepted
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !bytes.Contains(body, []byte("Front Desk Printer")) {
			t.Errorf("%s got %s", r.URL.Path, body)
		}
		got = append(got, r.URL.Path)
		rw.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	to, err := outbound.ParseDestination(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	guard, err := outbound.New(outbound.Config{
		Allow: []outbound.Destination{to}, CA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})),
	})
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	n, err := New(dbtest.AppOf(w.pool), &nats.Conn{}, guard, Config{Keys: w.keys, Now: w.clock}, slog.New(slog.NewTextHandler(&log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	var subs []channel.Subscription
	for _, s := range []channel.Settings{{Name: "Slack", Slack: &chat.Slack{}}, {Name: "Teams", Teams: &chat.Teams{}}} {
		s.Enabled = true
		c, err := w.store.Create(t.Context(), "acme", s, srv.URL+"/hunter2/"+s.Name)
		if err != nil {
			t.Fatal(err)
		}
		if !c.HasSecret {
			t.Errorf("%s has no secret", s.Name)
		}
		subs = append(subs, channel.Subscription{ChannelID: c.ID, AllSites: true})
	}
	w.subscribe(t, subs...)

	handle(t, n, w.newDevice("printer"))
	w.step(t, n)
	status = http.StatusNotFound
	handle(t, n, w.newDevice("printer"))
	w.step(t, n)
	if len(got) != 4 || strings.Count(strings.Join(got, " "), "/hunter2/Slack") != 2 {
		t.Errorf("the requests went to %q, want two for each", got)
	}
	w.want(t, "the deliveries", `SELECT kind, state, status_code FROM alert_deliveries JOIN notification_channels USING (org_id, channel_id) ORDER BY kind, state`,
		"slack delivered 202", "slack failed 404", "teams delivered 202", "teams failed 404")
	w.want(t, "the settings", `SELECT DISTINCT config FROM notification_channels`, "{}")
	for _, table := range []string{"notification_channels", "notification_channel_health", "alerts", "alert_deliveries", "events"} {
		w.want(t, "the URL in "+table, `SELECT 1 FROM `+table+` t WHERE t::text LIKE '%hunter2%' OR t::text LIKE '%'||encode('hunter2', 'hex')||'%'`)
	}
	if s := log.String(); !strings.Contains(s, "couldn't deliver") || strings.Contains(s, "hunter2") {
		t.Errorf("the log doesn't have the failures, or has the URL:\n%s", s)
	}
}
