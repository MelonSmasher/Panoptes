//go:build integration

package ingest

import (
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/api"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// devicePages signs in at an API with this database, and returns the service behind the devices' pages.
func (w *world) devicePages(t *testing.T) apiv1connect.DeviceServiceClient {
	t.Helper()
	client, url := w.signsIn(t)
	return apiv1connect.NewDeviceServiceClient(client, url)
}

// signsIn sets up an API with this database, and signs somebody in there.
func (w *world) signsIn(t *testing.T) (*http.Client, string) {
	t.Helper()
	const code = "ABCDEFGHJKLMNPQR"
	srv, err := api.New(api.Config{Pool: w.pool, SetupCode: code, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	web := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(web.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: web.Client().Transport, Jar: jar}
	if _, err := apiv1connect.NewSessionServiceClient(client, web.URL).SetUp(t.Context(), connect.NewRequest(&apiv1.SetUpRequest{
		Code: code, Organization: "Acme", Username: "someone", Password: "a long enough password",
	})); err != nil {
		t.Fatal(err)
	}
	return client, web.URL
}

// A device's page shows the days on which it wasn't there, and that's only true if somebody was looking.
// This one comes for two hours each day, and one day the eye is down just then.
func TestIntegrationDaysOnWhichNobodyLooked(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	const days = 4
	w.start = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -days)
	w.enroll(t, "east")
	if _, err := d.Owner(t).Exec(t.Context(), `UPDATE organizations SET days_known_since = $1::date`, w.start); err != nil { // only a migration can
		t.Fatal(err)
	}
	clock := w.start
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	const down = 1 // the day
	for day := range days {
		for _, hour := range []float64{0, 4, 8, 10.9, 11.5, 12.5, 13.1, 16, 20, 23.9} {
			noon := hour > 11 && hour < 13
			if day == down && noon {
				continue
			}
			there := []string{macR + " 192.0.2.1"}
			if noon {
				there = append(there, macB+" 192.0.2.11")
			}
			if day == 0 {
				there = append(there, macC+" 192.0.2.12")
			}
			at := w.at(60 * (float64(24*day) + hour))
			clock = at.Add(2 * time.Minute)
			w.deliver(t, i, w.sweep(at, there...))
		}
	}
	clock = w.at(24 * 60 * days)
	w.deliver(t, i, w.sweep(clock, macR+" 192.0.2.1")) // it has told of all days now
	outage := func(hour float64) time.Time { return w.at(60 * (24*down + hour)) }
	// As the notifier does.
	w.exec(t, `INSERT INTO eye_outages (org_id, eye_id, last_heard_at, declared_at, ended_at) VALUES ('acme', 'east', $1, $2, $3)`, outage(11), outage(11.2), outage(13))

	pages := w.devicePages(t)
	for what, c := range map[string]struct{ mac, want string }{
		"one that's always there":            {macR, "SSSS"},
		"one that comes when nobody looked":  {macB, "S?SS"},
		"one that hasn't come since the day": {macC, "S?nn"},
	} {
		resp, err := pages.GetDeviceDays(t.Context(), connect.NewRequest(&apiv1.GetDeviceDaysRequest{DeviceId: w.query(t, `SELECT device_id AS a FROM device_macs WHERE mac = $1::text::macaddr`, c.mac)[0]}))
		if err != nil {
			t.Fatal(err)
		}
		from, err := time.Parse(time.DateOnly, resp.Msg.GetFrom())
		if err != nil {
			t.Fatal(err)
		}
		first := int(w.start.Sub(from).Hours() / 24)
		var got strings.Builder
		for _, day := range resp.Msg.GetDays()[first : first+days] {
			got.WriteString(map[apiv1.DayState]string{apiv1.DayState_DAY_STATE_SEEN: "S", apiv1.DayState_DAY_STATE_NOT_SEEN: "n", apiv1.DayState_DAY_STATE_UNKNOWN: "?"}[day])
		}
		if got.String() != c.want {
			t.Errorf("%s: %s, want %s", what, &got, c.want)
		}
	}
}
