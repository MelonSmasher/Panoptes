//go:build integration

package server_test

import (
	"context"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
)

// After a power cut, 200 access points have an engine ID of their own making each, and a reading of each has said so. Their eye is told of all of
// them in one config, and not in 200.
func TestIntegrationManyRestartsAreOneConfig(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	k := newKeys(t)
	eye, err := enrollWith(t, dial(t, i), k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	id := eye.GetEyeId()
	i.SetAPI(false) // this test has one of its own
	addDevices(t, i, server.NewDeviceSecrets(enrolltest.Secrets(t)), id)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := i.DB.App.Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	newest := func() (version int) {
		t.Helper()
		if err := i.DB.App.QueryRow(t.Context(), `SELECT max(version) FROM eye_configs WHERE eye_id = $1`, id).Scan(&version); err != nil {
			t.Fatal(err)
		}
		return version
	}
	exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
		SELECT org_id, 'ap-' || n, 'AP ' || n, '198.51.100.0'::inet + n, site_id, address_space_id, poller_eye_id FROM infrastructure_devices, generate_series(1, 200) n WHERE infrastructure_device_id = 'router'`)
	exec(`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol, engine_id, own_macs)
		SELECT org_id, infrastructure_device_id, 'x', 'v3', 'reader', 'sha256', 'aes128', convert_to('before-' || infrastructure_device_id, 'UTF8'), '{00:00:5e:00:53:01}' FROM infrastructure_devices WHERE name LIKE 'AP %'`)
	i.Tx(t, func(tx pgx.Tx) error {
		_, err := i.Configs.Write(t.Context(), tx, "acme", id, 0)
		return err
	})
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	f := &server.Finisher{Configs: i.Configs, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler), Every: 100 * time.Millisecond}
	go func() { defer close(done); f.Run(ctx) }()
	defer func() { stop(); <-done }()
	time.Sleep(time.Second)
	was := newest()
	exec(`UPDATE infrastructure_snmp SET engine_id = convert_to('after-' || infrastructure_device_id, 'UTF8') WHERE infrastructure_device_id LIKE 'ap-%'`)
	time.Sleep(3 * time.Second)
	got, err := config(t, i, id, k, eye.GetApiCurveKey())
	if err != nil {
		t.Fatal(err)
	}
	told := 0
	for _, d := range got.GetInfrastructureDevices() {
		if d.GetTied() && string(d.GetEngineId()) == fmt.Sprint("after-", d.GetInfrastructureDeviceId()) {
			told++
		}
	}
	if n := newest() - was; n != 1 || told != 200 {
		t.Errorf("%d configs were written, and the newest one names %d of 200 new engines", n, told)
	}
}
