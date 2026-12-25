//go:build integration

package results

import (
	"context"
	"testing"
	"time"
)

// The role works out the types of devices as it runs.
func TestIntegrationTypesOfDevices(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("a")
	w.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ('acme', '02:00:5e:00:00:01', 'a', 'Nintendo Co., Ltd.')`)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); w.r.types.Run(ctx) }()
	defer func() { stop(); <-done }()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(50 * time.Millisecond) {
		var is string
		if err := w.pool.QueryRow(ctx, `SELECT coalesce(max(type), '') FROM device_types_now WHERE device_id = 'a'`).Scan(&is); err != nil {
			t.Fatal(err)
		}
		if is == "game console" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("it's %q", is)
		}
	}
}
