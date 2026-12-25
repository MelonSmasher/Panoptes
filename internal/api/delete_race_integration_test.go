//go:build integration

package api

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// People merge devices, take that back and delete some, all at once. Whoever deletes one has seen a page that says which devices go.
// Exactly those are gone in the end, and every other one is there with its MAC address, its name and its address.
func TestIntegrationDeletingWhileOthersMerge(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.exec(`INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, $1)`, noon)
	const devices = 24
	mac := func(n int) string { return fmt.Sprintf("00:00:5e:00:53:%02x", n) }
	var hosts []host
	for n := range devices {
		hosts = append(hosts, host{mac: mac(n), ip: fmt.Sprintf("10.0.0.%d", 20+n), name: fmt.Sprintf("host-%d", n)})
	}
	f.sees("acme", f.clock.now(), hosts...)
	ids := make([]string, devices)
	for n := range ids {
		ids[n] = f.having("acme", mac(n))
	}
	others, admin := f.as("acme-member").same(), f.as("acme-admin").devices()

	var wg sync.WaitGroup
	var mu sync.Mutex
	gone := map[string]bool{}
	merges, undone, refusals := 0, 0, 0
	stop := time.Now().Add(12 * time.Second)
	for worker := range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := rand.New(rand.NewPCG(uint64(worker), 7)) //nolint:gosec // a test
			for time.Now().Before(stop) {
				a, b := ids[r.IntN(devices)], ids[r.IntN(devices)]
				m, err := others.MergeDevices(t.Context(), connect.NewRequest(&apiv1.MergeDevicesRequest{DeviceId: a, OtherDeviceId: b}))
				if err != nil {
					if c := connect.CodeOf(err); c != connect.CodeFailedPrecondition && c != connect.CodeNotFound && c != connect.CodeInvalidArgument {
						t.Errorf("merging: %v", err)
					}
					continue
				}
				mu.Lock()
				merges++
				mu.Unlock()
				if _, err := others.UndoDecision(t.Context(), connect.NewRequest(&apiv1.UndoDecisionRequest{DecisionId: m.Msg.GetDecisionId()})); err == nil {
					mu.Lock()
					undone++
					mu.Unlock()
				} else if c := connect.CodeOf(err); c != connect.CodeFailedPrecondition && c != connect.CodeNotFound {
					t.Errorf("undoing: %v", err)
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		r := rand.New(rand.NewPCG(9, 9)) //nolint:gosec // a test
		for time.Now().Before(stop) && len(gone) < devices-6 {
			p, err := admin.PreviewDeletion(t.Context(), connect.NewRequest(&apiv1.PreviewDeletionRequest{DeviceId: ids[r.IntN(devices)]}))
			if err != nil {
				if connect.CodeOf(err) != connect.CodeNotFound {
					t.Errorf("looking at what would go: %v", err)
				}
				continue
			}
			req := &apiv1.DeleteDeviceRequest{DeviceId: p.Msg.GetDevice().GetId(), PartIds: p.Msg.GetPartIds(), OwnershipRevision: p.Msg.GetOwnershipRevision()}
			if _, err := admin.DeleteDevice(t.Context(), connect.NewRequest(req)); err == nil {
				for _, id := range append(req.GetPartIds(), req.GetDeviceId()) {
					gone[id] = true
				}
			} else if c := connect.CodeOf(err); c == connect.CodeFailedPrecondition || c == connect.CodeNotFound {
				refusals++
			} else {
				t.Errorf("deleting: %v", err)
			}
			time.Sleep(time.Duration(r.IntN(300)) * time.Millisecond)
		}
	}()
	wg.Wait()
	t.Logf("%d merges, %d of them undone, %d devices deleted, %d deletions refused", merges, undone, len(gone), refusals)
	if len(gone) < 4 || undone < 4 {
		t.Error("this says little")
	}
	list := func(sql string) []string {
		rows, _ := f.pool.Query(t.Context(), sql)
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	there, deleted := list(`SELECT device_id FROM devices WHERE org_id = 'acme' AND device_id IN (SELECT device_id FROM devices WHERE org_id = 'acme') ORDER BY 1`), list(`SELECT device_id FROM deleted_devices WHERE org_id = 'acme' ORDER BY 1`)
	for n, id := range ids {
		if gone[id] != slices.Contains(deleted, id) || gone[id] == slices.Contains(there, id) {
			t.Errorf("host-%d was in a deletion that somebody saw: %v. It's there: %v, and noted as deleted: %v", n, gone[id], slices.Contains(there, id), slices.Contains(deleted, id))
		}
		want := "1 true 1" // an undone merge can leave the name with both
		if gone[id] {
			want = "0 false 0"
		}
		if got := strings.Join(list(fmt.Sprintf(`SELECT (SELECT count(*) FROM device_macs WHERE mac = '%[1]s') || ' ' || EXISTS (SELECT 1 FROM device_names WHERE name = 'host-%[2]d') || ' ' || (SELECT count(*) FROM bindings WHERE mac = '%[1]s')`, mac(n), n)), ","); got != want {
			t.Errorf("host-%d has %s of its MAC address, name and address, want %s", n, got, want)
		}
	}
}

// Once somebody hears that a device is deleted, it's noted down outside of the database: a restore in the next moment doesn't bring
// it back.
func TestIntegrationADeletionIsNotedDownFirst(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	f := newFixture(t, func(c *Config) { c.Deletions = dir })
	f.networks()
	f.exec(`INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, $1)`, noon)
	f.device("acme", "phone", "active")
	f.device("acme", "tablet", "active")
	admin := f.as("acme-admin").devices()
	if !call(t, admin.DeleteDevice, confirmedDeletion(t, admin, "phone")).GetStaysDeleted() {
		t.Error("it doesn't say that it stays deleted")
	}
	text, err := os.ReadFile(filepath.Join(dir, "acme")) //nolint:gosec // the test's own
	if err != nil || !strings.HasPrefix(string(text), "\n@key ") || !strings.Contains(string(text), "\nphone ") {
		t.Errorf("the journal says %q (%v)", text, err)
	}
	// If that can't be written, it's deleted all the same, and says so.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if call(t, admin.DeleteDevice, confirmedDeletion(t, admin, "tablet")).GetStaysDeleted() {
		t.Error("it says that it stays deleted, and there's no note of it")
	}
}

// Without a directory for that, nothing is written anywhere, and nothing says that it was. Once there's one, ingest catches up.
func TestIntegrationADeletionWithoutAJournal(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.exec(`INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, $1)`, noon)
	f.device("acme", "phone", "active")
	if call(t, f.as("acme-admin").devices().DeleteDevice, confirmedDeletion(t, f.as("acme-admin").devices(), "phone")).GetStaysDeleted() {
		t.Error("it says that it stays deleted")
	}
	var noted bool
	if err := f.pool.QueryRow(t.Context(), `SELECT recorded_at IS NOT NULL FROM deleted_devices WHERE device_id = 'phone'`).Scan(&noted); err != nil || noted {
		t.Errorf("it's noted down: %v (%v)", noted, err)
	}
	if _, err := os.Stat("acme"); !os.IsNotExist(err) {
		t.Errorf("there's a journal in the working directory (%v)", err)
	}
}
