//go:build integration

package ingest

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Read the actual journal independently of the restore planner. A later dash
// cancels an earlier entry when replay would take somebody else's history.
func (h *history) journalIDs(t *testing.T) map[string]bool {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(h.dir, "acme"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	seen := map[string]bool{}
	keys := map[string]string{}
	var key string
	for line := range strings.Lines(string(data)) {
		if strings.TrimSpace(line) == "" {
			continue
		}
		id, at, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			t.Fatalf("invalid journal line %q", line)
		}
		if id == "@group" {
			continue
		}
		if id == "@key" {
			key = at
			continue
		}
		if at == "-" {
			if key == "" || keys[id] == key {
				delete(ids, id)
			}
		} else if key == "" || !seen[key] {
			seen[key] = true
			keys[id] = key
			ids[id] = true
		}
		key = ""
	}
	return ids
}

func TestIntegrationBothUndoSidesReplay(t *testing.T) {
	h := newHistory(t, 12667)
	ctx := t.Context()
	h.deliver(t, h.ingest, h.arp(h.at(1), macA, "192.0.2.10"), h.arp(h.at(2), macB, "192.0.2.11"))
	a := h.query(t, "SELECT device_id FROM device_macs WHERE mac=$1", macA)[0]
	b := h.query(t, "SELECT device_id FROM device_macs WHERE mac=$1", macB)[0]
	if _, err := h.same.MergeDevices(ctx, connect.NewRequest(&apiv1.MergeDevicesRequest{DeviceId: b, OtherDeviceId: a})); err != nil {
		t.Fatal(err)
	}
	h.there = h.facts(t)
	h.ever = h.there
	h.backsUp(t)
	decision := h.query(t, "SELECT decision_id FROM device_decisions WHERE kind='merge'")[0]
	if _, err := h.same.UndoDecision(ctx, connect.NewRequest(&apiv1.UndoDecisionRequest{DecisionId: decision})); err != nil {
		t.Fatal(err)
	}
	h.backsUp(t)
	for _, id := range []string{b, a} {
		p, err := h.devices.PreviewDeletion(ctx, connect.NewRequest(&apiv1.PreviewDeletionRequest{DeviceId: id}))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.devices.DeleteDevice(ctx, connect.NewRequest(&apiv1.DeleteDeviceRequest{DeviceId: id, OwnershipRevision: p.Msg.GetOwnershipRevision()})); err != nil {
			t.Fatal(err)
		}
		if id == b {
			// This backup has the survivor and its warning marker.
			h.there = h.facts(t)
			h.backsUp(t)
		}
	}
	h.maybe = h.ever
	if ids := h.journalIDs(t); !ids[a] || !ids[b] {
		t.Errorf("both deletions must be journaled, got %v", ids)
	}
	for _, saved := range h.backups {
		h.backups = []backup{saved}
		h.restores(t)
		h.want(t, saved.name, "SELECT device_id FROM devices ORDER BY device_id")
		h.want(t, "no sightings", "SELECT count(*) FROM sightings", "0")
	}
}
