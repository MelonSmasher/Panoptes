//go:build integration

package ingest

import (
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A snapshot can only have so much in it, and an eye can only have so much of them unfinished.
func TestIntegrationSnapshotsHaveALimit(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	small := defaultCaps
	small.chunks, small.waiting = maxSnapshot/64, maxWaiting/64
	i := w.ingest(t, Config{caps: small})
	// The limits are about bytes, here a 64th of what they really are. So each chunk has one row, and the rest is a field that nobody
	// knows: as many rows as fit would take over a minute to check, with the race detector.
	rows := &envelopev1.ArpSweepRows{Rows: []*envelopev1.ArpSweepRow{
		{Ip: addr("192.0.2.9"), Mac: hw(macA), RepliedAt: timestamppb.New(w.at(5.1))},
	}}
	const unknown = 1000
	rows.ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, unknown, protowire.BytesType), make([]byte, 16<<10-512)))
	send := func(snapshot string, index, count uint32) *delivery {
		t.Helper()
		env := w.sweep(w.at(5))
		s := env.GetSnapshot()
		s.Header.SnapshotId, s.ChunkIndex, s.ChunkCount = snapshot, index, count
		s.Rows = &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: rows}
		return w.deliver(t, i, env)[0]
	}
	const stored = `SELECT count(DISTINCT snapshot_id) AS a, count(*) AS b FROM snapshot_chunks`

	for n := range uint32(16) {
		if d := send("large", n, 20); d.refused != nil {
			t.Fatalf("chunk %d: %v", n, d.refused)
		}
	}
	if d := send("large", 16, 20); reasonOf(d.refused) != ReasonTooLarge {
		t.Errorf("the chunk over the limit: %v, want it refused", d.refused)
	}
	w.want(t, "what's left of it", stored, "0 0")

	refused := 0
	for n := range 10 {
		for index := range uint32(15) {
			if d := send("unfinished"+string(rune('a'+n)), index, 16); reasonOf(d.refused) == ReasonTooLarge {
				refused++
			}
		}
	}
	var bytes int64
	if err := w.seen.QueryRow(t.Context(), `SELECT sum(octet_length(chunk)) FROM snapshot_chunks`).Scan(&bytes); err != nil {
		t.Fatal(err)
	}
	if refused == 0 || bytes > small.waiting {
		t.Errorf("%d chunks were refused, and %d bytes are waiting, want at most %d", refused, bytes, small.waiting)
	}
	// Another eye isn't held up by that.
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface)
		VALUES ('acme', 'office-too', 'hq', 'lan', 'west', 'attached', '192.0.2.0/24', 'eth1')`)
	other := w.sweep(w.at(6), macB+" 192.0.2.11", macC+" 192.0.2.12")
	other.Producer.ProducerId = "west"
	other.GetSnapshot().Header.Target.GetRange().RangeId = "office-too"
	for _, env := range w.chunks(other, 2) {
		if d := w.deliver(t, i, env)[0]; d.refused != nil {
			t.Errorf("another eye's chunk: %v", d.refused)
		}
	}
	w.want(t, "what the other eye found", `SELECT count(*) AS a FROM device_macs`, "2")
}

// The bus can deliver a chunk again. Near the limit, the one that was there already
// counted twice, so the snapshot was thrown away and refused, although nothing had been added.
func TestIntegrationAChunkThatComesTwice(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	const kilobyte = 1 << 10
	tight := defaultCaps
	tight.waiting = 20 * kilobyte
	i := w.ingest(t, Config{caps: tight})
	send := func(snapshot string, index, count uint32, padding int, row string) error {
		t.Helper()
		env := w.sweep(w.at(5), row)
		s := env.GetSnapshot()
		s.Header.SnapshotId, s.ChunkIndex, s.ChunkCount = snapshot, index, count
		s.GetArpSweep().ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, 1000, protowire.BytesType), make([]byte, padding)))
		return w.deliver(t, i, env)[0].refused
	}
	const stored = `SELECT snapshot_id AS a, count(*) AS b FROM snapshot_chunks GROUP BY 1 ORDER BY 1`
	for _, other := range []string{"other-1", "other-2"} {
		if err := send(other, 0, 2, 7*kilobyte, macR+" 192.0.2.1"); err != nil {
			t.Fatal(err)
		}
	}
	for n := range 3 {
		if err := send("whole", 0, 2, 4*kilobyte, macA+" 192.0.2.10"); err != nil {
			t.Fatalf("the first chunk, delivered for the %d. time: %v", n+1, err)
		}
	}
	w.want(t, "what's waiting", stored, "other-1 1", "other-2 1", "whole 1")
	// One that's new still has to fit.
	if err := send("too-much", 0, 2, 4*kilobyte, macC+" 192.0.2.12"); reasonOf(err) != ReasonTooLarge {
		t.Errorf("a chunk over the limit: %v, want it refused", err)
	}
	if err := send("whole", 1, 2, 0, macB+" 192.0.2.11"); err != nil {
		t.Fatal(err)
	}
	w.want(t, "what's waiting after the last chunk", stored, "other-1 1", "other-2 1")
	w.want(t, "what it found", `SELECT mac AS a FROM device_macs ORDER BY 1`, macA, macB)
	w.want(t, "the runs", `SELECT snapshot_id AS a, rows AS b FROM collection_runs`, "whole 2")
}
