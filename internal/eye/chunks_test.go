package eye

import (
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

var t0 = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

func ipv4(n int) []byte { return []byte{198, 51, byte(n >> 8), byte(n)} }

func arpSnapshot(rows int) *envelopev1.SnapshotChunk {
	list := &envelopev1.ArpSweepRows{}
	for i := range rows {
		list.Rows = append(list.Rows, &envelopev1.ArpSweepRow{Ip: ipv4(i), Mac: []byte{0, 0, 0x5e, 0, 0x53, byte(i)}, RepliedAt: timestamppb.New(t0)})
	}
	return &envelopev1.SnapshotChunk{
		Header:     &envelopev1.SnapshotHeader{SnapshotId: "s1", Method: envelopev1.Method_METHOD_ARP_SWEEP, Complete: true},
		ChunkCount: 1, Rows: &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: list},
	}
}

func dnsSnapshot(r *rand.Rand, rows int) *envelopev1.SnapshotChunk {
	list := &envelopev1.ReverseDnsRows{}
	for i := range rows {
		row := &envelopev1.ReverseDnsRow{Ip: ipv4(i), LookedUpAt: timestamppb.New(t0)}
		for range r.IntN(4) {
			row.Names = append(row.Names, strings.Repeat("n", r.IntN(200))+".example")
		}
		list.Rows = append(list.Rows, row)
	}
	return &envelopev1.SnapshotChunk{
		Header:     &envelopev1.SnapshotHeader{SnapshotId: "s2", Method: envelopev1.Method_METHOD_REVERSE_DNS},
		ChunkCount: 1, Rows: &envelopev1.SnapshotChunk_ReverseDns{ReverseDns: list},
	}
}

// join puts chunks back together the way that the contract says.
func join(t *testing.T, chunks []*envelopev1.SnapshotChunk) *envelopev1.SnapshotChunk {
	t.Helper()
	whole := &envelopev1.SnapshotChunk{}
	for i, c := range chunks {
		if int(c.GetChunkIndex()) != i || int(c.GetChunkCount()) != len(chunks) || !proto.Equal(c.GetHeader(), chunks[0].GetHeader()) {
			t.Errorf("chunk %d of %d says that it's %d of %d, with the header %v", i, len(chunks), c.GetChunkIndex(), c.GetChunkCount(), c.GetHeader())
		}
		if c.GetRows() == nil {
			t.Errorf("chunk %d has no rows message", i)
		}
		rows := proto.CloneOf(c)
		rows.Header = nil
		proto.Merge(whole, rows)
	}
	whole.Header, whole.ChunkIndex, whole.ChunkCount = chunks[0].GetHeader(), 0, 1
	return whole
}

func TestChunksMakeUpTheWholeSnapshot(t *testing.T) {
	t.Parallel()
	for seed := range uint64(200) {
		r := rand.New(rand.NewPCG(seed, 1))
		whole := arpSnapshot(r.IntN(3000))
		if r.IntN(2) == 0 {
			whole = dnsSnapshot(r, r.IntN(500))
		}
		limit := 1000 + r.IntN(50_000)
		original := proto.CloneOf(whole)
		chunks := split(whole, limit)
		for i, c := range chunks {
			// The numbers of the chunks aren't in the calculation.
			if size := proto.Size(c); size > limit+20 {
				t.Errorf("seed %d: chunk %d has %d bytes, and the limit is %d", seed, i, size, limit)
			}
		}
		if n, least := len(chunks), proto.Size(original)/limit; n < least || n > 2*least+2 {
			t.Errorf("seed %d: %d chunks for %d bytes, %d in each", seed, n, proto.Size(original), limit)
		}
		if got := join(t, chunks); !proto.Equal(got, original) {
			t.Fatalf("seed %d: the chunks make up something else", seed)
		}
	}
}

func TestSmallSnapshotsStayWhole(t *testing.T) {
	t.Parallel()
	for _, rows := range []int{0, 1, 100} {
		whole := arpSnapshot(rows)
		if chunks := split(whole, maxChunk); len(chunks) != 1 || chunks[0] != whole {
			t.Errorf("%d rows make %d chunks", rows, len(chunks))
		}
	}
}

func TestARowThatIsTooLargeGetsAChunkOfItsOwn(t *testing.T) {
	t.Parallel()
	whole := dnsSnapshot(rand.New(rand.NewPCG(1, 1)), 3)
	whole.GetReverseDns().Rows[1].Names = []string{strings.Repeat("n", 5000)}
	original := proto.CloneOf(whole)
	chunks := split(whole, 1000)
	if got := join(t, chunks); !proto.Equal(got, original) {
		t.Errorf("the chunks make up %v", got)
	}
	for _, c := range chunks {
		if rows := c.GetReverseDns().GetRows(); len(rows) == 0 {
			t.Error("a chunk is empty")
		} else if len(rows) > 1 && proto.Size(c) > 1100 {
			t.Errorf("a chunk has %d rows and %d bytes", len(rows), proto.Size(c))
		}
	}
}
