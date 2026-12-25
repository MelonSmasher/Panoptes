package profile

import (
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

func TestBlockBoundsPartitionAllPorts(t *testing.T) {
	t.Parallel()
	var prev uint16
	total := 0
	for n := range BlockCount {
		first, last := BlockBounds(n)
		if first != prev+1 {
			t.Fatalf("block %d starts at %d, want %d", n, first, prev+1)
		}
		if last < first {
			t.Fatalf("block %d invalid bounds %d..%d", n, first, last)
		}
		total += int(last - first + 1)
		prev = last
	}
	if prev != 65535 || total != 65535 {
		t.Errorf("blocks ended at %d (total %d), want 65535", prev, total)
	}
}

func TestDefaultWithReadOnlyIncludesAllReadOnlyPorts(t *testing.T) {
	t.Parallel()
	p := DefaultWithReadOnly()
	set, err := contract.PortsIn(p.GetTcpPorts())
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range dial.AllReadOnly() {
		if !set.Has(port) {
			t.Errorf("DefaultWithReadOnly missing listen-only port %d", port)
		}
	}
}

func TestBlockPacing(t *testing.T) {
	t.Parallel()
	full := Block(2, 0, false, false, false, false)
	if full.GetRate() != 50 || full.GetConcurrency() != 20 {
		t.Errorf("full block pace = %d/%d, want 50/20", full.GetRate(), full.GetConcurrency())
	}
	quarter := Block(2, 20000, true, true, true, false)
	if quarter.GetRate() != 12 || quarter.GetConcurrency() != 5 || quarter.GetStartPort() != 20000 || !quarter.GetListenOnly() || !quarter.GetOnly() {
		t.Errorf("quarter block = %+v", quarter)
	}
	if tl := quarter.GetTimeLimit().AsDuration(); tl < 30*time.Minute || tl > contract.MaxTimeLimit {
		t.Errorf("quarter block time limit = %v", tl)
	}
}
