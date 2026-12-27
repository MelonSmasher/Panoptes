package snmp

import (
	"net"
	"testing"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func TestAddressReport(t *testing.T) {
	t.Parallel()
	f := &failure{code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE, msg: "address mismatch"}
	for n := 12; n > 0; n-- {
		f.answeringMACs = append(f.answeringMACs, net.HardwareAddr{0, 0, 94, 0, 83, byte(n)})
	}
	last := f.answeringMACs[11]
	f.answeringMACs = append(f.answeringMACs, last, nil)
	s := snapshotError(f)
	d := &polled{failure: s, display: reportAddresses(s, f)}
	last[5] = 42
	h := d.healthNow()
	if h.MACMismatch != MACMismatchMultiple || len(h.AnsweringMACs) != 8 || h.AnsweringMACs[0][5] != 1 || h.AnsweringMACs[7][5] != 8 {
		t.Fatalf("wanted 8 independent, sorted, unique addresses, got %v", h.AnsweringMACs)
	}
	h.AnsweringMACs[0][5] = 77
	if d.healthNow().AnsweringMACs[0][5] != 1 {
		t.Fatal("report shares bytes with device health")
	}
	d.failure = snapshotError(&failure{msg: "another warning"})
	if h := d.healthNow(); h.MACMismatch != MACMismatchNone || len(h.AnsweringMACs) != 0 {
		t.Fatal("stale details survived a different failure")
	}
	d.failure = nil
	if h := d.healthNow(); h.MACMismatch != MACMismatchNone || len(h.AnsweringMACs) != 0 {
		t.Fatal("stale details survived recovery")
	}
}
