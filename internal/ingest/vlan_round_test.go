package ingest

import (
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func TestVLANRoundContext(t *testing.T) {
	t.Parallel()
	at := time.Unix(1000, 0)
	for _, c := range []struct {
		name  string
		began *timestamppb.Timestamp
		count uint32
		valid bool
	}{
		{"older eye", nil, 0, true},
		{"first table", timestamppb.New(at), 2, true},
		{"last table", timestamppb.New(at.Add(-time.Minute)), 4094, true},
		{"no start", nil, 2, false},
		{"no count", timestamppb.New(at), 0, false},
		{"too many", timestamppb.New(at), 4095, false},
		{"starts later", timestamppb.New(at.Add(time.Second)), 2, false},
	} {
		v := &envelopev1.SnmpContext{Context: &envelopev1.SnmpContext_VlanId{VlanId: 30}, VlanRound: c.began, VlanCount: c.count}
		r := run{header: &envelopev1.SnapshotHeader{
			Method:    envelopev1.Method_METHOD_SNMP_FDB,
			StartedAt: timestamppb.New(at),
			Target:    &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{Context: v}}},
		}}
		if err := r.validContext(); (err == nil) != c.valid {
			t.Errorf("%s: got %v, want valid %t", c.name, err, c.valid)
		}
	}
}
