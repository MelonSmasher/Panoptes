package ingest

import (
	"testing"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/snmp/rules"
)

func TestVLANListComplete(t *testing.T) {
	t.Parallel()
	errOf := func(code envelopev1.SnapshotErrorCode, subject, msg string) *envelopev1.SnapshotError {
		return &envelopev1.SnapshotError{Code: code, Subject: proto.String(subject), Message: msg}
	}
	for _, tc := range []struct {
		name   string
		header *envelopev1.SnapshotHeader
		want   bool
	}{
		{"complete without errors", &envelopev1.SnapshotHeader{Complete: true}, true},
		{"incomplete snapshot", &envelopev1.SnapshotHeader{Complete: false}, false},
		{"unsupported dot1qVlan", &envelopev1.SnapshotHeader{Complete: true, Errors: []*envelopev1.SnapshotError{
			errOf(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED, "dot1qVlanCurrentTable", "the device doesn't have this table"),
		}}, true},
		{"left out values on dot1qVlan", &envelopev1.SnapshotHeader{Complete: true, Errors: []*envelopev1.SnapshotError{
			errOf(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, "dot1qVlanCurrentTable", rules.LeftOut+"3 values that make no sense"),
		}}, true},
		{"timeout on dot1qVlanCurrentTable", &envelopev1.SnapshotHeader{Complete: true, Errors: []*envelopev1.SnapshotError{
			errOf(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, "dot1qVlanCurrentTable", "the device answers, but not for this table"),
		}}, false},
		{"auth on ieee8021QBridgeVlanCurrentTable", &envelopev1.SnapshotHeader{Complete: true, Errors: []*envelopev1.SnapshotError{
			errOf(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, "ieee8021QBridgeVlanCurrentTable", "the device doesn't let these credentials read it"),
		}}, false},
		{"bad answer loop on ieee8021QBridgeVlanStaticTable", &envelopev1.SnapshotHeader{Complete: true, Errors: []*envelopev1.SnapshotError{
			errOf(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, "ieee8021QBridgeVlanStaticTable", "the device goes around in circles"),
		}}, false},
		{"timeout on extremeVlanIfTable", &envelopev1.SnapshotHeader{Complete: true, Errors: []*envelopev1.SnapshotError{
			errOf(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, "extremeVlanIfTable", "the device answers, but not for this table"),
		}}, false},
		{"auth on vtpVlanTable", &envelopev1.SnapshotHeader{Complete: true, Errors: []*envelopev1.SnapshotError{
			errOf(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, "vtpVlanTable", "the device doesn't let these credentials read it"),
		}}, false},
		{"unrelated table timeout keeps VLAN list complete", &envelopev1.SnapshotHeader{Complete: true, Errors: []*envelopev1.SnapshotError{
			errOf(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, "ifXTable", "the device answers, but not for this table"),
		}}, true},
	} {
		if got := vlanListComplete(tc.header); got != tc.want {
			t.Errorf("%s: vlanListComplete = %t, want %t", tc.name, got, tc.want)
		}
	}
}
