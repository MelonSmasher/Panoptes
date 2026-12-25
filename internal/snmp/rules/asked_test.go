package rules

import (
	"testing"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A table that wasn't asked for isn't one that couldn't be read. Nobody has to look into that.
func TestNotAskedIsNotUnread(t *testing.T) {
	t.Parallel()
	for message, code := range map[string]envelopev1.SnapshotErrorCode{
		NotAsked + "it can crash": envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED,
		LeftOut + "2 values":      envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER,
	} {
		if Unread(&envelopev1.SnapshotError{Code: code, Message: message}) {
			t.Errorf("%q counts as unread", message)
		}
	}
	if !Unread(&envelopev1.SnapshotError{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, Message: "it stopped"}) {
		t.Error("a table that stopped isn't unread")
	}
}
