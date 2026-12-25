package api

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"
)

func TestDeletingAServerTakesTooLong(t *testing.T) {
	t.Parallel()
	late := tooManySignIns(fmt.Errorf("deleting: %w", context.DeadlineExceeded))
	if connect.CodeOf(late) != connect.CodeDeadlineExceeded || !strings.Contains(late.Error(), "nothing was deleted. Revoke its key instead") {
		t.Errorf("%v", late)
	}
	if other := errors.New("something else"); !errors.Is(tooManySignIns(other), other) {
		t.Error("another error isn't about that")
	}
}
