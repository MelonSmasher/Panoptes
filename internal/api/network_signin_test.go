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

func TestPartOfAMACAddress(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"00:00:5E:00:53:01": "00005e005301", "0000.5e00.5301": "00005e005301", "53-01": "5301", "53 01": "5301",
		"501": "", "sam": "", "beef'": "", "00:00:5e:00:53:01:02": "", "": "",
	} {
		if got := partOfMAC(text); got != want {
			t.Errorf("%q is %q, want %q", text, got, want)
		}
	}
}
