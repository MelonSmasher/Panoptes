package aside

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

func TestItsOwnFault(t *testing.T) {
	t.Parallel()
	_, infinite := json.Marshal(math.Inf(1))
	garbage := proto.Unmarshal([]byte("junk"), &eventsv1.Event{})
	for what, tt := range map[string]struct {
		err  error
		want bool
	}{
		"a text that can't be stored": {&pgconn.PgError{Code: "22021"}, true}, "a broken rule": {&pgconn.PgError{Code: "23514"}, true}, "a row that's too long": {&pgconn.PgError{Code: "54000"}, true},
		"a full disk": {&pgconn.PgError{Code: "53100"}, false}, "a database that's only for reading": {&pgconn.PgError{Code: "25006"}, false}, "no code": {&pgconn.PgError{}, false},
		"a number that JSON doesn't have": {infinite, true}, "no message": {garbage, true}, "no time": {context.DeadlineExceeded, false}, "anything": {errors.New("x"), false}, "nothing": {nil, false},
	} {
		if got := ItsOwnFault(fmt.Errorf("doing it: %w", tt.err)); got != tt.want {
			t.Errorf("%s: %v", what, got)
		}
	}
}
