package natsauth

import (
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/db"
)

func TestValidID(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"a", "East-1_b", strings.Repeat("x", 64), db.NewID()} {
		if !ValidID(id) {
			t.Errorf("ValidID(%q) = false", id)
		}
	}
	for _, id := range []string{
		"", "*", ">", "a.b", "a.*", "a b", "a\tb", "a\n", "\na", "a=b", "é", "a/b", "a\x00", strings.Repeat("x", 65),
	} {
		if ValidID(id) {
			t.Errorf("ValidID(%q) = true", id)
		}
	}
}

// TestConsumerNames checks that two eyes never share a consumer, however their IDs are cut
// up, and that NATS clients take the names.
func TestConsumerNames(t *testing.T) {
	t.Parallel()
	seen := map[string][2]string{}
	for _, ids := range [][2]string{{"a", "b-c"}, {"a-b", "c"}, {"a_b", "c"}, {"a", "b_c"}, {"ab", "c"}, {"a", "bc"}} {
		name := EyeConfigConsumer(ids[0], ids[1])
		if other, taken := seen[name]; taken {
			t.Errorf("%v and %v share the consumer %q", ids, other, name)
		}
		seen[name] = ids
		if EnrichConsumer(ids[0], ids[1]) != name {
			t.Errorf("the consumers of %v are named differently on the two streams", ids)
		}
		// What the client and the server refuse in a name.
		if strings.ContainsAny(name, " .*>/\\\t\r\n") {
			t.Errorf("%q isn't a valid consumer name", name)
		}
	}
}
