package mdns_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/testing/protocmp"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/fixtures"
	"github.com/melonsmasher/panoptes/internal/parsers/mdns"
)

// example reads one of the contract's examples.
func example(t *testing.T, name string) *envelopev1.PassiveEvent {
	t.Helper()
	raw, err := fixtures.Read("contracts/passive/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var e envelopev1.Envelope
	if err := protojson.Unmarshal(raw, &e); err != nil {
		t.Fatal(err)
	}
	return e.GetPassive()
}

// The packets of this package give exactly the messages that the contract has as examples.
func TestMatchesTheContract(t *testing.T) {
	t.Parallel()
	for mine, theirs := range map[string]string{"query.hex": "mdns_query.json", "goodbye.hex": "mdns_goodbye.json"} {
		got, err := mdns.Parse(packet(t, "parsers-mdns/"+mine))
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(example(t, theirs).GetMdns().GetMessage(), got, protocmp.Transform()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", mine, diff)
		}
	}
}

// A printer that leaves without a goodbye gives exactly the contract's example, once the eye
// fills in the interface.
func TestUnansweredMatchesTheContract(t *testing.T) {
	t.Parallel()
	want := example(t, "mdns_unanswered.json")
	announcement, err := mdns.Parse(packet(t, "parsers-mdns/response.hex"))
	if err != nil {
		t.Fatal(err)
	}
	tracker := mdns.NewTracker()
	tracker.Heard(want.GetMdns().GetUnanswered().GetLastHeardAt().AsTime(), announcement)
	for {
		next, ok := tracker.Next()
		if !ok {
			t.Fatal("no event about the SRV record")
		}
		for _, got := range tracker.Advance(next).Unanswered {
			if got.GetMdns().GetUnanswered().GetType() != typeSRV {
				continue
			}
			got.Interface = want.GetInterface()
			if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
			return
		}
	}
}
