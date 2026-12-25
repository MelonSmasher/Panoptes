package ssdp_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/testing/protocmp"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/fixtures"
	"github.com/melonsmasher/panoptes/internal/parsers/ssdp"
)

// The packets of this package give exactly the messages that the contract has as examples.
func TestMatchesTheContract(t *testing.T) {
	t.Parallel()
	for mine, example := range map[string]string{
		"alive.txt": "ssdp_alive.json", "byebye.txt": "ssdp_byebye.json", "response.txt": "ssdp_search_response.json",
	} {
		raw, err := fixtures.Read("contracts/passive/" + example)
		if err != nil {
			t.Fatal(err)
		}
		var want envelopev1.Envelope
		if err := protojson.Unmarshal(raw, &want); err != nil {
			t.Fatal(err)
		}
		got, err := ssdp.Parse(packet(t, "parsers-ssdp/"+mine))
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(want.GetPassive().GetSsdp(), got, protocmp.Transform()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", mine, diff)
		}
	}
}
