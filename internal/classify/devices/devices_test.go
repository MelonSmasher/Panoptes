package devices

import (
	"fmt"
	"strings"
	"testing"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
)

// addService appends without sorting on every call; evidence() sorts e.MDNS once after the loop.
func TestAddServiceDoesNotSortEveryCall(t *testing.T) {
	t.Parallel()
	var e classify.Evidence
	var mdnsData strings.Builder
	for i := 500; i > 0; i-- {
		fmt.Fprintf(&mdnsData, "_svc-%03d._tcp\n", i)
	}
	addService(&e, &enrichv1.Service{Port: 5353, Protocol: "mdns", Data: mdnsData.String()}, classify.Origin{})
	if len(e.MDNS) != 500 || e.MDNS[0].Service != "_svc-500._tcp" {
		t.Fatalf("addService sorted inside the loop: len=%d first=%q", len(e.MDNS), e.MDNS[0].Service)
	}
	start := time.Now()
	for i := range 1000 {
		addService(&e, &enrichv1.Service{Port: uint32(1000 + i), Protocol: "http", Http: &enrichv1.Http{Title: protoString("Example")}}, classify.Origin{})
	}
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("adding 1000 services took %s, want under 500ms", took)
	}
}

func protoString(s string) *string { return &s }

// Directional override and isolate controls are dropped before device strings are stored.
func TestPrintableDropsBidi(t *testing.T) {
	t.Parallel()
	if got := printable("Acme\u202eCorp\u2066Model\u2069\u200f1"); got != "AcmeCorpModel1" {
		t.Errorf("printable kept directional controls: %q", got)
	}
}
