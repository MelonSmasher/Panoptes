//go:build integration

package dbtest

import (
	"os"
	"slices"
	"testing"
)

// Include writes as well as explicit locks throughout this test binary.
func TestMain(m *testing.M) {
	if err := os.Setenv("PANOPTES_TEST_LOCKS", "1"); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

func TestIntegrationTraceImplicitWrites(t *testing.T) {
	// Direct queries in test files are ignored. Check the parser configured
	// for a new pool, before the call-site filter.
	tracer := lockChecks(t).(*lockTracer)
	got := tracer.parse("UPDATE devices SET version = version + 1 WHERE device_id = $1", nil)
	if !got.waits || !slices.Equal(got.names, []string{"devices"}) {
		t.Fatalf("implicit device lock missing from %#v", got)
	}
}
