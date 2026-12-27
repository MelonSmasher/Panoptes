//go:build integration

package inventory

import (
	"os"
	"testing"
)

// Check implicit writes, too. The exceptions for mixed batches belong to
// ingest, which runs in a separate test binary.
func TestMain(m *testing.M) {
	if err := os.Setenv("PANOPTES_TEST_LOCKS", "1"); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}
