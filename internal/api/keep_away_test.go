package api

import (
	"maps"
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/ingest/keepaway"
)

// If somebody can change something new, this wants to know whether it keeps eyes or workers away from anything. If so, a restore has to bring it back,
// see the kinds in the package keepaway. If not, the list there has the reason.
func TestEveryChangeIsThoughtOf(t *testing.T) {
	t.Parallel()
	for _, action := range auditActions {
		if _, ok := keepaway.Actions[action]; !ok {
			t.Errorf("keepaway.Actions doesn't say whether a restore has to bring back what %s changes", action)
		}
	}
	for _, action := range slices.Sorted(maps.Keys(keepaway.Actions)) {
		if !slices.Contains(auditActions, action) {
			t.Errorf("keepaway.Actions has %s, and nobody can do that", action)
		}
	}
}
