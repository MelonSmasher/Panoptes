//go:build netns

package collect

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/netnstest"
)

// Otherwise a sweep that's done would be for nothing, because it couldn't be sure of its interface at the end.
func TestNetnsReadHostWhileInterfacesComeAndGo(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	netnstest.Restless(t)(func() error {
		_, err := readHost()
		return err
	})
}
