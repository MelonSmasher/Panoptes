//go:build netns

package eye

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/netnstest"
)

// Where containers come and go, the kernel can't always finish a list in one go.
func TestNetnsLookAroundWhileInterfacesComeAndGo(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	netnstest.Restless(t)(func() error {
		_, err := lookAround(nil, nil)
		return err
	})
}
