//go:build netns

package dump

import (
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/melonsmasher/panoptes/internal/netnstest"
)

func TestNetnsWholeWhileInterfacesComeAndGo(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	netnstest.Restless(t)(func() error {
		_, err := Whole(netlink.LinkList)
		return err
	})
}
