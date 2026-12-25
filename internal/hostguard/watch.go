package hostguard

import (
	"context"
	"errors"
	"fmt"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// watch signals whenever the kernel's nftables rule set or its list of interfaces may
// have changed, until ctx ends. Several changes in a row can come as one signal. If
// watching breaks, the reason comes on the second channel.
func watch(ctx context.Context) (<-chan struct{}, <-chan error, error) {
	changed := make(chan struct{}, 1)
	broken := make(chan error, 2)
	for _, s := range []struct {
		what   string
		family int
		group  uint
	}{
		{"nftables", unix.NETLINK_NETFILTER, unix.NFNLGRP_NFTABLES},
		{"interfaces", unix.NETLINK_ROUTE, unix.RTNLGRP_LINK},
	} {
		conn, err := netlink.Dial(s.family, &netlink.Config{Groups: 1 << (s.group - 1)})
		if err != nil {
			return nil, nil, fmt.Errorf("watching %s: %w", s.what, err)
		}
		context.AfterFunc(ctx, func() { _ = conn.Close() })
		go func() {
			for {
				_, err := conn.Receive()
				// ENOBUFS means there were more changes than fit, which is a change.
				if err != nil && !errors.Is(err, unix.ENOBUFS) {
					if ctx.Err() == nil {
						broken <- fmt.Errorf("watching %s: %w", s.what, err)
					}
					return
				}
				select {
				case changed <- struct{}{}:
				default: // there's a signal waiting already
				}
			}
		}()
	}
	return changed, broken, nil
}
