package screenshot

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/screenshot/vnc"
)

// screenTime is how long a VNC server has to show its screen.
const screenTime = 15 * time.Second

// Look looks at the VNC screens at an address that somebody has allowed, and sets the screenshots of their services. Each
// is looked at once in a job, even if the device has the port at another address too: some servers end when a viewer
// leaves.
func (c *Camera) Look(ctx context.Context, ip netip.Addr, services []*enrichv1.Service) (looks []*enrichv1.ScreenLook) {
	for _, s := range services {
		if s.GetUnfinished() || s.GetTransport() != enrichv1.Transport_TRANSPORT_TCP || s.GetProtocol() != "vnc" || ctx.Err() != nil {
			continue
		}
		if u := c.allowed(s.GetPort()); u != nil {
			looks = append(looks, c.screen(ctx, ip.Unmap(), s, u))
		}
	}
	return looks
}

// allowed takes the permission for a screen, if there's one that hasn't been used.
func (c *Camera) allowed(port uint32) *enrichv1.Upload {
	c.mu.Lock()
	defer c.mu.Unlock()
	u := c.screens[port]
	if u != nil {
		c.begun.Screens = append(c.begun.Screens, port) // before anything can go wrong
	}
	delete(c.screens, port)
	return u
}

// Begun returns the ports that somebody has used the permission for. Call it when Look and Watch are through.
func (c *Camera) Begun() *enrichv1.Looks {
	c.mu.Lock()
	defer c.mu.Unlock()
	return &c.begun
}

func (c *Camera) screen(ctx context.Context, ip netip.Addr, s *enrichv1.Service, u *enrichv1.Upload) *enrichv1.ScreenLook {
	at := time.Now()
	look := &enrichv1.ScreenLook{Port: s.GetPort(), Outcome: enrichv1.ScreenOutcome_SCREEN_OUTCOME_FAILED, LookedAt: timestamppb.New(at)}
	failed := func(err error) *enrichv1.ScreenLook {
		c.studio.log.InfoContext(ctx, "no picture of a screen", "job", c.job, "port", s.GetPort(), "error", err)
		return look
	}
	within, cancel := context.WithTimeout(ctx, screenTime)
	defer cancel()
	conn, err := c.dialer.TCP(within, netip.AddrPortFrom(ip, uint16(s.GetPort()))) //nolint:gosec // the scan set it
	if err != nil {
		return failed(err)
	}
	defer func() { _ = conn.Close() }()
	defer context.AfterFunc(within, func() { _ = conn.Close() })()
	if err := conn.SetDeadline(at.Add(screenTime)); err != nil {
		return failed(err)
	}
	seen, viewed, err := vnc.Look(conn)
	_ = conn.Close() // so that nobody waits for us while the picture is stored
	look.Viewed = viewed
	var away *vnc.TurnedAwayError
	switch {
	case errors.Is(err, vnc.ErrPassword):
		look.Outcome = enrichv1.ScreenOutcome_SCREEN_OUTCOME_PASSWORD
		return look
	case errors.As(err, &away) && within.Err() == nil:
		look.Outcome, look.Reason = enrichv1.ScreenOutcome_SCREEN_OUTCOME_TURNED_AWAY, contract.Text(away.Reason, contract.MaxReason)
		return look
	case err != nil:
		return failed(err)
	}
	look.Width, look.Height = uint32(seen.Width), uint32(seen.Height) //nolint:gosec // two bytes each
	small := fit(seen.Picture)
	picture, err := compress(small)
	if err != nil {
		return failed(err)
	}
	shot, err := c.keep(ctx, picture, enlarge(small), at, u)
	if err != nil {
		return failed(err)
	}
	s.Screenshot, look.Outcome = shot, enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN
	return look
}
