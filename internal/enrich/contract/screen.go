package contract

import (
	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// MaxReason is how much a VNC server can say about why it lets nobody in, in bytes.
const MaxReason = 200

// checkScreens makes sure that what a result says about the screens of a target makes sense by itself.
func checkScreens(t *enrichv1.TargetResult) error {
	if len(t.GetScreens()) > MaxScreens {
		return malformed("a target with %d screens", len(t.GetScreens()))
	}
	seen := map[uint32]bool{}
	for _, s := range t.GetScreens() {
		switch {
		case s.GetPort() < 1 || s.GetPort() > maxPort || seen[s.GetPort()]:
			return malformed("a screen has the port %d, or is there twice", s.GetPort())
		case s.GetOutcome() == enrichv1.ScreenOutcome_SCREEN_OUTCOME_UNSPECIFIED:
			return malformed("nothing says what came of the screen on port %d", s.GetPort())
		case Text(s.GetReason(), MaxReason) != s.GetReason():
			return malformed("a reason is too long, or has control characters")
		case s.GetWidth() > maxPort || s.GetHeight() > maxPort: // two bytes each
			return malformed("a screen of %d x %d pixels", s.GetWidth(), s.GetHeight())
		case s.GetLookedAt().CheckValid() != nil:
			return malformed("a look at a screen has no time")
		}
		seen[s.GetPort()] = true
	}
	return nil
}

// checkCameras does the same for what it says about cameras.
func checkCameras(t *enrichv1.TargetResult) error {
	if len(t.GetCameras()) > MaxScreens {
		return malformed("a target with %d cameras", len(t.GetCameras()))
	}
	seen := map[uint32]bool{}
	for _, c := range t.GetCameras() {
		switch {
		case c.GetPort() < 1 || c.GetPort() > maxPort || seen[c.GetPort()]:
			return malformed("a camera has the port %d, or is there twice", c.GetPort())
		case c.GetOutcome() == enrichv1.CameraOutcome_CAMERA_OUTCOME_UNSPECIFIED:
			return malformed("nothing says what came of the camera on port %d", c.GetPort())
		case Text(c.GetCodec(), 20) != c.GetCodec():
			return malformed("a format is too long, or has control characters")
		case c.GetLookedAt().CheckValid() != nil:
			return malformed("a look at a camera has no time")
		}
		seen[c.GetPort()] = true
	}
	return nil
}
