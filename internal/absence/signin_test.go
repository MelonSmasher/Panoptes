package absence_test

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Nobody watches where a device is only known from signing in. So it's quiet a day later, and nobody hears of that. If an eye or a
// switch has seen it since, it goes by them.
func TestADeviceThatOnlySignedIn(t *testing.T) {
	const pc = "00:00:5e:00:53:41"
	const day = 24 * 60
	from := func(m identity.Method, minute int, by string) identity.Observation {
		o := saw(m, minute, "", pc)
		o.Link, o.Reporter = "", by
		return o
	}
	for name, tt := range map[string]struct {
		seen        []identity.Observation
		still, gone int // the last minute in which it's there, and the first in which it isn't
		quietly     bool
	}{
		"once":                     {[]identity.Observation{from(identity.MethodSignIn, 0, "nps")}, day - 1, day, true},
		"twice":                    {[]identity.Observation{from(identity.MethodSignIn, 0, "nps"), from(identity.MethodSignIn, 300, "nps")}, day + 299, day + 300, true},
		"long after an eye saw it": {[]identity.Observation{from(identity.MethodARP, 0, "eye1"), from(identity.MethodSignIn, 600, "nps")}, day + 599, day + 600, true},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t)
			l.see(tt.seen...)
			d := l.device(pc)
			if n := len(l.tick(tt.still).Stale); n != 0 {
				t.Errorf("after %d minutes, it's gone already", tt.still)
			}
			list := l.tick(tt.gone).Stale
			if len(list) != 1 || list[0].Device != d.ID || list[0].SignedIn != tt.quietly || minute(list[0].At) != tt.gone {
				t.Errorf("after %d minutes: %+v", tt.gone, list)
			}
		})
	}
}
