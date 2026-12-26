package api

import (
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

// During a change, either login can be kept back, each for a reason of its own. The page says which, and what helps for that one.
func TestWhyADeviceWaitsForItsNewLogin(t *testing.T) {
	t.Parallel()
	const (
		two  = "two devices have its address, and nobody knows which of them would get the login"
		mac  = "no MAC address has been approved for this SNMPv2c device yet"
		find = "find out which two have the address, and give one of them another"
		mend = "approve its MAC address under Settings, Network gear, at this device, once it has been seen"
	)
	online := &eyeRow{eye: &apiv1.Eye{Name: "East", State: apiv1.EyeState_EYE_STATE_ONLINE, NewestConfigVersion: 2}, reported: &eyev1.Heartbeat{LoginChanges: []*eyev1.LoginChange{{InfrastructureDeviceId: "core", ChangeId: "c"}}}}
	offline := &eyeRow{eye: &apiv1.Eye{Name: "East", State: apiv1.EyeState_EYE_STATE_OFFLINE}, reported: &eyev1.Heartbeat{}}
	for what, tt := range map[string]struct {
		change    loginChange
		nextV2C   bool
		eye       *eyeRow
		why, help string
	}{
		"both go out": {loginChange{old: true}, false, online, "its eye East hasn't tried it yet", ""},
		"both kept back for the same": {
			loginChange{old: true, withheld: mayuse.Contested, next: mayuse.Contested}, false, online,
			"its login isn't sent, because " + two, find + ". It's read again by itself once that's settled",
		},
		"only the new one kept back": {loginChange{old: true, next: mayuse.Contested}, false, online, "its new login isn't sent, because " + two, find},
		"only the old one kept back": {
			loginChange{old: true, withheld: mayuse.NoApprovedMAC, v2c: true}, false, online,
			"its old login isn't sent, because " + mac + ". Its eye East hasn't tried the new one yet", mend,
		},
		"each for its own": {
			loginChange{old: true, withheld: mayuse.NoApprovedMAC, next: mayuse.Contested, v2c: true}, false, online,
			"its old login isn't sent, because " + mac + ". Its new login isn't sent, because " + two, mend + ". " + "Find out which two have the address, and give one of them another. It's read again by itself once that's settled",
		},
		"with an approved MAC address already": {
			loginChange{old: true, withheld: mayuse.Contested, next: mayuse.Contested, v2c: true, approved: []string{"00:00:5e:00:53:01"}}, false, online,
			"its login isn't sent, because " + two,
			find + ". If they're a pair that shares it on purpose, approve both MAC addresses under Settings, Network gear, at this device, and have an eye read it that's in the same network. It's read again by itself once that's settled",
		},
		"there's only the new one": {
			loginChange{withheld: mayuse.NoApprovedMAC, v2c: true}, true, online,
			"its login isn't sent, because " + mac, mend,
		},
		"its eye is off as well": {
			loginChange{old: true, next: mayuse.Contested}, false, offline,
			"its new login isn't sent, because " + two + ". Its eye East is offline, and tries it once it's back", find + ". Start that eye again",
		},
	} {
		tt.change.id = "c"
		w := tt.change.waiting("core", tt.nextV2C, tt.eye)
		if w.GetWhy() != tt.why || w.GetHelp() != tt.help {
			t.Errorf("%s: it says\n%q\n%q\nwant\n%q\n%q", what, w.GetWhy(), w.GetHelp(), tt.why, tt.help)
		}
	}
}
