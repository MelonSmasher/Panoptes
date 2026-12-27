package notifier

import (
	"context"
	"io"
	"log/slog"
	"maps"
	"strings"
	"testing"
	"time"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
	"github.com/melonsmasher/panoptes/internal/roles"
	"github.com/melonsmasher/panoptes/internal/roles/startup/startuptest"
)

// The summary of a storm goes out once it's been quiet for a fifth of the window, and eyes count
// as running for deaf without a look at them. Looking less often would blur both.
func TestDefaults(t *testing.T) {
	t.Parallel()
	c := Config{}.withDefaults()
	if c.Tick > c.StormWindow/5/2 || c.Tick > deaf/2 || c.EyeOffline < MinEyeOffline {
		t.Errorf("it looks every %v, with a window of %v and eyes that are offline after %v", c.Tick, c.StormWindow, c.EyeOffline)
	}
	if c := (Config{EyeOffline: time.Second}).withDefaults(); c.EyeOffline != MinEyeOffline {
		t.Errorf("an eye is offline after %v, want at least %v", c.EyeOffline, MinEyeOffline)
	}
}

// The bus comes up a moment later than whoever reads from it.
func TestNoBusIsNoWarningAtFirst(t *testing.T) {
	t.Parallel()
	nc := startuptest.NoBus(t)
	startuptest.QuietAtFirst(t, "events are held up; they wait in NATS", func(t *testing.T, log *slog.Logger) func(context.Context) {
		n, err := New(nil, nc, &outbound.Guard{}, Config{}, log)
		if err != nil {
			t.Fatal(err)
		}
		return n.consume
	})
}

func TestBackoff(t *testing.T) {
	t.Parallel()
	for n, want := range map[int]time.Duration{0: time.Second, 1: time.Second, 2: 2 * time.Second, 3: 4 * time.Second, 6: 30 * time.Second, 1000: 30 * time.Second} {
		if got := backoff(n, time.Second, 30*time.Second); got != want {
			t.Errorf("backoff(%d) = %v, want %v", n, got, want)
		}
	}
	for range 1000 {
		if d := spread(time.Minute); d < 48*time.Second || d > 72*time.Second {
			t.Fatalf("spread(1m) = %v, want at most a fifth more or less", d)
		}
	}
}

// Each trigger has an event that sets it off. No two events share one, except for the ones about
// Panoptes itself, about how trying every port goes, and about network gear. Alert rules are triggers of their own.
func TestEveryTriggerHasItsEvent(t *testing.T) {
	t.Parallel()
	seen := map[alert.Trigger]string{}
	fields := (&eventsv1.Event{}).ProtoReflect().Descriptor().Oneofs().ByName("detail").Fields()
	for i := range fields.Len() {
		ev := &eventsv1.Event{}
		m := ev.ProtoReflect()
		m.Set(fields.Get(i), m.NewField(fields.Get(i)))
		if trigger := triggerOf(ev); trigger != "" && !trigger.IsRule() {
			if seen[trigger] != "" && trigger != alert.EyeOffline && trigger != alert.EveryPort && trigger != alert.NetworkGear && trigger != alert.DHCPFull && trigger != alert.PageChanged {
				t.Errorf("%s is set off by %s and by %s", trigger, seen[trigger], fields.Get(i).Name())
			}
			seen[trigger] = string(fields.Get(i).Name())
		}
	}
	for _, trigger := range alert.Triggers() {
		if seen[trigger] == "" {
			t.Errorf("nothing sets off %s", trigger)
		}
	}
	if len(seen) != len(alert.Triggers()) {
		t.Errorf("events set off %v, and alert.Triggers lists %v", seen, alert.Triggers())
	}
}

// The sites of a web server are never more than a line in a digest, so they go with its pages, and have no setting of their own.
func TestSitesGoWithPages(t *testing.T) {
	t.Parallel()
	for _, ev := range []*eventsv1.Event{{Detail: &eventsv1.Event_ServicePageChanged{}}, {Detail: &eventsv1.Event_ServiceSiteChanged{}}} {
		if trigger := triggerOf(ev); trigger != alert.PageChanged || urgent[trigger] {
			t.Errorf("%T sets off %q, and that's urgent: %t", ev.GetDetail(), trigger, urgent[trigger])
		}
	}
}

// They can mean an attack too, or that alerts are about to stop.
func TestTroubleIsUrgent(t *testing.T) {
	t.Parallel()
	for _, ev := range []*eventsv1.Event{
		{Detail: &eventsv1.Event_EyeOverrun{}}, {Detail: &eventsv1.Event_BusFilling{}}, {Detail: &eventsv1.Event_BusSetAside{}},
		{Detail: &eventsv1.Event_BusSuspended{}}, {Detail: &eventsv1.Event_BusUnguarded{}}, {Detail: &eventsv1.Event_BusGuarded{}},
		{Detail: &eventsv1.Event_DiskFilling{}}, {Detail: &eventsv1.Event_DiskFreed{}},
		{Detail: &eventsv1.Event_DeletionAnnounced{}}, {Detail: &eventsv1.Event_DeletionDone{}},
		{Detail: &eventsv1.Event_SearchUnreliable{}}, {Detail: &eventsv1.Event_SearchReliable{}},
		{Detail: &eventsv1.Event_WorkerUnguarded{}}, {Detail: &eventsv1.Event_WorkerGuarded{}},
		{Detail: &eventsv1.Event_SwitchUnread{}}, {Detail: &eventsv1.Event_SwitchReadAgain{}},
	} {
		if trigger := triggerOf(ev); trigger != alert.EyeOffline || !urgent[trigger] {
			t.Errorf("%T sets off %q, and that's urgent: %t", ev.GetDetail(), trigger, urgent[trigger])
		}
	}
	// Somebody has to look at it, and not at night.
	for _, ev := range []*eventsv1.Event{{Detail: &eventsv1.Event_SwitchPortErrors{}}, {Detail: &eventsv1.Event_SwitchPowerShort{}}, {Detail: &eventsv1.Event_SwitchPowerRefused{}}} {
		if trigger := triggerOf(ev); trigger != alert.NetworkGear {
			t.Errorf("%T is %q", ev.Detail, trigger)
		}
	}
	if trigger := triggerOf(&eventsv1.Event{Detail: &eventsv1.Event_GearQuestion{}}); trigger != alert.NetworkGear || urgent[trigger] {
		t.Errorf("a question about gear sets off %q, urgent: %t", trigger, urgent[trigger])
	}
	// A laptop between two networks is nothing to be woken up for.
	if trigger := triggerOf(&eventsv1.Event{Detail: &eventsv1.Event_DeviceConflict{}}); trigger != alert.MACConflict || urgent[trigger] {
		t.Errorf("a MAC address in two networks sets off %q, urgent: %t", trigger, urgent[trigger])
	}
}

// Something was too much for a device, or for a router. The usual scans go on, so nobody has to be woken up.
func TestStoppedRoundsAreNotUrgent(t *testing.T) {
	t.Parallel()
	for _, ev := range []*eventsv1.Event{{Detail: &eventsv1.Event_WorkerShutOut{}}, {Detail: &eventsv1.Event_RangeRoundsStopped{}}, {Detail: &eventsv1.Event_DeviceRoundsOff{}}} {
		if trigger := triggerOf(ev); trigger != alert.EveryPort || urgent[trigger] {
			t.Errorf("%T sets off %q, and that's urgent: %t", ev.GetDetail(), trigger, urgent[trigger])
		}
	}
}

// Somebody should see to it in the next days.
func TestFullNetworksAreNotUrgent(t *testing.T) {
	t.Parallel()
	for _, ev := range []*eventsv1.Event{{Detail: &eventsv1.Event_DhcpNetworkFull{}}, {Detail: &eventsv1.Event_DhcpNetworkFreed{}}} {
		if trigger := triggerOf(ev); trigger != alert.DHCPFull || urgent[trigger] {
			t.Errorf("%T sets off %q, and that's urgent: %t", ev.GetDetail(), trigger, urgent[trigger])
		}
	}
}

// It can mean an attack, so it isn't held back when there are many alerts.
func TestUnapprovedEyesAreUrgent(t *testing.T) {
	t.Parallel()
	for _, ev := range []*eventsv1.Event{{Detail: &eventsv1.Event_EyeUnapproved{}}, {Detail: &eventsv1.Event_EyeCopied{}}} {
		if trigger := triggerOf(ev); trigger != alert.EyeOffline || !urgent[trigger] {
			t.Errorf("%T: the trigger is %q, and whether it's urgent is %v", ev.GetDetail(), trigger, urgent[trigger])
		}
	}
}

// Devices that nobody watches any more are told about together.
func TestUnwatchedDevicesAreNoNews(t *testing.T) {
	t.Parallel()
	for by, want := range map[string]alert.Trigger{"": alert.DeviceGone, "east": ""} {
		d := &eventsv1.DeviceStale{}
		if by != "" {
			d.UnwatchedByEyeIds = []string{by}
		}
		if trigger := triggerOf(&eventsv1.Event{Detail: &eventsv1.Event_DeviceStale{DeviceStale: d}}); trigger != want {
			t.Errorf("a device that %q watched last sets off %q, want %q", by, trigger, want)
		}
	}
	if trigger := triggerOf(&eventsv1.Event{Detail: &eventsv1.Event_EyeLastWatch{}}); trigger != alert.EyeOffline {
		t.Errorf("the last watch of an eye sets off %q", trigger)
	}
}

// Two eyes that see different hosts at thousands of addresses are one alert, and not thousands.
func TestDisputedAddressesAreNoConflicts(t *testing.T) {
	t.Parallel()
	for disputed, want := range map[bool]alert.Trigger{false: alert.IPConflict, true: ""} {
		if trigger := triggerOf(&eventsv1.Event{Detail: &eventsv1.Event_DeviceIpConflict{DeviceIpConflict: &eventsv1.DeviceIpConflict{Disputed: disputed}}}); trigger != want {
			t.Errorf("a conflict sets off %q if it's one between eyes: %v, want %q", trigger, disputed, want)
		}
	}
	if trigger := triggerOf(&eventsv1.Event{Detail: &eventsv1.Event_EyeDisagreement{}}); trigger != alert.EyeOffline || !urgent[trigger] {
		t.Errorf("a disagreement sets off %q", trigger)
	}
}

func settings(env map[string]string) *roles.Settings {
	return roles.NewSettings(func(name string) (string, bool) { v, ok := env[name]; return v, ok })
}

func TestRoleSettings(t *testing.T) {
	t.Parallel()
	good := map[string]string{"PANOPTES_DB_URL": "postgres://127.0.0.1:9/x", "PANOPTES_HEALTH_ADDR": "127.0.0.1:0", "PANOPTES_NATS_URL": "nats://127.0.0.1:9"}
	for what, tt := range map[string]struct {
		env  map[string]string
		says string
	}{
		"no database":              {map[string]string{"PANOPTES_DB_URL": ""}, "PANOPTES_DB_URL"},
		"no message bus":           {map[string]string{"PANOPTES_NATS_URL": ""}, "PANOPTES_NATS_URL"},
		"a bad secrets key":        {map[string]string{"PANOPTES_SECRETS_KEY": "hunter2"}, "PANOPTES_SECRETS_KEY"},
		"a public URL without one": {map[string]string{"PANOPTES_PUBLIC_URL": "panoptes.example.com"}, "PANOPTES_PUBLIC_URL"},
		"a script as public URL":   {map[string]string{"PANOPTES_PUBLIC_URL": "javascript://x/hunter2"}, "PANOPTES_PUBLIC_URL"},
		"a name that's allowed":    {map[string]string{"PANOPTES_NOTIFIER_ALLOW": "mail.example.com"}, "PANOPTES_NOTIFIER_ALLOW"},
		"a bad authority":          {map[string]string{"PANOPTES_NOTIFIER_CA": "hunter2"}, "certificate"},
		"a bad length of time":     {map[string]string{"PANOPTES_NOTIFIER_DIGEST_EVERY": "daily"}, "PANOPTES_NOTIFIER_DIGEST_EVERY"},
		"eyes that can't pause":    {map[string]string{"PANOPTES_NOTIFIER_EYE_OFFLINE": "90s"}, "PANOPTES_NOTIFIER_EYE_OFFLINE"},
		"rules without a pause":    {map[string]string{"PANOPTES_ALERT_RULES_EVERY": "1s"}, "PANOPTES_ALERT_RULES_EVERY"},
		"a bad number of alerts":   {map[string]string{"PANOPTES_NOTIFIER_STORM_ALERTS": "few"}, "PANOPTES_NOTIFIER_STORM_ALERTS"},
		"Matrix without a token":   {map[string]string{"PANOPTES_MATRIX_HOMESERVER": "https://matrix.example.com"}, "PANOPTES_MATRIX_ACCESS_TOKEN"},
		"a bad homeserver":         {map[string]string{"PANOPTES_MATRIX_HOMESERVER": "matrix.example.com", "PANOPTES_MATRIX_ACCESS_TOKEN": "hunter2"}, "homeserver"},
	} {
		env := maps.Clone(good)
		maps.Copy(env, tt.env)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		err := roles.Serve(ctx, []roles.Role{Role()}, settings(env), slog.New(slog.DiscardHandler))
		cancel()
		if err == nil || !strings.Contains(err.Error(), tt.says) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestSetUpMatrixSettings(t *testing.T) {
	t.Parallel()
	err := SetUpMatrix(t.Context(), settings(nil), slog.New(slog.DiscardHandler), true, strings.NewReader(""), io.Discard)
	for _, name := range []string{"PANOPTES_DB_URL", "PANOPTES_MATRIX_HOMESERVER", "PANOPTES_MATRIX_ACCESS_TOKEN"} {
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("without settings: %v, want it to name %s", err, name)
		}
	}
}

func TestANoticeAheadOfTimeIsntUrgent(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		what alert.Event
		want bool
	}{
		{alert.Event{Trigger: alert.EyeOffline}, true},
		{alert.Event{Trigger: alert.EyeOffline, Details: map[string]any{"early": false}}, true},
		{alert.Event{Trigger: alert.EyeOffline, Details: map[string]any{"early": true}}, false},
		{alert.Event{Trigger: alert.NewDevice}, false},
	} {
		if got := isUrgent(&tt.what); got != tt.want {
			t.Errorf("%s with %v is urgent: %t", tt.what.Trigger, tt.what.Details, got)
		}
	}
}

func TestRecoveryDigest(t *testing.T) {
	t.Parallel()
	s := &alert.Summary{
		Reason: alert.Storm, Total: 1,
		Counts: []alert.Count{{Trigger: alert.EyeOffline, Count: 1}},
		Events: []alert.Event{{Trigger: alert.EyeOffline, Title: alert.Say("Reading the switch again")}},
	}
	a := &alert.Alert{Type: alert.Digest, Title: digestTitle(s), Summary: s}
	if got := a.Plain(0); !strings.Contains(got, "1 more alert: Panoptes health") || !strings.Contains(got, "Panoptes health: 1") {
		t.Errorf("a recovery should not announce an outage:\n%s", got)
	}
}
