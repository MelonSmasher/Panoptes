//go:build e2e

package e2e

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// These are for what happens to an installation as a whole: that it's restored from a backup, or
// upgraded. e2e/lifecycle has the scripts, which run the tests before, meanwhile and after. They
// go on with the installation that the other tests have made.

// lifecycle is "before", "meanwhile" or "after", or empty for the ordinary tests.
var lifecycle = os.Getenv("E2E_LIFECYCLE")

const (
	keptName    = "Reception printer"
	keptNotes   = "Out of order on Mondays"
	keptChannel = "kept"
)

// signIn finds its way back into an installation that's been set up.
func signIn(t *testing.T) *installation {
	t.Helper()
	i := connectTo(t)
	call(t, i.session.SignIn, &apiv1.SignInRequest{Username: "sam", Password: "a long enough password"})
	for _, eye := range call(t, i.eyes.ListEyes, &apiv1.ListEyesRequest{}).GetEyes() {
		if eye.GetName() == "attic" {
			i.eye, i.site = eye.GetEyeId(), eye.GetSite().GetId()
		}
	}
	if i.eye == "" {
		t.Fatal("the eye isn't in the list")
	}
	return i
}

// TestBefore leaves things that only the database has, to find again.
func TestBefore(t *testing.T) {
	if lifecycle != "before" {
		t.Skip("nothing is going to happen to this installation")
	}
	i := signIn(t)
	hit, err := i.find(t, fmt.Sprintf("mac:%q", hosts["printer"].mac))
	if err != nil {
		t.Fatal(err)
	}
	name, notes := keptName, keptNotes
	call(t, i.devices.UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: hit.GetDeviceId(), Name: &name, Notes: &notes})
	// Its secret is encrypted with a key that isn't in the database.
	sure(t, i, i.alerts.CreateChannel, &apiv1.CreateChannelRequest{Secret: alertKey, Settings: &apiv1.ChannelSettings{
		Name: keptChannel, Enabled: true, Kind: &apiv1.ChannelSettings_Webhook{Webhook: &apiv1.WebhookSettings{Url: "https://alerts.example.com/panoptes"}},
	}})

	// The upgrade starts from an installation without a worker.
	if len(call(t, i.workers.ListWorkers, &apiv1.ListWorkersRequest{}).GetWorkers()) == 0 {
		for name, h := range hosts {
			if name != "nas" { // a scan of one that isn't there takes minutes
				if device, err := i.find(t, fmt.Sprintf("mac:%q", h.mac)); err == nil {
					i.dontScan(t, device.GetDeviceId())
				}
			}
		}
		i.addWorker(t, "scanner")
	}
	i.scanAgain(t)
}

// scanAgain opens another port on the nas, and has it scanned. The worker's own version may be older or
// newer than that of the central services.
func (i *installation) scanAgain(t *testing.T) {
	t.Helper()
	nas, err := i.find(t, "ip:"+hosts["nas"].ip)
	if err != nil {
		t.Fatal(err)
	}
	port := 0
	for _, p := range []int{23, 21, 5900, 3306, 445} {
		if _, err := i.find(t, fmt.Sprintf("ip:%s port:%d", hosts["nas"].ip, p)); err != nil {
			port = p
			break
		}
	}
	tell(t, "nas", fmt.Sprintf("open?port=%d&as=console", port))
	start, asked := time.Now(), false
	eventually(t, "a scan is complete", 4*time.Minute, func() error {
		if !asked { // the worker may have to come back first
			if _, err := i.scans.ScanNow(t.Context(), connect.NewRequest(&apiv1.ScanNowRequest{DeviceId: nas.GetDeviceId()})); err != nil {
				return err
			}
			asked = true
		}
		for _, s := range i.scansOf(t, nas.GetDeviceId()) {
			if s.GetLastOutcome() == apiv1.ScanOutcome_SCAN_OUTCOME_COMPLETE && s.GetLastFinishedAt().AsTime().After(start) {
				return nil
			}
		}
		return fmt.Errorf("its scans are %v", i.scansOf(t, nas.GetDeviceId()))
	})
	eventually(t, "search has what the scan has found", time.Minute, func() error {
		_, err := i.find(t, fmt.Sprintf("ip:%s port:%d source:active", hosts["nas"].ip, port))
		return err
	})
}

// applied reports whether the eye is online and goes by the newest config that there is for it.
func (i *installation) applied(t *testing.T, since time.Time) error {
	t.Helper()
	eye := call(t, i.eyes.GetEye, &apiv1.GetEyeRequest{EyeId: i.eye}).GetEye()
	if !eye.GetLastHeardAt().AsTime().After(since) {
		return errors.New("the eye hasn't been heard from since")
	}
	if eye.GetState() != apiv1.EyeState_EYE_STATE_ONLINE || eye.GetNewestConfigVersion() == 0 || eye.GetAppliedConfigVersion() != eye.GetNewestConfigVersion() {
		return fmt.Errorf("the eye is %s, goes by config %d, and the newest is %d; its problems are %q",
			eye.GetState(), eye.GetAppliedConfigVersion(), eye.GetNewestConfigVersion(), eye.GetProblems())
	}
	return nil
}

// TestMeanwhile changes the eye's config after the backup. The eye then goes by a version that
// the restored database has never heard of.
func TestMeanwhile(t *testing.T) {
	if lifecycle != "meanwhile" {
		t.Skip("there's no backup to be ahead of")
	}
	signIn(t).changeConfig(t)
}

// changeConfig changes how often the eye sweeps, and waits until it goes by that.
func (i *installation) changeConfig(t *testing.T) {
	t.Helper()
	start, before := time.Now(), call(t, i.eyes.GetEye, &apiv1.GetEyeRequest{EyeId: i.eye}).GetEye().GetNewestConfigVersion()
	for _, r := range call(t, i.settings.GetSettings, &apiv1.GetSettingsRequest{}).GetRanges() {
		s := r.GetSettings()
		// What's behind a router has another kind of settings.
		if s.GetEyeId() != i.eye || s.GetAttached() == nil {
			continue
		}
		s.GetAttached().SweepMinutes = 3 - s.GetAttached().GetSweepMinutes() // 1 or 2
		call(t, i.settings.UpdateRange, &apiv1.UpdateRangeRequest{RangeId: r.GetRangeId(), Settings: s})
	}
	eventually(t, "the eye goes by the changed config", time.Minute, func() error {
		if now := call(t, i.eyes.GetEye, &apiv1.GetEyeRequest{EyeId: i.eye}).GetEye().GetNewestConfigVersion(); now <= before {
			return fmt.Errorf("the newest config is still %d", now)
		}
		return i.applied(t, start)
	})
}

// TestAfter finds everything as it was, and the eye still at work.
func TestAfter(t *testing.T) {
	if lifecycle != "after" {
		t.Skip("nothing has happened to this installation")
	}
	i, start := signIn(t), time.Now()
	// Looking after an eye that's ahead of the database can take 5 minutes.
	eventually(t, "the eye is online, with the newest config", 7*time.Minute, func() error { return i.applied(t, start) })
	// An eye of another version has to understand what this one sends it.
	i.changeConfig(t)
	eventually(t, "search has every host", 3*time.Minute, func() error {
		for name, h := range hosts {
			if _, err := i.find(t, fmt.Sprintf("mac:%q %s", h.mac, h.query)); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		return nil
	})
	hit, err := i.find(t, fmt.Sprintf("mac:%q", hosts["printer"].mac))
	if err != nil {
		t.Fatal(err)
	}
	if d := call(t, i.devices.GetDevice, &apiv1.GetDeviceRequest{DeviceId: hit.GetDeviceId()}).GetDevice(); hit.GetName() != keptName || d.GetEdits().GetNotes() != keptNotes {
		t.Errorf("the printer isn't as it was: it's called %q, and the notes are %q", hit.GetName(), d.GetEdits().GetNotes())
	}

	// An alert needs the channel's secret, and the key that it's encrypted with.
	alerts := i.listen(t)
	for _, c := range call(t, i.alerts.GetNotifications, &apiv1.GetNotificationsRequest{}).GetChannels() {
		if c.GetSettings().GetName() != keptChannel {
			continue
		}
		c.GetSettings().Kind = &apiv1.ChannelSettings_Webhook{Webhook: &apiv1.WebhookSettings{Url: alerts.url, AllowPlainHttp: true}}
		sure(t, i, i.alerts.UpdateChannel, &apiv1.UpdateChannelRequest{ChannelId: c.GetChannelId(), Settings: c.GetSettings()})
		call(t, i.alerts.TestChannel, &apiv1.TestChannelRequest{ChannelId: c.GetChannelId()})
	}
	eventually(t, "an alert arrives, signed with the channel's secret", 30*time.Second, func() error {
		if len(alerts.all()) == 0 {
			return errors.New("there's none")
		}
		return nil
	})

	i.scanAgain(t)

	// What's new on the network gets all the way from the eye into search.
	tell(t, "crowd", "up")
	again := time.Time{}
	eventually(t, "a host that's new is found", 3*time.Minute, func() error {
		if time.Since(again) > 5*time.Second {
			i.collect(t)
			again = time.Now()
		}
		_, err := i.find(t, `status:active mac:"00:11:d8:00:00:20"`)
		return err
	})
}

// TestMergebefore says that two of the hosts are one device, for the backup to have it so.
func TestMergebefore(t *testing.T) {
	if lifecycle != "mergebefore" {
		t.Skip("nobody is going to delete anything")
	}
	i := signIn(t)
	call(t, i.same.MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: i.idOf(t, "speaker"), OtherDeviceId: i.idOf(t, "camera")})
}

// TestDeletemeanwhile deletes two devices after the backup. In the backup, the second one has another host as a part of it, and
// somebody takes that back first.
func TestDeletemeanwhile(t *testing.T) {
	if lifecycle != "deletemeanwhile" {
		t.Skip("nobody is going to delete anything")
	}
	i := signIn(t)
	speaker := i.idOf(t, "speaker")
	for _, d := range call(t, i.same.ListDecisions, &apiv1.ListDecisionsRequest{DeviceId: speaker}).GetDecisions() {
		if d.GetCanUndo() {
			call(t, i.same.UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: d.GetDecisionId()})
		}
	}
	for _, id := range []string{i.idOf(t, "desk"), speaker} {
		p := call(t, i.devices.PreviewDeletion, &apiv1.PreviewDeletionRequest{DeviceId: id})
		if len(p.GetPartIds()) != 0 {
			t.Fatalf("%s has %q as parts", id, p.GetPartIds())
		}
		sure(t, i, i.devices.DeleteDevice, &apiv1.DeleteDeviceRequest{DeviceId: id, OwnershipRevision: p.GetOwnershipRevision()})
	}
}

const leftAlone = "192.0.2.66/32"

// TestExcludemeanwhile excludes an address after the backup.
func TestExcludemeanwhile(t *testing.T) {
	if lifecycle != "excludemeanwhile" {
		t.Skip("there's no backup that doesn't know it")
	}
	call(t, signIn(t).settings.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: leftAlone, Reason: "it can't take it"})
}

// TestExcluded finds that address excluded, though the backup doesn't know it, and the eye goes by that.
func TestExcluded(t *testing.T) {
	if lifecycle != "excluded" {
		t.Skip("nobody has restored anything")
	}
	i, start := signIn(t), time.Now()
	if !slices.ContainsFunc(call(t, i.settings.GetSettings, &apiv1.GetSettingsRequest{}).GetExclusions(), func(x *apiv1.Exclusion) bool { return x.GetCidr() == leftAlone }) {
		t.Errorf("%s isn't excluded any more", leftAlone)
	}
	eventually(t, "the eye is online, with the newest config", 7*time.Minute, func() error { return i.applied(t, start) })
}

// idOf returns the ID of the device that a host is.
func (i *installation) idOf(t *testing.T, name string) string {
	t.Helper()
	hit, err := i.find(t, fmt.Sprintf("mac:%q", hosts[name].mac))
	if err != nil {
		t.Fatal(err)
	}
	return hit.GetDeviceId()
}
