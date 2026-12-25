//go:build e2e

package e2e

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// office is the installation that all of these tests share. The first one sets it up.
var office *installation

// slow adds what takes minutes.
var slow = os.Getenv("E2E_SLOW") == "1"

// The lab's hosts, as compose.yaml has them, and a query that says everything that should be
// known about each of them.
var hosts = map[string]struct{ mac, ip, query string }{
	"router":   {"00:04:f2:00:00:01", "192.0.2.1", "vendor:polycom"},
	"printer":  {"00:1b:a9:00:00:10", "192.0.2.10", `vendor:brother hostname:printer mdns.service:_ipp._tcp mdns.name:"Front Desk Printer" port:631`},
	"speaker":  {"00:0e:58:00:00:11", "192.0.2.11", "vendor:sonos upnp.nt:MediaRenderer"},
	"camera":   {"00:40:8c:00:00:12", "192.0.2.12", "vendor:axis"},
	"desk":     {"00:11:d8:00:00:13", "192.0.2.13", "vendor:asustek"},
	"intruder": {"70:85:c2:00:00:14", "192.0.2.14", "vendor:asrock"},
	"nas":      {"00:11:32:00:00:21", "192.0.2.20", "vendor:synology"},
	"vault":    {"00:11:32:00:00:22", "192.0.2.21", "vendor:synology"},
	"scanner":  {"00:11:d8:00:00:18", "192.0.2.18", "vendor:asustek"}, // the worker's host
	"phone":    {"00:04:13:00:00:15", "192.0.2.15", "vendor:snom"},
	"pc":       {"00:04:13:00:00:16", "192.0.2.16", "vendor:snom"},
	"ap":       {"00:0b:86:00:00:17", "192.0.2.17", `vendor:"hewlett packard"`},
	"core-1":   {"00:1c:73:00:00:03", "192.0.2.3", "vendor:arista"},
	"access-1": {"00:1c:73:00:00:04", "192.0.2.4", "vendor:arista"},
	"laptop":   {"00:11:32:00:00:50", "192.0.2.50", `vendor:synology hostname:laptop dhcp.fingerprint:"1,3,6,15,119,252"`},
}

func TestNewInstallation(t *testing.T) {
	i := connectTo(t)
	i.setUp(t)
	i.eye = i.enroll(t, "attic", i.site, "/var/lib/panoptes")

	defaults := call(t, i.settings.GetSettings, &apiv1.GetSettingsRequest{}).GetAttachedDefaults()
	defaults.EyeId, defaults.Cidr = i.eye, "192.0.2.0/24"
	attached := defaults.GetAttached()
	if attached == nil {
		t.Fatalf("there are no defaults for an attached range: %v", defaults)
	}
	// As often as it goes, so that the tests needn't wait long. The longest interval of an address's
	// sources says how long it's waited for, so the neighbor table has to match.
	attached.Interface, attached.SweepMinutes, attached.RefreshMinutes, attached.AskMinutes, attached.NeighborTableMinutes = "vlan30", 1, 1, 1, 1
	i.office = call(t, i.settings.CreateRange, &apiv1.CreateRangeRequest{Settings: defaults}).GetRange().GetRangeId()

	eventually(t, "the eye has its config, and collects", time.Minute, func() error {
		eye := call(t, i.eyes.GetEye, &apiv1.GetEyeRequest{EyeId: i.eye}).GetEye()
		if eye.GetNewestConfigVersion() == 0 || eye.GetAppliedConfigVersion() != eye.GetNewestConfigVersion() {
			return fmt.Errorf("the eye goes by config %d, and the newest is %d", eye.GetAppliedConfigVersion(), eye.GetNewestConfigVersion())
		}
		if eye.GetState() != apiv1.EyeState_EYE_STATE_ONLINE || len(eye.GetStatus().GetCollectors()) == 0 {
			return fmt.Errorf("the eye is %s, with %d collectors and the problems %q", eye.GetState(), len(eye.GetStatus().GetCollectors()), eye.GetProblems())
		}
		return nil
	})
	office = i
}

func installed(t *testing.T) *installation {
	t.Helper()
	if office == nil {
		t.Skip("there's no installation to test")
	}
	return office
}

// Everything on the network appears in search, with what's known about it.
func TestDevicesAreFound(t *testing.T) {
	i := installed(t)
	i.collect(t)
	tell(t, "laptop", "dhcp") // the eye wasn't listening yet when it started
	for name, h := range hosts {
		eventually(t, name+" is found", 90*time.Second, func() error {
			hit, err := i.find(t, fmt.Sprintf("mac:%q ip:%s %s", h.mac, h.ip, h.query))
			if err != nil {
				return fmt.Errorf("%w; what's known is %s", err, i.document(t, h.mac))
			}
			if hit.GetStatus() != apiv1.Status_STATUS_ACTIVE || hit.GetSite().GetId() != i.site {
				return fmt.Errorf("it's %s at %v, want it active at the site %s", hit.GetStatus(), hit.GetSite(), i.site)
			}
			return nil
		})
	}

	// Nothing else is there: not the eye's own host, and no device that's in two pieces.
	got := call(t, i.search.Search, &apiv1.SearchRequest{Query: "net:192.0.2.0/24", PageSize: 100})
	for _, hit := range got.GetHits() {
		if !slices.ContainsFunc(hit.GetMacs(), func(mac string) bool {
			for _, h := range hosts {
				if h.mac == mac {
					return true
				}
			}
			return false
		}) {
			t.Errorf("there's a device that nobody put there: %v", hit)
		}
	}
	if len(got.GetHits()) != len(hosts) {
		t.Errorf("search finds %d devices on the network, want %d", len(got.GetHits()), len(hosts))
	}

	// The device's page says who saw what.
	hit, err := i.find(t, "hostname:printer")
	if err != nil {
		t.Fatal(err)
	}
	d := call(t, i.devices.GetDevice, &apiv1.GetDeviceRequest{DeviceId: hit.GetDeviceId()}).GetDevice()
	if len(d.GetServices()) == 0 || len(d.GetMacs()) != 1 || len(d.GetMacs()[0].GetReports()) == 0 {
		t.Errorf("the printer's page is missing something: %v", d)
	}
}

// document returns what the index has about a device, to say what's wrong with it.
func (i *installation) document(t *testing.T, mac string) string {
	t.Helper()
	hit, err := i.find(t, fmt.Sprintf("mac:%q", mac))
	if err != nil {
		return "nothing"
	}
	return call(t, i.devices.GetDocument, &apiv1.GetDocumentRequest{DeviceId: hit.GetDeviceId()}).GetJson()
}

// happened returns the newest event of a type about a device since a time.
func (i *installation) happened(t *testing.T, kind, device string, since time.Time) (*apiv1.Event, error) {
	t.Helper()
	got := call(t, i.events.ListEvents, &apiv1.ListEventsRequest{Types: []string{kind}, DeviceId: device, From: timestamppb.New(since)})
	if len(got.GetEvents()) == 0 {
		return nil, errors.New("there's no event " + kind)
	}
	return got.GetEvents()[0], nil
}

// holds reports whether a device has an address now.
func (i *installation) holds(t *testing.T, device, ip string) bool {
	t.Helper()
	for _, b := range call(t, i.devices.GetDevice, &apiv1.GetDeviceRequest{DeviceId: device}).GetDevice().GetBindings() {
		if b.GetIp() == ip && b.GetTo() == nil {
			return true
		}
	}
	return false
}

// A host that's gone loses its address after two sweeps that don't find it, and goes stale
// later. It's the same device when it comes back.
func TestHostThatLeaves(t *testing.T) {
	t.Parallel()
	i, h := installed(t), hosts["camera"]
	hit, err := i.find(t, "ip:"+h.ip)
	if err != nil {
		t.Fatal(err)
	}
	start, again := time.Now(), time.Time{}
	sweep := func() {
		if time.Since(again) > 5*time.Second {
			i.collect(t)
			again = time.Now()
		}
	}
	tell(t, "camera", "down")
	eventually(t, "the camera has lost its address", time.Minute, func() error {
		sweep()
		if i.holds(t, hit.GetDeviceId(), h.ip) {
			return errors.New("it still has it")
		}
		return nil
	})
	for name, h := range hosts {
		if name == "camera" {
			continue
		}
		if _, err := i.find(t, fmt.Sprintf("status:active mac:%q", h.mac)); err != nil {
			t.Errorf("%s: %v, but only the camera left", name, err)
		}
	}
	// That takes twice the interval of the sweeps, which is at least a minute.
	if slow {
		eventually(t, "the camera is stale", 4*time.Minute, func() error {
			sweep()
			if _, err := i.find(t, fmt.Sprintf("status:stale mac:%q", h.mac)); err != nil {
				return err
			}
			_, err := i.happened(t, "device.stale", hit.GetDeviceId(), start)
			return err
		})
	}

	tell(t, "camera", "up")
	eventually(t, "the camera is back", time.Minute, func() error {
		sweep()
		back, err := i.find(t, fmt.Sprintf("status:active mac:%q ip:%s", h.mac, h.ip))
		switch {
		case err != nil:
			return err
		case back.GetDeviceId() != hit.GetDeviceId():
			t.Fatalf("it's another device now: %s, and was %s", back.GetDeviceId(), hit.GetDeviceId())
		case !i.holds(t, hit.GetDeviceId(), h.ip):
			return errors.New("it doesn't have its address")
		}
		if slow {
			_, err = i.happened(t, "device.returned", hit.GetDeviceId(), start)
		}
		return err
	})
}

// Two hosts that use one address are a conflict. There's an event about both, and an alert right away.
func TestTwoHostsWithOneAddress(t *testing.T) {
	t.Parallel()
	i, desk := installed(t), hosts["desk"]
	victim, err := i.find(t, "ip:"+desk.ip)
	if err != nil {
		t.Fatal(err)
	}
	intruder, err := i.find(t, "ip:"+hosts["intruder"].ip)
	if err != nil {
		t.Fatal(err)
	}
	alerts, start := i.hear(t, alert.IPConflict, i.site), time.Now() // it listens before there's anything to hear
	tell(t, "intruder", "address?add="+desk.ip+"/24")
	again := time.Time{}
	eventually(t, "the conflict is noticed", 2*time.Minute, func() error {
		if time.Since(again) > 10*time.Second { // it takes two sweeps that both of them answer
			i.collect(t)
			again = time.Now()
		}
		var e *apiv1.Event
		var about string
		for _, d := range []string{victim.GetDeviceId(), intruder.GetDeviceId()} {
			got, err := i.happened(t, "device.ip_conflict", d, start)
			if err == nil {
				e, about = got, d
			}
		}
		if e == nil {
			return errors.New("there's no event device.ip_conflict")
		}
		conflict := e.GetIpConflict()
		all := []string{about}
		for _, o := range conflict.GetOthers() {
			all = append(all, o.GetId())
		}
		if conflict.GetIp() != desk.ip || !slices.Contains(all, victim.GetDeviceId()) || !slices.Contains(all, intruder.GetDeviceId()) {
			return fmt.Errorf("the event isn't about %s and both devices: %v", desk.ip, e)
		}
		return nil
	})
	alerts.about(t, "there's an alert about the conflict", map[string]any{"ip": desk.ip})
	eventually(t, "the address is shown as contested", 30*time.Second, func() error {
		for _, d := range []string{victim.GetDeviceId(), intruder.GetDeviceId()} {
			for _, b := range call(t, i.devices.GetDevice, &apiv1.GetDeviceRequest{DeviceId: d}).GetDevice().GetBindings() {
				if b.GetIp() == desk.ip && b.GetContested() {
					return nil
				}
			}
		}
		return errors.New("neither of the devices' pages says so")
	})
}
