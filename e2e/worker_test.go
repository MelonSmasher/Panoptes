//go:build e2e

package e2e

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// A worker finds out what a host runs, and search finds the host by it. What's excluded isn't
// touched: a host that was excluded before gets nothing at all, and one that's excluded in the
// middle of a scan gets nothing any more soon after. The same goes for what the firewall guard on the
// worker's host doesn't let it into, and people hear why.
func TestWorker(t *testing.T) {
	t.Parallel()
	i := installed(t)
	nas, err := i.find(t, "ip:"+hosts["nas"].ip)
	if err != nil {
		t.Fatal(err)
	}
	vault, err := i.find(t, "ip:"+hosts["vault"].ip)
	if err != nil {
		t.Fatal(err)
	}
	call(t, i.settings.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: hosts["vault"].ip, Reason: "nobody may touch it"})
	i.cantScan(t, nas.GetDeviceId(), "no worker")
	// The other tests take hosts off the network, and a scan of one that isn't there takes minutes.
	// So the worker gets to do nothing but what this is about.
	for name, h := range hosts {
		if name == "nas" || name == "vault" || name == "speaker" {
			continue
		}
		device, err := i.find(t, fmt.Sprintf("mac:%q", h.mac))
		if err != nil {
			t.Fatal(err)
		}
		i.dontScan(t, device.GetDeviceId())
	}

	i.addWorker(t, "scanner")
	i.cantScan(t, vault.GetDeviceId(), "excluded")
	i.guarded(t, "speaker")
	t.Run("at once", func(t *testing.T) { // which waits for both
		t.Run("a new device", func(t *testing.T) {
			t.Parallel()
			i.newDatabase(t)
		})
		t.Run("the nas", func(t *testing.T) {
			t.Parallel()
			i.scanNAS(t, nas.GetDeviceId())
			if slow { // it takes two minutes until it's sure that nothing comes any more
				i.excludeWhileScanning(t, "nas")
			}
		})
	})
	if n := contacts(t, "nas"); n == 0 {
		t.Error("the nas says that the worker was never there, so what the others say is worth nothing")
	}
	for name, why := range map[string]string{"vault": "excluded", "printer": "switched off", "speaker": "behind the guard"} {
		if n := contacts(t, name); n != 0 {
			t.Errorf("the worker has sent %d packets to the %s, which is %s", n, name, why)
		}
	}
}

// guarded has a host scanned that the guard on the worker's host keeps it away from. That's no scan in which
// nobody answered: it says why, and so does the range.
func (i *installation) guarded(t *testing.T, name string) {
	t.Helper()
	device, err := i.find(t, "ip:"+hosts[name].ip)
	if err != nil {
		t.Fatal(err)
	}
	call(t, i.scans.ScanNow, &apiv1.ScanNowRequest{DeviceId: device.GetDeviceId()})
	eventually(t, "the scan of the "+name+" was refused because of the guard", time.Minute, func() error {
		scans := i.scansOf(t, device.GetDeviceId())
		if len(scans) != 1 || scans[0].GetLastOutcome() != apiv1.ScanOutcome_SCAN_OUTCOME_REFUSED || scans[0].GetLastSilent() || len(scans[0].GetLastRefused()) != 1 {
			return fmt.Errorf("its scans are %v", scans)
		}
		if r := scans[0].GetLastRefused()[0]; r.GetIp() != hosts[name].ip || r.GetReason() != apiv1.ScanRefusal_SCAN_REFUSAL_GUARDED {
			return fmt.Errorf("it was refused with %v", r)
		}
		return nil
	})
	for _, r := range call(t, i.settings.GetSettings, &apiv1.GetSettingsRequest{}).GetRanges() {
		if r.GetSettings().GetCidr() != "192.0.2.0/24" {
			continue
		}
		p := r.GetPortScan()
		if p.GetState() != apiv1.PortScan_STATE_PARTLY || p.GetWorker().GetName() != "scanner" || p.GetChange().GetHost() != "lab" {
			t.Errorf("the range says %v", p)
		}
		return
	}
	t.Error("the lab's range isn't there")
}

// scanNAS has the nas scanned, and then once more after a port has opened.
func (i *installation) scanNAS(t *testing.T, nas string) {
	t.Helper()
	call(t, i.scans.ScanNow, &apiv1.ScanNowRequest{DeviceId: nas})
	// The vault has the same page, so there would be two if it had been scanned.
	for _, query := range []string{"port:80 source:active", "product:nginx", `http.title:"Lab storage"`} {
		eventually(t, query+" finds the nas", 2*time.Minute, func() error {
			hit, err := i.find(t, query)
			if err != nil {
				return fmt.Errorf("%w; its scans are %v", err, i.scansOf(t, nas))
			}
			if hit.GetDeviceId() != nas {
				return errors.New("it finds another device: " + hit.GetDeviceId())
			}
			return nil
		})
	}
	eventually(t, "the scan is complete", time.Minute, func() error {
		for _, s := range i.scansOf(t, nas) {
			if s.GetLastOutcome() == apiv1.ScanOutcome_SCAN_OUTCOME_COMPLETE && s.GetLastWorker().GetName() == "scanner" {
				return nil
			}
		}
		return fmt.Errorf("its scans are %v", i.scansOf(t, nas))
	})

	i.screenshot(t, "nas", "sign in")

	// What was there at the first scan is no news, and what opens after that is.
	opened := i.hear(t, alert.NewService, i.site)
	tell(t, "nas", "open?port=23&as=console")
	call(t, i.scans.ScanNow, &apiv1.ScanNowRequest{DeviceId: nas})
	opened.about(t, "there's an alert about the port that has opened", map[string]any{"ip": hosts["nas"].ip, "port": 23, "transport": "tcp"})
	for _, a := range opened.all() { // the ports of a new device can come in a digest
		if a.Event != nil && fmt.Sprint(a.Event.Details["port"]) != "23" {
			t.Errorf("there's an alert about a port that isn't news: %s", a.Title)
		}
	}
}

// newDatabase plugs in a host with a database that's open to anyone. Nobody has to ask for a scan, and
// whoever wants to hear of such databases does so right away, although it's the first scan of the host.
func (i *installation) newDatabase(t *testing.T) {
	t.Helper()
	const ip = "192.0.2.22" // as compose.yaml has it
	alerts, again := i.hear(t, alert.OpenDatabase, i.site), time.Time{}
	tell(t, "cache", "open?port=6379&as=redis")
	tell(t, "cache", "up")
	eventually(t, "the new device is found", time.Minute, func() error {
		if time.Since(again) > 5*time.Second {
			i.collect(t)
			again = time.Now()
		}
		_, err := i.find(t, "ip:"+ip)
		return err
	})
	e := alerts.about(t, "there's an alert about its database", map[string]any{"ip": ip, "port": 6379, "protocol": "redis"})
	if e.Device == nil || !slices.ContainsFunc(e.Device.MACs, func(m alert.MAC) bool { return m.MAC == "00:11:32:00:00:23" }) {
		t.Errorf("the alert isn't about the new device: %+v", e)
	}
}

// excludeWhileScanning has a host scanned at every port, which takes several minutes, and excludes
// it in the middle of that. Eyes leave it alone too from then on, so no other test may need it.
func (i *installation) excludeWhileScanning(t *testing.T, name string) {
	t.Helper()
	device, err := i.find(t, "ip:"+hosts[name].ip)
	if err != nil {
		t.Fatal(err)
	}
	finished := func() (at time.Time) { // when the last scan was over
		for _, s := range i.scansOf(t, device.GetDeviceId()) {
			if f := s.GetLastFinishedAt().AsTime(); f.After(at) {
				at = f
			}
		}
		return at
	}
	// What the scan before has found so far can be known already while it's still going on.
	// One that was asked for during another is in the queue for a moment, and would be taken for the long one.
	eventually(t, "the scan before is over", 2*time.Minute, func() error {
		scans := i.scansOf(t, device.GetDeviceId())
		if slices.ContainsFunc(scans, func(s *apiv1.DeviceScan) bool {
			return s.GetState() == apiv1.ScanState_SCAN_STATE_UNDERWAY ||
				s.GetState() == apiv1.ScanState_SCAN_STATE_PLANNED && !s.GetDueAt().AsTime().After(time.Now())
		}) {
			return fmt.Errorf("the scans are %v", scans)
		}
		return nil
	})
	call(t, i.scans.UpdateScanSettings, &apiv1.UpdateScanSettingsRequest{DeviceId: device.GetDeviceId(), Settings: &apiv1.ScanSettings{AllPorts: true}})
	earlier := finished()
	call(t, i.scans.ScanNow, &apiv1.ScanNowRequest{DeviceId: device.GetDeviceId()})
	before := contacts(t, name)
	const underway = 2000 // more than the usual ports
	eventually(t, "the long scan is underway", 2*time.Minute, func() error {
		if n := contacts(t, name) - before; n < underway {
			return fmt.Errorf("it has had %d packets", n)
		}
		return nil
	})
	if at := finished(); at.After(earlier) {
		t.Errorf("the long scan was over at %s, before anybody excluded the host", at)
	}
	call(t, i.settings.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: hosts[name].ip})
	// A worker has to hear of an exclusion within dial.MaxAge, or stop by itself, and whatever it had begun
	// by then takes a few seconds more. A pause before that says nothing: scans have those.
	const promised, polling, longer = dial.MaxAge + 20*time.Second, 2 * time.Second, 15 * time.Second
	excluded := time.Now()
	last, at := contacts(t, name), excluded
	for time.Since(excluded) < promised+longer {
		time.Sleep(500 * time.Millisecond)
		if n := contacts(t, name); n != last {
			last, at = n, time.Now()
		}
	}
	took := at.Sub(excluded).Round(100 * time.Millisecond)
	if took > promised+polling {
		t.Errorf("the host still got packets %s after it was excluded", took)
	}
	t.Logf("it had its last packet %s after it was excluded, the %dth of the scan", took, last-before)
	if !finished().After(earlier) {
		t.Errorf("the scan is still underway: %v", i.scansOf(t, device.GetDeviceId()))
	}
	i.cantScan(t, device.GetDeviceId(), "excluded")
}

// dontScan has workers leave a device alone. Unlike an exclusion, that's nothing to the eyes.
func (i *installation) dontScan(t *testing.T, device string) {
	t.Helper()
	call(t, i.scans.UpdateScanSettings, &apiv1.UpdateScanSettingsRequest{DeviceId: device, Settings: &apiv1.ScanSettings{Off: true}})
}

// addWorker adds a worker for the site's address space, and enrolls it with the command that's run
// on a worker's host.
func (i *installation) addWorker(t *testing.T, name string) {
	t.Helper()
	i.addWorkerAt(t, name, "/var/lib/panoptes-worker")
}

// addWorkerAt adds one that's only for some sites. dir is where it keeps its state.
func (i *installation) addWorkerAt(t *testing.T, name, dir string, sites ...string) {
	t.Helper()
	var spaces []string
	for _, site := range call(t, i.settings.GetSettings, &apiv1.GetSettingsRequest{}).GetSites() {
		if site.GetSiteId() == i.site {
			spaces = append(spaces, site.GetAddressSpace().GetId())
		}
	}
	made := sure(t, i, i.workers.CreateWorker, &apiv1.CreateWorkerRequest{Name: name, AddressSpaceIds: spaces, SiteIds: sites})
	eventually(t, "the worker has enrolled", 30*time.Second, func() error {
		cmd := exec.CommandContext(t.Context(), "panoptes-worker", "enroll", "--server", made.GetToken().GetServerUrl(), "--token", "-")
		cmd.Env = append(os.Environ(), "PANOPTES_STATE_DIR="+dir)
		cmd.Stdin = strings.NewReader(made.GetToken().GetSecret() + "\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	})
	eventually(t, "the worker is online", 90*time.Second, func() error {
		for _, w := range call(t, i.workers.ListWorkers, &apiv1.ListWorkersRequest{}).GetWorkers() {
			if w.GetWorkerId() == made.GetWorker().GetWorkerId() && w.GetState() != apiv1.WorkerState_WORKER_STATE_ONLINE {
				return fmt.Errorf("it's %v", w)
			}
		}
		return nil
	})
}

func (i *installation) scansOf(t *testing.T, device string) []*apiv1.DeviceScan {
	t.Helper()
	return call(t, i.scans.GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: device}).GetScans()
}

// cantScan checks that nobody can have a device scanned, and that it says why.
func (i *installation) cantScan(t *testing.T, device, why string) {
	t.Helper()
	_, err := i.scans.ScanNow(t.Context(), connect.NewRequest(&apiv1.ScanNowRequest{DeviceId: device}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), why) {
		t.Errorf("asking for a scan: %v, want to hear about %q", err, why)
	}
}

// contacts returns how many packets one of the lab's hosts has had from the worker.
func contacts(t *testing.T, host string) int {
	t.Helper()
	return contactsFrom(t, host, hosts["scanner"].ip)
}

func contactsFrom(t *testing.T, host, ip string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+host+":8099/contacts?from="+ip, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(string(body))
	if err != nil {
		t.Fatalf("%s: %s: %v", host, resp.Status, err)
	}
	return n
}
