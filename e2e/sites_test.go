//go:build e2e

package e2e

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// These are for e2e/lifecycle/sites.sh. They go by turns with what it does to the containers. The lab is one site, the mill is the other, and
// each has a worker that's only for it. e2e/lifecycle/sites.yaml says who's there.

const (
	labWorker, millWorker     = "scanner", "mill-scanner"
	labWorkerIP, millWorkerIP = "192.0.2.18", "203.0.113.18"
)

// The devices that get scanned, and which of the lab's hosts play them. Everybody else is switched off, since a scan of one that isn't there
// takes minutes.
var scanned = map[string]struct {
	mac string
	ips []string
	// worker is the only one that may do it. Empty: either one may, each only at its own address.
	worker string
}{
	"nas":      {"00:11:32:00:00:21", []string{"192.0.2.20"}, labWorker},
	"mill-nas": {"00:11:32:00:00:25", []string{"203.0.113.20"}, millWorker},
	"both":     {"00:11:32:00:00:24", []string{"192.0.2.24", "203.0.113.24"}, ""},
}

func stage(t *testing.T, name string) {
	t.Helper()
	if lifecycle != name {
		t.Skip("this isn't an installation with two sites, or not its turn")
	}
}

// atMill returns the ID of the second site.
func (i *installation) atMill(t *testing.T) string {
	t.Helper()
	for _, s := range call(t, i.settings.GetSettings, &apiv1.GetSettingsRequest{}).GetSites() {
		if s.GetName() == "Mill" {
			return s.GetSiteId()
		}
	}
	t.Fatal("there's no second site")
	return ""
}

// nobodyStrayed checks that neither worker has sent anything to where the other one's site would be. What arrives there is counted by the decoys,
// and by the hosts themselves in case there is a way after all.
func nobodyStrayed(t *testing.T, when string) {
	t.Helper()
	for _, c := range []struct{ host, from string }{
		{"decoy", labWorkerIP}, {"mill-nas", labWorkerIP}, {"mill-both", labWorkerIP},
		{"mill-decoy", millWorkerIP}, {"nas", millWorkerIP}, {"both", millWorkerIP},
	} {
		if n := contactsFrom(t, c.host, c.from); n != 0 {
			t.Errorf("%s: %s has had %d packets from %s, which is at the other site", when, c.host, n, c.from)
		}
	}
	// Whoever gets a job that isn't for it refuses it, or its host's firewall guard makes it do so.
	var refused int
	if err := connectToDatabase(t).QueryRow(t.Context(), `SELECT count(*) FROM enrichment_jobs WHERE outcome = 'refused'`).Scan(&refused); err != nil || refused != 0 {
		t.Errorf("%s: %d jobs were refused, %v", when, refused, err)
	}
	t.Logf("%s: the own devices have had %d and %d packets from the lab's worker, and %d and %d from the mill's; the decoys none", when,
		contactsFrom(t, "nas", labWorkerIP), contactsFrom(t, "both", labWorkerIP), contactsFrom(t, "mill-nas", millWorkerIP), contactsFrom(t, "mill-both", millWorkerIP))
}

// TestSitesbefore makes the second site, and has everybody leave the decoys' own addresses alone. So whatever they get was meant for the other site.
func TestSitesbefore(t *testing.T) {
	stage(t, "sitesbefore")
	i := signIn(t)
	var space string
	for _, s := range call(t, i.settings.GetSettings, &apiv1.GetSettingsRequest{}).GetSites() {
		if s.GetSiteId() == i.site {
			space = s.GetAddressSpace().GetId()
		}
	}
	call(t, i.settings.CreateSite, &apiv1.CreateSiteRequest{Name: "Mill", AddressSpaceId: space})
	for _, ip := range []string{"192.0.2.30", "203.0.113.30"} {
		call(t, i.settings.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: ip, Reason: "it's a decoy"})
	}
}

// TestSitesbegin has the devices of both sites found, and then lets the workers in. Each does its own, by itself and when somebody asks.
func TestSitesbegin(t *testing.T) {
	stage(t, "sitesbegin")
	i := signIn(t)
	mill := i.atMill(t)
	for n := 1; n < 30; n++ {
		tell(t, "decoy", fmt.Sprintf("address?add=203.0.113.%d/32", n))
		tell(t, "mill-decoy", fmt.Sprintf("address?add=192.0.2.%d/32", n))
	}

	other := *i
	other.eye = i.enroll(t, "millrace", mill, "/var/lib/panoptes-mill")
	r := call(t, i.settings.GetSettings, &apiv1.GetSettingsRequest{}).GetAttachedDefaults()
	r.EyeId, r.Cidr = other.eye, "203.0.113.0/24"
	a := r.GetAttached()
	a.Interface, a.SweepMinutes, a.RefreshMinutes, a.AskMinutes, a.NeighborTableMinutes = "vlan40", 1, 1, 1, 1
	call(t, i.settings.CreateRange, &apiv1.CreateRangeRequest{Settings: r})
	eventually(t, "the mill's eye has its config, and collects", time.Minute, func() error {
		eye := call(t, i.eyes.GetEye, &apiv1.GetEyeRequest{EyeId: other.eye}).GetEye()
		if eye.GetNewestConfigVersion() == 0 || eye.GetAppliedConfigVersion() != eye.GetNewestConfigVersion() || eye.GetState() != apiv1.EyeState_EYE_STATE_ONLINE || len(eye.GetStatus().GetCollectors()) == 0 {
			return fmt.Errorf("the eye is %s, goes by config %d, the newest is %d, and its problems are %q", eye.GetState(), eye.GetAppliedConfigVersion(), eye.GetNewestConfigVersion(), eye.GetProblems())
		}
		return nil
	})

	again := time.Time{}
	for name, d := range scanned {
		eventually(t, name+" is found with all of its addresses", 3*time.Minute, func() error {
			if time.Since(again) > 5*time.Second {
				i.collect(t)
				other.collect(t)
				again = time.Now()
			}
			for _, ip := range d.ips {
				if _, err := i.find(t, fmt.Sprintf("mac:%q ip:%s", d.mac, ip)); err != nil {
					return err
				}
			}
			return nil
		})
	}
	eventually(t, "the worker's host at the mill is found", time.Minute, func() error {
		_, err := i.find(t, "ip:"+millWorkerIP)
		return err
	})
	for _, hit := range call(t, i.search.Search, &apiv1.SearchRequest{Query: "net:192.0.2.0/24 OR net:203.0.113.0/24", PageSize: 100}).GetHits() {
		ours := false
		for _, d := range scanned {
			ours = ours || slices.Contains(hit.GetMacs(), d.mac)
		}
		if !ours {
			i.dontScan(t, hit.GetDeviceId())
		}
	}

	i.addWorkerAt(t, labWorker, "/var/lib/panoptes-worker", i.site)
	i.addWorkerAt(t, millWorker, "/var/lib/panoptes-mill-worker", mill)
	i.round(t, "the ordinary round")
	i.askAll(t, "the scans that somebody asked for")
}

// idAt returns the ID of one of the devices that get scanned.
func (i *installation) idAt(t *testing.T, name string) string {
	t.Helper()
	hit, err := i.find(t, fmt.Sprintf("mac:%q", scanned[name].mac))
	if err != nil {
		t.Fatal(err)
	}
	return hit.GetDeviceId()
}

// round has every device due, as if its time had come, and waits until each has been scanned by whoever may.
func (i *installation) round(t *testing.T, when string) {
	t.Helper()
	start := i.due(t)
	i.done(t, when, start, scannedNames()...)
}

// due has the devices due right now, and returns the time of that.
func (i *installation) due(t *testing.T) (start time.Time) {
	t.Helper()
	conn := connectToDatabase(t)
	if err := conn.QueryRow(t.Context(), `SELECT clock_timestamp()`).Scan(&start); err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for name := range scanned {
		ids = append(ids, i.idAt(t, name))
	}
	if _, err := conn.Exec(t.Context(), `UPDATE enrichment_schedule SET due_at = now() WHERE device_id = ANY ($1)`, ids); err != nil {
		t.Fatal(err)
	}
	return start
}

func scannedNames() (list []string) {
	for name := range scanned {
		list = append(list, name)
	}
	slices.Sort(list)
	return list
}

// askAll does the same with "Scan now".
func (i *installation) askAll(t *testing.T, when string) {
	t.Helper()
	start := time.Now()
	for _, name := range scannedNames() {
		call(t, i.scans.ScanNow, &apiv1.ScanNowRequest{DeviceId: i.idAt(t, name)})
	}
	i.done(t, when, start, scannedNames()...)
}

func (i *installation) done(t *testing.T, when string, start time.Time, names ...string) {
	t.Helper()
	for _, name := range names {
		id := i.idAt(t, name)
		eventually(t, when+": "+name+" is scanned", 5*time.Minute, func() error {
			for _, s := range i.scansOf(t, id) {
				if s.GetLastOutcome() != apiv1.ScanOutcome_SCAN_OUTCOME_COMPLETE || !s.GetLastFinishedAt().AsTime().After(start) {
					continue
				}
				if by, want := s.GetLastWorker().GetName(), scanned[name].worker; want != "" && by != want {
					t.Errorf("%s: %s was scanned by %s, want %s", when, name, by, want)
				}
				if name == "both" && len(s.GetElsewhere()) != 1 {
					t.Errorf("%s: the page of %s says that %v is at the other site, want one address", when, name, s.GetElsewhere())
				}
				return nil
			}
			return fmt.Errorf("its scans are %v", i.scansOf(t, id))
		})
	}
	nobodyStrayed(t, when)
}

// aWhile is how long nothing may happen for. A round comes every few seconds, and a job is at its worker in a moment.
const aWhile = 75 * time.Second

// nobodyScansTheMill checks that the mill's device waits, however long it has been due and whoever asks for it, and that its page and the range say so.
func (i *installation) nobodyScansTheMill(t *testing.T, when string, since time.Duration) {
	t.Helper()
	start := i.due(t)
	id := i.idAt(t, "mill-nas")
	if _, err := i.scans.ScanNow(t.Context(), connect.NewRequest(&apiv1.ScanNowRequest{DeviceId: id})); err != nil {
		t.Errorf("%s: nobody can ask for a scan that waits: %v", when, err)
	}
	i.done(t, when, start, "nas") // the lab's worker isn't in anybody's way
	conn := connectToDatabase(t)
	for end := time.Now().Add(aWhile); time.Now().Before(end); time.Sleep(time.Second) {
		var n int
		if err := conn.QueryRow(t.Context(), `SELECT count(*) FROM enrichment_jobs WHERE device_id = $1 AND issued_at >= $2`, id, start).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("%s: %d jobs were given out for a device at the mill", when, n)
		}
	}
	nobodyStrayed(t, when)

	for _, s := range i.scansOf(t, id) {
		if s.GetState() != apiv1.ScanState_SCAN_STATE_PLANNED || s.GetWaitsFor().GetName() != millWorker || time.Since(s.GetWaitsSince().AsTime()) < since {
			t.Errorf("%s: the device's page says %v, want that it has been waiting for its worker for more than %s", when, s, since)
		}
	}
	for _, r := range call(t, i.settings.GetSettings, &apiv1.GetSettingsRequest{}).GetRanges() {
		want := apiv1.PortScan_STATE_SCANNED
		if r.GetSettings().GetCidr() == "203.0.113.0/24" {
			want = apiv1.PortScan_STATE_WORKER_OFFLINE
		}
		if r.GetSettings().GetAttached() != nil && r.GetPortScan().GetState() != want {
			t.Errorf("%s: the range %s says %v, want %s", when, r.GetSettings().GetCidr(), r.GetPortScan(), want)
		}
	}
}

// longAgo has time pass, for one worker or for all of them: they were let in and last heard 70 minutes earlier than they were. An hour is what the
// center waits for a site's own worker. It goes by these times and by nothing else, so that's the same as an hour without a word.
func longAgo(t *testing.T, name string) {
	t.Helper()
	conn := connectToDatabase(t)
	for _, sql := range []string{
		`UPDATE workers SET checked_at = checked_at - interval '70 minutes', joined_at = joined_at - interval '70 minutes' WHERE $1 IN ('', name)`,
		`UPDATE worker_keys k SET enrolled_at = k.enrolled_at - interval '70 minutes' FROM workers w WHERE w.org_id = k.org_id AND w.worker_id = k.worker_id AND $1 IN ('', w.name)`,
	} {
		if done, err := conn.Exec(t.Context(), sql, name); err != nil || done.RowsAffected() == 0 {
			t.Fatal(done, err)
		}
	}
}

// TestSitesaway: the mill's worker has stopped, and an hour goes by.
func TestSitesaway(t *testing.T) {
	stage(t, "sitesaway")
	i := signIn(t)
	i.offline(t, millWorker)
	i.nobodyScansTheMill(t, "the mill's worker has just gone", time.Minute)
	longAgo(t, millWorker)
	i.nobodyScansTheMill(t, "the mill's worker has been away for more than an hour", time.Hour)
}

// offline waits until a worker counts as gone. Up to two minutes after its last word, its site's jobs still go out, for it alone.
func (i *installation) offline(t *testing.T, name string) {
	t.Helper()
	eventually(t, name+" is offline", 4*time.Minute, func() error {
		for _, w := range call(t, i.workers.ListWorkers, &apiv1.ListWorkersRequest{}).GetWorkers() {
			if w.GetName() == name && w.GetState() == apiv1.WorkerState_WORKER_STATE_OFFLINE && time.Since(w.GetLastHeardAt().AsTime()) > 125*time.Second {
				return nil
			}
		}
		return errors.New("it isn't yet")
	})
}

// TestSiteshour: nobody is at the center, and an hour goes by, in which it hears nobody.
func TestSiteshour(t *testing.T) {
	stage(t, "siteshour")
	longAgo(t, "")
}

// TestSitesalone: the center is back, and hears only the lab's worker at first.
func TestSitesalone(t *testing.T) {
	stage(t, "sitesalone")
	i := signIn(t)
	i.nobodyScansTheMill(t, "the center was away, and the mill's worker isn't back yet", time.Hour)
}

// TestSitesback: the mill's worker is there again, and does what has been waiting.
func TestSitesback(t *testing.T) {
	stage(t, "sitesback")
	i := signIn(t)
	i.round(t, "everybody is back")
	i.askAll(t, "everybody is back, and somebody asks")
}

// TestSitesnoticed has the lab's worker do the mill as well, which it can't reach. It runs into the decoy then, or else the decoys' silence so far has
// said nothing.
func TestSitesnoticed(t *testing.T) {
	stage(t, "sitesnoticed")
	i := signIn(t)
	nobodyStrayed(t, "up to the end")
	for _, w := range call(t, i.workers.ListWorkers, &apiv1.ListWorkersRequest{}).GetWorkers() {
		if w.GetName() != labWorker {
			continue
		}
		var spaces []string
		for _, s := range w.GetAddressSpaces() {
			spaces = append(spaces, s.GetId())
		}
		sure(t, i, i.workers.UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: w.GetWorkerId(), Name: w.GetName(), AddressSpaceIds: spaces, Sites: &apiv1.WorkerSites{SiteIds: []string{i.site, i.atMill(t)}}})
	}
	call(t, i.scans.ScanNow, &apiv1.ScanNowRequest{DeviceId: i.idAt(t, "mill-nas")})
	eventually(t, "the decoy notices a worker that goes to the wrong site", 3*time.Minute, func() error {
		if contactsFrom(t, "decoy", labWorkerIP) == 0 {
			return errors.New("it has had nothing")
		}
		return nil
	})
}
