package eye

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/eye/outbox"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/snmp"
	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/rules"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

const (
	snmpFDB        = envelopev1.Method_METHOD_SNMP_FDB
	snmpInterfaces = envelopev1.Method_METHOD_SNMP_INTERFACES
	snmpAddresses  = envelopev1.Method_METHOD_SNMP_ADDRESSES
	snmpNeighbors  = envelopev1.Method_METHOD_SNMP_NEIGHBORS
	snmpLLDP       = envelopev1.Method_METHOD_SNMP_LLDP

	// hush is in every secret here, and must never be in anything that anyone can read.
	hush = "hush-hush"
)

// infra is a device that's read over SNMPv3.
func infra(id, address string) *enrollv1.InfrastructureDevice {
	return &enrollv1.InfrastructureDevice{
		InfrastructureDeviceId: id, AddressSpaceId: "home", Ip: netip.MustParseAddr(address).AsSlice(), Profile: enrollv1.SnmpProfile_SNMP_PROFILE_AUTO,
		Credentials: &enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_User{User: &enrollv1.SnmpUser{
			Name:         "reader",
			AuthProtocol: enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA256, AuthPassphrase: hush + " auth",
			PrivProtocol: enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES128, PrivPassphrase: hush + " priv",
		}}},
	}
}

func TestDevicesInAPlan(t *testing.T) {
	t.Parallel()
	router := infra("router", "192.0.2.1")
	router.Port, router.Profile, router.CarefulNeighbors = 1161, enrollv1.SnmpProfile_SNMP_PROFILE_CISCO_IOS, enrollv1.CarefulNeighbors_CAREFUL_NEIGHBORS_ANYWAY
	router.PortHealth, router.KnownMaker = true, "Synology"
	router.Vrfs = []*enrollv1.SnmpVrf{{Name: "guests", Context: "vrf-guests", Community: hush + " guests"}}
	router.Schedules = []*enrollv1.Schedule{every(snmpFDB, 10*time.Minute), off(envelopev1.Method_METHOD_SNMP_CDP), {Method: snmpInterfaces}}
	old := infra("old", "2001:db8::2")
	old.Credentials = &enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_Community{Community: &enrollv1.SnmpCommunity{Community: hush}}}
	old.CarefulNeighbors = enrollv1.CarefulNeighbors_CAREFUL_NEIGHBORS_NEVER
	elsewhere := infra("elsewhere", "198.51.100.7")
	elsewhere.CarefulNeighbors, elsewhere.KnownMaker = 9, "somebody whom only a newer eye knows"
	elsewhere.AddressSpaceId = "dmz"

	// Its credentials come later, and that's no problem.
	soon := infra("soon", "192.0.2.8")
	soon.Credentials, soon.CredentialsPending = nil, true

	bad := map[string]*enrollv1.InfrastructureDevice{}
	wrong := func(id, message string, change func(*enrollv1.InfrastructureDevice)) *enrollv1.InfrastructureDevice {
		d := infra(id, "192.0.2.50")
		change(d)
		bad[message] = d
		return d
	}
	cfg := &enrollv1.EyeConfig{
		Version: 7,
		InfrastructureDevices: []*enrollv1.InfrastructureDevice{
			wrong("lost", "enter them again", func(d *enrollv1.InfrastructureDevice) { d.Credentials = nil }),
			wrong("withheld", "nobody has let in this eye", func(d *enrollv1.InfrastructureDevice) { d.Credentials, d.CredentialsWithheld = nil, true }),
			wrong("contested", "doesn't send the device's login, because two devices have its address", func(d *enrollv1.InfrastructureDevice) {
				d.Credentials, d.WithheldBecause = nil, "two devices have its address"
			}),
			router, soon, old, infra("excluded", "198.51.100.7"), elsewhere,
			wrong("nowhere", "isn't an address", func(d *enrollv1.InfrastructureDevice) { d.Ip = []byte{1, 2} }),
			wrong("port", "with the port 70000", func(d *enrollv1.InfrastructureDevice) { d.Port = 70000 }),
			wrong("unguarded", "interface eno9 isn't guarded", func(d *enrollv1.InfrastructureDevice) { d.Ip = []byte{203, 0, 113, 9} }),
			wrong("auth", "how this device authenticates", func(d *enrollv1.InfrastructureDevice) { d.Credentials.GetUser().AuthProtocol = 99 }),
			wrong("profile", "doesn't know the profile", func(d *enrollv1.InfrastructureDevice) { d.Profile = 99 }),
			wrong("hasty", "can't run every 1s", func(d *enrollv1.InfrastructureDevice) {
				d.Schedules = []*enrollv1.Schedule{every(snmpFDB, time.Second)}
			}),
			wrong("short", "passphrase", func(d *enrollv1.InfrastructureDevice) { d.Credentials.GetUser().AuthPassphrase = "hush" }),
			infra("last", "192.0.2.3"),
		},
		Exclusions: []*enrollv1.Exclusion{{AddressSpaceId: proto.String("home"), Prefix: ipPrefix("198.51.100.0/24")}},
	}
	around := office()
	around.Egress = map[netip.Addr]string{netip.MustParseAddr("192.0.2.1"): "vlan30", netip.MustParseAddr("192.0.2.3"): "eno1", netip.MustParseAddr("203.0.113.9"): "eno9"}
	p := mustPlan(t, cfg, around)

	var ids []string
	for _, d := range p.snmp.Devices {
		ids = append(ids, d.ID)
	}
	if want := []string{"router", "old", "excluded", "elsewhere", "last"}; !slices.Equal(ids, want) {
		t.Fatalf("it reads %q, want %q", ids, want)
	}
	if p.snmp.Version != 7 || !slices.Equal(p.uses, []string{"eno1", "vlan30"}) {
		t.Errorf("it's version %d, and needs the guard for %q", p.snmp.Version, p.uses)
	}
	r := p.snmp.Devices[0]
	if r.Address != netip.MustParseAddrPort("192.0.2.1:1161") || r.Profile != snmp.ProfileCiscoIOS || len(r.VRFs) != 1 || r.VRFs[0].Context != "vrf-guests" ||
		len(r.Intervals) != 1 || r.Intervals[snmpFDB] != 10*time.Minute || !slices.Equal(r.Off, []envelopev1.Method{envelopev1.Method_METHOD_SNMP_CDP}) {
		t.Errorf("the router is %+v", r)
	}
	if u := r.Credentials.User; u == nil || u.Name != "reader" || u.Auth != snmp.AuthSHA256 || u.Priv != snmp.PrivAES128 ||
		!reflect.DeepEqual(u.AuthPassphrase, snmp.NewSecret(hush+" auth")) || !reflect.DeepEqual(u.PrivPassphrase, snmp.NewSecret(hush+" priv")) {
		t.Errorf("its user is %+v", u)
	}
	for n, want := range []snmp.Careful{snmp.CarefulAnyway, snmp.CarefulNever, snmp.CarefulAuto, snmp.CarefulNever, snmp.CarefulAuto} {
		if d := p.snmp.Devices[n]; d.Careful != want {
			t.Errorf("%s is asked for the neighbors that can harm it as %v, want %v", d.ID, d.Careful, want)
		} else if d.PortHealth != (n == 0) {
			t.Errorf("%s is asked how its ports are doing: %v", d.ID, d.PortHealth)
		} else if (d.KnownMaker == "Synology") != (n == 0) || n > 0 && d.KnownMaker != "" {
			t.Errorf("%s is known to be from %q", d.ID, d.KnownMaker)
		}
	}
	if o := p.snmp.Devices[1]; o.Credentials.User != nil || !reflect.DeepEqual(o.Credentials.Community, snmp.NewSecret(hush)) {
		t.Errorf("the old one's credentials are %+v", o.Credentials)
	}

	for message, d := range bad {
		id := d.GetInfrastructureDeviceId()
		if got := p.failed[collector{method: snmpSystem, device: id}]; !strings.Contains(got, message) {
			t.Errorf("about %s, it says %q, want something with %q", id, got, message)
		}
		if !slices.ContainsFunc(p.problems, func(p problem) bool { return p.device == id }) {
			t.Errorf("%s isn't among the problems", id)
		}
	}
	if len(p.problems) != len(bad) || len(p.failed) != len(bad) {
		t.Errorf("%d problems and %d failures, want %d", len(p.problems), len(p.failed), len(bad))
	}
	if !slices.Equal(p.waiting, []string{"soon"}) {
		t.Errorf("it waits for the credentials of %q", p.waiting)
	}
	if text := fmt.Sprintf("%v %+v %#v", p, p, p); strings.Contains(text, hush) {
		t.Error("the plan can be printed with secrets in it")
	}

	// The exclusion in home is for this address, and it's in dmz too. Nobody touches it then.
	poller, err := snmp.NewPoller(snmp.Options{Guard: func() error { return status.ErrMissing }, Report: func(snmp.Result) {}})
	if err != nil {
		t.Fatal(err)
	}
	if err := poller.Apply(p.snmp); err != nil {
		t.Fatalf("the poller doesn't take it: %v", err)
	}
	defer poller.Stop()
	for _, h := range poller.Health() {
		if want := h.Device == "excluded" || h.Device == "elsewhere"; h.Excluded != want {
			t.Errorf("%s is excluded: %v, want %v", h.Device, h.Excluded, want)
		}
	}
	if elsewhere := mustPlan(t, &enrollv1.EyeConfig{InfrastructureDevices: []*enrollv1.InfrastructureDevice{elsewhere}, Exclusions: cfg.Exclusions}, around); len(elsewhere.snmp.Exclude) != 0 {
		t.Errorf("an exclusion in another address space leaves out %v", elsewhere.snmp.Exclude)
	}

	// Nothing is read if it isn't clear what must not be touched.
	cfg.Exclusions = append(cfg.Exclusions, &enrollv1.Exclusion{})
	refused, err := makePlan(cfg, around)
	if err == nil || len(refused.snmp.Devices) > 0 || refused.failed[collector{method: snmpSystem, device: "router"}] == "" {
		t.Errorf("with an exclusion that makes no sense: %v, %v", refused.failed, err)
	}
}

// The poller is told what's scanned in a device's address space, but only if somebody has switched that on.
func TestWhatsScannedNearARouter(t *testing.T) {
	t.Parallel()
	dmz := infra("dmz", "198.51.100.7")
	dmz.AddressSpaceId = "dmz"
	lonely := infra("lonely", "198.51.100.8")
	lonely.AddressSpaceId = "nowhere"
	cfg := &enrollv1.EyeConfig{
		RoutedPacketsPerSecond: 50,
		Ranges:                 []*enrollv1.Range{attached("office", "home", "192.0.2.0/24", "vlan30"), routed("annex", "home", "10.1.0.0/24", "10.1.0.1"), attached("servers", "dmz", "10.2.0.0/24", "vlan40")},
		InfrastructureDevices:  []*enrollv1.InfrastructureDevice{infra("router", "192.0.2.1"), dmz, lonely},
	}
	around := office()
	if p := mustPlan(t, cfg, around); p.snmp.Scanned != nil {
		t.Errorf("without the setting, it's %v", p.snmp.Scanned)
	}
	around.RoutersEveryMinute = true
	want := map[string][]netip.Prefix{
		"router": {netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("10.1.0.0/24")},
		"dmz":    {netip.MustParsePrefix("10.2.0.0/24")},
	}
	if p := mustPlan(t, cfg, around); !reflect.DeepEqual(p.snmp.Scanned, want) {
		t.Errorf("it's %v, want %v", p.snmp.Scanned, want)
	} else if want := map[string][]netip.Addr{"router": {netip.MustParseAddr("10.1.0.1")}}; !reflect.DeepEqual(p.snmp.Anchors, want) {
		t.Errorf("they're reached by %v, want %v", p.snmp.Anchors, want)
	}
}

func TestTheStatusOfEachDevice(t *testing.T) {
	t.Parallel()
	p := plan{
		snmp: snmp.Config{Devices: []snmp.Device{{ID: "new"}, {ID: "good", Intervals: map[envelopev1.Method]time.Duration{snmpFDB: time.Hour}}, {ID: "gone"}, {ID: "careful"}, {ID: "excluded"}}},
		off:  []collector{{method: envelopev1.Method_METHOD_SNMP_CDP, device: "good"}},
		failed: map[collector]string{
			{method: snmpSystem, device: "broken"}: "enter them again",
		},
		waiting: []string{"soon"},
	}
	without := func(tables ...string) (list []*envelopev1.SnapshotError) {
		for _, table := range tables {
			list = append(list, &envelopev1.SnapshotError{Code: unsupported, Message: "the device doesn't have this table", Subject: proto.String(table)})
		}
		return list
	}
	why := func(message string) []*envelopev1.SnapshotError {
		return []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, Message: message}}
	}
	done := func(m envelopev1.Method, complete bool, errors ...*envelopev1.SnapshotError) snmp.MethodHealth {
		return snmp.MethodHealth{Method: m, Started: t0.Add(-time.Minute), Finished: t0, Complete: complete, Errors: errors}
	}
	health := []snmp.DeviceHealth{
		{Device: "new", Running: true},
		{Device: "good", Methods: []snmp.MethodHealth{done(snmpSystem, true), done(snmpInterfaces, true, why("no LAGs")...), done(snmpFDB, false, why("it stopped")...),
			done(snmpAddresses, true, without("ipAddrTable", "ipAddressTable")...), done(snmpNeighbors, true, append(without("atTable"), why("it stopped early")...)...),
			done(snmpLLDP, false, without("lldpRemTable")...)}},
		{Device: "gone", Failure: why("it doesn't answer")[0], Methods: []snmp.MethodHealth{done(snmpSystem, true), done(snmpFDB, true)}},
		{Device: "careful", Methods: []snmp.MethodHealth{done(snmpSystem, true), done(snmpAddresses, true, append(without("ipAddrTable"),
			&envelopev1.SnapshotError{Code: unsupported, Message: rules.NotAsked + "it can crash", Subject: proto.String("ipAddressTable")})...)}},
		{Device: "excluded", Excluded: true},
		{Device: "from the plan before"},
	}
	quick := done(snmpNeighbors, true)
	quick.Every = time.Minute
	health[1].Methods[4].Note = "it's a large one"
	health[2].Methods = append(health[2].Methods, quick)
	var r reporter
	got := r.collectors(p, collect.Health{}, health, t0)
	for _, want := range []struct {
		device  string
		method  envelopev1.Method
		state   eyev1.CollectorState
		message string
		every   time.Duration
	}{
		{"new", snmpSystem, stateOK, "", time.Hour},
		{"good", snmpSystem, stateOK, "", time.Hour},
		{"good", snmpInterfaces, stateWarning, "no LAGs", 15 * time.Minute},
		{"good", snmpFDB, stateError, "it stopped", time.Hour},
		// One that wasn't asked for may be there.
		{"careful", snmpAddresses, stateOK, "the device doesn't have ipAddrTable; not asked, because it can crash", time.Hour},
		// Hardly any device has them all.
		{"good", snmpAddresses, stateOK, "doesn't have ipAddrTable, ipAddressTable", time.Hour},
		{"good", snmpNeighbors, stateWarning, "it stopped early; the device doesn't have atTable; it's a large one", 5 * time.Minute},
		{"good", snmpLLDP, stateError, "doesn't have this table", 15 * time.Minute},
		{"good", envelopev1.Method_METHOD_SNMP_CDP, stateDisabled, "", 0},
		{"soon", snmpSystem, stateWarning, "waiting for credentials", 0},
		{"gone", snmpSystem, stateError, "it doesn't answer", time.Hour},
		{"gone", snmpFDB, stateError, "it doesn't answer", 5 * time.Minute},
		{"gone", snmpNeighbors, stateError, "it doesn't answer", time.Minute},
		{"excluded", snmpSystem, stateDisabled, "excluded", 0},
		{"broken", snmpSystem, stateError, "enter them again", 0},
	} {
		s := find(t, got, collector{method: want.method, device: want.device})
		if s.GetState() != want.state || !strings.Contains(s.GetMessage(), want.message) || want.message == "" && s.GetMessage() != "" ||
			s.GetInterval().AsDuration() != want.every || s.GetOnRange() || s.GetRunning() != (want.device == "new") {
			t.Errorf("%v of %s: %v", want.method, want.device, s)
		}
	}
	if len(got) != 16 {
		t.Errorf("it says %d things: %v", len(got), got)
	}
	if s := find(t, got, collector{method: snmpFDB, device: "good"}); !s.GetLastStartedAt().AsTime().Equal(t0.Add(-time.Minute)) || !s.GetLastFinishedAt().AsTime().Equal(t0) {
		t.Errorf("the last run was %v", s)
	}
	if c := configProblems([]problem{{device: "broken", message: "x"}}); c[0].GetInfrastructureDeviceId() != "broken" || c[0].RangeId != nil {
		t.Errorf("the problem is %v", c)
	}
}

// How a Nexus is read is told as it is. It's nothing to worry about, and it isn't a table that the switch doesn't have.
func TestHowANexusIsRead(t *testing.T) {
	t.Parallel()
	for _, how := range []string{
		strings.TrimSuffix(rules.ByVLAN, "; "), rules.ByVLAN + "it has 300 VLANs in use", rules.OnlyVLAN1 + "the switch doesn't list its VLANs", rules.NotAsked + "only the devices of VLAN 1 are read",
	} {
		state, message := methodState(snmp.MethodHealth{Method: snmpFDB, Finished: t0, Complete: true, Errors: []*envelopev1.SnapshotError{{Code: unsupported, Message: how, Subject: proto.String("vtpVlanTable")}}})
		if state != stateOK || message != how {
			t.Errorf("%q is told as %v, %q", how, state, message)
		}
	}
}

// fakeSwitches remembers the sweeps that it's told about.
type fakeSwitches struct {
	switches
	mu     sync.Mutex
	sweeps []snmp.Sweep
	near   []string // which devices the last one was about, if it wasn't the eye's own
	polls  []string // the devices that there are
}

func (f *fakeSwitches) AfterSweepNear(s snmp.Sweep, devices []string) {
	f.AfterSweep(s)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.near = devices
}

func (f *fakeSwitches) Health() []snmp.DeviceHealth {
	var out []snmp.DeviceHealth
	for _, id := range f.polls {
		out = append(out, snmp.DeviceHealth{Device: id, Excluded: id == "excluded"})
	}
	return out
}

func (f *fakeSwitches) AfterSweep(s snmp.Sweep) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sweeps = append(f.sweeps, s)
}

// askedNow remembers what somebody wants read now: a device and a method, or * for all devices.
type askedNow struct {
	fakeSwitches
	asked []string
}

func (f *askedNow) note(device string, methods []envelopev1.Method) {
	for _, m := range methods {
		f.asked = append(f.asked, device+" "+m.String())
	}
}

func (f *askedNow) PollNow(device string, methods ...envelopev1.Method) (started, already int, err error) {
	f.note(device, methods)
	return 1, 0, nil
}

func (f *askedNow) PollAll(methods ...envelopev1.Method) (started, already int) {
	f.note("*", methods)
	return 5, 2
}

// Whoever wants everything read now doesn't get one device after the other: the poller has to know, because it may be too much for all of them.
func TestReadingEverythingNow(t *testing.T) {
	t.Parallel()
	f := &askedNow{fakeSwitches: fakeSwitches{polls: []string{"sw1", "sw2", "excluded"}}}
	s := &service{switches: f}
	now := &eyev1.CollectNow{Methods: []envelopev1.Method{snmpFDB, arpSweep}}
	if started, already := s.pollNow(now, true); started != 5 || already != 2 || !slices.Equal(f.asked, []string{"* " + snmpFDB.String()}) {
		t.Errorf("for everything, it has %d and %d read, and asks for %q", started, already, f.asked)
	}
	f.asked, now.InfrastructureDeviceIds = nil, []string{"sw2", "excluded"}
	if started, already := s.pollNow(now, false); started != 1 || already != 0 || !slices.Equal(f.asked, []string{"sw2 " + snmpFDB.String()}) {
		t.Errorf("for one device, it has %d and %d read, and asks for %q", started, already, f.asked)
	}
}

// If a device is read less because it was too much for it, that's what people hear, and not that the last run was cut off.
func TestADeviceThatIsReadLess(t *testing.T) {
	t.Parallel()
	m := snmp.MethodHealth{
		Method: snmpFDB, Started: t0.Add(-time.Minute), Finished: t0, Note: "it's a large one",
		Errors: []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, Message: "it was cut off"}},
	}
	if state, message := methodState(m); state != stateError || !strings.HasPrefix(message, "it was cut off") {
		t.Errorf("before, it's %v: %q", state, message)
	}
	m.Less = snmp.ReadLess + "its CPU went from 20 to 90 %"
	if state, message := methodState(m); state != stateWarning || message != "Read less for now: its CPU went from 20 to 90 %." {
		t.Errorf("it's %v: %q", state, message)
	}
}

func TestSwitchesAreReadAfterASweep(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.DiscardHandler)
	f := &fakeSwitches{}
	s := &service{log: log, switches: f, records: newRecorder(openBox(t, outbox.Options{}), log)}
	vlan, tunnel, flat := netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24")
	s.now.plan = plan{tags: map[string]uint32{"vlan30": 30}, collect: collect.Config{Ranges: []collect.Range{
		{ID: "office", Prefix: vlan, Interface: "vlan30"}, {ID: "branch", Prefix: tunnel}, {ID: "flat", Prefix: flat, Interface: "eno1"},
	}}}
	run := func(m envelopev1.Method, id string, complete bool) {
		s.collected(3, &envelopev1.SnapshotChunk{ChunkCount: 1, Header: &envelopev1.SnapshotHeader{
			Method: m, Complete: complete, Target: &envelopev1.Target{Target: &envelopev1.Target_Range{Range: &envelopev1.RangeTarget{RangeId: id}}},
		}})
	}
	run(arpSweep, "office", true)
	run(arpRefresh, "office", true) // every few minutes, and only for those that are known
	run(arpSweep, "office", false)
	run(ipSweep, "branch", true)
	run(arpSweep, "flat", true)
	run(arpSweep, "from the plan before", true)
	if want := []snmp.Sweep{{VLAN: 30, Prefix: vlan}, {Prefix: tunnel, Routed: true}, {Prefix: flat}}; !slices.Equal(f.sweeps, want) {
		t.Errorf("the switches hear about %v, want %v", f.sweeps, want)
	}
	stored := readAll(t, s.records.box)
	if len(stored) != 6 {
		t.Errorf("%d snapshots are stored, want 6", len(stored))
	}
	// Ingest gets to know the VLAN, for the switches that other eyes poll.
	for _, env := range stored {
		r := env.GetSnapshot().GetHeader().GetTarget().GetRange()
		if want := map[string]uint32{"office": 30}[r.GetRangeId()]; r.GetVlanId() != want || (r.VlanId != nil) != (want > 0) {
			t.Errorf("a snapshot of %s says VLAN %v, want %d", r.GetRangeId(), r.VlanId, want)
		}
	}
}

func TestSwitchesAreReadAfterAnotherEyesSweep(t *testing.T) {
	t.Parallel()
	f := &fakeSwitches{polls: []string{"sw1", "sw2", "excluded"}}
	s := &service{log: slog.New(slog.DiscardHandler), switches: f}
	s.now.activity = eyev1.Activity_ACTIVITY_COLLECTING
	const (
		accepted = eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED
		unknown  = eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_IN_CONFIG
		idle     = eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING
	)
	office := netip.MustParsePrefix("192.0.2.0/24")
	send := func(c *eyev1.AfterSweep) eyev1.CommandOutcome {
		return s.obey(t.Context(), &eyev1.Command{Command: &eyev1.Command_AfterSweep{AfterSweep: c}}).GetOutcome()
	}
	for name, c := range map[string]struct {
		command *eyev1.AfterSweep
		want    eyev1.CommandOutcome
		sweep   snmp.Sweep
	}{
		"a VLAN":         {&eyev1.AfterSweep{InfrastructureDeviceIds: []string{"sw1"}, Prefix: ipPrefix("192.0.2.0/24"), VlanId: proto.Uint32(30)}, accepted, snmp.Sweep{Prefix: office, VLAN: 30}},
		"some VLAN":      {&eyev1.AfterSweep{InfrastructureDeviceIds: []string{"sw1", "gone"}, Prefix: ipPrefix("192.0.2.0/24")}, accepted, snmp.Sweep{Prefix: office}},
		"a routed range": {&eyev1.AfterSweep{InfrastructureDeviceIds: []string{"sw2"}, Prefix: ipPrefix("192.0.2.0/24"), Routed: true}, accepted, snmp.Sweep{Prefix: office, Routed: true}},
		"others":         {&eyev1.AfterSweep{InfrastructureDeviceIds: []string{"gone", "excluded"}, Prefix: ipPrefix("192.0.2.0/24")}, unknown, snmp.Sweep{}},
		"no devices":     {&eyev1.AfterSweep{Prefix: ipPrefix("192.0.2.0/24")}, unknown, snmp.Sweep{}},
		"no range":       {&eyev1.AfterSweep{InfrastructureDeviceIds: []string{"sw1"}}, unknown, snmp.Sweep{}},
	} {
		f.sweeps, f.near = nil, nil
		if got := send(c.command); got != c.want {
			t.Errorf("%s: the answer is %v, want %v", name, got, c.want)
		}
		if c.want == accepted && (!slices.Equal(f.sweeps, []snmp.Sweep{c.sweep}) || !slices.Equal(f.near, c.command.GetInfrastructureDeviceIds())) {
			t.Errorf("%s: the poller hears about %v near %v", name, f.sweeps, f.near)
		}
		if c.want != accepted && len(f.sweeps) > 0 {
			t.Errorf("%s: the poller hears about %v", name, f.sweeps)
		}
	}
	s.now.unguarded = errors.New("it's gone")
	f.sweeps = nil
	if got := send(&eyev1.AfterSweep{InfrastructureDeviceIds: []string{"sw1"}, Prefix: ipPrefix("192.0.2.0/24")}); got != idle || len(f.sweeps) > 0 {
		t.Errorf("without a guard: %v, and the poller hears about %v", got, f.sweeps)
	}
}

// lines is a log that a test can read.
type lines struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (l *lines) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(b)
}

func (l *lines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

// guarding has a firewall guard say the same until the test is over, as often as a real one. A check only counts for status.MaxAge, and on a busy
// machine a test can take longer than that.
func guarding(t *testing.T, dir string, s status.Status) {
	t.Helper()
	check := func() error {
		now, err := status.Now()
		if err != nil {
			return err
		}
		s.Checked = now
		return status.Write(dir, s)
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			case <-time.After(status.Interval):
				if err := check(); err != nil {
					t.Error(err)
				}
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-stopped })
}

// smallSwitch is a device with two ports, one of which has a host.
func smallSwitch(t *testing.T) *snmptest.Agent {
	t.Helper()
	view, err := snmptest.ParseWalk(strings.NewReader(`
.1.3.6.1.2.1.1.1.0 = STRING: "A small switch"
.1.3.6.1.2.1.1.2.0 = OID: .1.3.6.1.4.1.32473.1
.1.3.6.1.2.1.1.5.0 = STRING: "closet"
.1.3.6.1.2.1.2.2.1.1.1 = INTEGER: 1
.1.3.6.1.2.1.2.2.1.1.2 = INTEGER: 2
.1.3.6.1.2.1.2.2.1.2.1 = STRING: "port1"
.1.3.6.1.2.1.2.2.1.2.2 = STRING: "port2"
.1.3.6.1.2.1.17.1.4.1.1.1 = INTEGER: 1
.1.3.6.1.2.1.17.1.4.1.2.1 = INTEGER: 1
`))
	if err != nil {
		t.Fatal(err)
	}
	return snmptest.New(t, snmptest.Options{
		Users:    []snmptest.User{{Name: "reader", Auth: snmptest.SHA256, AuthPassphrase: hush + " auth", Priv: snmptest.AES128, PrivPassphrase: hush + " priv"}},
		Contexts: map[string]*snmptest.View{"": view},
	})
}

// TestAnEyeReadsASwitch has a whole eye and a simulated switch on this host.
func TestAnEyeReadsASwitch(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	api := srv.Service(t, permissions.API)
	id := &fakeIdentity{nc: srv.Eye(t, "acme", "hq", "east"), revoked: make(chan struct{}), urls: []string{srv.URL()}}
	agent := smallSwitch(t)
	at := agent.Serve(t)

	log := &lines{}
	o := Options{StateDir: t.TempDir(), GuardDir: t.TempDir(), Version: "1.2.3", Log: slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	s := newService(o, id)
	s.engine = &fakeEngine{start: time.Now()}

	var mu sync.Mutex
	var latest *eyev1.Heartbeat
	if _, err := srv.Admin(t).Subscribe(bus.Heartbeats, func(m *nats.Msg) {
		h, err := bus.OpenHeartbeat(m.Subject, m.Data)
		if err != nil {
			t.Error(err)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		latest = h.Heartbeat
	}); err != nil {
		t.Fatal(err)
	}
	if err := api.Flush(); err != nil {
		t.Fatal(err)
	}
	says := func(what string, method envelopev1.Method, match func(*eyev1.CollectorStatus) bool) {
		t.Helper()
		waitFor(t, "it says "+what, func() bool {
			mu.Lock()
			defer mu.Unlock()
			return slices.ContainsFunc(latest.GetCollectors(), func(c *eyev1.CollectorStatus) bool {
				return c.GetOnDevice() && c.GetTarget() == "closet" && c.GetMethod() == method && match(c)
			})
		})
	}
	test := func(device string, version uint64) *eyev1.CommandReply {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		reply, err := bus.Send(ctx, api, "acme", "east", &eyev1.Command{Command: &eyev1.Command_TestDevice{
			TestDevice: &eyev1.TestDevice{InfrastructureDeviceId: device, ConfigVersion: version},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}

	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan error, 1)
	go func() { ended <- s.run(ctx) }()
	waitFor(t, "it runs", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return latest != nil
	})
	ran := func(c *eyev1.CollectorStatus) bool { return c.GetLastFinishedAt() != nil && c.GetState() == stateOK }

	closet := infra("closet", at.Addr().String())
	closet.Port = uint32(at.Port())
	config := func(version uint64, devices ...*enrollv1.InfrastructureDevice) *enrollv1.EyeConfig {
		return &enrollv1.EyeConfig{Version: version, InfrastructureDevices: devices}
	}
	id.set(config(1, closet))
	if r := test("closet", 0); r.GetOutcome() != eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING || r.GetDeviceTest() != nil {
		t.Errorf("without a guard, it tests anyway: %v", r)
	}
	if n := len(agent.Requests()); n > 0 {
		t.Errorf("without a guard, it asks the switch %d things", n)
	}
	// The simulated switch is on this host, and so behind the loopback interface.
	guarding(t, o.GuardDir, status.Status{State: status.OK, Management: []string{"lo"}})
	says("that it has read the system", snmpSystem, ran)
	says("that it has read the interfaces", snmpInterfaces, ran)

	r := test("closet", 1)
	d := r.GetDeviceTest()
	if r.GetOutcome() != eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED || d.GetFailure() != nil || d.GetSystem().GetSysName() != "closet" ||
		d.GetProfile() != enrollv1.SnmpProfile_SNMP_PROFILE_STANDARD {
		t.Errorf("the test of a good device: %v", r)
	}
	states := map[envelopev1.Method]eyev1.DeviceCheckState{}
	for _, c := range d.GetChecks() {
		states[c.GetMethod()] = c.GetState()
	}
	if states[snmpInterfaces] != eyev1.DeviceCheckState_DEVICE_CHECK_STATE_OK || states[snmpFDB] != eyev1.DeviceCheckState_DEVICE_CHECK_STATE_EMPTY ||
		states[envelopev1.Method_METHOD_SNMP_LLDP] != eyev1.DeviceCheckState_DEVICE_CHECK_STATE_MISSING {
		t.Errorf("it checks %v", d.GetChecks())
	}
	if r := test("attic", 1); r.GetOutcome() != eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_IN_CONFIG {
		t.Errorf("the test of a device that isn't there: %v", r)
	}

	collectNow := func(c *eyev1.CollectNow) *eyev1.CommandReply {
		t.Helper()
		reply, err := bus.Send(t.Context(), api, "acme", "east", &eyev1.Command{Command: &eyev1.Command_CollectNow{CollectNow: c}})
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	for name, test := range map[string]struct {
		command *eyev1.CollectNow
		runs    uint32
	}{
		"everything":            {&eyev1.CollectNow{}, 6},
		"the device":            {&eyev1.CollectNow{InfrastructureDeviceIds: []string{"closet"}}, 6},
		"one method":            {&eyev1.CollectNow{InfrastructureDeviceIds: []string{"closet"}, Methods: []envelopev1.Method{snmpFDB, arpSweep}}, 1},
		"a method for ranges":   {&eyev1.CollectNow{InfrastructureDeviceIds: []string{"closet"}, Methods: []envelopev1.Method{arpSweep}}, 0},
		"another device":        {&eyev1.CollectNow{InfrastructureDeviceIds: []string{"attic"}}, 0},
		"a range, not a device": {&eyev1.CollectNow{RangeIds: []string{"closet"}}, 0},
	} {
		r := collectNow(test.command)
		if r.GetStarted()+r.GetAlreadyRunning() != test.runs || (r.GetOutcome() == eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED) != (test.runs > 0) {
			t.Errorf("collecting %s now: %v, want %d runs", name, r, test.runs)
		}
	}

	// Someone changes the settings and tests them right away. The test waits for them.
	wrong := proto.CloneOf(closet)
	wrong.Credentials.GetUser().AuthPassphrase = hush + " wrong"
	replies := make(chan *eyev1.CommandReply, 1)
	go func() { replies <- test("closet", 2) }()
	time.Sleep(300 * time.Millisecond)
	id.set(config(2, wrong))
	select {
	case r := <-replies:
		if r.GetDeviceTest().GetFailure().GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH || r.GetDeviceTest().GetSystem() != nil {
			t.Errorf("the test of a wrong passphrase: %v", r)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no answer")
	}
	says("that the credentials are wrong", snmpSystem, func(c *eyev1.CollectorStatus) bool {
		return c.GetState() == stateError && strings.Contains(c.GetMessage(), "passphrase")
	})

	// It has just enrolled again, and the credentials come with the next config.
	pending := proto.CloneOf(closet)
	pending.Credentials, pending.CredentialsPending = nil, true
	id.set(config(3, pending))
	if r := test("closet", 3); r.GetOutcome() != eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING || r.GetMessage() != "waiting for credentials" {
		t.Errorf("the test of a device whose credentials are on their way: %v", r)
	}
	says("that it waits for credentials", snmpSystem, func(c *eyev1.CollectorStatus) bool {
		return c.GetState() == stateWarning && c.GetMessage() == "waiting for credentials"
	})
	mu.Lock()
	if n := len(latest.GetConfigProblems()); n > 0 {
		t.Errorf("it calls that a problem: %v", latest.GetConfigProblems())
	}
	mu.Unlock()
	id.set(config(4, closet))
	says("that it reads the switch once they're there", snmpSystem, ran)

	lost := proto.CloneOf(closet)
	lost.Credentials = nil
	id.set(config(5, lost))
	if r := test("closet", 5); r.GetOutcome() != eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING || !strings.Contains(r.GetMessage(), "enter them again") {
		t.Errorf("the test of a device without credentials: %v", r)
	}
	excluding := config(6, closet)
	excluding.Exclusions = []*enrollv1.Exclusion{{Prefix: ipPrefix("127.0.0.0/8")}}
	id.set(excluding)
	if r := test("closet", 6); r.GetOutcome() != eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_COLLECTING || !strings.Contains(r.GetMessage(), "excluded") {
		t.Errorf("the test of an excluded device: %v", r)
	}
	says("that it's excluded", snmpSystem, func(c *eyev1.CollectorStatus) bool { return c.GetState() == stateDisabled })

	cancel()
	select {
	case err := <-ended:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("it doesn't stop")
	}
	if strings.Contains(log.String(), hush) || !strings.Contains(log.String(), "closet") {
		t.Errorf("the log has secrets in it, or nothing about the switch:\n%s", log)
	}
}

// What somebody sets for an eye's switches gets to them: it changes what they're asked, and what they aren't. The timeout
// is in internal/snmp's TestTimeoutOfAllDevices, with a clock that doesn't depend on the machine.
func TestHowGentlySwitchesAreRead(t *testing.T) {
	t.Parallel()
	// read reads two switches once with some settings. The one that's asked first doesn't get its answer out until the
	// other one is asked too, or until patience is over. It returns whether the other one was, the most rows that either
	// was asked for, and whether anybody asked for the neighbor cache.
	read := func(o Options, patience time.Duration, schedules ...*enrollv1.Schedule) (both bool, rows int, cache bool) {
		view := snmptest.NewView().Set("1.3.6.1.2.1.1.1.0", snmptest.Str("a switch")).Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.8072.3.2.10")).
			Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(100000)).Set("1.3.6.1.2.1.1.5.0", snmptest.Str("made-up"))
		user := snmptest.User{Name: "reader", Auth: snmptest.SHA256, AuthPassphrase: hush + " auth", Priv: snmptest.AES128, PrivPassphrase: hush + " priv"}
		cfg := &enrollv1.EyeConfig{Version: 1}
		var agents []*snmptest.Agent
		asked := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
		var first sync.Once
		for i, id := range []string{"one", "two"} {
			a := snmptest.New(t, snmptest.Options{Users: []snmptest.User{user}, Contexts: map[string]*snmptest.View{"": view}})
			tell := sync.OnceFunc(func() { close(asked[i]) })
			a.SetFaults(func(snmptest.Request, *snmptest.Reply) {
				tell()
				first.Do(func() {
					select {
					case <-asked[1-i]:
						both = true
					case <-time.After(patience):
					}
				})
			})
			at := a.Serve(t)
			d := infra(id, at.Addr().String())
			d.Port, d.Schedules = uint32(at.Port()), schedules
			cfg.InfrastructureDevices, agents = append(cfg.InfrastructureDevices, d), append(agents, a)
		}
		// Long enough that nobody asks again while an answer is held back.
		o.StateDir, o.Log, o.SwitchTimeout = t.TempDir(), slog.New(slog.DiscardHandler), 2*time.Minute
		reading := newService(o, nil).reading()
		if reading.Timeout != o.SwitchTimeout {
			t.Errorf("the reader's timeout is %v, want %v", reading.Timeout, o.SwitchTimeout)
		}
		// These two are about the host.
		reading.Guard, reading.Way = func() error { return nil }, nil
		reading.Report = func(snmp.Result) {}
		reading.Together = true // or it takes a while
		poller, err := snmp.NewPoller(reading)
		if err != nil {
			t.Fatal(err)
		}
		defer poller.Stop()
		if err := poller.Apply(mustPlan(t, cfg, office()).snmp); err != nil {
			t.Fatal(err)
		}
		want := 6 - len(schedules)
		for late := time.Now().Add(3 * time.Minute); ; time.Sleep(10 * time.Millisecond) {
			if h := poller.Health(); !slices.ContainsFunc(h, func(d snmp.DeviceHealth) bool { return len(d.Methods) < want || d.Running }) {
				break
			} else if time.Now().After(late) {
				t.Fatalf("they aren't read: %+v", h)
			}
		}
		for _, a := range agents {
			for _, r := range a.Requests() {
				rows = max(rows, r.MaxRepetitions)
				cache = cache || slices.ContainsFunc(r.OIDs, func(o oid.OID) bool { return strings.HasPrefix(o.String()+".", "1.3.6.1.2.1.4.35.") })
			}
		}
		return both, rows, cache
	}

	if both, rows, cache := read(Options{}, time.Minute); !both || rows != snmp.DefaultMaxRepetitions || !cache {
		t.Errorf("without settings: both at once %v, %d rows, neighbor cache %v", both, rows, cache)
	}
	off := &enrollv1.Schedule{Method: snmpNeighbors, Off: true}
	if both, rows, cache := read(Options{SwitchRows: 10, SwitchesAtOnce: 1}, time.Second, off); both || rows != 10 || cache {
		t.Errorf("with one at a time, 10 rows and no neighbor cache: both at once %v, %d rows, neighbor cache %v", both, rows, cache)
	}
}

func TestDeviceStatusCarriesMacMismatch(t *testing.T) {
	t.Parallel()
	m1 := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}
	m2 := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x99}
	p := plan{snmp: snmp.Config{Devices: []snmp.Device{{ID: "sw1"}, {ID: "sw2"}}}}
	var got []*eyev1.CollectorStatus
	add := func(c collector, state eyev1.CollectorState, message string) *eyev1.CollectorStatus {
		s := &eyev1.CollectorStatus{
			Collector: &eyev1.CollectorStatus_Method{Method: c.method},
			Target:    c.device,
			OnDevice:  true,
			State:     state,
			Message:   message,
		}
		got = append(got, s)
		return s
	}
	deviceStatus(p, []snmp.DeviceHealth{
		{
			Device:        "sw1",
			Failure:       &envelopev1.SnapshotError{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE, Message: "belongs to another device"},
			MACMismatch:   snmp.MACMismatchOther,
			AnsweringMACs: []net.HardwareAddr{m2},
		},
		{
			Device:        "sw2",
			Failure:       &envelopev1.SnapshotError{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE, Message: "two at once"},
			MACMismatch:   snmp.MACMismatchMultiple,
			AnsweringMACs: []net.HardwareAddr{m1, m2},
		},
	}, add)
	if len(got) != 2 {
		t.Fatalf("got %d collector statuses, want 2", len(got))
	}
	if got[0].GetMacMismatch() != eyev1.MacMismatch_MAC_MISMATCH_OTHER || len(got[0].GetAnsweringMacs()) != 1 || !bytes.Equal(got[0].GetAnsweringMacs()[0], m2) {
		t.Errorf("sw1 = (%v, %x), want (OTHER, [%x])", got[0].GetMacMismatch(), got[0].GetAnsweringMacs(), m2)
	}
	if got[1].GetMacMismatch() != eyev1.MacMismatch_MAC_MISMATCH_MULTIPLE || len(got[1].GetAnsweringMacs()) != 2 || !bytes.Equal(got[1].GetAnsweringMacs()[0], m1) || !bytes.Equal(got[1].GetAnsweringMacs()[1], m2) {
		t.Errorf("sw2 = (%v, %x), want (MULTIPLE, [%x, %x])", got[1].GetMacMismatch(), got[1].GetAnsweringMacs(), m1, m2)
	}
	// gist changes when the answering MAC changes, and stays equal for identical canonical lists.
	h1 := &eyev1.Heartbeat{Collectors: []*eyev1.CollectorStatus{got[0]}}
	h2 := &eyev1.Heartbeat{Collectors: []*eyev1.CollectorStatus{proto.CloneOf(got[0])}}
	h3 := proto.CloneOf(h1)
	h3.Collectors[0].AnsweringMacs[0] = m1
	if gist(h1) != gist(h2) {
		t.Errorf("identical collector status produced different gists")
	}
	if gist(h1) == gist(h3) {
		t.Errorf("different mismatch/answering MACs produced the same gist")
	}
}
