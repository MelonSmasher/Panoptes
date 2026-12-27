package api

import (
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

// hush is in every secret of these tests, and must never be in anything that comes back.
const hush = "hush-hush"

func v3(user string) *apiv1.SnmpAccess {
	return &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_User_{User: &apiv1.SnmpAccess_User{Name: user, AuthPassphrase: hush + " auth", PrivPassphrase: hush + " priv"}}}
}

func v2c(community string, byVRF map[string]string) *apiv1.SnmpAccess {
	return &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_Community_{Community: &apiv1.SnmpAccess_Community{Community: community, ByVrf: byVRF}}}
}

func wantRefusal(t *testing.T, what string, err error, says string) {
	t.Helper()
	switch {
	case connect.CodeOf(err) != connect.CodeInvalidArgument || err == nil || !strings.Contains(err.Error(), says):
		t.Errorf("%s: %v, want something with %q", what, err, says)
	case strings.Contains(err.Error(), hush):
		t.Errorf("%s: the error has a secret in it: %v", what, err)
	}
}

func TestCheckInfrastructure(t *testing.T) {
	t.Parallel()
	with := func(change func(*apiv1.InfrastructureSettings)) *apiv1.InfrastructureSettings {
		s := &apiv1.InfrastructureSettings{Name: " Core ", Address: " 10.0.0.1 "}
		change(s)
		return s
	}
	d, err := checkInfrastructure(with(func(s *apiv1.InfrastructureSettings) {
		s.Vrfs = []*apiv1.InfrastructureSettings_Vrf{{Name: " guests ", AddressSpaceId: "lab", Context: " vrf-guests "}}
		s.FdbMinutes = 10
		s.Ports = []*apiv1.InfrastructureSettings_Port{{Name: " 1/0/1 ", TreatAs: "edge"}}
	}))
	if err != nil {
		t.Fatal(err)
	}
	if d.name != "Core" || d.address.String() != "10.0.0.1" || d.port != 161 || d.profile != "auto" || d.fdb != 10*time.Minute || d.topology != 0 ||
		len(d.vrfs) != 1 || d.vrfs[0].GetName() != "guests" || d.vrfs[0].GetContext() != "vrf-guests" ||
		len(d.ports) != 1 || d.ports[0].GetName() != "1/0/1" {
		t.Errorf("it's taken for %+v", d)
	}
	if d, err := checkInfrastructure(with(func(s *apiv1.InfrastructureSettings) { s.Address = "::ffff:10.0.0.1" })); err != nil || d.address.String() != "10.0.0.1" {
		t.Errorf("an IPv4 address in IPv6's clothes: %v, %v", d.address, err)
	}
	vrf := func(name, space string) *apiv1.InfrastructureSettings_Vrf {
		return &apiv1.InfrastructureSettings_Vrf{Name: name, AddressSpaceId: space}
	}
	for says, change := range map[string]func(*apiv1.InfrastructureSettings){
		"needs a name":           func(s *apiv1.InfrastructureSettings) { s.Name = " " },
		"isn't an IP address":    func(s *apiv1.InfrastructureSettings) { s.Address = "core.example" },
		`"fe80::1%eth0" isn't`:   func(s *apiv1.InfrastructureSettings) { s.Address = "fe80::1%eth0" },
		"is a loopback address":  func(s *apiv1.InfrastructureSettings) { s.Address = "127.0.0.1" },
		"is a multicast":         func(s *apiv1.InfrastructureSettings) { s.Address = "ff02::1" },
		"70000 isn't a port":     func(s *apiv1.InfrastructureSettings) { s.Port = 70000 },
		"only auto, cisco-ios":   func(s *apiv1.InfrastructureSettings) { s.Profile = "vax" },
		"needs its name":         func(s *apiv1.InfrastructureSettings) { s.Vrfs = []*apiv1.InfrastructureSettings_Vrf{vrf("", "lab")} },
		"needs an address space": func(s *apiv1.InfrastructureSettings) { s.Vrfs = []*apiv1.InfrastructureSettings_Vrf{vrf("a", "")} },
		"the VRF a is there twice": func(s *apiv1.InfrastructureSettings) {
			s.Vrfs = []*apiv1.InfrastructureSettings_Vrf{vrf("a", "lab"), vrf("a ", "lan")}
		},
		"a port needs its name": func(s *apiv1.InfrastructureSettings) {
			s.Ports = []*apiv1.InfrastructureSettings_Port{{TreatAs: "edge"}}
		},
		"as edge or as uplink": func(s *apiv1.InfrastructureSettings) { s.Ports = []*apiv1.InfrastructureSettings_Port{{Name: "1"}} },
		"the port 1 is there twice": func(s *apiv1.InfrastructureSettings) {
			s.Ports = []*apiv1.InfrastructureSettings_Port{{Name: "1", TreatAs: "edge"}, {Name: "1", TreatAs: "uplink"}}
		},
		"longest interval": func(s *apiv1.InfrastructureSettings) { s.TopologyMinutes = maxMinutes + 1 },
		"up to 200 VRFs":   func(s *apiv1.InfrastructureSettings) { s.Vrfs = make([]*apiv1.InfrastructureSettings_Vrf, maxVRFs+1) },
	} {
		_, err := checkInfrastructure(with(change))
		wantRefusal(t, says, err, says)
	}
}

func TestCheckAccess(t *testing.T) {
	t.Parallel()
	d := &infrastructure{vrfs: []*apiv1.InfrastructureSettings_Vrf{{Name: "guests"}}}
	if a, err := checkAccess(nil, d); a != nil || err != nil {
		t.Errorf("nothing: %v, %v", a, err)
	}
	// Whoever says nothing about the protocols gets authPriv.
	a, err := checkAccess(v3("reader"), d)
	if err != nil {
		t.Fatal(err)
	}
	want := &enrollv1.SnmpUser{
		Name:         "reader",
		AuthProtocol: enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA256, AuthPassphrase: hush + " auth",
		PrivProtocol: enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES128, PrivPassphrase: hush + " priv",
	}
	if !proto.Equal(a.credentials.GetUser(), want) || a.version != "v3" || a.username != "reader" || a.auth != "sha256" || a.priv != "aes128" {
		t.Errorf("a user is taken for %+v", a)
	}
	if len(warnings(a.version, a.auth, a.priv)) != 0 {
		t.Error("there's a warning about the best that there is")
	}
	open := v3("reader")
	open.GetUser().PrivProtocol, open.GetUser().AuthProtocol = "none", "md5"
	if a, err = checkAccess(open, d); err != nil || a.credentials.GetUser().GetPrivPassphrase() != "" || len(warnings(a.version, a.auth, a.priv)) != 2 {
		t.Errorf("without encryption: %+v, %v", a, err)
	}
	if a, err = checkAccess(v2c(hush, map[string]string{"guests": hush + " guests"}), d); err != nil || a.credentials.GetCommunity().GetCommunity() != hush ||
		a.community("guests") != hush+" guests" || a.version != "v2c" || a.username+a.auth+a.priv != "" {
		t.Errorf("a community string is taken for %+v, %v", a, err)
	}
	if w := warnings(a.version, a.auth, a.priv); len(w) != 1 || !strings.Contains(w[0], "isn't encrypted") {
		t.Errorf("about SNMPv2c, it warns %q", w)
	}

	user := func(change func(*apiv1.SnmpAccess_User)) *apiv1.SnmpAccess {
		a := v3("reader")
		change(a.GetUser())
		return a
	}
	for what, tt := range map[string]struct {
		access *apiv1.SnmpAccess
		says   string
	}{
		"neither":               {&apiv1.SnmpAccess{}, "choose SNMPv3"},
		"no name":               {user(func(u *apiv1.SnmpAccess_User) { u.Name = "" }), "user name"},
		"a long name":           {user(func(u *apiv1.SnmpAccess_User) { u.Name = strings.Repeat("ü", 17) }), "user name"},
		"a strange protocol":    {user(func(u *apiv1.SnmpAccess_User) { u.AuthProtocol = "rot13" }), "md5, sha1"},
		"a strange encryption":  {user(func(u *apiv1.SnmpAccess_User) { u.PrivProtocol = "rot13" }), "aes128, aes192"},
		"a short passphrase":    {user(func(u *apiv1.SnmpAccess_User) { u.AuthPassphrase = hush[:7] }), "for authentication has 8 to"},
		"no second passphrase":  {user(func(u *apiv1.SnmpAccess_User) { u.PrivPassphrase = "" }), "for encryption has 8 to"},
		"a very long one":       {user(func(u *apiv1.SnmpAccess_User) { u.PrivPassphrase = strings.Repeat(hush, 100) }), "for encryption has 8 to"},
		"no community string":   {v2c("", nil), "needs a community string"},
		"a community with a 0":  {v2c(hush+"\x00", nil), "needs a community string"},
		"another VRF":           {v2c(hush, map[string]string{"lab": hush}), `the VRF "lab"`},
		"a VRF without its own": {v2c(hush, map[string]string{"guests": ""}), "for the VRF guests"},
	} {
		_, err := checkAccess(tt.access, d)
		wantRefusal(t, what, err, tt.says)
	}
}

func onDevice(m envelopev1.Method, device string, state eyev1.CollectorState, message string) *eyev1.CollectorStatus {
	return &eyev1.CollectorStatus{
		Collector: &eyev1.CollectorStatus_Method{Method: m}, Target: device, OnDevice: true, State: state, Message: message, Interval: durationpb.New(5 * time.Minute),
		LastFinishedAt: timestamppb.New(time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)),
	}
}

// notYet is the same for a method that hasn't had a run.
func notYet(c *eyev1.CollectorStatus) *eyev1.CollectorStatus {
	c.LastFinishedAt = nil
	return c
}

const (
	snmpSystem = envelopev1.Method_METHOD_SNMP_SYSTEM
	snmpFDB    = envelopev1.Method_METHOD_SNMP_FDB
	snmpLLDP   = envelopev1.Method_METHOD_SNMP_LLDP

	colOK       = eyev1.CollectorState_COLLECTOR_STATE_OK
	colWarning  = eyev1.CollectorState_COLLECTOR_STATE_WARNING
	colError    = eyev1.CollectorState_COLLECTOR_STATE_ERROR
	colDisabled = eyev1.CollectorState_COLLECTOR_STATE_DISABLED
)

func TestJudgeInfrastructure(t *testing.T) {
	t.Parallel()
	eye := func(state apiv1.EyeState, guard eyev1.GuardState, c ...*eyev1.CollectorStatus) *eyeRow {
		return &eyeRow{eye: &apiv1.Eye{Name: "East", State: state}, reported: &eyev1.Heartbeat{Guard: &eyev1.GuardStatus{State: guard}, Collectors: c}}
	}
	const online, good = apiv1.EyeState_EYE_STATE_ONLINE, eyev1.GuardState_GUARD_STATE_OK
	other := onDevice(snmpSystem, "other", colError, "not about this one")
	sameName := onDevice(snmpSystem, "core", colError, "a range that's called the same")
	sameName.OnDevice, sameName.OnRange = false, true
	for what, tt := range map[string]struct {
		eye        *eyeRow
		noAccess   bool
		want       apiv1.InfrastructureState
		says       string
		collectors int
	}{
		"nobody":          {nil, false, apiv1.InfrastructureState_INFRASTRUCTURE_STATE_OFF, "Nobody reads it", 0},
		"no credentials":  {eye(online, good), true, apiv1.InfrastructureState_INFRASTRUCTURE_STATE_OFF, "no login", 0},
		"offline":         {eye(apiv1.EyeState_EYE_STATE_OFFLINE, good, onDevice(snmpSystem, "core", colOK, "")), false, apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WAITING, "East is offline", 1},
		"shut out":        {eye(apiv1.EyeState_EYE_STATE_REVOKED, good), false, apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WAITING, "shut out", 0},
		"no guard":        {eye(apiv1.EyeState_EYE_STATE_DEGRADED, eyev1.GuardState_GUARD_STATE_STALE, onDevice(snmpSystem, "core", colOK, "")), false, apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WAITING, "guard", 1},
		"not started yet": {eye(online, good, other, sameName), false, apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WAITING, "hasn't started", 0},
		"fine":            {eye(online, good, other, onDevice(snmpSystem, "core", colOK, ""), onDevice(snmpLLDP, "core", colDisabled, "")), false, apiv1.InfrastructureState_INFRASTRUCTURE_STATE_OK, "", 2},
		"the worst counts": {
			eye(online, good, onDevice(snmpSystem, "core", colOK, ""), onDevice(snmpLLDP, "core", colWarning, "some rows are missing"), onDevice(snmpFDB, "core", colError, "it stopped")),
			false, apiv1.InfrastructureState_INFRASTRUCTURE_STATE_ERROR, "it stopped", 3,
		},
		"no credentials yet": {
			eye(online, good, notYet(onDevice(snmpSystem, "core", colWarning, "waiting for credentials"))), false, apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WAITING, "waiting for credentials", 1,
		},
		"for the first time": {
			eye(online, good, notYet(onDevice(snmpSystem, "core", colOK, ""))), false, apiv1.InfrastructureState_INFRASTRUCTURE_STATE_WAITING, "East has just begun to ask it", 1,
		},
		"left out": {
			eye(online, good, notYet(onDevice(snmpSystem, "core", colError, "the way there isn't guarded"))), false, apiv1.InfrastructureState_INFRASTRUCTURE_STATE_ERROR, "isn't guarded", 1,
		},
		"excluded": {eye(online, good, notYet(onDevice(snmpSystem, "core", colDisabled, "its address is excluded"))), false, apiv1.InfrastructureState_INFRASTRUCTURE_STATE_EXCLUDED, "excluded", 1},
	} {
		d := &apiv1.InfrastructureDevice{InfrastructureDeviceId: "core", Access: &apiv1.InfrastructureDevice_Access{Version: "v3"}}
		if tt.noAccess {
			d.Access = nil
		}
		judgeInfrastructure(d, tt.eye, "", false, false)
		if d.GetState() != tt.want || !strings.Contains(d.GetMessage(), tt.says) || (tt.says == "") != (d.GetMessage() == "") || len(d.GetCollectors()) != tt.collectors {
			t.Errorf("%s: %v, %q, %d collectors, want %v, something with %q, and %d", what, d.GetState(), d.GetMessage(), len(d.GetCollectors()), tt.want, tt.says, tt.collectors)
		}
	}
}

// A reason that nobody has put into words yet doesn't take the whole list with it.
func TestAReasonWithoutWords(t *testing.T) {
	t.Parallel()
	d := &apiv1.InfrastructureDevice{InfrastructureDeviceId: "core", Access: &apiv1.InfrastructureDevice_Access{Version: "v3"}}
	judgeInfrastructure(d, &eyeRow{eye: &apiv1.Eye{Name: "East"}, reported: &eyev1.Heartbeat{}}, "something new", false, false)
	if d.GetState() != apiv1.InfrastructureState_INFRASTRUCTURE_STATE_ERROR || d.GetMessage() != "Its login isn't sent." {
		t.Errorf("it's %v: %q", d.GetState(), d.GetMessage())
	}
	if got := notSent("its address is excluded", "take the exclusion back"); got != "Its login isn't sent, because its address is excluded. Take the exclusion back." {
		t.Errorf("with words, it's %q", got)
	}
}

// While a device goes from a community string to SNMPv3, it's still read with the string. So approving a MAC address helps, and
// the other way round it doesn't.
func TestApprovingHelpsTheLoginInUse(t *testing.T) {
	t.Parallel()
	for _, v2c := range []bool{true, false} {
		d := &apiv1.InfrastructureDevice{InfrastructureDeviceId: "core", Access: &apiv1.InfrastructureDevice_Access{Version: map[bool]string{true: "v3", false: "v2c"}[v2c]}}
		judgeInfrastructure(d, &eyeRow{eye: &apiv1.Eye{Name: "East"}, reported: &eyev1.Heartbeat{}}, mayuse.Contested, false, v2c)
		if d.GetMacMismatch() != v2c || strings.Contains(d.GetMessage(), "approve") != v2c {
			t.Errorf("read over SNMPv2c %t: approving helps %t, and it says %q", v2c, d.GetMacMismatch(), d.GetMessage())
		}
	}
}

func TestJudgeInfrastructureMacMismatch(t *testing.T) {
	t.Parallel()
	const online, good = apiv1.EyeState_EYE_STATE_ONLINE, eyev1.GuardState_GUARD_STATE_OK
	eyeWith := func(c *eyev1.CollectorStatus) *eyeRow {
		return &eyeRow{
			eye:      &apiv1.Eye{Name: "East", State: online},
			reported: &eyev1.Heartbeat{Guard: &eyev1.GuardStatus{State: good}, Collectors: []*eyev1.CollectorStatus{c}},
		}
	}
	mac1 := []byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}
	mac2 := []byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x99}

	t.Run("structured other-device mismatch works even when sentence is reworded", func(t *testing.T) {
		c := onDevice(snmpSystem, "core", colError, "reworded status text with no MAC inside")
		c.MacMismatch = eyev1.MacMismatch_MAC_MISMATCH_OTHER
		c.AnsweringMacs = [][]byte{mac2}
		d := &apiv1.InfrastructureDevice{
			InfrastructureDeviceId: "core",
			Access:                 &apiv1.InfrastructureDevice_Access{Version: "v2c"},
			ApprovedMacs:           []string{"00:00:5e:00:53:01"},
			CurrentMac:             "00:00:5e:00:53:01",
		}
		judgeInfrastructure(d, eyeWith(c), "", false, true)
		if !d.GetMacMismatch() {
			t.Errorf("MacMismatch = false, want true")
		}
		if d.GetCurrentMac() != "00:00:5e:00:53:99" {
			t.Errorf("CurrentMac = %q, want 00:00:5e:00:53:99", d.GetCurrentMac())
		}
		if d.GetMessage() != "reworded status text with no MAC inside" {
			t.Errorf("Message = %q, want original sentence preserved for people", d.GetMessage())
		}
	})

	t.Run("structured multiple-devices mismatch clears CurrentMac even when sentence is reworded", func(t *testing.T) {
		c := onDevice(snmpSystem, "core", colError, "completely different wording")
		c.MacMismatch = eyev1.MacMismatch_MAC_MISMATCH_MULTIPLE
		c.AnsweringMacs = [][]byte{mac1, mac2}
		d := &apiv1.InfrastructureDevice{
			InfrastructureDeviceId: "core",
			Access:                 &apiv1.InfrastructureDevice_Access{Version: "v2c"},
			ApprovedMacs:           []string{"00:00:5e:00:53:01"},
			CurrentMac:             "00:00:5e:00:53:99",
		}
		judgeInfrastructure(d, eyeWith(c), "", false, true)
		if !d.GetMacMismatch() {
			t.Errorf("MacMismatch = false, want true")
		}
		if d.GetCurrentMac() != "" {
			t.Errorf("CurrentMac = %q, want empty when multiple devices answer at once", d.GetCurrentMac())
		}
		if !strings.Contains(d.GetMessage(), "Two devices are answering for this address at once (00:00:5e:00:53:01, 00:00:5e:00:53:99)") {
			t.Errorf("Message = %q, want two-at-once explanation with both MACs", d.GetMessage())
		}
	})

	t.Run("previous eye version falls back to parsing the English sentence (single MAC)", func(t *testing.T) {
		c := onDevice(snmpSystem, "core", colError, "the device's address belongs to another device now (00:00:5e:00:53:99), so nothing was sent")
		d := &apiv1.InfrastructureDevice{
			InfrastructureDeviceId: "core",
			Access:                 &apiv1.InfrastructureDevice_Access{Version: "v2c"},
			ApprovedMacs:           []string{"00:00:5e:00:53:01"},
		}
		judgeInfrastructure(d, eyeWith(c), "", false, true)
		if !d.GetMacMismatch() || d.GetCurrentMac() != "00:00:5e:00:53:99" {
			t.Errorf("legacy single-MAC fallback: MacMismatch=%v CurrentMac=%q, want true and 00:00:5e:00:53:99", d.GetMacMismatch(), d.GetCurrentMac())
		}
	})

	t.Run("previous eye version falls back to parsing the English sentence (two at once)", func(t *testing.T) {
		c := onDevice(snmpSystem, "core", colError, "the device's address belongs to another device now, or to two at once (00:00:5e:00:53:01, 00:00:5e:00:53:99), so nothing was sent")
		d := &apiv1.InfrastructureDevice{
			InfrastructureDeviceId: "core",
			Access:                 &apiv1.InfrastructureDevice_Access{Version: "v2c"},
			ApprovedMacs:           []string{"00:00:5e:00:53:01"},
			CurrentMac:             "00:00:5e:00:53:99",
		}
		judgeInfrastructure(d, eyeWith(c), "", false, true)
		if !d.GetMacMismatch() || d.GetCurrentMac() != "" || !strings.Contains(d.GetMessage(), "Two devices are answering for this address at once (00:00:5e:00:53:01, 00:00:5e:00:53:99)") {
			t.Errorf("legacy two-at-once fallback: MacMismatch=%v CurrentMac=%q Message=%q", d.GetMacMismatch(), d.GetCurrentMac(), d.GetMessage())
		}
	})

	t.Run("a partial list of addresses never implies a single replacement", func(t *testing.T) {
		c := onDevice(snmpSystem, "core", colError, "shortened")
		c.MacMismatch = eyev1.MacMismatch_MAC_MISMATCH_MULTIPLE
		c.AnsweringMacs = [][]byte{mac2, mac2, {1, 2}, {0, 0, 0, 0, 0, 0}}
		d := &apiv1.InfrastructureDevice{InfrastructureDeviceId: "core", CurrentMac: "00:00:5e:00:53:01", Access: &apiv1.InfrastructureDevice_Access{Version: "v2c"}}
		judgeInfrastructure(d, eyeWith(c), "", false, true)
		if !d.GetMultipleAnswers() || !d.GetMacMismatch() || d.GetCurrentMac() != "" || !strings.Contains(d.GetMessage(), "answering for this address at once") {
			t.Errorf("wrong conflict status %v, %v, %q, %q", d.GetMultipleAnswers(), d.GetMacMismatch(), d.GetCurrentMac(), d.GetMessage())
		}
	})

	t.Run("structured multiple-devices mismatch sorts and caps at 8 answering MACs", func(t *testing.T) {
		c := onDevice(snmpSystem, "core", colError, "reworded")
		c.MacMismatch = eyev1.MacMismatch_MAC_MISMATCH_MULTIPLE
		for i := 48; i >= 1; i-- {
			c.AnsweringMacs = append(c.AnsweringMacs, []byte{0x00, 0x00, 0x5e, 0x00, 0x53, byte(i)})
		}
		d := &apiv1.InfrastructureDevice{
			InfrastructureDeviceId: "core",
			Access:                 &apiv1.InfrastructureDevice_Access{Version: "v2c"},
			ApprovedMacs:           []string{"00:00:5e:00:53:01"},
			CurrentMac:             "00:00:5e:00:53:02",
		}
		judgeInfrastructure(d, eyeWith(c), "", false, true)
		if !d.GetMacMismatch() || d.GetCurrentMac() != "" {
			t.Fatalf("MacMismatch=%v CurrentMac=%q, want true and empty", d.GetMacMismatch(), d.GetCurrentMac())
		}
		if !d.GetMultipleAnswers() || !strings.HasPrefix(d.GetMessage(), "Multiple devices") || !strings.Contains(d.GetMessage(), "00:00:5e:00:53:01") || !strings.Contains(d.GetMessage(), "00:00:5e:00:53:08 and 40 more") || strings.Contains(d.GetMessage(), "00:00:5e:00:53:09") {
			t.Errorf("Message = %q, want 01..08 and 40 more", d.GetMessage())
		}
	})

	t.Run("pre-existing collectors on device do not break collector pairing", func(t *testing.T) {
		c := onDevice(snmpSystem, "core", colError, "reworded")
		c.MacMismatch = eyev1.MacMismatch_MAC_MISMATCH_OTHER
		c.AnsweringMacs = [][]byte{mac2}
		d := &apiv1.InfrastructureDevice{
			InfrastructureDeviceId: "core",
			Access:                 &apiv1.InfrastructureDevice_Access{Version: "v2c"},
			ApprovedMacs:           []string{"00:00:5e:00:53:01"},
			Collectors:             []*apiv1.EyeStatus_Collector{{Method: "snmp_fdb", State: "ok"}},
		}
		judgeInfrastructure(d, eyeWith(c), "", false, true)
		if !d.GetMacMismatch() || d.GetCurrentMac() != "00:00:5e:00:53:99" {
			t.Errorf("with pre-existing collector: MacMismatch=%v CurrentMac=%q, want true and 00:00:5e:00:53:99", d.GetMacMismatch(), d.GetCurrentMac())
		}
	})
}

// A switch that's gone is one problem of its eye, and not one for each of its tables.
func TestProblemsWithDevices(t *testing.T) {
	t.Parallel()
	r := eyeRow{eye: &apiv1.Eye{}, devices: map[string]string{"core": "Core", "edge": "Edge", "lost": "Attic"}, reported: &eyev1.Heartbeat{
		Guard:          &eyev1.GuardStatus{State: eyev1.GuardState_GUARD_STATE_OK},
		ConfigProblems: []*eyev1.ConfigProblem{{InfrastructureDeviceId: proto.String("lost"), Message: "enter them again"}},
		Collectors: []*eyev1.CollectorStatus{
			onDevice(snmpSystem, "core", colError, "it doesn't answer"), onDevice(snmpSystem, "edge", colOK, ""), onDevice(snmpSystem, "gone", colError, "it doesn't answer"),
			onDevice(snmpSystem, "lost", colError, "enter them again"),
			onDevice(snmpFDB, "core", colError, "it doesn't answer"), onDevice(snmpFDB, "edge", colError, "it stopped halfway"),
		},
	}}
	want := []string{"Core can't be read: it doesn't answer", "Attic can't be read: enter them again", "snmp_fdb of Edge fails: it stopped halfway"}
	if got := r.problems(time.Now()); !slices.Equal(got, want) {
		t.Errorf("the problems are %q, want %q", got, want)
	}
	status := r.status(nil, nil).GetCollectors()
	if c := status[0]; c.GetDevice().GetName() != "Core" || c.GetInterface() != "" || c.GetRange() != nil || c.GetIntervalMinutes() != 5 {
		t.Errorf("the first collector is %v", c)
	}
	if c := status[2]; c.GetDevice().GetName() != "gone" {
		t.Errorf("one that it has just stopped reading is %v", c)
	}
}

func TestResultOfADeviceTest(t *testing.T) {
	t.Parallel()
	for code, kind := range map[envelopev1.SnapshotErrorCode]string{
		envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT: "no_answer", envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH: "credentials",
		envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE: "other", 9999: "other",
	} {
		got := testResult(&eyev1.DeviceTest{Failure: &envelopev1.SnapshotError{Code: code, Message: "what to do"}})
		if got.GetProblem().GetKind() != kind || got.GetProblem().GetMessage() != "what to do" || got.GetSystem() != nil {
			t.Errorf("%v: %v, want the kind %s", code, got, kind)
		}
	}
	got := testResult(&eyev1.DeviceTest{
		System: &envelopev1.SnmpSystemRows{SysName: proto.String("core"), SysDescr: proto.String("A switch")}, Profile: enrollv1.SnmpProfile_SNMP_PROFILE_CISCO_IOS,
		Checks: []*eyev1.DeviceCheck{
			{Method: snmpFDB, State: eyev1.DeviceCheckState_DEVICE_CHECK_STATE_MISSING, Message: "check its SNMP view"},
			{Method: envelopev1.Method_METHOD_SNMP_NEIGHBORS, Vrf: proto.String("guests"), State: eyev1.DeviceCheckState_DEVICE_CHECK_STATE_OK},
			{Method: 9999}, {Method: snmpLLDP, State: 9999},
		},
	})
	want := &apiv1.TestInfrastructureDeviceResponse{
		System: &apiv1.TestInfrastructureDeviceResponse_System{Name: "core", Description: "A switch"}, Profile: "cisco-ios",
		Checks: []*apiv1.TestInfrastructureDeviceResponse_Check{
			{Method: "snmp_fdb", State: "missing", Message: "check its SNMP view"}, {Method: "snmp_neighbors", Vrf: "guests", State: "ok"}, {Method: "snmp_lldp", State: "failed"},
		},
	}
	if !proto.Equal(got, want) {
		t.Errorf("a good device: %v, want %v", got, want)
	}
}
