package eye

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"github.com/vishvananda/netlink"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/snmp"
)

// TestSplitPreservesSingleRowsSequence proves chunks.go:split keeps SingleRows.Sequence identical
// on every chunk of a multi-chunk single-device snapshot.
func TestSplitPreservesSingleRowsSequence(t *testing.T) {
	t.Parallel()
	var groups []*envelopev1.Group
	for i := range 20 {
		groups = append(groups, &envelopev1.Group{
			MibObject:  "hrStorageTable",
			Sequence:   42,
			ObservedAt: timestamppb.Now(),
			Complete:   true,
			Cells: []*envelopev1.Cell{{
				Index:  []uint32{uint32(i + 1)}, //nolint:gosec // small
				Column: "hrStorageDescr",
				Value:  &envelopev1.Cell_Text{Text: strings.Repeat("volume-data-", 40)},
			}},
		})
	}
	whole := &envelopev1.SnapshotChunk{
		Header: &envelopev1.SnapshotHeader{
			SnapshotId: "snap-single-42",
			Method:     envelopev1.Method_METHOD_SINGLE,
			Target: &envelopev1.Target{Target: &envelopev1.Target_Single{Single: &envelopev1.SingleTarget{
				DeviceId:           "dev-nas-1",
				AddressSpaceId:     "lan",
				Ip:                 []byte{192, 0, 2, 70},
				Port:               161,
				ApprovalGeneration: "gen-42",
			}}},
			Complete: true,
		},
		ChunkCount: 1,
		Rows: &envelopev1.SnapshotChunk_Single{
			Single: &envelopev1.SingleRows{
				Sequence: 42,
				Groups:   groups,
			},
		},
	}

	chunks := split(whole, 1024)
	if len(chunks) < 3 {
		t.Fatalf("expected >=3 chunks, got %d", len(chunks))
	}
	totalGroups := 0
	for idx, c := range chunks {
		if c.GetChunkIndex() != uint32(idx) || c.GetChunkCount() != uint32(len(chunks)) { //nolint:gosec // small
			t.Errorf("chunk %d index/count = %d/%d", idx, c.GetChunkIndex(), c.GetChunkCount())
		}
		if seq := c.GetSingle().GetSequence(); seq != 42 {
			t.Errorf("chunk %d SingleRows.Sequence = %d, want 42", idx, seq)
		}
		totalGroups += len(c.GetSingle().GetGroups())
	}
	if totalGroups != len(groups) {
		t.Errorf("total groups across chunks = %d, want %d", totalGroups, len(groups))
	}
}

type fakeSingleIdentity struct {
	id     client.Identity
	cfg    *enrollv1.EyeConfig
	opener *enroll.SingleTestOpener
	asked  chan struct{}
}

func (f *fakeSingleIdentity) Identity() client.Identity                  { return f.id }
func (f *fakeSingleIdentity) Run(ctx context.Context) error              { <-ctx.Done(); return nil }
func (f *fakeSingleIdentity) Connect(...nats.Option) (*nats.Conn, error) { return nil, nil }
func (f *fakeSingleIdentity) WatchConfigs(context.Context, *nats.Conn, func(*enrollv1.EyeConfig)) error {
	return nil
}
func (f *fakeSingleIdentity) Config() *enrollv1.EyeConfig         { return f.cfg }
func (f *fakeSingleIdentity) Asked() <-chan struct{}              { return f.asked }
func (f *fakeSingleIdentity) Applied() *enrollv1.AppliedEyeConfig { return nil }
func (f *fakeSingleIdentity) OpenSingleTest(s []byte) (*eyev1.SingleDeviceTestPayload, error) {
	return f.opener.Open(s)
}

// TestCommandLoggingNeverEmitsSecretsOrSealedBlobs proves listenForCommands logs ONLY kind,
// request_id, and outcome (never verbatim command bodies, sealed blobs, or credentials), including
// on error/decode/replay paths.
func TestCommandLoggingNeverEmitsSecretsOrSealedBlobs(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	apiNC, eyeNC := srv.Service(t, permissions.API), srv.Eye(t, "acme", "hq", "east")

	apiKey, err := nkeys.CreateCurveKeys()
	if err != nil {
		t.Fatal(err)
	}
	apiPub, _ := apiKey.PublicKey()
	eyeKey, err := nkeys.CreateCurveKeys()
	if err != nil {
		t.Fatal(err)
	}
	eyePub, _ := eyeKey.PublicKey()

	const (
		secretAuth = "super-secret-single-auth-pass"
		secretPriv = "super-secret-single-priv-pass"
		reqID      = "req-single-test-001"
	)

	var logBuf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	id := client.Identity{OrgID: "acme", SiteID: "hq", EyeID: "east"}
	cfg := &enrollv1.EyeConfig{
		Version: 1, OrgId: "acme", EyeId: "east", SiteId: "hq",
		Ranges: []*enrollv1.Range{{
			RangeId: "r1", SiteId: "hq", AddressSpaceId: "lan",
			Prefix: &envelopev1.IpPrefix{NetworkIp: []byte{192, 0, 2, 0}, Length: 24},
			Reach:  &enrollv1.Range_Attached{Attached: &enrollv1.AttachedRange{Interface: "vlan10"}},
		}},
	}
	asked := make(chan struct{})
	close(asked)
	fakeID := &fakeSingleIdentity{
		id:  id,
		cfg: cfg,
		opener: &enroll.SingleTestOpener{
			OrgID: "acme",
			EyeID: "east",
			Key:   func() (nkeys.KeyPair, error) { return eyeKey, nil },
			API:   apiPub,
		},
		asked: asked,
	}

	s := newService(Options{Log: log}, fakeID)
	s.nc = eyeNC
	s.now = situation{
		activity: eyev1.Activity_ACTIVITY_COLLECTING,
		version:  1,
		guard:    status.Status{VLANs: []string{"vlan10"}},
	}
	s.around = func(_ []string, targets []netip.Addr) (surroundings, error) {
		eg := map[netip.Addr]string{}
		for _, a := range targets {
			eg[a] = "vlan10"
		}
		return surroundings{VLANs: []string{"vlan10"}, Egress: eg}, nil
	}
	called := 0
	s.singleTest = func(_ context.Context, opts snmp.SingleTestOptions) (snmp.SingleTestReport, error) {
		called++
		return snmp.SingleTestReport{
			Engine: &envelopev1.SnmpEngine{Id: []byte{0x80, 0x00, 0x13, 0x70, 0x01}},
			Groups: []*envelopev1.Group{{
				MibObject: "upsOutputSource",
				Sequence:  1,
				Complete:  true,
				Cells:     []*envelopev1.Cell{{Column: "upsOutputSource", Value: &envelopev1.Cell_Number{Number: 3}}},
			}},
		}, nil
	}

	if err := s.listenForCommands(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := eyeNC.Flush(); err != nil {
		t.Fatal(err)
	}

	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	sealed, err := enroll.SealSingleTest(&eyev1.SingleDeviceTestPayload{
		OrgId:          "acme",
		EyeId:          "east",
		AddressSpaceId: "lan",
		Ip:             []byte{192, 0, 2, 50},
		Port:           161,
		Kind:           enrollv1.SingleDevice_KIND_UPS,
		Credentials: &enrollv1.SnmpCredentials{
			Kind: &enrollv1.SnmpCredentials_User{User: &enrollv1.SnmpUser{
				Name:           "ups-ro",
				AuthProtocol:   enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA256,
				AuthPassphrase: secretAuth,
				PrivProtocol:   enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES128,
				PrivPassphrase: secretPriv,
			}},
		},
		Nonce: nonce,
	}, apiKey, eyePub)
	if err != nil {
		t.Fatal(err)
	}

	cmd := &eyev1.Command{
		Command: &eyev1.Command_TestSingleDevice{
			TestSingleDevice: &eyev1.TestSingleDevice{
				Sealed:    sealed,
				RequestId: reqID,
			},
		},
	}

	// 1. Valid one-shot test -> ACCEPTED with groups + engine.
	rep1, err := bus.Send(t.Context(), apiNC, "acme", "east", cmd)
	if err != nil {
		t.Fatal(err)
	}
	if rep1.GetOutcome() != eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED || len(rep1.GetSingleDeviceTest().GetGroups()) != 1 {
		t.Fatalf("first test reply = %v", rep1)
	}
	if called != 1 {
		t.Fatalf("singleTest called %d times, want 1", called)
	}

	// 2. Replayed one-shot test -> refused (NOT_COLLECTING) and singleTest NOT called again.
	rep2, err := bus.Send(t.Context(), apiNC, "acme", "east", cmd)
	if err != nil {
		t.Fatal(err)
	}
	if rep2.GetOutcome() == eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED || called != 1 {
		t.Fatalf("replayed test reply = %v, called=%d", rep2, called)
	}

	// 3. Malformed payload containing a literal secret on decode error path -> never logged!
	if _, err := apiNC.Request(bus.CommandSubject("acme", "east"), []byte("corrupt-"+secretAuth), 5*time.Second); err != nil {
		t.Fatal(err)
	}

	logs := logBuf.String()
	if !strings.Contains(logs, "kind=test_single_device") || !strings.Contains(logs, "request_id="+reqID) {
		t.Errorf("expected kind and request_id in logs, got:\n%s", logs)
	}
	for _, forbidden := range []string{
		secretAuth,
		secretPriv,
		hex.EncodeToString(sealed[:12]),
		base64.StdEncoding.EncodeToString(sealed[:12]),
		fmt.Sprintf("%q", string(sealed[:8])),
		"sealed:",
	} {
		if strings.Contains(logs, forbidden) {
			t.Errorf("eye command log leaked forbidden content %q:\n%s", forbidden, logs)
		}
	}
}

// TestPlanSingleDeviceExclusionsAndNoSwitchPollution verifies single devices appear only in
// plan.single (never plan.snmp), respect exclusions and hostguard egress, and never leak credentials.
func TestPlanSingleDeviceExclusionsAndNoSwitchPollution(t *testing.T) {
	t.Parallel()
	const secretComm = "never-appear-in-problems-community"
	cfg := &enrollv1.EyeConfig{
		Version: 5, OrgId: "acme", EyeId: "east", SiteId: "hq",
		Ranges: []*enrollv1.Range{{
			RangeId: "r1", SiteId: "hq", AddressSpaceId: "lan",
			Prefix: &envelopev1.IpPrefix{NetworkIp: []byte{192, 0, 2, 0}, Length: 24},
			Reach:  &enrollv1.Range_Attached{Attached: &enrollv1.AttachedRange{Interface: "vlan10"}},
		}},
		Exclusions: []*enrollv1.Exclusion{{
			AddressSpaceId: new("lan"),
			Prefix:         &envelopev1.IpPrefix{NetworkIp: []byte{192, 0, 2, 60}, Length: 32},
		}},
		SingleDevices: []*enrollv1.SingleDevice{
			{
				Target: &envelopev1.SingleTarget{
					DeviceId: "dev-ups", AddressSpaceId: "lan",
					Ip: []byte{192, 0, 2, 50}, Port: 161, ApprovalGeneration: "gen-ups",
				},
				Kind: enrollv1.SingleDevice_KIND_UPS,
				Credentials: &enrollv1.SnmpCredentials{
					Kind: &enrollv1.SnmpCredentials_Community{Community: &enrollv1.SnmpCommunity{Community: secretComm}},
				},
				IntervalSeconds: 60,
			},
			{
				Target: &envelopev1.SingleTarget{
					DeviceId: "dev-excluded", AddressSpaceId: "lan",
					Ip: []byte{192, 0, 2, 60}, Port: 161, ApprovalGeneration: "gen-ex",
				},
				Kind: enrollv1.SingleDevice_KIND_PRINTER,
				Credentials: &enrollv1.SnmpCredentials{
					Kind: &enrollv1.SnmpCredentials_Community{Community: &enrollv1.SnmpCommunity{Community: secretComm}},
				},
			},
			{
				Target: &envelopev1.SingleTarget{
					DeviceId: "dev-unguarded", AddressSpaceId: "lan",
					Ip: []byte{192, 0, 2, 70}, Port: 161, ApprovalGeneration: "gen-ung",
				},
				Kind: enrollv1.SingleDevice_KIND_STORAGE,
				Credentials: &enrollv1.SnmpCredentials{
					Kind: &enrollv1.SnmpCredentials_Community{Community: &enrollv1.SnmpCommunity{Community: secretComm}},
				},
			},
		},
	}
	around := surroundings{
		VLANs: []string{"vlan10"},
		Egress: map[netip.Addr]string{
			netip.MustParseAddr("192.0.2.50"): "vlan10",
			netip.MustParseAddr("192.0.2.60"): "vlan10",
			netip.MustParseAddr("192.0.2.70"): "eth99", // not guarded!
		},
	}
	p, err := makePlan(cfg, around)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.snmp.Devices) != 0 {
		t.Errorf("single devices leaked into switch plan: %v", p.snmp.Devices)
	}
	if len(p.single.Devices) != 2 {
		t.Fatalf("expected 2 valid single devices (1 active + 1 excluded), got %d", len(p.single.Devices))
	}
	if len(p.single.Exclude) != 1 || p.single.Exclude[0] != netip.MustParsePrefix("192.0.2.60/32") {
		t.Errorf("single.Exclude = %v, want [192.0.2.60/32]", p.single.Exclude)
	}
	for _, prob := range p.problems {
		if strings.Contains(prob.message, secretComm) {
			t.Errorf("problem leaked secret: %s", prob.message)
		}
	}
	for id, msg := range p.singleStopped {
		if strings.Contains(msg, secretComm) {
			t.Errorf("singleStopped[%s] leaked secret: %s", id, msg)
		}
		if strings.HasSuffix(msg, ".") {
			t.Errorf("singleStopped[%s] has trailing period: %q", id, msg)
		}
	}
	if !strings.Contains(p.singleStopped["dev-excluded"], "excluded") {
		t.Errorf("expected excluded reason for dev-excluded, got %q", p.singleStopped["dev-excluded"])
	}
	if !strings.Contains(p.singleStopped["dev-unguarded"], "hostguard") {
		t.Errorf("expected hostguard reason for dev-unguarded, got %q", p.singleStopped["dev-unguarded"])
	}
	if p.singleStopped["dev-ups"] != "" {
		t.Errorf("unexpected stopped reason for active dev-ups: %q", p.singleStopped["dev-ups"])
	}
}

// TestHostLookerSkipsRouteGetForUnchangedTargets verifies lookAround does not repeat netlink
// RouteGet calls every second for unchanged targets, while still looking up new targets
// immediately and refreshing on link changes or after egressRefresh.
func TestHostLookerSkipsRouteGetForUnchangedTargets(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
	links := []netlink.Link{
		&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 2, Name: "vlan10"}},
	}
	var lookups int
	hl := &hostLooker{
		linkList:  func() ([]netlink.Link, error) { return links, nil },
		routeList: func() ([]netlink.Route, error) { return nil, nil },
		routeGet: func(net.IP) ([]netlink.Route, error) {
			lookups++
			return []netlink.Route{{LinkIndex: 2}}, nil
		},
		now:    func() time.Time { return now },
		egress: map[netip.Addr]string{},
	}
	var tgts []netip.Addr
	for i := 1; i <= 40; i++ {
		tgts = append(tgts, netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}))
	}
	// 10 consecutive 1s ticks with 40 unchanged targets -> only 40 RouteGet calls, not 400!
	for range 10 {
		around, err := hl.look([]string{"eno1"}, tgts)
		if err != nil {
			t.Fatal(err)
		}
		if len(around.Egress) != 40 || around.Egress[tgts[0]] != "vlan10" {
			t.Fatalf("unexpected egress map size=%d sample=%q", len(around.Egress), around.Egress[tgts[0]])
		}
		now = now.Add(time.Second)
	}
	if lookups != 40 {
		t.Fatalf("routeGet called %d times over 10s for 40 unchanged targets, want 40", lookups)
	}
	// Adding a 41st target looks up only that 1 new target immediately.
	tgts = append(tgts, netip.AddrFrom4([4]byte{192, 0, 2, 41}))
	if _, err := hl.look([]string{"eno1"}, tgts); err != nil {
		t.Fatal(err)
	}
	if lookups != 41 {
		t.Fatalf("routeGet called %d times after 1 new target, want 41", lookups)
	}
	// Link change invalidates cache and refreshes all 41 targets immediately.
	links = append(links, &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 3, Name: "vlan20"}})
	if _, err := hl.look([]string{"eno1"}, tgts); err != nil {
		t.Fatal(err)
	}
	if lookups != 82 {
		t.Fatalf("routeGet called %d times after link change, want 82", lookups)
	}
	// Advancing past egressRefresh (30s) refreshes all 41 targets again.
	now = now.Add(egressRefresh)
	if _, err := hl.look([]string{"eno1"}, tgts); err != nil {
		t.Fatal(err)
	}
	if lookups != 123 {
		t.Fatalf("routeGet called %d times after egressRefresh, want 123", lookups)
	}
}
