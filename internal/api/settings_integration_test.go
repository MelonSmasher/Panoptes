//go:build integration

package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"github.com/nats-io/nkeys"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

func (b *browser) settings() apiv1connect.SettingsServiceClient {
	return apiv1connect.NewSettingsServiceClient(b, b.f.web.URL)
}

func (b *browser) eyes() apiv1connect.EyeServiceClient {
	return apiv1connect.NewEyeServiceClient(b, b.f.web.URL)
}

// withKey lets the API write configs.
func withKey(t *testing.T) func(*Config) {
	t.Helper()
	key, err := nkeys.CreateCurveKeys()
	if err != nil {
		t.Fatal(err)
	}
	return func(c *Config) { c.Configs = &server.Configs{Key: key} }
}

// keyedEye is an eye that has enrolled, as far as the database knows.
type keyedEye struct {
	f       *fixture
	org, id string
	opener  enroll.Opener
}

func (f *fixture) enrolled(org, id string) *keyedEye {
	f.t.Helper()
	curve, err := nkeys.CreateCurveKeys()
	if err != nil {
		f.t.Fatal(err)
	}
	public, err := curve.PublicKey()
	if err != nil {
		f.t.Fatal(err)
	}
	api, err := f.srv.cfg.Configs.Key.PublicKey()
	if err != nil {
		f.t.Fatal(err)
	}
	_, nkey := natstest.NewUser(f.t)
	f.exec(`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at) VALUES ($1, $2, $3, $4, $5)`, org, id, nkey, public, f.clock.now())
	// With a token that an administrator made for it. Without one, it would get no credentials.
	f.exec(`INSERT INTO enrollment_tokens (org_id, token_id, site_id, eye_id, secret_hash, created_at, expires_at, used_at, used_by_eye_id)
		SELECT org_id, $3, site_id, eye_id, sha256(convert_to($3, 'UTF8')), $4::timestamptz - interval '1 minute', $4::timestamptz + interval '1 hour', $4, eye_id
		FROM eyes WHERE org_id = $1 AND eye_id = $2`, org, id, nkey, f.clock.now())
	return &keyedEye{f, org, id, enroll.Opener{OrgID: org, EyeID: id, Key: curve, API: api}}
}

// newest returns the newest config that was written for the eye, and how it's published. Both
// are nil if there's none.
func (e *keyedEye) newest() (*enrollv1.EyeConfig, []byte) {
	e.f.t.Helper()
	var payload []byte
	if err := e.f.pool.QueryRow(e.f.t.Context(), `SELECT (SELECT payload FROM eye_configs WHERE org_id = $1 AND eye_id = $2 ORDER BY version DESC LIMIT 1)`,
		e.org, e.id).Scan(&payload); err != nil {
		e.f.t.Fatal(err)
	}
	if payload == nil {
		return nil, nil
	}
	sealed := &enrollv1.SealedEyeConfig{}
	if err := proto.Unmarshal(payload, sealed); err != nil {
		e.f.t.Fatal(err)
	}
	c, err := e.opener.Open(sealed)
	if err != nil {
		e.f.t.Fatal(err)
	}
	return c, payload
}

// config returns the newest config, and checks that it's on its way to the eye.
func (e *keyedEye) config() *enrollv1.EyeConfig {
	e.f.t.Helper()
	c, payload := e.newest()
	if c == nil {
		return nil
	}
	var waiting []byte
	if err := e.f.pool.QueryRow(e.f.t.Context(), `SELECT (SELECT payload FROM outbox WHERE subject = $1 ORDER BY seq DESC LIMIT 1)`,
		wire.EyeConfigSubject(e.org, e.id)).Scan(&waiting); err != nil {
		e.f.t.Fatal(err)
	}
	if !bytes.Equal(waiting, payload) {
		e.f.t.Errorf("the newest config of %s isn't in the outbox", e.id)
	}
	return c
}

func call[Req, Resp any](t *testing.T, f func(ctx context.Context, r *connect.Request[Req]) (*connect.Response[Resp], error), r *Req) *Resp {
	t.Helper()
	resp, err := f(t.Context(), connect.NewRequest(r))
	if err != nil {
		t.Fatalf("%T: %v", r, err)
	}
	return resp.Msg
}

func refused[Req, Resp any](t *testing.T, what string, f func(ctx context.Context, r *connect.Request[Req]) (*connect.Response[Resp], error), r *Req, code connect.Code, says string) {
	t.Helper()
	_, err := f(t.Context(), connect.NewRequest(r))
	if connect.CodeOf(err) != code || err == nil || !strings.Contains(err.Error(), says) {
		t.Errorf("%s: %v, want the code %v and something with %q", what, err, code, says)
	}
}

func onVLAN(eye, iface, cidr string) *apiv1.RangeSettings {
	s := attachedDefaults()
	s.EyeId, s.Cidr = eye, cidr
	s.GetAttached().Interface = iface
	return s
}

func behindRouter(eye, cidr, anchor string) *apiv1.RangeSettings {
	s := routedDefaults()
	s.EyeId, s.Cidr = eye, cidr
	s.GetRouted().Anchor = anchor
	return s
}

func TestIntegrationSettingsTakeAnAdministrator(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	for name, code := range map[string]connect.Code{"acme-member": connect.CodePermissionDenied, "": connect.CodeUnauthenticated} {
		b := f.browser()
		if name != "" {
			b = f.as(name)
		}
		refused(t, "settings for "+name, b.settings().GetSettings, &apiv1.GetSettingsRequest{}, code, "")
		refused(t, "a site by "+name, b.settings().CreateSite, &apiv1.CreateSiteRequest{Name: "x"}, code, "")
		refused(t, "eyes for "+name, b.eyes().ListEyes, &apiv1.ListEyesRequest{}, code, "")
		refused(t, "a token for "+name, b.eyes().CreateEnrollmentToken, &apiv1.CreateEnrollmentTokenRequest{For: &apiv1.CreateEnrollmentTokenRequest_SiteId{SiteId: "x"}}, code, "")
	}
}

// A new installation gets its first site, address space and range through nothing but calls.
func TestIntegrationFirstSite(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.organizations()
	b := f.as("acme-admin")
	if got := call(t, b.settings().GetSettings, &apiv1.GetSettingsRequest{}); len(got.GetSites())+len(got.GetAddressSpaces())+len(got.GetRanges()) != 0 {
		t.Errorf("there are settings from the start: %v", got)
	}
	site := call(t, b.settings().CreateSite, &apiv1.CreateSiteRequest{Name: " Home "}).GetSite()
	if site.GetName() != "Home" || site.GetAddressSpace().GetName() != "Home" || site.GetAddressSpace().GetId() == "" {
		t.Fatalf("the site is %v, want one called Home in an address space of its own", site)
	}
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', $1, 'East', $2)`, site.GetSiteId(), site.GetAddressSpace().GetId())
	eye := f.enrolled("acme", "east")

	settings := onVLAN("east", "eth0.30", "192.0.2.0/24")
	r := call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: settings}).GetRange()
	want := proto.Clone(settings).(*apiv1.RangeSettings)
	want.SiteId, want.AddressSpaceId = site.GetSiteId(), site.GetAddressSpace().GetId()
	if diff := cmp.Diff(want, r.GetSettings(), protocmp.Transform()); diff != "" {
		t.Errorf("the range isn't as it was asked for (-want +got):\n%s", diff)
	}
	if r.GetEye().GetName() != "East" || r.GetSite().GetName() != "Home" || r.GetSweepSeconds() != 3 || r.GetLastSweep() != nil {
		t.Errorf("the range is %v", r)
	}
	c := eye.config()
	if len(c.GetRanges()) != 1 || c.GetRanges()[0].GetRangeId() != r.GetRangeId() || c.GetRanges()[0].GetAttached().GetInterface() != "eth0.30" {
		t.Errorf("the eye is told %v", c)
	}

	routed := behindRouter("east", "10.0.0.0/16", "10.0.0.1")
	routed.Resolvers, routed.PacketsPerSecond, routed.ReverseDns = []string{"192.0.2.53", "2001:db8::53"}, 900, false
	routed.GetRouted().TcpPorts = []uint32{443, 22}
	routed.GetRouted().SweepMinutes = 60
	far := call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: routed}).GetRange()
	want = proto.Clone(routed).(*apiv1.RangeSettings)
	want.SiteId, want.AddressSpaceId = site.GetSiteId(), site.GetAddressSpace().GetId()
	if diff := cmp.Diff(want, far.GetSettings(), protocmp.Transform()); diff != "" {
		t.Errorf("the routed range isn't as it was asked for (-want +got):\n%s", diff)
	}
	got := call(t, b.settings().GetSettings, &apiv1.GetSettingsRequest{})
	if len(got.GetRanges()) != 2 || len(got.GetSites()) != 1 || len(got.GetAddressSpaces()) != 1 {
		t.Errorf("the settings are %v", got)
	}
	if diff := cmp.Diff(attachedDefaults(), got.GetAttachedDefaults(), protocmp.Transform()); diff != "" {
		t.Errorf("wrong defaults (-want +got):\n%s", diff)
	}
}

// The database's defaults are the ones that the API suggests.
func TestIntegrationRangeDefaults(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'a', 'hq', 'lan', 'east', 'attached', '192.0.2.0/24', 'eth0')`)
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor) VALUES ('acme', 'r', 'hq', 'lan', 'east', 'routed', '10.0.0.0/24', '10.0.0.1')`)
	for _, r := range call(t, f.as("acme-admin").settings().GetSettings, &apiv1.GetSettingsRequest{}).GetRanges() {
		got, want := r.GetSettings(), attachedDefaults()
		if got.GetRouted() != nil {
			want = routedDefaults()
			want.GetRouted().Anchor = "10.0.0.1"
		} else {
			want.GetAttached().Interface = "eth0"
			slices.Sort(want.GetAttached().Listen)
			slices.Sort(got.GetAttached().Listen)
		}
		want.EyeId, want.SiteId, want.AddressSpaceId, want.Cidr = "east", "hq", "lan", got.GetCidr()
		if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
			t.Errorf("range %s (-want +got):\n%s", r.GetRangeId(), diff)
		}
	}
}

func TestIntegrationRanges(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lab')`)
	east, west, foreign := f.enrolled("acme", "east"), f.enrolled("acme", "west"), f.enrolled("other", "east")
	b := f.as("acme-admin")
	create, update := b.settings().CreateRange, b.settings().UpdateRange
	r := call(t, create, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "192.0.2.0/24")}).GetRange()

	const invalid = connect.CodeInvalidArgument
	elsewhere := onVLAN("east", "eth1", "198.51.100.0/24")
	elsewhere.SiteId = "nowhere"
	wrongSpace := behindRouter("west", "10.0.0.0/24", "10.0.0.1")
	wrongSpace.AddressSpaceId = "lan"
	for what, tt := range map[string]struct {
		settings *apiv1.RangeSettings
		code     connect.Code
		says     string
	}{
		"an overlap":              {onVLAN("east", "eth1", "192.0.2.0/25"), connect.CodeAlreadyExists, "192.0.2.0/25 overlaps 192.0.2.0/24"},
		"an eye that isn't there": {onVLAN("north", "eth0", "198.51.100.0/24"), connect.CodeNotFound, "no such eye"},
		"a site that isn't there": {elsewhere, connect.CodeNotFound, "no such site"},
		"the internet":            {behindRouter("east", "203.0.113.0/24", "203.0.113.1"), invalid, "owned networks"},
		"two routing tables":      {wrongSpace, invalid, "one routing table"},
	} {
		refused(t, what, create, &apiv1.CreateRangeRequest{Settings: tt.settings}, tt.code, tt.says)
	}
	if n := len(east.config().GetRanges()); n != 1 {
		t.Errorf("after all of that was refused, the eye is told about %d ranges, want 1", n)
	}
	before := east.config().GetVersion()

	// It moves to another eye, with other settings.
	moved := onVLAN("west", "eth7", "198.51.100.0/24")
	moved.AddressSpaceId = "lab"
	moved.GetAttached().SweepMinutes, moved.GetAttached().Listen = 0, nil
	got := call(t, update, &apiv1.UpdateRangeRequest{RangeId: r.GetRangeId(), Settings: moved}).GetRange()
	if got.GetEye().GetId() != "west" || got.GetAddressSpace().GetId() != "lab" || got.GetSettings().GetAttached().GetSweepMinutes() != 0 || got.GetSweepSeconds() != 0 {
		t.Errorf("after the move, the range is %v", got)
	}
	if c := east.config(); len(c.GetRanges()) != 0 || c.GetVersion() != before+1 {
		t.Errorf("the eye that lost it is told %v", c)
	}
	c := west.config()
	if len(c.GetRanges()) != 1 || !c.GetRanges()[0].GetSchedules()[0].GetOff() || len(c.GetInterfaces()[0].GetListening().GetProtocols()) != 0 {
		t.Errorf("the eye that got it is told %v", c)
	}
	refused(t, "changing one that isn't there", update, &apiv1.UpdateRangeRequest{RangeId: "x", Settings: moved}, connect.CodeNotFound, "no such range")
	refused(t, "changing nothing in particular", update, &apiv1.UpdateRangeRequest{Settings: moved}, connect.CodeNotFound, "no such range")

	// Another organization can't touch it.
	o := f.as("other-admin")
	refused(t, "another organization's range", o.settings().UpdateRange, &apiv1.UpdateRangeRequest{RangeId: r.GetRangeId(), Settings: onVLAN("east", "eth0", "192.0.2.0/24")}, connect.CodeNotFound, "")
	refused(t, "deleting another organization's range", o.settings().DeleteRange, &apiv1.DeleteRangeRequest{RangeId: r.GetRangeId()}, connect.CodeNotFound, "")
	refused(t, "another organization's eye", o.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("west", "eth0", "192.0.2.0/24")}, connect.CodeNotFound, "")
	if foreign.config() != nil {
		t.Error("another organization's eye was told something")
	}

	call(t, b.settings().DeleteRange, &apiv1.DeleteRangeRequest{RangeId: r.GetRangeId()})
	if n := len(west.config().GetRanges()); n != 0 {
		t.Errorf("after it was deleted, the eye still has %d ranges", n)
	}
	refused(t, "deleting it again", b.settings().DeleteRange, &apiv1.DeleteRangeRequest{RangeId: r.GetRangeId()}, connect.CodeNotFound, "no such range")
}

// A check says what saving would, and saves nothing.
func TestIntegrationCheckRange(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	east := f.enrolled("acme", "east")
	s := f.as("acme-admin").settings()
	big := behindRouter("east", "10.0.0.0/16", "10.0.0.1")
	if got := call(t, s.CheckRange, &apiv1.CheckRangeRequest{Settings: big}).GetSweepSeconds(); got < 900 || got > 1100 {
		t.Errorf("a silent /16 takes %d seconds, want about 17 minutes", got)
	}
	if n := len(call(t, s.GetSettings, &apiv1.GetSettingsRequest{}).GetRanges()); n != 0 || east.config() != nil {
		t.Errorf("the check left %d ranges, and the config %v", n, east.config())
	}
	r := call(t, s.CreateRange, &apiv1.CreateRangeRequest{Settings: big}).GetRange()
	refused(t, "the same as a new one", s.CheckRange, &apiv1.CheckRangeRequest{Settings: big}, connect.CodeAlreadyExists, "overlaps")
	big.GetRouted().SweepMinutes = 60
	if got := call(t, s.CheckRange, &apiv1.CheckRangeRequest{RangeId: r.GetRangeId(), Settings: big}).GetSweepSeconds(); got != r.GetSweepSeconds() {
		t.Errorf("as a change, it takes %d seconds, and before %d", got, r.GetSweepSeconds())
	}
	big.GetRouted().SweepMinutes = 5
	call(t, s.CheckRange, &apiv1.CheckRangeRequest{RangeId: r.GetRangeId(), Settings: big})
	// It's saved as often as the eye can, and says so.
	if got := call(t, s.UpdateRange, &apiv1.UpdateRangeRequest{RangeId: r.GetRangeId(), Settings: big}).GetRange().GetSettings().GetRouted().GetSweepMinutes(); got < 17 || got > 19 {
		t.Errorf("it's swept every %d minutes, want about 18", got)
	}
	refused(t, "a range that isn't there", s.CheckRange, &apiv1.CheckRangeRequest{RangeId: "x", Settings: big}, connect.CodeNotFound, "no such range")
}

func TestIntegrationLastSweep(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor) VALUES ('acme', 'r', 'hq', 'lan', 'east', 'routed', '10.0.0.0/24', '10.0.0.1')`)
	f.exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, since, last_started_at, last_completed_at, last_ok, last_error,
			first_ok_started_at, first_ok_completed_at, last_ok_started_at, last_ok_completed_at, blanket_responder)
		VALUES ('acme', 'east', 'ip_sweep', 'range', 'r', $1, $1, $2, false, 'the anchor is silent', $1, $1, $1, $1, true),
			('acme', 'east', 'reverse_dns', 'range', 'r', $1, $1, $1, true, '', $1, $1, $1, $1, false)`, noon.Add(-time.Hour), noon)
	ranges := call(t, f.as("acme-admin").settings().GetSettings, &apiv1.GetSettingsRequest{}).GetRanges()
	if len(ranges) != 1 {
		t.Fatalf("there are %d ranges, want 1", len(ranges))
	}
	want := &apiv1.Range_Sweep{FinishedAt: at(0), Problem: "the anchor is silent", LastOkAt: at(time.Hour), BlanketResponder: true}
	if diff := cmp.Diff(want, ranges[0].GetLastSweep(), protocmp.Transform()); diff != "" {
		t.Errorf("wrong last sweep (-want +got):\n%s", diff)
	}
}

// A range whose anchor is excluded gets another one by itself, if there's a switch or a router that's surely there.
func TestIntegrationAnExcludedAnchor(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	east := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.settings()
	call(t, s.CreateRange, &apiv1.CreateRangeRequest{Settings: behindRouter("east", "10.0.0.0/24", "10.0.0.1")})
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES
		('acme', 'core', 'core', '10.0.0.2', 'hq', 'lan'), ('acme', 'dist', 'dist', '10.0.0.3', 'hq', 'lan'), ('acme', 'lab', 'lab', '10.0.0.4', 'hq', 'lab'), ('acme', 'old', 'old', '10.0.0.5', 'hq', 'lan')`)
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ('acme', 'dist', 'lan', '10.0.0.130', 1, 24)`)
	// The laptop has answered last, but isn't always there. What's in the lab is another host, and the old switch hasn't answered for days.
	f.exec(`INSERT INTO address_probes (org_id, address_space_id, ip, tcp_port, answered_at) VALUES
		('acme', 'lan', '10.0.0.77', 0, $1), ('acme', 'lan', '10.0.0.4', 0, $1), ('acme', 'lan', '10.0.0.2', 0, $2), ('acme', 'lan', '10.0.0.130', 0, $3), ('acme', 'lan', '10.0.0.5', 0, $4)`,
		noon, noon.Add(-time.Hour), noon.Add(-2*time.Hour), noon.Add(-25*time.Hour))
	anchor := func() string {
		return call(t, s.GetSettings, &apiv1.GetSettingsRequest{}).GetRanges()[0].GetSettings().GetRouted().GetAnchor()
	}
	before := east.config().GetVersion()

	x := call(t, s.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.1", AddressSpaceId: "lan"}).GetExclusion()
	if got := anchor(); got != "10.0.0.2" {
		t.Errorf("the anchor is %s, want the switch that answered last", got)
	}
	if got := east.config().GetVersion(); got != before+1 {
		t.Errorf("the eye has version %d, want one more than %d", got, before)
	}
	// The same goes for one that's widened.
	call(t, s.UpdateExclusion, &apiv1.UpdateExclusionRequest{ExclusionId: x.GetExclusionId(), Cidr: "10.0.0.0/29", AddressSpaceId: "lan"})
	if got := anchor(); got != "10.0.0.130" {
		t.Errorf("the anchor is %s, want the other address of a switch", got)
	}
	var said string
	if err := f.pool.QueryRow(t.Context(), `SELECT string_agg(details->>'anchor', ' ' ORDER BY at, entry_id) FROM audit_log WHERE org_id = 'acme' AND action = 'range.changed'`).Scan(&said); err != nil {
		t.Fatal(err)
	}
	if want := `["10.0.0.1", "10.0.0.2"] ["10.0.0.2", "10.0.0.130"]`; said != want {
		t.Errorf("the log says %s, want %s", said, want)
	}
	refused(t, "the last one", s.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.128/25", AddressSpaceId: "lan"}, connect.CodeFailedPrecondition, "no switch or router there has answered in the last day")
	if got := anchor(); got != "10.0.0.130" {
		t.Errorf("nothing was excluded, and the anchor is %s", got)
	}
}

func TestIntegrationExclusions(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lab')`)
	east, west := f.enrolled("acme", "east"), f.enrolled("acme", "west")
	b := f.as("acme-admin")
	s := b.settings()
	call(t, s.CreateRange, &apiv1.CreateRangeRequest{Settings: behindRouter("east", "10.0.0.0/24", "10.0.0.1")})
	call(t, s.CreateRange, &apiv1.CreateRangeRequest{Settings: behindRouter("west", "10.0.0.0/24", "10.0.0.9")})
	versions := func() [2]uint64 { return [2]uint64{east.config().GetVersion(), west.config().GetVersion()} }
	start := versions()

	x := call(t, s.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.7", AddressSpaceId: "lan", Reason: "a fragile controller"}).GetExclusion()
	if x.GetCidr() != "10.0.0.7/32" || x.GetAddressSpace().GetName() != "acme LAN" || x.GetReason() != "a fragile controller" {
		t.Errorf("the exclusion is %v", x)
	}
	if got := versions(); got != [2]uint64{start[0] + 1, start[1]} {
		t.Errorf("only the eye in that address space should have been told: %v, before %v", got, start)
	}
	if c := east.config(); len(c.GetExclusions()) != 1 || netip.AddrFrom4([4]byte(c.GetExclusions()[0].GetPrefix().GetNetworkIp())).String() != "10.0.0.7" {
		t.Errorf("the eye is told to leave out %v", c.GetExclusions())
	}
	call(t, s.UpdateExclusion, &apiv1.UpdateExclusionRequest{ExclusionId: x.GetExclusionId(), Cidr: "10.0.0.7/32", AddressSpaceId: "lan", Reason: "another reason"})
	if got := versions(); got[0] != start[0]+1 {
		t.Error("the eye was told about a new reason")
	}
	// From one address space to every one: both have to know.
	call(t, s.UpdateExclusion, &apiv1.UpdateExclusionRequest{ExclusionId: x.GetExclusionId(), Cidr: "10.0.0.64/26"})
	if got := versions(); got != [2]uint64{start[0] + 2, start[1] + 1} {
		t.Errorf("after it was widened, the versions are %v, before %v", got, start)
	}
	refused(t, "excluding an anchor", s.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.0/28", AddressSpaceId: "lab"}, connect.CodeFailedPrecondition, "10.0.0.9 is the anchor of the range 10.0.0.0/24")
	refused(t, "the same again", s.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.64/26"}, connect.CodeAlreadyExists, "excluded already")
	refused(t, "an unknown address space", s.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.80", AddressSpaceId: "x"}, connect.CodeNotFound, "no such address space")
	refused(t, "a reason of several lines", s.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.80", Reason: "a\nb"}, connect.CodeInvalidArgument, "one line")
	refused(t, "a range with an excluded anchor", s.CreateRange, &apiv1.CreateRangeRequest{Settings: behindRouter("east", "10.0.1.0/24", "10.0.0.65")}, connect.CodeInvalidArgument, "is excluded")
	refused(t, "another organization's", f.as("other-admin").settings().DeleteExclusion, &apiv1.DeleteExclusionRequest{ExclusionId: x.GetExclusionId()}, connect.CodeNotFound, "")

	call(t, s.DeleteExclusion, &apiv1.DeleteExclusionRequest{ExclusionId: x.GetExclusionId()})
	if got := versions(); got != [2]uint64{start[0] + 3, start[1] + 2} || len(east.config().GetExclusions()) != 0 {
		t.Errorf("after it was lifted, the versions are %v, before %v", got, start)
	}
}

func TestIntegrationOwnedNetworks(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	eye := f.enrolled("acme", "east")
	s := f.as("acme-admin").settings()
	settings := behindRouter("east", "203.0.113.0/25", "203.0.113.1")
	for cidr, says := range map[string]string{"0.0.0.0/0": "larger", "2000::/3": "larger", "fd00:1::/32": "private", "fe80::/64": "link-local", "10.1.0.0/16": "private", "224.0.0.0/8": "multicast", "x": "isn't a network"} {
		refused(t, "owning "+cidr, s.AddOwnedNetwork, &apiv1.AddOwnedNetworkRequest{Cidr: cidr}, connect.CodeInvalidArgument, says)
	}
	// No range needs these, but without them, nothing there would be scanned.
	for _, cidr := range []string{"2001:db8::/32", "100.64.7.0/24"} {
		call(t, s.AddOwnedNetwork, &apiv1.AddOwnedNetworkRequest{Cidr: cidr})
		call(t, s.RemoveOwnedNetwork, &apiv1.RemoveOwnedNetworkRequest{Cidr: cidr})
	}
	call(t, s.AddOwnedNetwork, &apiv1.AddOwnedNetworkRequest{Cidr: "203.0.113.0/24", Note: "the office"})
	refused(t, "the same again", s.AddOwnedNetwork, &apiv1.AddOwnedNetworkRequest{Cidr: "203.0.113.0/24"}, connect.CodeAlreadyExists, "")
	if n := len(eye.config().GetOwnedSpace()); n != 1 {
		t.Errorf("the eye knows of %d owned networks, want 1", n)
	}
	r := call(t, s.CreateRange, &apiv1.CreateRangeRequest{Settings: settings}).GetRange()
	refused(t, "taking it back", s.RemoveOwnedNetwork, &apiv1.RemoveOwnedNetworkRequest{Cidr: "203.0.113.0/24"}, connect.CodeFailedPrecondition, "203.0.113.0/25 needs it")
	if got := call(t, s.GetSettings, &apiv1.GetSettingsRequest{}).GetOwnedNetworks(); len(got) != 1 || got[0].GetNote() != "the office" {
		t.Errorf("the owned networks are %v", got)
	}
	call(t, s.DeleteRange, &apiv1.DeleteRangeRequest{RangeId: r.GetRangeId()})
	call(t, s.RemoveOwnedNetwork, &apiv1.RemoveOwnedNetworkRequest{Cidr: "203.0.113.0/24"})
	refused(t, "taking back what isn't there", s.RemoveOwnedNetwork, &apiv1.RemoveOwnedNetworkRequest{Cidr: "203.0.113.0/24"}, connect.CodeNotFound, "")
	if n := len(eye.config().GetOwnedSpace()); n != 0 {
		t.Errorf("the eye still knows of %d owned networks", n)
	}
}

func TestIntegrationMACConventions(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	s := f.as("acme-admin").settings()
	list := func() (all []string) {
		for _, c := range call(t, s.GetSettings, &apiv1.GetSettingsRequest{}).GetMacConventions() {
			if c.GetBuiltIn() == (c.GetCreatedAt() != nil) {
				t.Errorf("%v is built in, and somebody made it", c)
			}
			all = append(all, c.GetPrefix()+" "+c.GetNote())
		}
		return all
	}
	builtIn := list()
	if len(builtIn) != 4 || builtIn[0] != "02:42 Docker's containers" {
		t.Errorf("the built-in ones are %q", builtIn)
	}
	for prefix, says := range map[string]string{
		"": "isn't the beginning", "printer": "isn't the beginning", "02": "too short", "02:00:00:00:00:00/15": "too short", "00:00:5e": "needs no entry", "03:00:5e": "needs no entry",
	} {
		refused(t, prefix, s.AddMacConvention, &apiv1.AddMacConventionRequest{Prefix: prefix}, connect.CodeInvalidArgument, says)
	}
	refused(t, "a part of a built-in one", s.AddMacConvention, &apiv1.AddMacConventionRequest{Prefix: "02:42:ac"}, connect.CodeAlreadyExists, "Docker")
	if c := call(t, s.AddMacConvention, &apiv1.AddMacConventionRequest{Prefix: " 06-00-5E ", Note: "The cluster"}).GetMacConvention(); c.GetPrefix() != "06:00:5e" || c.GetCreatedAt() == nil {
		t.Errorf("it's %v", c)
	}
	call(t, s.AddMacConvention, &apiv1.AddMacConventionRequest{Prefix: "02:00:5e:1f:00:01/28"})
	refused(t, "the same again", s.AddMacConvention, &apiv1.AddMacConventionRequest{Prefix: "06:00:5e"}, connect.CodeAlreadyExists, "")
	if got, want := list(), append(slices.Clone(builtIn), "02:00:5e:10:00:00/28 ", "06:00:5e The cluster"); !slices.Equal(got, want) {
		t.Errorf("the list is %q, want %q", got, want)
	}

	// The device's page goes by it.
	f.device("acme", "dev", "active")
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ('acme', '06:00:5e:00:53:01', 'dev', ''), ('acme', '0a:00:5e:00:53:01', 'dev', ''), ('acme', '00:00:5e:00:53:01', 'dev', '')`)
	random := func() (macs []string) {
		d, err := f.as("acme-member").device("dev")
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range d.GetMacs() {
			if m.GetRandomized() {
				macs = append(macs, m.GetMac())
			}
		}
		return macs
	}
	if got := random(); !slices.Equal(got, []string{"0a:00:5e:00:53:01"}) {
		t.Errorf("made up are %q", got)
	}
	call(t, s.RemoveMacConvention, &apiv1.RemoveMacConventionRequest{Prefix: "06:00:5E"})
	if got := random(); !slices.Equal(got, []string{"06:00:5e:00:53:01", "0a:00:5e:00:53:01"}) {
		t.Errorf("after removing it, made up are %q", got)
	}
	refused(t, "one that isn't there", s.RemoveMacConvention, &apiv1.RemoveMacConventionRequest{Prefix: "06:00:5e"}, connect.CodeNotFound, "")
	refused(t, "a built-in one", s.RemoveMacConvention, &apiv1.RemoveMacConventionRequest{Prefix: "02:42"}, connect.CodeNotFound, "")

	f.exec(`INSERT INTO mac_conventions (org_id, prefix) SELECT 'acme', '06:' || lpad(to_hex(n), 2, '0') || ':5e' FROM generate_series(1, $1) n`, maxConventions-len(list()))
	refused(t, "one too many", s.AddMacConvention, &apiv1.AddMacConventionRequest{Prefix: "0a:00:5e"}, connect.CodeFailedPrecondition, "already")
}

func TestIntegrationWifiNames(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	s := f.as("acme-admin").settings()
	list := func() (all []string) {
		for _, n := range call(t, s.GetSettings, &apiv1.GetSettingsRequest{}).GetWifiNames() {
			all = append(all, fmt.Sprint(n.GetSite().GetId(), " ", n.GetVlan(), " ", n.GetName()))
		}
		return all
	}
	add := func(site string, vlan uint32, name string) *apiv1.AddWifiNameRequest {
		return &apiv1.AddWifiNameRequest{SiteId: site, Vlan: vlan, Name: name}
	}
	for what, r := range map[string]*apiv1.AddWifiNameRequest{
		"no VLAN": add("hq", 0, "Guests"), "a VLAN that can't be": add("hq", 4095, "Guests"), "no name": add("hq", 20, " "), "two lines": add("hq", 20, "a\nb"),
		"33 letters": add("hq", 20, strings.Repeat("a", 33)), "17 letters of two bytes": add("hq", 20, strings.Repeat("\u00e9", 17)),
	} {
		refused(t, what, s.AddWifiName, r, connect.CodeInvalidArgument, "")
	}
	refused(t, "a site that there isn't", s.AddWifiName, add("nowhere", 20, "Guests"), connect.CodeNotFound, "")
	if n := call(t, s.AddWifiName, add("hq", 20, " Guests ")).GetWifiName(); n.GetName() != "Guests" || n.GetSite().GetName() == "" || n.GetCreatedAt() == nil {
		t.Errorf("it's %v", n)
	}
	call(t, s.AddWifiName, add("hq", 20, "Caf\u00e9 5 GHz"))
	call(t, s.AddWifiName, add("hq", 7, strings.Repeat("a", 32)))
	refused(t, "the same again", s.AddWifiName, add("hq", 20, "Guests"), connect.CodeAlreadyExists, "")
	if got, want := list(), []string{"hq 7 " + strings.Repeat("a", 32), "hq 20 Caf\u00e9 5 GHz", "hq 20 Guests"}; !slices.Equal(got, want) {
		t.Errorf("the list is %q, want %q", got, want)
	}
	call(t, s.RemoveWifiName, &apiv1.RemoveWifiNameRequest{SiteId: "hq", Vlan: 20, Name: "Guests"})
	refused(t, "one that isn't there", s.RemoveWifiName, &apiv1.RemoveWifiNameRequest{SiteId: "hq", Vlan: 20, Name: "Guests"}, connect.CodeNotFound, "")

	// They go with their site.
	site := call(t, s.CreateSite, &apiv1.CreateSiteRequest{Name: "Barn", AddressSpaceId: "lan"}).GetSite().GetSiteId()
	call(t, s.AddWifiName, add(site, 20, "Barn"))
	call(t, s.DeleteSite, &apiv1.DeleteSiteRequest{SiteId: site})
	if got := list(); len(got) != 2 {
		t.Errorf("after deleting the site, the list is %q", got)
	}
}

// reindexed returns the devices that have a higher version than they started with, and checks
// that each has an index trigger. It also resets them.
func (f *fixture) reindexed(org string) []string {
	f.t.Helper()
	list := func(sql string) (ids []string) {
		if err := f.pool.QueryRow(f.t.Context(), `SELECT coalesce(array_agg(id ORDER BY id), '{}') FROM (`+sql+`) t (id)`, org).Scan(&ids); err != nil {
			f.t.Fatal(err)
		}
		return ids
	}
	changed := list(`SELECT device_id FROM devices WHERE org_id = $1 AND version > 1`)
	triggers := list(`SELECT DISTINCT split_part(subject, '.', 3) FROM outbox WHERE org_id = $1 AND subject LIKE 'idx.%'`)
	if !slices.Equal(changed, triggers) {
		f.t.Errorf("%v have a new version, and %v are indexed again", changed, triggers)
	}
	f.exec(`UPDATE devices SET version = 1 WHERE org_id = $1`, org)
	f.exec(`DELETE FROM outbox WHERE org_id = $1 AND subject LIKE 'idx.%'`, org)
	return changed
}

// Whoever shows the name of a site, an address space or an eye has to hear that it changed.
func TestIntegrationRenaming(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'annex', 'Annex', 'lab')`)
	for _, org := range []string{"acme", "other"} {
		for _, id := range []string{"at-hq", "in-lab", "was-in-lab", "named", "serving", "retired"} {
			f.device(org, id, map[bool]string{true: "retired", false: "active"}[id == "retired"])
		}
		f.exec(`UPDATE devices SET site_id = NULL WHERE org_id = $1 AND device_id NOT IN ('at-hq', 'retired')`, org)
		f.bind(org, "in-lab", "lab", "198.51.100.5", noon.Add(-time.Hour), "", time.Time{})
		f.bind(org, "was-in-lab", "lab", "198.51.100.6", noon.Add(-time.Hour), "absent", noon)
		f.exec(`INSERT INTO device_names (org_id, device_id, source, name, reporter, first_seen, last_seen) VALUES ($1, 'named', 'mdns', 'x', 'east', $2, $2)`, org, noon)
		f.exec(`INSERT INTO passive_services (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, reporter, first_seen, last_seen)
			VALUES ($1, 'serving', 'mdns', 'tcp', 631, 'a', 'lan', '192.0.2.5', '', 'east', $2, $2)`, org, noon)
	}
	b := f.as("acme-admin")
	s := b.settings()
	check := func(what string, want ...string) {
		t.Helper()
		if got := f.reindexed("acme"); !slices.Equal(got, want) {
			t.Errorf("%s: %v are indexed again, want %v", what, got, want)
		}
		if got := f.reindexed("other"); len(got) > 0 {
			t.Errorf("%s: %v of another organization are indexed again", what, got)
		}
	}
	call(t, s.UpdateSite, &apiv1.UpdateSiteRequest{SiteId: "hq", Name: "acme HQ", AddressSpaceId: "lab"})
	check("a site that kept its name")
	got := call(t, s.UpdateSite, &apiv1.UpdateSiteRequest{SiteId: "hq", Name: "Main Street", AddressSpaceId: "lan"}).GetSite()
	check("renaming a site", "at-hq")
	if got.GetName() != "Main Street" || got.GetAddressSpace().GetId() != "lan" {
		t.Errorf("the site is %v", got)
	}
	call(t, s.UpdateAddressSpace, &apiv1.UpdateAddressSpaceRequest{AddressSpaceId: "lab", Name: "Workshop"})
	check("renaming an address space", "in-lab", "was-in-lab")
	eye := &apiv1.UpdateEyeRequest{EyeId: "east", Name: "Upstairs", SiteId: "hq", RoutedAddressSpaceId: "lan"}
	if got := call(t, b.eyes().UpdateEye, eye).GetEye(); got.GetName() != "Upstairs" || got.GetRoutedPacketsPerSecond() != 1000 {
		t.Errorf("the eye is %v", got)
	}
	check("renaming an eye", "in-lab", "named", "serving", "was-in-lab")
	call(t, b.eyes().UpdateEye, eye)
	check("an eye that kept its name")

	refused(t, "a name that only differs in its case", s.UpdateSite, &apiv1.UpdateSiteRequest{SiteId: "annex", Name: "MAIN street", AddressSpaceId: "lab"}, connect.CodeAlreadyExists, "MAIN street")
	refused(t, "an address space's in another case", s.UpdateAddressSpace, &apiv1.UpdateAddressSpaceRequest{AddressSpaceId: "lab", Name: "ACME lan"}, connect.CodeAlreadyExists, "ACME lan")
	refused(t, "a name that's taken", s.UpdateSite, &apiv1.UpdateSiteRequest{SiteId: "annex", Name: "Main Street", AddressSpaceId: "lab"}, connect.CodeAlreadyExists, "Main Street")
	refused(t, "a space's name that's taken", s.UpdateAddressSpace, &apiv1.UpdateAddressSpaceRequest{AddressSpaceId: "lab", Name: "acme LAN"}, connect.CodeAlreadyExists, "acme LAN")
	refused(t, "no name", s.UpdateSite, &apiv1.UpdateSiteRequest{SiteId: "hq", AddressSpaceId: "lab"}, connect.CodeInvalidArgument, "a name")
	refused(t, "another organization's site", s.UpdateSite, &apiv1.UpdateSiteRequest{SiteId: "nope", Name: "x", AddressSpaceId: "lab"}, connect.CodeNotFound, "")
	check("what was refused")
}

func TestIntegrationDeletingSettings(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	s := f.as("acme-admin").settings()
	refused(t, "a site with an eye", s.DeleteSite, &apiv1.DeleteSiteRequest{SiteId: "hq"}, connect.CodeFailedPrecondition, "an eye still uses this site")
	refused(t, "an address space with a site", s.DeleteAddressSpace, &apiv1.DeleteAddressSpaceRequest{AddressSpaceId: "lan"}, connect.CodeFailedPrecondition, "still uses this address space")
	far := call(t, s.CreateAddressSpace, &apiv1.CreateAddressSpaceRequest{Name: "Far away"}).GetAddressSpace()
	call(t, f.as("acme-admin").dhcpLeases().CreateLeaseServer, &apiv1.CreateLeaseServerRequest{Name: "DHCP far away", AddressSpaceId: far.GetAddressSpaceId()})
	refused(t, "an address space with a server that sends leases", s.DeleteAddressSpace, &apiv1.DeleteAddressSpaceRequest{AddressSpaceId: far.GetAddressSpaceId()}, connect.CodeFailedPrecondition, "a DHCP server still uses this address space")
	refused(t, "a site that isn't there", s.DeleteSite, &apiv1.DeleteSiteRequest{SiteId: "x"}, connect.CodeNotFound, "")

	site := call(t, s.CreateSite, &apiv1.CreateSiteRequest{Name: "Annex", AddressSpaceId: "lab"}).GetSite()
	refused(t, "its name again", s.CreateSite, &apiv1.CreateSiteRequest{Name: "Annex", AddressSpaceId: "lab"}, connect.CodeAlreadyExists, "Annex")
	f.device("acme", "dev", "active")
	f.exec(`UPDATE devices SET site_id = $1`, site.GetSiteId())
	f.exec(`INSERT INTO enrollment_tokens (org_id, token_id, site_id, secret_hash, expires_at) VALUES ('acme', 't', $1, sha256('x'), now() + interval '1 hour')`, site.GetSiteId())
	call(t, s.DeleteSite, &apiv1.DeleteSiteRequest{SiteId: site.GetSiteId()})
	if got := f.reindexed("acme"); !slices.Equal(got, []string{"dev"}) {
		t.Errorf("%v are indexed again, want the device that lost its site", got)
	}
	var left int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM enrollment_tokens`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d tokens for the site are left, %v", left, err)
	}

	f.bind("acme", "dev", "lab", "198.51.100.5", noon.Add(-time.Hour), "", time.Time{})
	refused(t, "an address space with devices", s.DeleteAddressSpace, &apiv1.DeleteAddressSpaceRequest{AddressSpaceId: "lab"}, connect.CodeFailedPrecondition, "devices have been found")
	empty := call(t, s.CreateAddressSpace, &apiv1.CreateAddressSpaceRequest{Name: "Empty"}).GetAddressSpace()
	call(t, s.DeleteAddressSpace, &apiv1.DeleteAddressSpaceRequest{AddressSpaceId: empty.GetAddressSpaceId()})
}

// Without the key, a change that an eye wouldn't hear about must not happen.
func TestIntegrationSettingsWithoutAKey(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	s := f.as("acme-admin").settings()
	r := &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "192.0.2.0/24")}
	made := call(t, s.CreateRange, r).GetRange() // nobody has enrolled as this eye yet
	_, nkey := natstest.NewUser(t)
	f.exec(`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key) VALUES ('acme', 'east', $1, $2)`, nkey, "X"+strings.Repeat("A", 55))
	refused(t, "deleting a range", s.DeleteRange, &apiv1.DeleteRangeRequest{RangeId: made.GetRangeId()}, connect.CodeFailedPrecondition, "PANOPTES_CURVE_KEY")
	if n := len(call(t, s.GetSettings, &apiv1.GetSettingsRequest{}).GetRanges()); n != 1 {
		t.Errorf("there are %d ranges, want the one that couldn't be deleted", n)
	}
}

func withCA(ca *x509.Certificate) func(*Config) {
	return func(c *Config) { c.CA, c.EnrollURL = ca, "https://panoptes.example:8444" }
}
