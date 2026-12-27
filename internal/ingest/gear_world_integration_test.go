//go:build integration

package ingest

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nkeys"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/api"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/skeleton/gearworld"
)

// realGear is the server for the made-up network of package gearworld: the api with its database, and ingest. What eyes see gets there
// as their snapshots, people use the api, and what an eye may do is read from the config that's sealed for it. The eye itself is
// gearworld's.
type realGear struct {
	*world
	t      testing.TB
	super  *pgxpool.Pool
	ingest *Ingest
	srv    *api.Server
	ends   *server.Finisher
	gear   apiv1connect.InfrastructureServiceClient
	set    apiv1connect.SettingsServiceClient
	people apiv1connect.EyeServiceClient
	key    nkeys.KeyPair

	now time.Time
	// added is what was set by hand last, and sweepsSince how many sweeps there were since then.
	backedUp    time.Time
	inBackup    int // how many readings
	added       gearworld.Place
	sweepsSince int
	watched     string
	eyes        map[string]enroll.Opener
	logins      map[string]string // the server's IDs
	networks    map[string]string
	closed      map[string]string
	marked      map[gearworld.Shown]bool
	hellos      map[string][]gearworld.Hello
	configs     map[string]*enrollv1.EyeConfig
	// readings says as what each reading was sent, and whose it became.
	readings []sentReading
	ranges   map[string]string
	// rounds says when an eye has last asked all of a network, and full which it does in this hour. The rest of what it asks are
	// single addresses: somebody new is there, or nobody has read it for an hour.
	rounds   map[string]time.Time
	full     map[string]bool
	traced   map[string][]netip.Addr // asked without the server saying so, see PANOPTES_GEAR_ASKS_TRACES
	places   map[string][]string
	versions map[string]uint64 // the newest config in which each eye had each task
	under    uint64
	toAsk    map[string]*enrollv1.EngineLook // what each eye was told to ask at once in each network
	clock    time.Time
	far      map[gearworld.Place]bool // what answered beyond the router in the last hour
	shut     map[string]bool          // who gets nothing any more
	known    bool                     // what's been found already doesn't end a random network
	had      []string                 // what its eyes have tried
	refused  map[string]int
	sent     map[string]int
	log      strings.Builder
	alerts   []gearworld.Alert
	says     map[gearworld.Place]string // what the list says about what's read
	listed   []string                   // the whole list, as it was last
}

type sentReading struct {
	number  int
	as      string // a device or a try
	at      time.Time
	its     bool // it's a device that was read, and the reading got into its history
	decided string
}

// cantBeStored is what a port is called that the database refuses in these tests.
const cantBeStored = "breaks"

var engineStart = map[bool]string{false: "\x80\x00\x7e\xd9\x04", true: "\x80\x00\x00\x09\x04"}[os.Getenv("PANOPTES_GEAR_KNOWN_MAKER") != ""]

func newRealGear(t testing.TB) *realGear {
	tt, ok := t.(*testing.T)
	if !ok {
		t.Fatal("only tests have a database")
	}
	d := dbtest.New(tt)
	g := &realGear{
		world: newWorldOn(tt, d), t: t, eyes: map[string]enroll.Opener{}, logins: map[string]string{}, networks: map[string]string{}, closed: map[string]string{},
		marked: map[gearworld.Shown]bool{}, hellos: map[string][]gearworld.Hello{}, configs: map[string]*enrollv1.EyeConfig{}, refused: map[string]int{}, sent: map[string]int{}, ranges: map[string]string{}, rounds: map[string]time.Time{}, full: map[string]bool{}, toAsk: map[string]*enrollv1.EngineLook{}, versions: map[string]uint64{}, places: map[string][]string{}, traced: map[string][]netip.Addr{}, had: []string{}, shut: map[string]bool{},
	}
	g.start = time.Now().UTC().Add(-40 * 24 * time.Hour).Truncate(time.Hour)
	g.now = g.start
	var err error
	if g.super, err = pgxpool.New(t.Context(), d.SuperURL); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.super.Close)
	t.Cleanup(g.shows)
	g.root(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'home', 'Home'), ('acme', 'branch', 'Branch')`)
	g.root(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'home', 'At home', 'home'), ('acme', 'branch', 'At the branch', 'branch')`)
	g.root(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'boss', 'boss', 'admin', '$argon2id$x')`)
	hash := sha256.Sum256(token)
	g.root(`INSERT INTO sessions (org_id, session_id, user_id, token_hash, created_at, last_used_at, expires_at, confirmed_by) VALUES ('acme', 's', 'boss', $1, $2, $2, now() + interval '1 year', $1)`, hash[:], g.start)

	if g.key, err = nkeys.CreateCurveKeys(); err != nil {
		t.Fatal(err)
	}
	g.starts()
	g.root(`CREATE SCHEMA test; GRANT USAGE ON SCHEMA test TO PUBLIC;
		CREATE FUNCTION test.breaks() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'this can''t be stored' USING ERRCODE = 'check_violation'; END $$;
		CREATE TRIGGER breaks BEFORE INSERT OR UPDATE ON infrastructure_interfaces FOR EACH ROW WHEN (NEW.name = '` + cantBeStored + `') EXECUTE FUNCTION test.breaks();
		CREATE FUNCTION test.fails() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION '` + gearworld.AlwaysFails + `' USING ERRCODE = 'check_violation'; END $$;
		CREATE TRIGGER fails BEFORE INSERT ON infrastructure_devices FOR EACH ROW WHEN (NEW.name LIKE '%` + gearworld.AlwaysFails + `%') EXECUTE FUNCTION test.fails()`)
	g.tends(g.start)
	g.signsIn(true)
	for _, own := range []string{"192.0.0.0/16", "198.51.100.0/24", "203.0.113.0/24"} { // the examples' networks are somebody else's otherwise
		if _, err := g.set.AddOwnedNetwork(t.Context(), connect.NewRequest(&apiv1.AddOwnedNetworkRequest{Cidr: own})); err != nil {
			t.Fatal(err)
		}
	}
	return g
}

// starts begins the server's programs, or begins them anew on whatever is in the database by then.
func (g *realGear) starts() {
	g.t.Helper()
	g.ingest = g.world.ingest(g.t, Config{FirstCycle: time.Minute, Now: func() time.Time { return g.now }})
	g.ingest.log = slog.New(slog.NewTextHandler(&g.log, nil))
	keys, err := secrets.Parse(strings.Repeat("a1", secrets.KeySize))
	if err != nil {
		g.t.Fatal(err)
	}
	if g.srv, err = api.New(api.Config{Pool: g.pool, Log: slog.New(slog.DiscardHandler), Secrets: keys, Configs: &server.Configs{Key: g.key}, ReadsGear: true}); err != nil {
		g.t.Fatal(err)
	}
	g.ends = &server.Finisher{Configs: server.Configs{Key: g.key, Secrets: keys, ReadsGear: true}, Pool: g.pool, Log: slog.New(slog.NewTextHandler(&g.log, nil))}
	web := httptest.NewTLSServer(g.srv.Handler())
	g.t.Cleanup(web.Close)
	c := &http.Client{Transport: cookies{web.Client().Transport}}
	g.gear, g.set = apiv1connect.NewInfrastructureServiceClient(c, web.URL), apiv1connect.NewSettingsServiceClient(c, web.URL)
	g.people = apiv1connect.NewEyeServiceClient(c, web.URL)
}

// BackUp implements gearworld.Restorer.
func (g *realGear) BackUp() {
	g.t.Helper()
	// The stories make their networks as pages did that asked for a press first. Those of today go on by themselves after a restore, see AddManagementNetworks,
	// and the others wait for another press.
	g.root(`UPDATE management_networks SET goes_on = true WHERE reads_since IS NOT NULL`)
	var sql strings.Builder
	sql.WriteString("CREATE SCHEMA backup;\n")
	for table := range tablesOf(g.t, g.super) {
		sql.WriteString("CREATE TABLE backup." + table + " AS SELECT * FROM public." + table + ";\n")
	}
	g.root(sql.String())
	g.backedUp, g.inBackup = g.now, len(g.readings)
}

// Restore implements gearworld.Restorer. After the tables, it does what restore.sh does about gear. The volume with what people have said since isn't
// there, so nothing else comes back.
func (g *realGear) Restore(now time.Time) {
	g.t.Helper()
	g.now = now
	tables := tablesOf(g.t, g.super)
	var sql strings.Builder
	sql.WriteString("BEGIN; SET LOCAL session_replication_role = replica; TRUNCATE " + strings.Join(slices.Sorted(maps.Keys(tables)), ", ") + ";\n")
	for table, columns := range tables {
		sql.WriteString("INSERT INTO public." + table + " (" + columns + ") OVERRIDING SYSTEM VALUE SELECT " + columns + " FROM backup." + table + ";\n")
	}
	g.root(sql.String() + "COMMIT")
	g.root(`UPDATE infrastructure_snmp SET pressed_address_at = NULL`)
	g.root(`UPDATE management_networks SET v2c_sent_by_itself_since = NULL`)
	g.root(`UPDATE gear_tries SET state = 'dropped', ended_at = $1, put_away = false, why = 'the database was restored from a backup' WHERE state = 'trying'`, now)
	g.root(`UPDATE management_networks SET reads_since = NULL, widened_at = $1 WHERE reads_since IS NOT NULL`, now)
	g.root(`INSERT INTO restores (org_id, restored_at, backup_from) VALUES ('acme', $1, $2)`, now, g.backedUp)
	g.readings, g.configs, g.versions = g.readings[:g.inBackup], map[string]*enrollv1.EyeConfig{}, map[string]uint64{}
	g.starts()
}

// Lacks says what random networks have to do without.
func (g *realGear) Lacks() []gearworld.Part {
	return []gearworld.Part{gearworld.SNMPv2c, gearworld.Retiring, gearworld.People, gearworld.Gateways, gearworld.WeakMarks}
}

// Starts is where the story begins: the database's own clock can't be set.
func (g *realGear) Starts() time.Time { return g.start }

func (g *realGear) root(sql string, args ...any) {
	g.t.Helper()
	if _, err := g.super.Exec(g.t.Context(), sql, args...); err != nil {
		g.t.Fatalf("%s: %v", sql, err)
	}
}

func (g *realGear) tends(at time.Time) {
	g.t.Helper()
	g.clock = at
	err := g.srv.TendGearAt(context.WithoutCancel(g.t.Context()), at)
	for n := 0; err != nil && passing(err) && n < 5; n++ {
		time.Sleep(time.Second)
		err = g.srv.TendGearAt(context.WithoutCancel(g.t.Context()), at)
	}
	if err != nil && !strings.Contains(err.Error(), gearworld.AlwaysFails) {
		g.t.Errorf("looking for gear: %v", err)
	}
}

// send has ingest take what an eye says. Whatever it refuses is a mistake in here, but for what was read as something that has ended since.
func (g *realGear) send(what string, env *envelopev1.Envelope) bool {
	g.t.Helper()
	g.sent[what]++
	version := g.under // what it was read under
	if version == 0 {
		version = g.config(env.GetProducer().GetProducerId()).GetVersion() // as an eye that has just got it
	}
	env.ConfigVersion = proto.Uint64(version)
	m, err := open(subjectOf(env), env.GetCreatedAt().AsTime(), encode(g.t, env))
	if err != nil {
		g.t.Fatal(err)
	}
	d := &delivery{message: m}
	if err = g.ingest.apply(g.t.Context(), "acme", []*delivery{d}); err != nil && g.ingest.sortOut(g.t.Context(), "acme", g.now, err) {
		err = g.ingest.apply(g.t.Context(), "acme", []*delivery{d})
	}
	for n := 0; err != nil && passing(err) && n < 5; n++ {
		time.Sleep(time.Second) // the database was busy. The real one tries again, too
		err = g.ingest.apply(g.t.Context(), "acme", []*delivery{d})
	}
	if err != nil {
		// It's put aside after a few times, and the next one has its turn.
		if g.refused[what+" can't be stored: "+err.Error()]++; what != "a reading that breaks" {
			g.t.Errorf("%s can't be stored: %v", what, err)
		}
		return false
	}
	if why := d.refused; why != nil {
		if g.refused[what+": "+why.Error()]++; !strings.HasPrefix(what, "a reading") {
			g.t.Errorf("%s: %v", what, why) // a reading can come after somebody has decided otherwise
		}
		return false
	}
	return true
}

// signsIn has the session's password typed just now, or long ago.
func (g *realGear) signsIn(password bool) {
	at := g.clock // the api's, which only goes on with each round
	if !password {
		at = at.Add(-48 * time.Hour)
	}
	g.root(`UPDATE sessions SET confirmed_at = $1, last_used_at = $2`, at, g.clock)
}

var errNotBuilt = errors.New("that isn't in this part of the server yet")

// Do implements gearworld.System.
func (g *realGear) Do(now time.Time, a gearworld.Act) error {
	g.now = now
	ctx := g.t.Context()
	switch a.(type) {
	case gearworld.Beat, gearworld.Sweep, gearworld.Mark, gearworld.Hello, gearworld.Tried, gearworld.Virtual:
	default:
		g.configs = map[string]*enrollv1.EyeConfig{} // people can change them
	}
	switch a := a.(type) {
	case gearworld.AddRange, gearworld.Virtual:
		return nil
	case gearworld.LetIn:
		g.letIn(a)
	case gearworld.ShutOut:
		g.signsIn(true)
		g.shut[a.Eye] = true
		_, err := g.people.RevokeEye(ctx, connect.NewRequest(&apiv1.RevokeEyeRequest{EyeId: a.Eye}))
		return err
	case gearworld.NameNetwork:
		return g.name(ctx, a)
	case gearworld.PressNetwork:
		return g.press(ctx, a)
	case gearworld.PressOne:
		if a.Login != "" {
			return g.pressV2C(ctx, a)
		}
		return g.press(ctx, gearworld.PressNetwork{ID: g.networkOf(a.At), Ticked: []gearworld.Shown{a.Shown}})
	case gearworld.SetByHand:
		err := g.byHand(ctx, a)
		if g.added, g.sweepsSince = a.At, 0; err == nil {
			g.looksAfterAdding()
		}
		return err
	case gearworld.Reenter:
		g.signsIn(a.Password)
		_, err := g.gear.UpdateSnmpLogin(ctx, connect.NewRequest(&apiv1.UpdateSnmpLoginRequest{LoginId: g.logins[a.Login], Name: a.Login, Access: &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_User_{User: &apiv1.SnmpAccess_User{
			Name: a.Login, AuthPassphrase: fmt.Sprintf("a made-up passphrase %d", now.Unix()), PrivPassphrase: "another made-up one",
		}}}}))
		return err
	case gearworld.GiveToNetwork:
		return g.gives(ctx, a)
	case gearworld.TakeOut:
		g.signsIn(true)
		_, err := g.gear.TakeInfrastructureDeviceOutOfService(ctx, connect.NewRequest(&apiv1.TakeInfrastructureDeviceOutOfServiceRequest{InfrastructureDeviceId: a.Gear}))
		return err
	case gearworld.BringBack:
		g.signsIn(true)
		_, err := g.gear.BringInfrastructureDeviceBack(ctx, connect.NewRequest(&apiv1.BringInfrastructureDeviceBackRequest{InfrastructureDeviceId: a.Gear, PollerEyeId: "eye-1"}))
		return err
	case gearworld.Forget:
		g.signsIn(true)
		_, err := g.gear.DeleteInfrastructureDevice(ctx, connect.NewRequest(&apiv1.DeleteInfrastructureDeviceRequest{InfrastructureDeviceId: a.Gear}))
		return err
	case gearworld.Exclude:
		g.signsIn(false)
		r, err := g.set.CreateExclusion(ctx, connect.NewRequest(&apiv1.CreateExclusionRequest{Cidr: a.CIDR.String(), AddressSpaceId: a.Space}))
		if err == nil {
			g.closed[a.Space+a.CIDR.String()] = r.Msg.GetExclusion().GetExclusionId()
		}
		return err
	case gearworld.Include:
		g.signsIn(a.Password)
		_, err := g.set.DeleteExclusion(ctx, connect.NewRequest(&apiv1.DeleteExclusionRequest{ExclusionId: g.closed[a.Space+a.CIDR.String()]}))
		return err
	case gearworld.Beat:
		if a.Gateway != (identity.MAC{}) {
			// As the api notes it: the first one counts at once, and another one is next until it has been there for a week.
			g.root(`INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, said_at) SELECT 'acme', $1, 'eth0', set_masklen(($2::inet & netmask(set_masklen($2::inet, 24))) + 254, 32), $3::text::macaddr, $4
				ON CONFLICT (org_id, eye_id, interface, ip) DO UPDATE SET said_at = EXCLUDED.said_at,
					next_mac = CASE WHEN eye_gateways.mac <> EXCLUDED.mac THEN EXCLUDED.mac END, next_since = CASE WHEN eye_gateways.mac <> EXCLUDED.mac THEN coalesce(eye_gateways.next_since, EXCLUDED.said_at) END`,
				a.Eye, a.Has[0].IP, a.Gateway.String(), now)
		}
		g.root(`INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, applied_config_version, guard_state, asks_for_own_macs) VALUES ('acme', $1, $2, $2, 0, 'ok', $3)
			ON CONFLICT (org_id, eye_id) DO UPDATE SET received_at = EXCLUDED.received_at, eye_clock = EXCLUDED.eye_clock, asks_for_own_macs = EXCLUDED.asks_for_own_macs`, a.Eye, now, !a.Older)
		g.root(`DELETE FROM eye_addresses WHERE eye_id = $1`, a.Eye)
		for _, p := range a.Has {
			g.root(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', $1, 'eth0', $2, 24, $3, false, $4)`, a.Eye, p.IP, !a.Down, now)
		}
	case gearworld.Sweep:
		g.sweeps(a)
	case gearworld.Mark:
		g.marked[a.Shown] = a.Strong
	case gearworld.Hello:
		g.hellos[a.Eye] = append(g.hellos[a.Eye], a)
	case gearworld.Tried:
		g.tried(a)
	default:
		return errNotBuilt
	}
	return nil
}

func (g *realGear) letIn(a gearworld.LetIn) {
	curve, err := nkeys.CreateCurveKeys()
	if err != nil {
		g.t.Fatal(err)
	}
	user, err := nkeys.CreateUser()
	if err != nil {
		g.t.Fatal(err)
	}
	public, _ := curve.PublicKey()
	nkey, _ := user.PublicKey()
	key, _ := g.key.PublicKey()
	g.root(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', $1, $2, $1, $2) ON CONFLICT DO NOTHING`, a.Eye, a.Space)
	g.root(`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at, approved) VALUES ('acme', $1, $2, $3, $4, true)`, a.Eye, nkey, public, g.now)
	delete(g.shut, a.Eye)
	g.eyes[a.Eye] = enroll.Opener{OrgID: "acme", EyeID: a.Eye, Key: curve, API: key}
}

func (g *realGear) name(ctx context.Context, a gearworld.NameNetwork) error {
	s := &apiv1.ManagementNetworkSettings{Cidr: a.CIDR.String(), AddressSpaceId: a.Space, SiteId: a.Space, EyeIds: a.Eyes}
	for _, l := range a.Logins {
		if l.V2C {
			continue // the network's logins are for SNMPv3 in this part
		}
		if err := g.login(ctx, l); err != nil {
			return err
		}
		s.LoginIds = append(s.LoginIds, g.logins[l.ID])
	}
	g.signsIn(a.Password)
	if id := g.networks[a.ID]; id != "" {
		_, err := g.gear.UpdateManagementNetwork(ctx, connect.NewRequest(&apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: id, Settings: s}))
		return err
	}
	r, err := g.gear.CreateManagementNetwork(ctx, connect.NewRequest(&apiv1.CreateManagementNetworkRequest{Settings: s}))
	if err != nil {
		return err
	}
	g.networks[a.ID] = r.Msg.GetNetwork().GetManagementNetworkId()
	return nil
}

// login enters one. Its user is called as the made-up network calls the login, so it's known again in a config.
func (g *realGear) login(ctx context.Context, l gearworld.Login) error {
	if g.logins[l.ID] != "" {
		return nil
	}
	g.signsIn(true)
	r, err := g.gear.CreateSnmpLogin(ctx, connect.NewRequest(&apiv1.CreateSnmpLoginRequest{Name: l.ID, Access: &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_User_{User: &apiv1.SnmpAccess_User{
		Name: l.ID, AuthPassphrase: "a made-up passphrase", PrivPassphrase: "another made-up one",
	}}}}))
	if err != nil {
		return err
	}
	g.logins[l.ID] = r.Msg.GetLogin().GetLoginId()
	return nil
}

func (g *realGear) byHand(ctx context.Context, a gearworld.SetByHand) error {
	if err := g.login(ctx, a.Login); err != nil {
		return err
	}
	g.signsIn(a.Password)
	for _, d := range g.devices() {
		if d.Space != a.At.Space || d.IP.Unmap() != a.At.IP || d.Out {
			continue
		}
		// It's there already, so that's a change to its settings.
		_, err := g.gear.UpdateInfrastructureDevice(ctx, connect.NewRequest(&apiv1.UpdateInfrastructureDeviceRequest{
			InfrastructureDeviceId: d.ID, Settings: &apiv1.InfrastructureSettings{Name: d.Name, Address: a.At.IP.String(), Port: uint32(a.Port), SiteId: a.At.Space, AddressSpaceId: a.At.Space, PollerEyeId: a.Eye},
			Access: &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: g.logins[a.Login.ID]}},
		}))
		return err
	}
	_, err := g.gear.CreateInfrastructureDevice(ctx, connect.NewRequest(&apiv1.CreateInfrastructureDeviceRequest{
		Settings: &apiv1.InfrastructureSettings{Name: "By hand " + a.At.IP.String(), Address: a.At.IP.String(), Port: uint32(a.Port), SiteId: a.At.Space, AddressSpaceId: a.At.Space, PollerEyeId: a.Eye},
		Access:   &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: g.logins[a.Login.ID]}},
	}))
	return err
}

// gives hands something that was set by hand over to its network, as the list offers it.
func (g *realGear) gives(ctx context.Context, a gearworld.GiveToNetwork) error {
	g.tends(g.now)
	id := g.networks[g.networkOf(a.At)]
	list, err := g.gear.ListGear(ctx, connect.NewRequest(&apiv1.ListGearRequest{ManagementNetworkId: id}))
	if err != nil {
		return err
	}
	for _, x := range list.Msg.GetGear() {
		if x.GetHandOverKey() != "" && slices.Contains(x.GetIpAddresses(), a.At.IP.String()) {
			g.signsIn(true)
			_, err := g.gear.ReadGear(ctx, connect.NewRequest(&apiv1.ReadGearRequest{ManagementNetworkId: id, NetworkRevision: list.Msg.GetNetworkRevision(), HandOverKeys: []string{x.GetHandOverKey()}}))
			return err
		}
	}
	return errors.New("the list doesn't offer that")
}

func (g *realGear) networkOf(p gearworld.Place) string {
	for id, n := range g.networks {
		for _, l := range g.query(g.t, `SELECT 1 AS a FROM management_networks WHERE management_network_id = $1 AND address_space_id = $2 AND cidr >>= $3::inet`, n, p.Space, p.IP) {
			if l != "" {
				return id
			}
		}
	}
	return ""
}

// pressV2C has one device read over SNMPv2c. Its network only gets the community string now, so that the other stories go on without one.
func (g *realGear) pressV2C(ctx context.Context, a gearworld.PressOne) error {
	g.signsIn(true)
	if g.logins[a.Login] == "" {
		r, err := g.gear.CreateSnmpLogin(ctx, connect.NewRequest(&apiv1.CreateSnmpLoginRequest{Name: a.Login, Access: &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_Community_{Community: &apiv1.SnmpAccess_Community{Community: a.Login}}}}))
		if err != nil {
			return err
		}
		g.logins[a.Login] = r.Msg.GetLogin().GetLoginId()
	}
	id := g.networks[g.networkOf(a.At)]
	all, err := g.gear.ListManagementNetworks(ctx, connect.NewRequest(&apiv1.ListManagementNetworksRequest{}))
	if err != nil {
		return err
	}
	for _, n := range all.Msg.GetNetworks() {
		if set := n.GetSettings(); n.GetManagementNetworkId() == id && !slices.Contains(set.GetLoginIds(), g.logins[a.Login]) {
			set.LoginIds = append(set.LoginIds, g.logins[a.Login])
			if _, err := g.gear.UpdateManagementNetwork(ctx, connect.NewRequest(&apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: id, Settings: set})); err != nil {
				return err
			}
		}
	}
	g.brings()
	g.tends(g.now)
	list, err := g.gear.ListGear(ctx, connect.NewRequest(&apiv1.ListGearRequest{ManagementNetworkId: id}))
	if err != nil {
		return err
	}
	for _, x := range list.Msg.GetGear() {
		if o := x.GetV2C(); o.GetIpAddress() == a.At.IP.String() {
			g.signsIn(a.Password)
			r, err := g.gear.ReadGearOverV2C(ctx, connect.NewRequest(&apiv1.ReadGearOverV2CRequest{ManagementNetworkId: id, NetworkRevision: list.Msg.GetNetworkRevision(), LoginId: g.logins[a.Login],
				Choices: []*apiv1.ReadGearOverV2CRequest_Choice{{IpAddress: o.GetIpAddress(), Mac: o.GetMac(), EyeId: o.GetEye().GetId(), Routed: o.GetRouted()}}}))
			if err == nil && r.Msg.GetReading() != 1 {
				err = fmt.Errorf("the press for %v says %v", a.At, r.Msg)
			}
			return err
		}
	}
	return fmt.Errorf("%v isn't offered over SNMPv2c: %v", a.At, list.Msg.GetGear())
}

func (g *realGear) press(ctx context.Context, a gearworld.PressNetwork) error {
	g.brings() // people look at what's there now
	g.tends(g.now)
	list, err := g.gear.ListGear(ctx, connect.NewRequest(&apiv1.ListGearRequest{ManagementNetworkId: g.networks[a.ID]}))
	if err != nil {
		return err
	}
	has := func(all []gearworld.Shown, x *apiv1.Gear) bool {
		return slices.ContainsFunc(all, func(s gearworld.Shown) bool { return slices.Contains(x.GetIpAddresses(), s.At.IP.String()) })
	}
	req := &apiv1.ReadGearRequest{ManagementNetworkId: g.networks[a.ID], NetworkRevision: list.Msg.GetNetworkRevision()}
	for _, x := range list.Msg.GetGear() {
		if x.GetKey() != "" && (has(a.Ticked, x) || has(a.LeftOut, x)) {
			req.Choices = append(req.Choices, &apiv1.ReadGearRequest_Choice{Key: x.GetKey(), Read: has(a.Ticked, x)})
		}
	}
	g.signsIn(true) // the real press always takes it
	_, err = g.gear.ReadGear(ctx, connect.NewRequest(req))
	return err
}

// routed is the network that eye-2 gets to through a router. Nobody sees MAC addresses there.
var routed = netip.MustParsePrefix("203.0.113.0/24")

// beyond has eye-2 sweep that network, four times in the hour before. What answers there is what's marked: the rest of the made-up
// network doesn't say more of it.
func (g *realGear) beyond() {
	var there []netip.Addr
	for s := range g.marked {
		if s.MAC == (identity.MAC{}) && s.At.Space == "home" && routed.Contains(s.At.IP) {
			there = append(there, s.At.IP)
		}
	}
	if len(there) == 0 && g.ranges["routed"] == "" {
		return
	}
	slices.SortFunc(there, netip.Addr.Compare)
	now := map[gearworld.Place]bool{}
	for _, ip := range there {
		now[gearworld.Place{Space: "home", IP: ip}] = true
	}
	g.far = now
	anchor := netip.MustParseAddr("198.51.100.254")
	if g.ranges["routed"] == "" {
		g.signsIn(true)
		r, err := g.set.CreateRange(g.t.Context(), connect.NewRequest(&apiv1.CreateRangeRequest{Settings: &apiv1.RangeSettings{SiteId: "home", AddressSpaceId: "home", EyeId: "eye-2", Cidr: routed.String(), Reach: &apiv1.RangeSettings_Routed_{Routed: &apiv1.RangeSettings_Routed{Anchor: anchor.String(), SweepMinutes: 10, TcpPorts: []uint32{22}}}}}))
		if err != nil {
			g.t.Fatalf("a range beyond the router: %v", err)
		}
		g.ranges["routed"] = r.Msg.GetRange().GetRangeId()
		delete(g.configs, "eye-2")
	}
	target := &envelopev1.Target{Target: &envelopev1.Target_Range{Range: &envelopev1.RangeTarget{RangeId: g.ranges["routed"], AddressSpaceId: "home", Prefix: protoPrefix(routed)}}}
	for n := range 4 {
		at := g.now.Add(time.Duration(n-4) * 10 * time.Minute)
		g.send("a sweep beyond the router", g.run("eye-2", at, envelopev1.Method_METHOD_IP_SWEEP, target, func(c *envelopev1.SnapshotChunk) {
			c.Header.IpSweepRun = &envelopev1.IpSweepRun{TcpPorts: []uint32{22}, PathCheck: &envelopev1.PathCheck{AnchorIp: anchor.AsSlice(), AnsweredAtStart: true, AnsweredAtEnd: true}}
			rows := &envelopev1.IpSweepRows{}
			for k, ip := range there {
				rows.Rows = append(rows.Rows, &envelopev1.IpSweepRow{Ip: ip.AsSlice(), Answer: envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_ICMP_ECHO_REPLY, AnsweredAt: timestamppb.New(at.Add(time.Second + time.Duration(k)*time.Millisecond))})
			}
			c.Rows = &envelopev1.SnapshotChunk_IpSweep{IpSweep: rows}
		}))
	}
}

func protoPrefix(n netip.Prefix) *envelopev1.IpPrefix {
	return &envelopev1.IpPrefix{NetworkIp: n.Addr().AsSlice(), Length: uint32(n.Bits())} //nolint:gosec // a prefix
}

// sweeps has an eye look four times in the hour before, as often as eyes do in two: a contest takes three.
func (g *realGear) sweeps(a gearworld.Sweep) {
	id := g.ranges[a.Eye]
	if id == "" {
		g.signsIn(true)
		r, err := g.set.CreateRange(g.t.Context(), connect.NewRequest(&apiv1.CreateRangeRequest{Settings: &apiv1.RangeSettings{SiteId: a.Space, AddressSpaceId: a.Space, EyeId: a.Eye, Cidr: a.CIDR.String(), Reach: &apiv1.RangeSettings_Attached_{Attached: &apiv1.RangeSettings_Attached{Interface: "eth0", SweepMinutes: 10}}}}))
		if err != nil {
			g.t.Fatalf("a range for %s: %v", a.Eye, err)
		}
		id = r.Msg.GetRange().GetRangeId()
		g.ranges[a.Eye] = id
		delete(g.configs, a.Eye)
	}
	target := &envelopev1.Target{Target: &envelopev1.Target_Range{Range: &envelopev1.RangeTarget{RangeId: id, AddressSpaceId: a.Space, Prefix: protoPrefix(a.CIDR), InterfaceName: proto.String("eth0")}}}
	for n := range 4 {
		at := g.now.Add(time.Duration(n-4) * 10 * time.Minute)
		g.send("a sweep", g.run(a.Eye, at, envelopev1.Method_METHOD_ARP_SWEEP, target, func(c *envelopev1.SnapshotChunk) {
			rows := &envelopev1.ArpSweepRows{}
			seen := slices.Clone(a.Seen)
			if n%2 == 1 {
				slices.Reverse(seen) // whoever answers first can be another one each time
			}
			for k, s := range seen {
				rows.Rows = append(rows.Rows, &envelopev1.ArpSweepRow{Ip: s.At.IP.AsSlice(), Mac: s.MAC[:], RepliedAt: timestamppb.New(at.Add(time.Second + time.Duration(k)*time.Millisecond))})
			}
			c.Rows = &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: rows}
		}))
		if g.sweepsSince++; g.added.IP.IsValid() && g.sweepsSince <= 8 {
			g.looksAfterAdding()
		}
	}
}

// looksAfterAdding says whether an eye would have a login for what was just set by hand. The made-up network only goes by the hour, with
// four sweeps in it, so it doesn't see what a config says in between.
func (g *realGear) looksAfterAdding() {
	if g.sweepsSince > 0 {
		g.looksAgain() // the server does that every minute, so always between two sweeps
	}
	for eye := range g.eyes {
		was, ok := g.configs[eye]
		delete(g.configs, eye)
		for _, t := range g.Config(eye) {
			if t.At == g.added {
				g.t.Logf("%d sweeps after adding %v: %s has a login for it, and the engine is %q", g.sweepsSince, g.added, eye, t.Engine)
			}
		}
		if delete(g.configs, eye); ok {
			g.configs[eye] = was
		}
	}
}

// brings has the server hear of what was noticed in this hour, but for the sweeps, which it has already.
func (g *realGear) brings() {
	for _, eye := range g.sortedEyes() {
		c := g.config(eye)
		for _, d := range c.GetEngineDiscoveries() {
			if _, asked := g.hellos[eye]; !asked {
				continue
			}
			key, network, alone := eye+" "+d.GetDiscoveryId(), prefixIn(d.GetPrefix()), leavesAlone(c, d)
			at := g.now.Add(-2 * time.Minute)
			whole := true
			says := func(target *envelopev1.Target, asked func(netip.Addr) bool) {
				g.send("the discovery message", g.run(eye, at, envelopev1.Method_METHOD_ENGINE_DISCOVERY, target, func(c *envelopev1.SnapshotChunk) {
					rows := &envelopev1.EngineDiscoveryRows{}
					for _, h := range g.hellos[eye] {
						if h.At.Space == d.GetAddressSpaceId() && network.Contains(h.At.IP) && asked(h.At.IP) {
							rows.Rows = append(rows.Rows, &envelopev1.EngineDiscoveryRow{Ip: h.At.IP.AsSlice(), AnsweredAt: timestamppb.New(at), Engine: &envelopev1.SnmpEngine{Id: []byte(engineStart + h.Engine), Boots: h.Boots, Seconds: uint32(max(0, at.Sub(h.Started).Seconds()))}})
						}
					}
					c.Rows = &envelopev1.SnapshotChunk_EngineDiscovery{EngineDiscovery: rows}
					if !whole {
						c.Header.Complete, c.Header.Errors = false, []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED, Message: "only some addresses"}}
					}
				}))
			}
			if g.full[key] {
				t := &envelopev1.RangeTarget{RangeId: d.GetDiscoveryId(), AddressSpaceId: d.GetAddressSpaceId(), Prefix: d.GetPrefix()}
				for _, x := range alone {
					if network.Overlaps(x) {
						t.Skipped = append(t.Skipped, protoPrefix(x))
					}
				}
				says(&envelopev1.Target{Target: &envelopev1.Target_Range{Range: t}}, func(netip.Addr) bool { return true })
			}
			if look := g.toAsk[key]; look != nil {
				t := &envelopev1.AddressesTarget{DiscoveryId: d.GetDiscoveryId(), LookId: look.GetLookId(), AddressSpaceId: d.GetAddressSpaceId()}
				for _, b := range look.GetIps() {
					if ip, _ := netip.AddrFromSlice(b); !slices.ContainsFunc(alone, func(x netip.Prefix) bool { return x.Contains(ip) }) {
						t.AskedIps = append(t.AskedIps, b)
					}
				}
				says(&envelopev1.Target{Target: &envelopev1.Target_Addresses{Addresses: t}}, func(ip netip.Addr) bool {
					return slices.ContainsFunc(t.GetAskedIps(), func(b []byte) bool { return bytes.Equal(b, ip.AsSlice()) })
				})
			}
			if some := g.traced[key]; len(some) > 0 && !g.full[key] {
				whole = false
				says(&envelopev1.Target{Target: &envelopev1.Target_Range{Range: &envelopev1.RangeTarget{RangeId: d.GetDiscoveryId(), AddressSpaceId: d.GetAddressSpaceId(), Prefix: d.GetPrefix()}}}, func(ip netip.Addr) bool { return slices.Contains(some, ip) })
			}
			delete(g.toAsk, key)
		}
	}
	g.hellos = map[string][]gearworld.Hello{}
	g.beyond()
	i := g.ingest // the steps are those of keepTime, but for what only tidies up or asks NATS
	if err := i.tick(g.t.Context(), g.now, []step{i.syncCoverage, i.passTime, i.expireServices, i.reviewVisitors, i.tellUnsure, i.noticeQuiet, i.reviewSwitches, i.deleteAgain}); err != nil {
		g.t.Errorf("time goes by: %v", err)
	}
	for s, strong := range g.marked {
		if strong && s.MAC != (identity.MAC{}) {
			g.root(`INSERT INTO device_types (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at)
				SELECT m.org_id, m.device_id, 'WAP', 'WAP', 0.9, 'x', '[]', 1, $2 FROM device_macs m WHERE m.org_id = 'acme' AND m.mac = $1::text::macaddr ON CONFLICT DO NOTHING`, s.MAC.String(), g.now)
			// For a while, the inventory takes whoever is at the address of gear for that. Then only a neighbor says that this one is gear too.
			g.root(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, mac, sender, capabilities, addresses, first_seen, last_seen)
				SELECT 'acme', 'eye-1', 'eth0', 'lldp', $1, '1', $1::text::macaddr, $1::text::macaddr, '{bridge}', ARRAY[$3::inet], $4, $4 FROM bindings b JOIN devices d USING (org_id, device_id)
				WHERE b.org_id = 'acme' AND b.closed_at IS NULL AND b.address_space_id = $2 AND b.ip = $3::inet AND b.mac = $1::text::macaddr AND d.kind = 'infrastructure' AND NOT EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = 'acme' AND m.mac = b.mac)
				ON CONFLICT (org_id, eye_id, interface, protocol, neighbor, remote_port) DO UPDATE SET last_seen = EXCLUDED.last_seen, addresses = EXCLUDED.addresses`, s.MAC.String(), s.At.Space, s.At.IP, g.now)
		}
	}
	for s, strong := range g.marked {
		if strong && s.MAC == (identity.MAC{}) {
			g.root(`INSERT INTO device_types (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at)
				SELECT a.org_id, a.provisional_device_id, 'WAP', 'WAP', 0.9, 'x', '[]', 1, $3 FROM addresses a WHERE a.org_id = 'acme' AND a.address_space_id = $1 AND a.ip = $2 AND a.provisional_device_id IS NOT NULL ON CONFLICT DO NOTHING`, s.At.Space, s.At.IP, g.now)
		}
	}
	g.marked = map[gearworld.Shown]bool{}
	g.configs = map[string]*enrollv1.EyeConfig{}
}

func prefixIn(p *envelopev1.IpPrefix) netip.Prefix {
	ip, _ := netip.AddrFromSlice(p.GetNetworkIp())
	return netip.PrefixFrom(ip.Unmap(), int(p.GetLength())) //nolint:gosec // a prefix
}

func (g *realGear) sortedEyes() (all []string) {
	for eye := range g.eyes {
		all = append(all, eye)
	}
	slices.Sort(all)
	return all
}

// Tick implements gearworld.System: the server looks a few times in the hour before, and once more now that everything is there.
func (g *realGear) Tick(now time.Time) {
	// A real eye makes a try within minutes, and this one only has its turn once an hour. So what it hasn't had a chance to try yet
	// begins now, or the server would give up on it.
	waits := func() {
		g.root(`UPDATE gear_tries SET made_at = $1 WHERE state = 'trying' AND answered_at IS NULL AND NOT try_id = ANY ($2)`, now, g.had)
	}
	waits()
	for _, ago := range []time.Duration{50, 25} {
		g.tends(now.Add(-ago * time.Minute))
		waits()
	}
	g.now = now
	g.brings()
	g.looksAgain()
	g.tends(now)
	g.tends(now.Add(30 * time.Second))
	g.looksAgain()
	g.configs = map[string]*enrollv1.EyeConfig{}
	g.looks()
	g.keepsPlaces()
	g.watches()
}

// watches says what has changed about an address since the hour before: whom eyes have seen there, and who has it.
func (g *realGear) watches() {
	ip := os.Getenv("PANOPTES_GEAR_WATCH")
	if ip == "" {
		return
	}
	var now string
	if err := g.super.QueryRow(g.t.Context(), `SELECT 'seen: ' || coalesce((SELECT string_agg(DISTINCT s.mac::text, ', ') FROM sightings s WHERE host(s.ip) = $1 AND s.seen_at > $2::timestamptz - interval '1 hour'), 'nobody')
		|| '; has it: ' || coalesce((SELECT string_agg(b.mac::text || ' ' || CASE WHEN b.closed_at IS NULL THEN 'open' ELSE 'closed as ' || b.close_reason::text END || ', device ' || right(b.device_id, 5) || ' ' || d.kind::text, ' | ' ORDER BY b.opened_at)
			FROM bindings b JOIN devices d ON d.org_id = b.org_id AND d.device_id = b.device_id WHERE host(b.ip) = $1), 'nobody')
		|| '; read there: ' || coalesce((SELECT string_agg(x.name || ', device ' || coalesce(right(x.device_id, 5), 'none'), ' | ') FROM infrastructure_devices x WHERE host(x.address) = $1), 'nothing')`, ip, g.now).Scan(&now); err != nil {
		g.t.Errorf("watching %s: %v", ip, err)
	}
	if now != g.watched {
		g.t.Logf("WATCH %s at %s: %s", g.now.Format("01-02 15:04"), ip, now)
		g.watched = now
	}
}

func (g *realGear) looksAgain() {
	g.t.Helper()
	if err := g.ends.LookOnce(context.WithoutCancel(g.t.Context())); err != nil {
		g.t.Errorf("looking through the configs: %v", err)
	}
}

// config is the newest one that's sealed for an eye, as the eye reads it.
func (g *realGear) config(eye string) *enrollv1.EyeConfig {
	if g.shut[eye] {
		return nil // the bus doesn't let it in
	}
	if c, ok := g.configs[eye]; ok {
		return c
	}
	var payload []byte
	err := g.super.QueryRow(g.t.Context(), `SELECT payload FROM eye_configs WHERE org_id = 'acme' AND eye_id = $1 ORDER BY version DESC LIMIT 1`, eye).Scan(&payload)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil
	case err != nil:
		g.t.Fatal(err)
	}
	sealed := &enrollv1.SealedEyeConfig{}
	if err := proto.Unmarshal(payload, sealed); err != nil {
		g.t.Fatal(err)
	}
	c, err := g.eyes[eye].Open(sealed)
	if errors.Is(err, enroll.ErrNotOurs) {
		return nil // it's for the key that it had before it was shut out
	}
	if err != nil {
		g.t.Fatalf("the config of %s: %v", eye, err)
	}
	g.configs[eye] = c
	return c
}

// Asks implements gearworld.System: all of a network once a day, and in between whom the server has this eye ask at once.
func (g *realGear) Asks(eye string) (all []gearworld.Place) {
	if os.Getenv("PANOPTES_GEAR_DAILY") == "" {
		if err := g.ends.AskOnce(g.t.Context(), "acme", g.now); err != nil {
			g.t.Errorf("having somebody asked at once: %v", err)
		}
		g.configs = map[string]*enrollv1.EyeConfig{}
	}
	c := g.config(eye)
	for _, d := range c.GetEngineDiscoveries() {
		n, key := prefixIn(d.GetPrefix()), eye+" "+d.GetDiscoveryId()
		if g.full[key] = g.now.Sub(g.rounds[key]) >= 24*time.Hour; g.full[key] {
			g.rounds[key] = g.now
		}
		g.toAsk[key] = d.GetLook()
		g.traced[key] = nil
		if os.Getenv("PANOPTES_GEAR_ASKS_TRACES") != "" { // that's find M, until the server does it itself
			for _, l := range g.query(g.t, `SELECT DISTINCT host(k.ip) AS a FROM interface_sightings k JOIN infrastructure_interfaces i ON i.org_id = k.org_id AND i.mac = k.mac
				WHERE k.address_space_id = $1 AND k.ip <<= $2::text::cidr AND k.last_at > $3::timestamptz - interval '2 hours' AND NOT EXISTS (SELECT 1 FROM engine_answers a WHERE a.address_space_id = k.address_space_id AND a.ip = k.ip AND a.eye_id = $4 AND a.answered_at >= k.first_at)`,
				d.GetAddressSpaceId(), n.String(), g.now, eye) {
				g.traced[key] = append(g.traced[key], netip.MustParseAddr(l))
			}
		}
		if _, ok := g.hellos[eye]; !ok {
			g.hellos[eye] = nil
		}
		for ip := n.Addr(); n.Contains(ip); ip = ip.Next() {
			look := slices.ContainsFunc(d.GetLook().GetIps(), func(b []byte) bool { return bytes.Equal(b, ip.AsSlice()) })
			if (g.full[key] || look || slices.Contains(g.traced[key], ip)) && !slices.ContainsFunc(leavesAlone(c, d), func(x netip.Prefix) bool { return x.Contains(ip) }) {
				all = append(all, gearworld.Place{Space: d.GetAddressSpaceId(), IP: ip})
			}
		}
	}
	return all
}

// leavesAlone is what an eye doesn't ask in a network, whoever tells it to.
func leavesAlone(c *enrollv1.EyeConfig, d *enrollv1.EngineDiscovery) (all []netip.Prefix) {
	for _, x := range c.GetExclusions() {
		if x.GetAddressSpaceId() == "" || x.GetAddressSpaceId() == d.GetAddressSpaceId() {
			all = append(all, prefixIn(x.GetPrefix()))
		}
	}
	for _, b := range d.GetLeftAloneIps() {
		ip, _ := netip.AddrFromSlice(b)
		all = append(all, netip.PrefixFrom(ip, 32))
	}
	return all
}

// Config implements gearworld.System.
func (g *realGear) Config(eye string) (all []gearworld.Task) {
	for _, d := range g.config(eye).GetInfrastructureDevices() {
		if d.GetCredentialsWithheld() || d.GetCredentialsPending() || d.GetCredentials() == nil {
			continue
		}
		ip, _ := netip.AddrFromSlice(d.GetIp())
		t := gearworld.Task{Gear: d.GetInfrastructureDeviceId(), At: gearworld.Place{Space: d.GetAddressSpaceId(), IP: ip.Unmap()}, Port: uint16(d.GetPort()), Once: d.GetFirstLook(), Login: cmp.Or(d.GetCredentials().GetUser().GetName(), d.GetCredentials().GetCommunity().GetCommunity()), Engine: strings.TrimPrefix(string(d.GetEngineId()), engineStart)} //nolint:gosec // a port
		if t.At.Space == "" {
			t.At.Space = g.query(g.t, `SELECT routed_address_space_id AS a FROM eyes WHERE eye_id = $1`, eye)[0]
		}
		for _, m := range d.GetOnlyMacs() {
			t.MACs = append(t.MACs, identity.MAC(m))
		}
		t.Tied = d.GetTied()
		for _, m := range d.GetOwnMacs() {
			t.Own = append(t.Own, identity.MAC(m))
		}
		g.versions[eye+" "+t.Gear+" "+t.At.String()] = g.config(eye).GetVersion()
		all = append(all, t)
	}
	return all
}

// managed is the index of the interface that has a device's addresses.
const managed = 500

// serial is a serial number as makers give them. The stories call chassis A and B, and ingest takes a single letter for none.
func serial(s string) string {
	if len(s) > 2 {
		return s
	}
	return "FDO2026X00" + s
}

// tried sends what a real eye would send of a reading, table by table.
func (g *realGear) tried(a gearworld.Tried) {
	g.under = g.versions[a.Eye+" "+a.Task.Gear+" "+a.Task.At.String()]
	defer func() { g.under = 0 }()
	target := gearTarget(a.Task.Gear)
	g.had = append(g.had, a.Task.Gear)
	if a.Outcome != gearworld.Answered {
		code := map[gearworld.Outcome]envelopev1.SnapshotErrorCode{
			gearworld.Silent: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, gearworld.NotAccepted: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH,
		}[a.Outcome]
		if code == 0 {
			code = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE
		}
		g.send("a reading that has failed", g.run(a.Eye, g.now.Add(time.Minute), envelopev1.Method_METHOD_SNMP_SYSTEM, target, func(x *envelopev1.SnapshotChunk) {
			x.Header.Complete, x.Header.Errors = false, []*envelopev1.SnapshotError{{Code: code, Message: "no"}}
			x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{}}
		}))
		return
	}
	r := a.Reading
	name := append([]string{"gear"}, r.Serials...)
	if len(r.Serials) == 0 && len(r.Ports) > 0 {
		name = append(name, r.Ports[0].String()) // people don't call all of them the same
	}
	system := &envelopev1.SnmpSystemRows{SysName: proto.String(strings.Join(name, " "))}
	for n, s := range r.Serials {
		system.Units = append(system.Units, &envelopev1.PhysicalUnitRow{Index: uint32(n + 1), Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS, SerialNumber: proto.String(serial(s))}) //nolint:gosec // a few
	}
	ports := &envelopev1.SnmpInterfacesRows{}
	if !r.Bridge.IsZero() {
		ports.BaseMac = r.Bridge[:]
	}
	for n, m := range r.Ports {
		ports.Interfaces = append(ports.Interfaces, &envelopev1.InterfaceRow{IfIndex: uint32(n + 1), IfName: proto.String(fmt.Sprintf("0/%d", n+1)), IfType: proto.Uint32(6), Mac: m[:], OperStatus: envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP.Enum()}) //nolint:gosec // a few
	}
	what := "a reading"
	if r.Breaks {
		what = "a reading that breaks"
		ports.Interfaces = append(ports.Interfaces, &envelopev1.InterfaceRow{IfIndex: 999, IfName: proto.String(cantBeStored), IfType: proto.Uint32(6)})
	}
	if os.Getenv("PANOPTES_GEAR_HIDES_MAC") == "" && !r.MAC.IsZero() { // some devices don't list that one
		ports.Interfaces = append(ports.Interfaces, &envelopev1.InterfaceRow{IfIndex: managed, IfName: proto.String("vlan1"), IfType: proto.Uint32(136), Mac: r.MAC[:], OperStatus: envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP.Enum()})
	}
	own := &envelopev1.SnmpAddressesRows{}
	for _, ip := range r.Own {
		own.Addresses = append(own.Addresses, &envelopev1.InterfaceAddressRow{Ip: ip.AsSlice(), IfIndex: managed})
	}
	neighbors := &envelopev1.SnmpEdpRows{}
	for n, m := range r.Hears {
		neighbors.Neighbors = append(neighbors.Neighbors, &envelopev1.EdpNeighborRow{LocalIfIndex: uint32(n + 1), DeviceId: append([]byte{0, 0}, m[:]...), Name: proto.String("a neighbor")})
	}
	taken := false // what ingest has refused is nobody's
	sent := sentReading{number: r.Number, as: a.Task.Gear, at: g.now.Add(time.Minute)}
	for n, table := range []struct {
		method envelopev1.Method
		set    func(*envelopev1.SnapshotChunk)
	}{
		{envelopev1.Method_METHOD_SNMP_INTERFACES, func(x *envelopev1.SnapshotChunk) {
			x.Rows = &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: ports}
		}},
		{envelopev1.Method_METHOD_SNMP_SYSTEM, func(x *envelopev1.SnapshotChunk) { x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: system} }},
		{envelopev1.Method_METHOD_SNMP_ADDRESSES, func(x *envelopev1.SnapshotChunk) {
			x.Rows = &envelopev1.SnapshotChunk_SnmpAddresses{SnmpAddresses: own}
		}},
		{envelopev1.Method_METHOD_SNMP_EDP, func(x *envelopev1.SnapshotChunk) { x.Rows = &envelopev1.SnapshotChunk_SnmpEdp{SnmpEdp: neighbors} }},
	} {
		if r.Serials == nil && len(r.Ports) == 0 && table.method != envelopev1.Method_METHOD_SNMP_SYSTEM {
			continue // it has just started, and the rest comes later
		}
		if r.Serials == nil && len(r.Ports) > 0 && table.method != envelopev1.Method_METHOD_SNMP_INTERFACES {
			continue // nothing but its interfaces gets through
		}
		if table.method == envelopev1.Method_METHOD_SNMP_EDP && len(r.Hears) == 0 {
			continue // it doesn't speak that
		}
		at := g.now.Add(time.Duration(n+1) * time.Minute)
		taken = g.send(what, g.run(a.Eye, at, table.method, target, func(x *envelopev1.SnapshotChunk) {
			if r.Signed {
				signedBy(x, r.Engine, r.Boots, uint32(max(0, at.Sub(r.Started).Seconds())))
			}
			table.set(x)
		})) || taken
	}
	var got *time.Time
	if err := g.super.QueryRow(g.t.Context(), `SELECT (SELECT answered_at FROM infrastructure_state WHERE infrastructure_device_id = $1)`, sent.as).Scan(&got); err != nil {
		g.t.Fatal(err)
	}
	if sent.its = taken && got != nil && !got.Before(sent.at); sent.its {
		sent.decided = sent.as
	}
	g.readings = append(g.readings, sent)
}

// realDevice is a row of what's read.
type realDevice struct {
	ID, Name, Space string
	IP              netip.Addr
	Eye             string
	Out, Displaced  bool
	SameAs          string
	Withheld        string
	Answered        *time.Time
}

func (g *realGear) devices() []realDevice {
	rows, _ := g.super.Query(g.t.Context(), `SELECT d.infrastructure_device_id, d.name, d.address_space_id, d.address, coalesce(d.poller_eye_id, ''), d.out_of_service_at IS NOT NULL, d.displaced_at IS NOT NULL, coalesce(d.same_as, ''), coalesce(s.withheld, ''), st.answered_at
		FROM infrastructure_devices d LEFT JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id) LEFT JOIN infrastructure_state st USING (org_id, infrastructure_device_id) ORDER BY d.created_at, d.infrastructure_device_id`)
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[realDevice])
	if err != nil {
		g.t.Fatal(err)
	}
	return all
}

// Gear implements gearworld.System: the devices that are read, or were, and the rest of each network's list.
func (g *realGear) Gear() (out []gearworld.Gear) {
	tries := map[string]string{}
	for _, l := range g.query(g.t, `SELECT try_id AS a, looks_like AS b FROM gear_tries WHERE state = 'done' AND looks_like IS NOT NULL`) {
		id, who, _ := strings.Cut(l, " ")
		tries[id] = who
	}
	questions := map[string][]gearworld.Place{}
	for _, l := range g.query(g.t, `SELECT DISTINCT looks_like AS a, address_space_id AS b, host(ip) AS c FROM gear_tries WHERE state = 'unclear' AND looks_like IS NOT NULL ORDER BY 1, 2, 3`) {
		f := strings.Fields(l)
		questions[f[0]] = append(questions[f[0]], gearworld.Place{Space: f[1], IP: netip.MustParseAddr(f[2])})
	}
	devices := g.devices()
	into := map[string]string{}
	for _, d := range devices {
		if d.SameAs != "" {
			into[d.ID] = d.SameAs
		}
	}
	histories := map[string][]int{}
	for i := range g.readings {
		r := &g.readings[i]
		if r.decided == "" {
			r.decided = tries[r.as]
		}
		who := r.decided
		for into[who] != "" {
			who = into[who]
		}
		if who != "" {
			histories[who] = append(histories[who], r.number)
		}
	}
	places := map[gearworld.Place]bool{}
	for _, d := range devices {
		if d.SameAs != "" {
			continue
		}
		x := gearworld.Gear{ID: d.ID, Name: d.Name, At: gearworld.Place{Space: d.Space, IP: d.IP.Unmap()}, Eye: d.Eye, History: histories[d.ID], Questions: questions[d.ID]}
		switch {
		case d.Out:
			x.State = gearworld.Retired
		case d.Displaced:
			x.State, x.Why = gearworld.Unreachable, "something else answers at its address"
		case d.Withheld != "":
			x.State, x.Why = gearworld.Withheld, d.Withheld
		case d.Answered != nil && g.now.Sub(*d.Answered) <= 2*time.Hour:
			x.State = gearworld.Read
		default:
			x.State, x.Why = gearworld.Unreachable, "it hasn't answered"
		}
		if !d.Out && !d.Displaced {
			places[x.At] = true
		}
		out = append(out, x)
	}
	list := g.lists()
	for i := range out {
		if why := g.says[out[i].At]; why != "" && out[i].State != gearworld.Read {
			out[i].Why += ". " + why
		}
	}
	for _, x := range list {
		if !places[x.At] {
			out = append(out, x)
		}
	}
	return out
}

func (g *realGear) lists() (out []gearworld.Gear) {
	g.says, g.listed = map[gearworld.Place]string{}, nil
	for _, id := range g.networks {
		list, err := g.gear.ListGear(g.t.Context(), connect.NewRequest(&apiv1.ListGearRequest{ManagementNetworkId: id}))
		if err != nil {
			g.t.Errorf("the list: %v", err)
			continue
		}
		space := g.query(g.t, `SELECT address_space_id AS a FROM management_networks WHERE management_network_id = $1`, id)[0]
		for _, x := range list.Msg.GetGear() {
			g.listed = append(g.listed, fmt.Sprintf("%v %s: %v, %v, %q, %q, by %v, can be ticked: %t", x.GetIpAddresses(), x.GetName(), x.GetState(), x.GetGroup(), x.GetWhy(), x.GetHelp(), x.GetMarks(), x.GetKey() != ""))
			for _, ip := range x.GetIpAddresses() {
				if x.GetState() == apiv1.GearState_GEAR_STATE_READ && x.GetWhy() != "" {
					g.says[gearworld.Place{Space: space, IP: netip.MustParseAddr(ip)}] = x.GetWhy()
				}
				if at := (gearworld.Alert{Kind: gearworld.AlertStays, At: gearworld.Place{Space: space, IP: netip.MustParseAddr(ip)}}); strings.HasSuffix(x.GetWhy(), "every login of the network, so it's still read with its own") && !slices.Contains(g.alerts, at) {
					g.alerts = append(g.alerts, at)
				}
				state, why := gearworld.Waits, x.GetWhy()
				switch x.GetState() {
				case apiv1.GearState_GEAR_STATE_READ, apiv1.GearState_GEAR_STATE_OUT_OF_SERVICE:
					continue // it's among the devices
				case apiv1.GearState_GEAR_STATE_LEFT_ALONE:
					state = gearworld.Withheld
				case apiv1.GearState_GEAR_STATE_REFUSED:
					state = gearworld.Refused
				case apiv1.GearState_GEAR_STATE_UNREACHABLE:
					state = gearworld.Unreachable
				case apiv1.GearState_GEAR_STATE_TRYING:
					why = "it's being tried" // which the page says by the state alone
				case apiv1.GearState_GEAR_STATE_WAITS:
					if why == "" && list.Msg.GetGoesOn().GetSince() == nil {
						why = "nobody has pressed here yet" // which is what the page is for, then
					}
					if why == "" && x.GetNextTryAt() != nil {
						why = "it's tried again at " + x.GetNextTryAt().AsTime().Format(time.TimeOnly) // the page says so by that field
					}
				}
				if why == "" && g.known {
					why = "nothing is said about it" // that's find G, which the stories show
				}
				if why == "" {
					g.t.Logf("%v: the list has nothing to say about %v", g.now, x)
				}
				out = append(out, gearworld.Gear{ID: "at " + space + "/" + ip, At: gearworld.Place{Space: space, IP: netip.MustParseAddr(ip)}, State: state, Why: why})
			}
		}
	}
	return out
}

// looks notes what people are told in this hour.
func (g *realGear) looks() {
	note := func(kind string, at gearworld.Place) {
		if a := (gearworld.Alert{Kind: kind, At: at}); !slices.Contains(g.alerts, a) {
			g.alerts = append(g.alerts, a)
		}
	}
	for _, x := range g.lists() {
		if x.State == gearworld.Refused {
			note(gearworld.AlertRefused, x.At)
		}
	}
	for _, l := range g.query(g.t, `SELECT d.address_space_id AS a, host(d.address) AS b FROM gear_told t JOIN infrastructure_devices d ON d.org_id = t.org_id AND d.infrastructure_device_id = t.about WHERE t.cause = 'claimed'`) {
		space, ip, _ := strings.Cut(l, " ")
		note(gearworld.AlertContest, gearworld.Place{Space: space, IP: netip.MustParseAddr(ip)}) // people are told while somebody claims it
	}
	for _, l := range g.query(g.t, `SELECT address_space_id AS a, host(address) AS b FROM infrastructure_devices d WHERE EXISTS (SELECT 1 FROM gear_told t WHERE t.cause = 'moved' AND t.about LIKE d.infrastructure_device_id || ' %')`) {
		space, ip, _ := strings.Cut(l, " ")
		note(gearworld.AlertMoved, gearworld.Place{Space: space, IP: netip.MustParseAddr(ip)})
	}
	for kind, sql := range map[string]string{
		gearworld.AlertConflict: `SELECT DISTINCT address_space_id AS a, host(ip) AS b FROM gear_tries WHERE state = 'unclear'`,
		gearworld.AlertContest:  `SELECT DISTINCT address_space_id AS a, host(ip) AS b FROM bindings WHERE closed_at IS NULL AND contested`,
	} {
		for _, l := range g.query(g.t, sql) {
			space, ip, _ := strings.Cut(l, " ")
			note(kind, gearworld.Place{Space: space, IP: netip.MustParseAddr(ip)})
		}
	}
}

// Alerts implements gearworld.System.
func (g *realGear) Alerts() []gearworld.Alert { return g.alerts }

// openStories are known to fail, and nobody has mended that yet. Whoever does takes them out of here.
var openStories = map[string]string{
	"two of a stack of three fail":                                                lastMember,
	"a stack splits, and somebody shows its MAC address and never signs":          lastMember,
	"a stack splits, and somebody shows its MAC address and turns down the login": lastMember,
	"gear that says nothing about itself is only known by its address":            "after a restart it's unclear until somebody clicks (section 11, 2)",
	// The successor has an entry of its own. Once the old one is repaired and somebody sets it at the other site, that's a second entry of the same hardware,
	// as for all that went out of service and is set by hand again. Decided on 2026-12-26: the two are joined without a person, if the new one has signed, it's
	// surely the same hardware, and Panoptes took the old one out itself.
	"set by hand: a broken switch gets a successor with its configuration, and is set at another site": "what's set by hand again doesn't go on with its old entry",
	// Decided on 2026-12-27: whoever is at a switch's address with a MAC address that isn't the switch's has to show itself that it's gear.
	"a stack moves, and an hour later it has a new master and another chassis": "nothing says any more that it's gear, so it waits for a person",
	// until an eye knows its network. By reading; see facts.go, Only, and poller.go, guarded
	"an eye is taken to another network with the same addresses":                                                         notItsNetwork,
	"an eye is in another network with the same addresses for eight days":                                                notItsNetwork,
	"an eye is taken to another network with the same addresses, and can't reach the server from there":                  notItsNetwork,
	"an eye is taken to another network whose gateway has the same virtual MAC address":                                  notItsNetwork,
	"an eye that reads over SNMPv2c through a router is taken to another network":                                        notItsNetwork,
	"an eye that reads over SNMPv2c through a router is taken to another network, and can't reach the server from there": notItsNetwork,
	"the gateway is another one, and there are too few others to tell where the eye is":                                  notItsNetwork,
	"a switch that another one hears only over EDP":                                                                      "EDP doesn't say an address, and nobody looks where its MAC address is (section 11, 3)",
}

const notItsNetwork = "an eye goes on with its logins in whatever network it is in"

const lastMember = "the last member of a stack is a new device after 48 hours, and should go on with the history after a day (find P; section 10, 22 and 33)"

// wholeWorld says that somebody wants all of it, which takes over an hour of tests.
func wholeWorld() bool { return os.Getenv("PANOPTES_GEAR_WORLD") != "" }

// quickStories are played each time: those about who gets a login, and what's most common. PANOPTES_GEAR_WORLD=1 plays all of them.
var quickStories = map[string]bool{
	"set by hand: a broken switch gets a successor with its configuration":                                           true,
	"set by hand: the other one of two that share an address answers there for three hours":                          true,
	"known gear moves to a free address, and a host gets it in the same hour":                                        true,
	"a host acts like a switch, SNMPv3":                                                                              true,
	"two switches restored from one config, with one engine ID":                                                      true,
	"a switch really moves, and its old address is silent":                                                           true,
	"somebody shows a switch's MAC address while the login is paused":                                                true,
	"it adds a switch at its own address, or at port 10161":                                                          true,
	"the master of a stack of two fails, and the other one goes on with a MAC address of its own":                    true,
	"what was given to the network is set by hand again before that has worked":                                      true,
	"gear without serial numbers and with few MAC addresses restarts, moves and is replaced":                         true,
	"an access point is off, a printer that nobody knows gets its address at once, and it comes back at another one": true,
	"after a power cut, other gear answers once at an address, with its interfaces only, and then a host comes":      true,
	"a host copies a real switch's engine ID":                                                                        true,
	"it passes our questions on to a real switch":                                                                    true,
	"a host has an access point's address, and after a power cut another access point has it":                        true,
	"gear is deleted and added again while it's off, and only then other gear and a host get its address":            true,
}

// The stories of package gearworld with the real server. Those that need SNMPv2c, retiring or handing over have to
// wait for that, and those where something new turns up while nobody sees MAC addresses: nothing here says then that it looks like gear.
func TestIntegrationGearWorldStories(t *testing.T) {
	t.Parallel()
	stories := slices.Concat(gearworld.Stories, gearworld.More)
	for _, name := range []string{
		"a stolen session widens a range, adds one, or gives it to another eye",
		"it adds a switch at its own address, or at port 10161",
		"a host acts like a switch, SNMPv3",
		"it passes our questions on to a real switch",
		"two switches restored from one config, with one engine ID",
		"a host copies a real switch's engine ID",
		"a stack's master fails, and the base MAC changes",
		"a member leaves its stack and runs alone",
		"a power cut shuffles the access points' addresses",
		"an uplink module moves to another switch, and two share a fabric extender",
		"two eyes contradict each other about an address",
		"a management port in a VRF of its own",
		"the same addresses at two sites",
		"a switch that lets in only one eye",
		"a stack splits while a part is off",
		"a home network where gear, computers and printers are together",
		"a mark that goes away takes no login",
		"what isn't ticked stays out at another address",
		"somebody at an eye says that it has the address of a switch",
		"a host passes our questions on, and keeps us from the switch itself",
		"a switch says something that can't be stored",
		"a switch behind a router, where nobody sees MAC addresses",
		"somebody excludes the address that a switch is read at, and it has another one",
		"access points change places while their network is excluded",
		"an access point moves away, and two others fight over its old address",
		"something new is at an address that somebody has left out before its MAC address was known",
		"a switch is excluded, and a host passes our questions on to it",
		"ten switches are found, and one of them always fails",
		"a copy of a running switch, with the same engine, that answers after it",
		"a copy of a running switch, with the same engine, that answers before it",
		"a copy of a running switch, with another engine, that answers after it",
		"a copy of a running switch, with another engine, that answers before it",
		"a switch really moves, and its old address is silent",
		"twenty hosts answer the first question and not the second, and a new switch waits behind them",
		"a switch was silent for a while, its address is excluded, and days later a copy of it turns up",
		"an access point gets another address, and its old one goes to a printer that turns down the login",
		"an access point is off, a printer that nobody knows gets its address at once, and it comes back at another one",
		"an access point is off, a printer that nobody knows gets its address after three hours, and it comes back at another one",
		"somebody copies a running switch and takes its address as well",
		"a stack has a new master and so a new MAC address, its eye is off, and a copy turns up",
		"a stack splits behind a router, and the larger part is found by the daily message",
		"a member leaves its stack while somebody claims the stack's address",
		"a switch moves, and only its MAC address says that it's gear",
		"somebody shows the MAC address of a running switch at another address",
		"a switch has one MAC address at two addresses, and nothing else says that it's gear",
		"a host shows a switch's MAC address at thirty addresses",
		"a host shows a switch's MAC address at three addresses, and they're in the list",
		"somebody shows a switch's MAC address while the login is paused",
		"a login gets a new passphrase while twenty switches are read",
		"a switch is off for two hours while a copy of it waits, and its tables come late",
		"a switch is read at an address that it doesn't list, and a copy lists its own",
		"the only eye of a network is replaced by another one",
		"what was set by hand is given to the network",
		"what was set by hand is given to the network, and turns down its login",
		"a switch moves where nobody sees MAC addresses, and only its engine ID is known",
		"a stack with one MAC address on all ports has a new master, and then a member leaves it",
		"a member takes over the address of a switch that was in its stack, with a MAC address of its own",
		"gear without serial numbers and with few MAC addresses restarts, moves and is replaced",
		"gear that says nothing about itself is only known by its address",
		"a stack restarts, and its members come up one after the other",
		"a second switch shares an extender with one that's running",
		"a stack moves, and an hour later it has a new master and another chassis",
		"the master of a stack of two fails, and the other one goes on with a MAC address of its own",
		"two of a stack of three fail",
		"a stack splits, and somebody shows its MAC address and never signs",
		"a stack splits, and somebody shows its MAC address and turns down the login",
		"after a power cut, the members of a stack of four come up one after the other",
		"a switch with a chassis of a known stack says each time that it has just started",
		"a switch has moved, and its eye still reads another one at the old address under its name",
		"the eyes of a network are exchanged in one save, and what's new after that needs no press",
		"what was given to the network is set by hand again before that has worked",
		"a host has an access point's address, and after a power cut another access point has it",
		"a switch that another one hears only over EDP",
		"gear is out of service, other gear and a host get its address, and it's brought back",
		"gear is deleted, other gear and a host get its address, and it's added again",
		"gear is deleted, two other access points get its address, and it's added again",
		"gear is deleted and added again while it's off, and only then other gear and a host get its address",
		"gear whose addresses can't be read is out of service, others get its address, and it's brought back",
		"after a power cut, other gear answers once at an address, with its interfaces only, and then a host comes",
		"a copy stays doubtful, whatever changes about the stack that it's a copy of",
		"somebody has said that an unclear one is a device of its own, and then the other one changes",
		"an eye is taken to another network with the same addresses",
		"an eye is in another network with the same addresses for eight days",
		"an eye is taken to another network with the same addresses, and can't reach the server from there",
		"an eye is taken to another network whose gateway has the same virtual MAC address",
		"an eye that reads its neighbor over SNMPv2c is taken to another network",
		"an eye that reads over SNMPv2c through a router is taken to another network",
		"an eye that reads over SNMPv2c through a router is taken to another network, and can't reach the server from there",
		"no eye reaches the server for three days, and two switches swap their addresses meanwhile",
		"no eye reaches the server for three days, and two switches swap their addresses and get a new passphrase meanwhile",
		"the gateway is another one, and there are too few others to tell where the eye is",
		"only the gateway is another one, and everybody else is still there",
		"a broken switch gets a successor with its configuration, and comes back at another site",
		"a router answers for every address for two days, and then it stops",
		"a whole network gets new addresses in one night, and most of them were another switch's",
		"two known stacks become one, and are taken apart again after a week",
		"two access points swap their addresses in a power cut",
		"two access points swap their addresses in a power cut, with older eyes",
		"four access points with new engine IDs swap their addresses in a power cut, with older eyes",
		"known gear moves to a free address, and a host gets it in the same hour",
		"known gear moves to a free address, and a host gets it in the same hour, with older eyes",
		"switches have moved since a backup, and it's restored",
		"a stack moves, and an hour later it has a new master and another chassis, and a neighbor names it",
		"a switch moves away, and a host gets its address while all eyes are off",
		"a switch moves away, and a host gets its address while the server is off",
		"a switch is out of reach, and a host has its address once it's back at another one",
		"a new passphrase is only on half of the switches for three days, and a new switch comes with it",
		"set by hand: a broken switch gets a successor with its configuration",
		"set by hand: a broken switch gets a successor with its configuration, and is set at another site",
		"set by hand: the other one of two that share an address answers there for three hours",
	} {
		i := slices.IndexFunc(stories, func(s gearworld.Story) bool { return s.Name == name })
		if i < 0 {
			t.Fatalf("there's no story %q", name)
		}
		if !quickStories[name] && !wholeWorld() {
			continue
		}
		if why := openStories[name]; why != "" && os.Getenv("PANOPTES_OPEN") == "" {
			t.Logf("OPEN, and to be mended: %q: %s. PANOPTES_OPEN=1 plays it", name, why)
			continue
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stories[i].Play(t, newRealGear(t))
		})
	}
}

// place is all that the server has about an address.
func (g *realGear) place(ip string) string {
	out := []string{}
	for _, q := range [][2]string{
		{"address", `SELECT to_jsonb(x)::text FROM addresses x WHERE host(ip) = $1`},
		{"binding", `SELECT (to_jsonb(x) - 'sources')::text FROM bindings x WHERE host(ip) = $1 ORDER BY opened_at`},
		{"seen", `SELECT to_jsonb(x)::text FROM (SELECT mac, min(seen_at) AS first, max(seen_at) AS last, count(*) AS n FROM sightings WHERE host(ip) = $1 GROUP BY mac) x`},
		{"trace", `SELECT to_jsonb(x)::text FROM interface_sightings x WHERE host(ip) = $1`},
		{"device", `SELECT to_jsonb(x)::text FROM infrastructure_devices x WHERE host(address) = $1`},
		{"login", `SELECT (to_jsonb(x) - 'credentials')::text FROM infrastructure_snmp x JOIN infrastructure_devices d USING (org_id, infrastructure_device_id) WHERE host(d.address) = $1`},
		{"try", `SELECT to_jsonb(x)::text FROM gear_tries x WHERE host(ip) = $1 ORDER BY made_at`},
		{"whose MAC", `SELECT to_jsonb(x)::text FROM (SELECT DISTINCT i.mac, d.name, host(d.address) AS read_at, d.displaced_at FROM infrastructure_interfaces i JOIN infrastructure_devices d USING (org_id, infrastructure_device_id) JOIN sightings s ON s.mac = i.mac WHERE host(s.ip) = $1) x`},
	} {
		rows, _ := g.super.Query(g.t.Context(), q[1], ip)
		all, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			all = append(all, err.Error())
		}
		for _, x := range all {
			out = append(out, q[0]+" "+x)
		}
	}
	for _, eye := range g.sortedEyes() {
		for _, d := range g.config(eye).GetInfrastructureDevices() {
			if at, _ := netip.AddrFromSlice(d.GetIp()); at.Unmap().String() == ip {
				out = append(out, fmt.Sprintf("config of %s, version %d: %s, engine %q, first look %t, login %t, withheld %t", eye, g.config(eye).GetVersion(), d.GetInfrastructureDeviceId(), d.GetEngineId(), d.GetFirstLook(), d.GetCredentials() != nil, d.GetCredentialsWithheld()))
			}
		}
	}
	return strings.Join(out, "\n")
}

// keepsPlaces remembers all that about some addresses, as it is right after the configs were written, for the last three hours.
func (g *realGear) keepsPlaces() {
	for _, ip := range strings.Fields(os.Getenv("PANOPTES_GEAR_PLACES")) {
		g.places[ip] = append(g.places[ip], g.now.Format(time.DateTime)+"\n"+g.place(ip))
		g.places[ip] = g.places[ip][max(0, len(g.places[ip])-3):]
	}
}

// showsPlaces shows it for the addresses that a random network has complained about.
func (g *realGear) showsPlaces(broken []gearworld.Breach) {
	for _, b := range broken {
		for _, ip := range regexp.MustCompile(`\d+\.\d+\.\d+\.\d+`).FindAllString(b.What, 3) {
			for _, x := range g.places[ip] {
				g.t.Logf("PLACE %s\n%s", ip, x)
			}
		}
	}
}

// shows is for whoever looks for a mistake: what the server has, once a story has gone wrong.
func (g *realGear) shows() {
	if !g.t.Failed() {
		return
	}
	g.t.Logf("ingest got %v, and has refused %v\nits log ends with:\n%s", g.sent, g.refused, g.log.String()[max(0, g.log.Len()-3000):])
	g.t.Logf("the list says:\n%s", strings.Join(g.listed, "\n"))
	for what, sql := range map[string]string{
		"choices":   `SELECT * FROM gear_choices WHERE wanted = 'read' ORDER BY chosen_at DESC`,
		"holders":   `SELECT host(b.ip) AS ip, b.mac, b.device_id, b.opened_at, b.closed_at, b.last_observed, b.contested, b.close_reason, (SELECT string_agg(d.infrastructure_device_id || ' ' || coalesce(d.device_id, '-'), ', ') FROM infrastructure_devices d WHERE d.address = b.ip) AS read_there FROM bindings b ORDER BY b.opened_at`,
		"failed":    `SELECT target, eye_id, method, last_started_at, last_ok, last_error FROM collection_coverage WHERE target_kind = 'device' AND NOT last_ok`,
		"sweeps":    `SELECT snapshot_id, range_id, address_space_id, cidr, started_at FROM arp_sweeps ORDER BY started_at DESC`,
		"seen":      `SELECT * FROM sightings`,
		"addresses": `SELECT * FROM addresses`,
		"coverage":  `SELECT method, target, eye_id, last_ok, last_error, last_ok_started_at, last_ok_completed_at FROM collection_coverage`,
		"runs":      `SELECT r.target, r.eye_id, r.started_at, r.complete, r.skipped, r.lists_dropped, r.config_version FROM collection_runs r WHERE r.method = 'engine_discovery' ORDER BY r.started_at DESC`,
		"devices":   `SELECT device_id, status, kind FROM devices`,
		"bindings":  `SELECT address_space_id, host(ip) AS b, mac, contested FROM bindings WHERE closed_at IS NULL`,
		"marks":     `SELECT device_id, type FROM device_types`,
		"networks":  `SELECT management_network_id, cidr, reads_since FROM management_networks`,
		"answers":   `SELECT host(ip) AS a, eye_id, convert_from(substr(engine_id, 6), 'UTF8') AS c, answered_at FROM engine_answers`,
		"tries":     `SELECT try_id, host(ip) AS b, eye_id, state, why, looks_like, serial_numbers, made_at, answered_at, ended_at FROM gear_tries ORDER BY made_at`,
		"read":      `SELECT d.infrastructure_device_id, d.name, host(d.address) AS c, d.poller_eye_id, d.displaced_at, s.withheld, st.answered_at FROM infrastructure_devices d LEFT JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id) LEFT JOIN infrastructure_state st USING (org_id, infrastructure_device_id)`,
		"hardware":  `SELECT infrastructure_device_id, first_at, last_at, serial_numbers, unclear_since, part_since FROM infrastructure_hardware ORDER BY first_at`,
	} {
		rows, err := g.super.Query(context.Background(), `SELECT to_jsonb(q)::text FROM (`+sql+` LIMIT 30) q`)
		if err != nil {
			g.t.Logf("%s: %v", what, err)
			continue
		}
		list, err := pgx.CollectRows(rows, pgx.RowTo[string])
		g.t.Logf("%s (%d, %v):\n  %s", what, len(list), err, strings.Join(list, "\n  "))
	}
}

// Random networks with the real server, for a week, in which something happens every three hours or so once the first press is over.
// PANOPTES_SEED_OFFSET and PANOPTES_SEED_ROUNDS try others.
func TestIntegrationGearWorldDays(t *testing.T) {
	if !wholeWorld() {
		t.Skip("PANOPTES_GEAR_WORLD isn't set")
	}
	t.Parallel()
	first := number(t, seedOffset, 1)
	for seed := first; seed < first+number(t, seedRounds, 1); seed++ {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			t.Parallel()
			g := newRealGear(t)
			g.known = true
			w := gearworld.Days(g, seed, 7, 3)
			g.showsPlaces(w.Broken)
			for _, b := range w.Broken {
				t.Errorf("network %d: %s: %s", seed, b.Rule, b.What)
			}
			if t.Failed() {
				t.Logf("this is what happened:\n%s", strings.Join(w.Did, "\n"))
			}
		})
	}
}

// The same with a campus of sixty switches.
func TestIntegrationGearWorldCampus(t *testing.T) {
	if !wholeWorld() {
		t.Skip("PANOPTES_GEAR_WORLD isn't set")
	}
	t.Parallel()
	first := number(t, seedOffset, 1)
	for seed := first; seed < first+number(t, seedRounds, 1); seed++ {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			t.Parallel()
			g := newRealGear(t)
			g.known = true
			w := gearworld.Campus(g, seed, 7, 4)
			for _, b := range w.Broken {
				t.Errorf("campus %d: %s: %s", seed, b.Rule, b.What)
			}
			if t.Failed() {
				t.Logf("this is what happened:\n%s", strings.Join(w.Did, "\n"))
			}
		})
	}
}
