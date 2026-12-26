//go:build integration

package pagetest

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nkeys"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/api"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

// web is where the app is, from here.
const web = "../../../web"

// Somebody has set up six switches by hand, and the page says that Panoptes looks for more there with the same login. The eye's part is
// played by this test, which also finds a seventh. Then somebody leaves the network alone, and takes that back, which takes the password.
// In the second installation, two windows save the same form at the same moment, and nothing may be there twice.
func TestIntegrationGearInThePage(t *testing.T) {
	t.Parallel()
	dir := app(t) // first, because it can be that this can't run here
	one, two := newOffice(t), newOffice(t)
	const latest = `SELECT max(version) FROM eye_configs WHERE eye_id='east'`
	var before, after int
	if err := two.pool.QueryRow(t.Context(), latest).Scan(&before); err != nil {
		t.Fatal(err)
	}
	// The trains repeat a test that has failed, but not a package that ran out of time. So this ends before that.
	ctx := t.Context()
	if end, ok := t.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, end.Add(-20*time.Second))
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, "node_modules/.bin/vitest", "run", "--config", "vitest.live.config.ts")
	cmd.Dir, cmd.WaitDelay = dir, 5*time.Second
	cmd.Env = append(os.Environ(), "VITE_ONE_WINDOW="+one.url, "VITE_TWO_WINDOWS="+two.url)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the app: %v, %v\n%s", err, ctx.Err(), out)
	}
	if got := two.saves.Load(); got != 2 {
		t.Errorf("%d save requests, want one per window", got)
	}
	if err := two.pool.QueryRow(t.Context(), latest).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before+1 {
		t.Errorf("configuration versions after two saves: %d, want one", after-before)
	}
	if got := two.one(`SELECT count(*)::text FROM audit_log WHERE action IN ('management_network.added','snmp_login.created')`); got != "3" {
		t.Errorf("the two networks and login left %s audit entries", got)
	}
	winner := two.one(`SELECT name FROM snmp_logins`)
	if winner != "Office 4" && winner != "Office 5" {
		t.Fatalf("unexpected login %q", winner)
	}
	const byHand = "sw-1 sw-2 sw-3 sw-4 sw-5 sw-6"
	for _, x := range []struct {
		what, there string
		*office
	}{{"in one window", "10.0.0.0/24 1 7", one}, {"in two windows", "10.0." + strings.TrimPrefix(winner, "Office ") + ".0/24 10.0.6.0/24 1 6", two}} {
		if got := x.one(`SELECT concat_ws(' ', (SELECT string_agg(cidr::text, ' ' ORDER BY cidr) FROM management_networks), (SELECT count(*) FROM snmp_logins), (SELECT count(*) FROM infrastructure_devices))`); got != x.there {
			t.Errorf("%s: the networks, logins and devices are %s, want %s", x.what, got, x.there)
		}
		if got := x.one(`SELECT string_agg(name, ' ' ORDER BY name) FROM infrastructure_devices WHERE NOT by_network`); got != byHand {
			t.Errorf("%s: %q are up to whoever has set them up, want %q", x.what, got, byHand)
		}
	}
}

// app returns a directory with the app and what it needs, all of it from pnpm's store. Nothing is ever downloaded for this. Where
// something is missing, the test is skipped, and says why. A train has filled the store before, and doesn't take a test that skips
// itself there.
//
// It's a copy, because a train installs the same packages in web/ for the page's own tests at the same time. That also reads each
// file here: Go remembers that a test has passed until something changes that it has read, and it doesn't see what the browser's
// part reads.
func app(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"node", "pnpm"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("there's no %s here, which runs the app; ws exec has it", name)
		}
	}
	dir := t.TempDir()
	if err := filepath.WalkDir(web, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name, err := filepath.Rel(web, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "node_modules" || strings.HasPrefix(name, "dist") {
				return fs.SkipDir
			}
			return os.MkdirAll(filepath.Join(dir, name), 0o750)
		}
		if strings.Contains(name, ".test.") || !d.Type().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(path) //nolint:gosec // our own files
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, name), b, 0o600)
	}); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "pnpm", "install", "--frozen-lockfile", "--offline", "--ignore-scripts", "--reporter=append-only")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); strings.Contains(string(out), "ERR_PNPM_NO_OFFLINE") {
		t.Skipf("pnpm's store doesn't have all that the app needs, and nothing is downloaded for a test; task verify:web-install fills it:\n%s", out)
	} else if err != nil {
		t.Fatalf("installing the app: %v\n%s", err, out)
	}
	return dir
}

// office is an installation whose six switches somebody has set up by hand.
type office struct {
	t     *testing.T
	pool  *pgxpool.Pool
	srv   *api.Server
	org   string
	saves atomic.Int32
	// url is the whole server for a browser that's signed in already, and what the test does for it under /test/.
	url string
	eye enroll.Opener
}

const password = "a long enough password"

func newOffice(t *testing.T) *office {
	t.Helper()
	o := &office{t: t, pool: dbtest.New(t).App}
	key, err := nkeys.CreateCurveKeys()
	if err != nil {
		t.Fatal(err)
	}
	out, err := outbound.New(outbound.Config{})
	if err != nil {
		t.Fatal(err)
	}
	const code = "a code to set it up with"
	if o.srv, err = api.New(api.Config{Pool: o.pool, Log: slog.New(slog.DiscardHandler), Outbound: out, SetupCode: code, Secrets: enrolltest.Secrets(t), Configs: &server.Configs{Key: key}, ReadsGear: true}); err != nil {
		t.Fatal(err)
	}
	behind := httptest.NewTLSServer(o.srv.Handler())
	t.Cleanup(behind.Close)
	to, err := url.Parse(behind.URL)
	if err != nil {
		t.Fatal(err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Client{Transport: behind.Client().Transport, Jar: jar}
	call(t, apiv1connect.NewSessionServiceClient(browser, behind.URL).SetUp, &apiv1.SetUpRequest{Code: code, Organization: "Fernwood", Username: "sam", Password: password})
	o.org = o.one(`SELECT org_id FROM organizations`)
	o.enrolled(key)

	call(t, apiv1connect.NewSettingsServiceClient(browser, behind.URL).CreateRange, &apiv1.CreateRangeRequest{Settings: &apiv1.RangeSettings{
		EyeId: "east", Cidr: "10.0.0.0/24", Reach: &apiv1.RangeSettings_Attached_{Attached: &apiv1.RangeSettings_Attached{Interface: "eth0", SweepMinutes: 15, RefreshMinutes: 5}},
	}})
	gear := apiv1connect.NewInfrastructureServiceClient(browser, behind.URL)
	for n := 1; n <= 6; n++ {
		id := call(t, gear.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
			Settings: &apiv1.InfrastructureSettings{Name: fmt.Sprintf("sw-%d", n), Address: at(n), Port: 161, SiteId: "hq", AddressSpaceId: "lan", PollerEyeId: "east", Profile: "auto"},
			// Each has its own copy, and it's short enough to be guessed. Neither is in the way.
			Access: &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_User_{User: &apiv1.SnmpAccess_User{Name: "reader", AuthPassphrase: "twelve chars", PrivPassphrase: "twelve more."}}},
		}).GetDevice().GetInfrastructureDeviceId()
		o.there(n)
		o.exec(`UPDATE infrastructure_devices SET device_id = $3 WHERE org_id = $1 AND infrastructure_device_id = $2`, id, fmt.Sprintf("dev-%d", n)) // it has been read, so it has a history
		o.exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs) VALUES ($1, $2, now(), now(), $3, $4::text::macaddr[])`, id, []string{fmt.Sprintf("SN%d", n)}, macs(n))
		o.exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, since, last_started_at, last_completed_at, last_ok, last_error) VALUES ($1, 'east', 'snmp_system', 'device', $2, now(), now(), now(), true, '')`, id)
	}
	o.there(9) // which nobody has added

	mux := http.NewServeMux()
	mux.Handle("/", &httputil.ReverseProxy{
		Transport: behind.Client().Transport, ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelInfo), // a page that closes ends its calls
		Rewrite: func(r *httputil.ProxyRequest) {
			switch r.In.URL.Path[strings.LastIndex(r.In.URL.Path, "/")+1:] {
			case "AddManagementNetworks":
				o.saves.Add(1)
			case "ListInfrastructureDevices":
				o.beats()
			}
			r.SetURL(to)
			r.Out.Header.Del("Origin")
			for _, c := range jar.Cookies(to) {
				r.Out.AddCookie(c)
			}
		},
		ModifyResponse: func(r *http.Response) error {
			jar.SetCookies(to, r.Cookies())
			return nil
		},
	})
	for path, do := range map[string]func(){
		// It's a while since somebody has entered their password.
		"/test/later": func() { o.exec(`UPDATE sessions SET confirmed_at = now() - interval '1 hour' WHERE org_id = $1`) },
		"/test/round": o.tend,
		"/test/asked": o.asked,
		"/test/tried": o.tried,
	} {
		mux.HandleFunc(path, func(http.ResponseWriter, *http.Request) { do() })
	}
	front := httptest.NewServer(mux)
	t.Cleanup(front.Close)
	o.url = front.URL
	return o
}

// enrolled adds an eye that's attached to the network, as far as the database knows.
func (o *office) enrolled(key nkeys.KeyPair) {
	o.t.Helper()
	curve, err := nkeys.CreateCurveKeys()
	if err != nil {
		o.t.Fatal(err)
	}
	public, err := curve.PublicKey()
	if err != nil {
		o.t.Fatal(err)
	}
	from, err := key.PublicKey()
	if err != nil {
		o.t.Fatal(err)
	}
	_, nkey := natstest.NewUser(o.t)
	o.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ($1, 'lan', 'LAN')`)
	o.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ($1, 'hq', 'Office', 'lan')`)
	o.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ($1, 'east', 'hq', 'eye-office', 'lan')`)
	o.exec(`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at, approved) VALUES ($1, 'east', $2, $3, now(), true)`, nkey, public)
	o.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ($1, 'east', 'eth0', '10.0.0.250', 24, true, false, now())`)
	o.eye = enroll.Opener{OrgID: o.org, EyeID: "east", Key: curve, API: from}
}

// beats says that the eye is online, and in good order. It hasn't read anything yet.
func (o *office) beats() {
	raw, err := proto.Marshal(&eyev1.Heartbeat{Activity: eyev1.Activity_ACTIVITY_COLLECTING, Guard: &eyev1.GuardStatus{State: eyev1.GuardState_GUARD_STATE_OK}})
	if err != nil {
		o.t.Error(err)
	}
	if _, err := o.pool.Exec(context.Background(), `INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, guard_state, heartbeat) VALUES ($1, 'east', now(), now(), 'ok', $2)
		ON CONFLICT (org_id, eye_id) DO UPDATE SET received_at = now(), eye_clock = now()`, o.org, raw); err != nil {
		o.t.Error(err)
	}
}

func at(n int) string { return fmt.Sprintf("10.0.0.%d", n) }

func macs(n int) string { return fmt.Sprintf("{00:00:5e:00:%02x:01,00:00:5e:00:%02x:02}", n, n) }

// there puts gear at an address, as the network shows it.
func (o *office) there(n int) {
	o.t.Helper()
	id, mac := fmt.Sprintf("dev-%d", n), fmt.Sprintf("00:00:5e:00:%02x:01", n)
	o.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen) VALUES ($1, $2, 1, 'mac', 'active', now(), false, 'hq', now(), now(), now(), now())`, id)
	o.exec(`INSERT INTO device_types (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at) VALUES ($1, $2, 'WAP', 'WAP', 0.85, 'r', '{}', 1, now())`, id)
	o.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
		VALUES ($1, $2, 'lan', $3, $4::text::macaddr, $2, 1, now(), now(), now(), '15 minutes', '[]')`, id, at(n), mac)
}

// everybody is who's there.
var everybody = []int{1, 2, 3, 4, 5, 6, 9}

// asked is what follows once the eye has asked who's there, and all have answered: it gets the login for them.
func (o *office) asked() {
	for _, n := range everybody {
		o.exec(`INSERT INTO engine_answers (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at) VALUES ($1, 'lan', $2, 'east', $3, 3, now() - interval '1 hour', now(), now())
			ON CONFLICT (org_id, address_space_id, ip, eye_id) DO UPDATE SET answered_at = now()`, at(n), fmt.Appendf(nil, "\x80\x00\x7e\xd9\x04gear-%d", n))
	}
	o.tend()
}

// tried is what follows once the eye has tried the login on each.
func (o *office) tried() {
	for range 3 { // it tries some at a time
		o.exec(`UPDATE gear_tries SET state = 'refused', ended_at = now() WHERE org_id = $1 AND ip = $2 AND state = 'trying'`, at(4))
		for _, n := range everybody {
			o.exec(`UPDATE gear_tries SET answered_at = now(), system_name = $3, boots = 3, started_at = now() - interval '1 hour', units_at = now(), interfaces_at = now(), addresses_at = now(), serial_numbers = $4, port_macs = $5::text::macaddr[], own_addresses = ARRAY[$2::text]::inet[]
				WHERE org_id = $1 AND host(ip) = $2 AND state = 'trying'`, at(n), fmt.Sprintf("ap-%d", n), []string{fmt.Sprintf("SN%d", n)}, macs(n))
		}
		o.tend()
	}
	if got := o.one(`SELECT string_agg(name, ' ' ORDER BY name) FROM infrastructure_devices WHERE NOT by_network`); got != "sw-4" {
		o.t.Errorf("the refused handover must keep its own login, got %q", got)
	}
}

// tend has the server do what it does every few seconds. Whatever comes of it, no login is on its way to anybody twice.
func (o *office) tend() {
	if err := o.srv.TendGear(context.Background()); err != nil {
		o.t.Error(err)
	}
	if most := o.one(`SELECT coalesce(max(n), 0)::text FROM (SELECT count(*) AS n FROM gear_tries GROUP BY ip) x`); most > "1" {
		o.t.Errorf("one of them was tried %s times", most)
	}
	sealed, config := &enrollv1.SealedEyeConfig{}, &enrollv1.EyeConfig{}
	var payload []byte
	err := o.pool.QueryRow(context.Background(), `SELECT payload FROM eye_configs WHERE org_id = $1 AND eye_id = 'east' ORDER BY version DESC LIMIT 1`, o.org).Scan(&payload)
	if err == nil {
		err = proto.Unmarshal(payload, sealed)
	}
	if err == nil {
		config, err = o.eye.Open(sealed)
	}
	if err != nil {
		o.t.Errorf("the eye's config: %v", err)
		return
	}
	var looks []string
	for _, d := range config.GetInfrastructureDevices() {
		if d.GetFirstLook() {
			looks = append(looks, net.IP(d.GetIp()).String())
		}
	}
	slices.Sort(looks)
	if once := slices.Compact(slices.Clone(looks)); len(once) != len(looks) {
		o.t.Errorf("the eye gets the login for %q", looks)
	}
}

// exec has the organization as $1.
func (o *office) exec(sql string, args ...any) {
	if _, err := o.pool.Exec(context.Background(), sql, append([]any{o.org}, args...)...); err != nil {
		o.t.Errorf("%s: %v", sql, err)
	}
}

func (o *office) one(sql string) string {
	rows, _ := o.pool.Query(context.Background(), sql)
	s, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[string])
	if err != nil {
		o.t.Errorf("%s: %v", sql, err)
	}
	return s
}

func call[Req, Resp any](t *testing.T, f func(context.Context, *connect.Request[Req]) (*connect.Response[Resp], error), r *Req) *Resp {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	resp, err := f(ctx, connect.NewRequest(r))
	if err != nil {
		t.Fatalf("%T: %v", r, err)
	}
	return resp.Msg
}
