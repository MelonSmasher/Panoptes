//go:build integration

package matrix

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	"maunium.net/go/mautrix/id"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/notifier/webhook"
)

// The whole way: an eye reports a host that's new, and everybody who's subscribed hears of it, by
// webhook, by e-mail and on Matrix. It's the real program, and nothing in it knows that this is a
// test. The channels are made through the API, as the web UI makes them.
func TestIntegrationMatrixEverywhere(t *testing.T) {
	t.Parallel()
	mail := os.Getenv("PANOPTES_TEST_MAIL")
	l := emptyLab(t)
	if mail == "" {
		t.Skip("PANOPTES_TEST_MAIL isn't set. testdata/servers.sh starts a mail server for this")
	}
	ctx := t.Context()

	// Somebody's webhook, which checks the signature.
	const signingKey = "a key for signatures"
	type hook struct {
		signed bool
		body   webhook.Body
		raw    string
	}
	hooks := make(chan hook, 20)
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		at, _ := strconv.ParseInt(r.Header.Get(webhook.TimestampHeader), 10, 64)
		h := hook{signed: r.Header.Get(webhook.SignatureHeader) == webhook.Sign(signingKey, time.Unix(at, 0), raw), raw: string(raw)}
		_ = json.Unmarshal(raw, &h.body)
		hooks <- h
	}))
	t.Cleanup(receiver.Close)

	bus, err := server.NewServer(&server.Options{ServerName: "test", Host: "127.0.0.1", Port: server.RANDOM_PORT, JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatal(err)
	}
	go bus.Start()
	t.Cleanup(func() { bus.Shutdown(); bus.WaitForShutdown() })
	if !bus.ReadyForConnections(20 * time.Second) {
		t.Fatal("NATS didn't start")
	}

	botUser := l.account("bot")
	cert, key := selfSigned(t)
	env := []string{
		"PANOPTES_ROLES=api,ingest,relay,notifier",
		"PANOPTES_DB_URL=" + l.db.AppURL, "PANOPTES_NATS_URL=" + bus.ClientURL(), "PANOPTES_HEALTH_ADDR=127.0.0.1:0",
		"PANOPTES_API_ADDR=127.0.0.1:0", "PANOPTES_API_TLS_CERT=" + cert, "PANOPTES_API_TLS_KEY=" + key, "PANOPTES_SETUP_CODE=" + strings.Repeat("setup", 8),
		"PANOPTES_SECRETS_KEY=" + strings.Repeat("a", 2*secrets.KeySize), "PANOPTES_PUBLIC_URL=https://panoptes.example.com",
		"PANOPTES_NOTIFIER_ALLOW=" + receiver.Listener.Addr().String(), "PANOPTES_NOTIFIER_CA=" + pemOf(receiver.Certificate()) + certificateOf(t, mail+":1025"),
		"PANOPTES_MATRIX_HOMESERVER=" + l.url, "PANOPTES_MATRIX_ACCESS_TOKEN=" + l.login(botUser).AccessToken,
	}
	program := build(t)
	run := exec.CommandContext(ctx, program, "serve")
	run.Env, run.Stdout, run.Stderr = env, l.log, l.log
	if err := run.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = run.Process.Kill(); _ = run.Wait() })
	var addr string
	eventually(t, "the API listens", func() bool {
		for line := range strings.Lines(l.log.String()) {
			var entry struct{ Msg, Addr string }
			if json.Unmarshal([]byte(line), &entry) == nil && entry.Msg == "the api is listening" {
				addr = entry.Addr
			}
		}
		return addr != ""
	})

	// An administrator sets it up.
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(cert))
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	t.Cleanup(client.CloseIdleConnections)
	base := "https://" + addr
	if _, err := apiv1connect.NewSessionServiceClient(client, base).SetUp(ctx, connect.NewRequest(&apiv1.SetUpRequest{
		Code: strings.Repeat("setup", 8), Organization: "Example", Username: "sam", Password: "a long enough password",
	})); err != nil {
		t.Fatal(err)
	}
	site, err := apiv1connect.NewSettingsServiceClient(client, base).CreateSite(ctx, connect.NewRequest(&apiv1.CreateSiteRequest{Name: "Main Office"}))
	if err != nil {
		t.Fatal(err)
	}
	siteID, spaceID := site.Msg.GetSite().GetSiteId(), site.Msg.GetSite().GetAddressSpace().GetId()
	var orgID string
	if err := l.pool.QueryRow(ctx, `SELECT org_id FROM organizations`).Scan(&orgID); err != nil {
		t.Fatal(err)
	}
	// An eye with a range. Enrolling one is another test's business.
	l.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ($1, 'east', $2, 'East', $3)`, orgID, siteID, spaceID)
	l.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ($1, 'office', $2, $3, 'east', 'attached', '192.0.2.0/24', 'vlan30')`, orgID, siteID, spaceID)

	// The bot gets its identity from the command, once the notifier has connected.
	eventually(t, "the bot is connected", func() bool { return strings.Contains(l.log.String(), `"msg":"connected to Matrix"`) })
	setUp := exec.CommandContext(ctx, program, SetUpCommand, "--new")
	setUp.Env, setUp.Stdin = env, strings.NewReader(password+"\n")
	if out, err := setUp.CombinedOutput(); err != nil || !strings.Contains(string(out), "is signed") {
		t.Fatalf("%s: %v\n%s", SetUpCommand, err, out)
	}
	l.addPeople()
	alice := l.person(l.account("alice"), true)
	room := alice.room(true, []id.UserID{botUser})

	n := apiv1connect.NewNotificationServiceClient(client, base)
	var subs []*apiv1.Subscription
	for _, c := range []struct {
		settings *apiv1.ChannelSettings
		secret   string
	}{
		{&apiv1.ChannelSettings{Name: "hook", Enabled: true, Kind: &apiv1.ChannelSettings_Webhook{Webhook: &apiv1.WebhookSettings{Url: receiver.URL}}}, signingKey},
		{&apiv1.ChannelSettings{Name: "mail", Enabled: true, Kind: &apiv1.ChannelSettings_Email{Email: &apiv1.EmailSettings{
			Host: mail, Port: 1025, Security: apiv1.EmailSettings_SECURITY_TLS, Username: "panoptes", From: "Panoptes <panoptes@example.com>",
			Recipients: []string{strings.ToLower(orgID) + "@example.com"},
		}}}, l.secret},
		{&apiv1.ChannelSettings{Name: "chat", Enabled: true, Kind: &apiv1.ChannelSettings_Matrix{Matrix: &apiv1.MatrixSettings{
			RoomIds: []string{string(room)}, AllowedUserIds: []string{string(alice.client.UserID)},
		}}}, ""},
	} {
		made, err := n.CreateChannel(ctx, connect.NewRequest(&apiv1.CreateChannelRequest{Settings: c.settings, Secret: c.secret}))
		if err != nil {
			t.Fatal(err)
		}
		channelID := made.Msg.GetChannel().GetChannelId()
		subs = append(subs, &apiv1.Subscription{ChannelId: channelID, AllSites: true})
		// The button in the UI. Matrix may need a moment to notice its new channel.
		eventually(t, "the test message arrives at "+c.settings.GetName(), func() bool {
			resp, err := n.TestChannel(ctx, connect.NewRequest(&apiv1.TestChannelRequest{ChannelId: channelID}))
			if err != nil {
				t.Fatal(err)
			}
			d := resp.Msg.GetDeliveries()
			return len(d) == 1 && d[0].GetState() == apiv1.DeliveryState_DELIVERY_STATE_DELIVERED
		})
	}
	for _, trigger := range []string{"new_device", "hostname_changed"} {
		if _, err := n.SetSubscriptions(ctx, connect.NewRequest(&apiv1.SetSubscriptionsRequest{Trigger: trigger, Subscriptions: subs})); err != nil {
			t.Fatal(err)
		}
	}

	// The eye's first sweep finds what was there before. Then somebody plugs something in, and it
	// asks for its address.
	eye := newEye(t, bus.ClientURL(), orgID, siteID, spaceID)
	now := time.Now().UTC()
	eye.sweep(now.Add(-40*time.Minute), "00:00:5e:00:53:01", "192.0.2.1")
	eventually(t, "the first sweep has arrived", func() bool {
		var devices int
		if err := l.pool.QueryRow(ctx, `SELECT count(*) FROM devices WHERE org_id = $1`, orgID).Scan(&devices); err != nil {
			t.Fatal(err)
		}
		return devices == 1
	})
	const name = "<b>nas</b> @room login.example.com"
	eye.renews(now.Add(-time.Minute), "00:00:5e:00:53:42", "192.0.2.42", name)

	// It reaches everybody, under one ID, and says the same.
	const title = "New device: <b>nas</b> [@]room login[.]example[.]com at 192.0.2.42"
	var got hook
	eventually(t, "the webhook is called", func() bool {
		select {
		case got = <-hooks:
		default:
		}
		return got.body.Type == "alert"
	})
	if !got.signed || got.body.Title != title || got.body.Event == nil || got.body.Event.Trigger != "new_device" ||
		got.body.Event.Site == nil || got.body.Event.Site.Name != "Main Office" || got.body.Event.Device == nil || got.body.Event.Device.Name != name {
		t.Errorf("the webhook got, signed %v: %s", got.signed, got.raw)
	}
	alertID := got.body.ID

	var letter struct{ Subject, Text, HTML, MessageID string }
	eventually(t, "the mail arrives", func() bool {
		var list struct {
			Messages []struct{ ID, MessageID string }
		}
		fetch(t, "http://"+mail+":8025/api/v1/messages?limit=500", &list)
		for _, m := range list.Messages {
			if m.MessageID == alertID+"@example.com" {
				fetch(t, "http://"+mail+":8025/api/v1/message/"+m.ID, &letter)
			}
		}
		return letter.MessageID != ""
	})
	if letter.Subject != "[Panoptes] "+title || !strings.HasPrefix(letter.Text, title) || !strings.Contains(letter.HTML, "&lt;b&gt;nas&lt;/b&gt;") ||
		!strings.Contains(letter.HTML, "https://panoptes.example.com/device/") {
		t.Errorf("the mail says %+v", letter)
	}

	read := func() (titles []string) {
		for _, m := range alice.messages(room, 1) {
			first, _, _ := strings.Cut(m.Content.AsMessage().Body, "\n")
			titles = append(titles, first)
		}
		return titles
	}
	eventually(t, "alice reads it on Matrix", func() bool { return slices.Contains(read(), title) })

	// The Alerts page has all three, and nothing has failed.
	eventually(t, "all three are listed as delivered", func() bool {
		list, err := n.ListDeliveries(ctx, connect.NewRequest(&apiv1.ListDeliveriesRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		var done []string
		for _, d := range list.Msg.GetDeliveries() {
			if d.GetAlertId() == alertID && d.GetState() == apiv1.DeliveryState_DELIVERY_STATE_DELIVERED && d.GetTitle() == title {
				done = append(done, d.GetChannel().GetName())
			}
		}
		slices.Sort(done)
		return slices.Equal(done, []string{"chat", "hook", "mail"})
	})
	// The router that was there from the start isn't news. It waits for the digest.
	var waiting int
	if err := l.pool.QueryRow(ctx, `SELECT count(*) FROM alert_digest_items WHERE alert_id IS NULL AND reason = 'baseline' AND trigger = 'new_device'`).Scan(&waiting); err != nil || waiting != 3 {
		t.Errorf("%d events wait for a digest, %v, want the router for each of the three channels", waiting, err)
	}
	for _, secret := range []string{signingKey, l.secret} {
		if strings.Contains(l.log.String(), secret) {
			t.Error("there's a secret in the log")
		}
	}
	t.Logf("alert %s: webhook %q, mail %q, Matrix %q", alertID, got.body.Title, letter.Subject, read())
}

// build compiles the program.
func build(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "panoptes")
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", path, "github.com/melonsmasher/panoptes/cmd/panoptes")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0") // as in the images
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building the program: %v\n%s", err, out)
	}
	return path
}

// selfSigned makes a certificate for 127.0.0.1.
func selfSigned(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
}

func pemOf(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// certificateOf asks a test server for its certificate, to trust it from then on.
func certificateOf(t *testing.T, addr string) string {
	t.Helper()
	d := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}}
	conn, err := d.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	return pemOf(conn.(*tls.Conn).ConnectionState().PeerCertificates[0])
}

func fetch(t *testing.T, url string, into any) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if err := json.NewDecoder(resp.Body).Decode(into); err != nil {
		t.Fatalf("%s: %v", url, err)
	}
}

// eye sends what an eye would.
type eye struct {
	t                  *testing.T
	js                 jetstream.JetStream
	org, site, spaceID string
	sent               int
}

func newEye(t *testing.T, url, org, site, spaceID string) *eye {
	t.Helper()
	nc, err := nats.Connect(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	return &eye{t: t, js: js, org: org, site: site, spaceID: spaceID}
}

func (e *eye) send(kind envelopev1.Kind, token string, at time.Time, fill func(*envelopev1.Envelope)) {
	e.t.Helper()
	e.sent++
	env := &envelopev1.Envelope{
		SchemaVersion: envelopev1.SchemaVersion_SCHEMA_VERSION_1, MessageId: "m" + strconv.Itoa(e.sent), Kind: kind, CreatedAt: timestamppb.New(at), ConfigVersion: proto.Uint64(1),
		Producer: &envelopev1.Producer{Type: envelopev1.ProducerType_PRODUCER_TYPE_EYE, OrgId: e.org, SiteId: proto.String(e.site), ProducerId: "east"},
	}
	fill(env)
	raw, err := proto.Marshal(env)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.js.Publish(e.t.Context(), strings.Join([]string{"obs", e.org, e.site, "east", token}, "."), raw, jetstream.WithMsgID(env.GetMessageId())); err != nil {
		e.t.Fatal(err)
	}
}

func hardware(t *testing.T, s string) []byte {
	t.Helper()
	mac, err := net.ParseMAC(s)
	if err != nil {
		t.Fatal(err)
	}
	return mac
}

// sweep is a complete ARP sweep that found one host.
func (e *eye) sweep(at time.Time, mac, ip string) {
	e.t.Helper()
	e.send(envelopev1.Kind_KIND_SNAPSHOT, "snapshot", at.Add(time.Minute), func(env *envelopev1.Envelope) {
		env.Payload = &envelopev1.Envelope_Snapshot{Snapshot: &envelopev1.SnapshotChunk{
			ChunkCount: 1,
			Header: &envelopev1.SnapshotHeader{
				SnapshotId: "s1", Method: envelopev1.Method_METHOD_ARP_SWEEP, StartedAt: timestamppb.New(at), CompletedAt: timestamppb.New(at.Add(time.Minute)), Complete: true,
				Target: &envelopev1.Target{Target: &envelopev1.Target_Range{Range: &envelopev1.RangeTarget{
					RangeId: "office", AddressSpaceId: e.spaceID, InterfaceName: proto.String("vlan30"),
					Prefix: &envelopev1.IpPrefix{NetworkIp: []byte{192, 0, 2, 0}, Length: 24},
				}}},
			},
			Rows: &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: &envelopev1.ArpSweepRows{Rows: []*envelopev1.ArpSweepRow{
				{Ip: netip.MustParseAddr(ip).AsSlice(), Mac: hardware(e.t, mac), RepliedAt: timestamppb.New(at.Add(time.Second))},
			}}},
		}}
	})
}

// renews is a host that asks to keep its address, and says what it's called.
func (e *eye) renews(at time.Time, mac, ip, name string) {
	e.t.Helper()
	e.send(envelopev1.Kind_KIND_PASSIVE, "passive", at.Add(time.Second), func(env *envelopev1.Envelope) {
		addr := netip.MustParseAddr(ip).AsSlice()
		env.Payload = &envelopev1.Envelope_Passive{Passive: &envelopev1.PassiveEvent{
			Protocol: envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCP, ObservedAt: timestamppb.New(at),
			Interface: &envelopev1.EyeInterface{Name: "vlan30", AddressSpaceId: proto.String(e.spaceID)},
			Source:    &envelopev1.PacketSource{Mac: hardware(e.t, mac), Ip: addr},
			Event: &envelopev1.PassiveEvent_Dhcp{Dhcp: &envelopev1.DhcpEvent{
				Type: envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST, TransactionId: 7, ClientMac: hardware(e.t, mac), ClientIp: addr, Hostname: proto.String(name),
			}},
		}}
	})
}
