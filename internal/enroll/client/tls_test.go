package client

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"

	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
)

// TestNATSOverTLS checks who an eye takes for its NATS server. Everything else is tested
// without TLS, but no real eye goes without.
func TestNATSOverTLS(t *testing.T) {
	t.Parallel()
	ca, other := enrolltest.NewCA(t), enrolltest.NewCA(t)
	hour := time.Now().Add(time.Hour)
	for name, tt := range map[string]struct {
		signer *enrolltest.CA // nil for a server without TLS
		host   string
		scheme string
		ok     bool
	}{
		"the right server":              {ca, "127.0.0.1", "tls", true},
		"from another authority":        {other, "127.0.0.1", "tls", false},
		"for another address":           {ca, "192.0.2.1", "tls", false},
		"without TLS":                   {nil, "", "tls", false},
		"without TLS, as tests have it": {nil, "", "nats", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := natstest.Start(t)
			if tt.signer != nil {
				secure(t, srv, tt.signer, hour, tt.host, "")
			}

			eye, err := Open(identityFor(t, srv, ca, tt.scheme), slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			// Once, so that a failure is an error and not a wait.
			nc, err := eye.Connect(nats.RetryOnFailedConnect(false))
			if (err == nil) != tt.ok {
				t.Errorf("connected is %v, want %v; the error is %v", err == nil, tt.ok, err)
			}
			if err != nil {
				return
			}
			defer nc.Close()
			if _, err := nc.TLSConnectionState(); (err == nil) != (tt.scheme == "tls") {
				t.Errorf("whether there's TLS doesn't match the URL's %s: %v", tt.scheme, err)
			}
		})
	}
}

// secure has a server do TLS, with a certificate for a host, and restarts it.
func secure(t *testing.T, srv *natstest.Server, ca *enrolltest.CA, until time.Time, host, more string) {
	t.Helper()
	dir := t.TempDir()
	certPEM, keyPEM := ca.Issue(t, until, host)
	cert, key := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	for path, content := range map[string]string{cert: certPEM, key: keyPEM} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	config, err := os.ReadFile(srv.Config)
	if err != nil {
		t.Fatal(err)
	}
	srv.Configure(t, fmt.Sprintf("%s\ntls { cert_file: %q, key_file: %q %s }\n", config, cert, key, more))
	srv.Restart(t)
}

// An eye can be newer than the center, and the other way round. Both connect with TLS, whoever begins. Behind an ingress with one
// port, only the new way works, and that takes both.
func TestEitherSideCanBeOlder(t *testing.T) {
	t.Parallel()
	const fromBefore, now, only = "", `, handshake_first: "200ms"`, ", handshake_first: true"
	for name, tt := range map[string]struct {
		server  string
		oldEye  bool
		onePort bool
		ok      bool
	}{
		"both are new":                           {now, false, false, true},
		"an old eye":                             {now, true, false, true},
		"an old center":                          {fromBefore, false, false, true},
		"both are old":                           {fromBefore, true, false, true},
		"the eye really begins":                  {only, false, false, true},
		"an old eye doesn't":                     {only, true, false, false},
		"both are new, behind one port":          {now, false, true, true},
		"an old eye behind one port":             {now, true, true, false},
		"an old center behind one port":          {fromBefore, false, true, false},
		"the eye begins, and all is on one port": {only, false, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ca, srv := enrolltest.NewCA(t), natstest.Start(t)
			host := "127.0.0.1"
			if tt.onePort {
				host = enrolltest.BusName
			}
			secure(t, srv, ca, time.Now().Add(time.Hour), host, tt.server)
			dir := identityFor(t, srv, ca, "tls")
			if tt.onePort {
				p := enrolltest.NewOnePort(t)
				p.Route(host, strings.TrimPrefix(srv.URL(), "nats://"))
				id, err := loadIdentity(dir)
				if err != nil {
					t.Fatal(err)
				}
				id.NATSURLs = []string{"tls://" + net.JoinHostPort(host, p.Port())}
				if err := id.save(dir); err != nil {
					t.Fatal(err)
				}
			}
			eye, err := Open(dir, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			opts := []nats.Option{nats.RetryOnFailedConnect(false)}
			if tt.oldEye {
				opts = append(opts, nats.SetCustomDialer(&net.Dialer{Timeout: nats.DefaultTimeout}))
			}
			nc, err := eye.Connect(opts...)
			if (err == nil) != tt.ok {
				t.Errorf("connected is %v, want %v; the error is %v", err == nil, tt.ok, err)
			}
			if err != nil {
				return
			}
			defer nc.Close()
			if state, err := nc.TLSConnectionState(); err != nil || len(state.VerifiedChains) == 0 {
				t.Errorf("it's connected without a checked certificate: %v", err)
			}
		})
	}
}

// identityFor stores the identity of an eye that has enrolled, and returns its directory.
func identityFor(t *testing.T, srv *natstest.Server, ca *enrolltest.CA, scheme string) string {
	t.Helper()
	user, nkey := natstest.NewUser(t)
	userSeed, err := user.Seed()
	if err != nil {
		t.Fatal(err)
	}
	curve, err := nkeys.CreateCurveKeys()
	if err != nil {
		t.Fatal(err)
	}
	curveSeed, err := curve.Seed()
	if err != nil {
		t.Fatal(err)
	}
	curvePublic, err := curve.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	grant, err := permissions.Eye("acme", "hq", "east", nkey)
	if err != nil {
		t.Fatal(err)
	}
	token, err := srv.Issuer(t, natsauth.Eyes).Issue("east", nkey, grant)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := (Identity{
		OrgID: "acme", SiteID: "hq", EyeID: "east", Server: "https://panoptes.example", CA: ca.PEM,
		APICurveKey: curvePublic, // any will do here
		NATSURLs:    []string{scheme + strings.TrimPrefix(srv.URL(), "nats")},
		JWT:         token, Keys: keys{User: string(userSeed), Curve: string(curveSeed)},
	}).save(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}
