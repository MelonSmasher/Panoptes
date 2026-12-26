package compose

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/db/secrets"
)

// setup runs setup.sh for an installation in dir, and returns what it printed.
func setup(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "bash", append([]string{"setup.sh", "--dir", dir}, args...)...).CombinedOutput()
	return string(out), err
}

func mustSetup(t *testing.T, dir string, args ...string) {
	t.Helper()
	if out, err := setup(t, dir, args...); err != nil {
		t.Fatalf("setup.sh %q: %v\n%s", args, err, out)
	}
}

func read(t *testing.T, elem ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(elem...))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// tree returns the contents of every file under dir.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		files[rel] = read(t, path)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// changed returns the files that differ between two trees.
func changed(before, after map[string]string) []string {
	var names []string
	for name, content := range after {
		if old, ok := before[name]; !ok || old != content {
			names = append(names, name)
		}
	}
	for name := range before {
		if _, ok := after[name]; !ok {
			names = append(names, name)
		}
	}
	return names
}

func certificate(t *testing.T, elem ...string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(read(t, elem...)))
	if block == nil {
		t.Fatalf("%s has no PEM in it", filepath.Join(elem...))
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestSetupWritesWhatPostgresNeeds(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mustSetup(t, dir, "--address", "192.0.2.10")
	kept := filepath.Join(dir, "secrets")

	owner, err := pgx.ParseConfig(strings.TrimSpace(read(t, kept, "db_owner_url")))
	if err != nil {
		t.Fatal(err)
	}
	logins := map[string]*pgx.ConnConfig{} // by user
	for _, file := range []string{"db_url", "enrollment_db_url", "nats_auth_db_url", "vulndata_db_url"} {
		c, err := pgx.ParseConfig(strings.TrimSpace(read(t, kept, file)))
		if err != nil {
			t.Fatal(err)
		}
		if other := logins[c.User]; other != nil || c.User == owner.User || c.Password == owner.Password {
			t.Errorf("%s has the login %s, want one of its own", file, c.User)
		}
		for _, other := range logins {
			if other.Password == c.Password {
				t.Errorf("%s and %s have the same password", other.User, c.User)
			}
		}
		logins[c.User] = c
	}
	if owner.Password != strings.TrimSpace(read(t, kept, "postgres_owner_password")) {
		t.Error("the owner's URL doesn't have the password that Postgres is given")
	}
	if owner.User != "panoptes_owner" {
		t.Errorf("the owner is %q", owner.User)
	}
	logins[owner.User] = owner
	for _, c := range logins {
		if c.Host != "postgres" || c.Database != "panoptes" || len(c.Password) != 64 {
			t.Errorf("%s connects to %s/%s with a password of %d characters", c.User, c.Host, c.Database, len(c.Password))
		}
	}
}

func TestSetupFetchesNothingUnasked(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mustSetup(t, dir, "--address", "192.0.2.10")
	if env := read(t, dir, ".env"); strings.Contains(env, "VULNDATA") {
		t.Errorf("without being asked, it turns fetching on:\n%s", env)
	}
	for _, args := range [][]string{{"--vulnerabilities"}, nil} { // and it stays on
		mustSetup(t, dir, args...)
		if env := read(t, dir, ".env"); strings.Count(env, "PANOPTES_VULNDATA_FETCH='on'\n") != 1 {
			t.Errorf("after setup.sh %q, the settings are\n%s", args, env)
		}
	}
	if key := read(t, dir, "secrets", "nvd_key"); key != "" {
		t.Errorf("the key for the NVD is %q", key)
	}
}

// A worker next to the central services takes a profile, and whatever else is on stays on.
func TestSetupTurnsOnTheWorker(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ first, want string }{{"--search", "search,worker"}, {"--no-search", "worker"}} {
		dir := t.TempDir()
		mustSetup(t, dir, "--address", "192.0.2.10", tt.first, "--no-backups")
		if env := read(t, dir, ".env"); strings.Contains(env, "worker") {
			t.Errorf("without being asked, it turns on the worker:\n%s", env)
		}
		for _, args := range [][]string{{"--worker"}, {"--worker"}, nil} { // and it stays on, once
			mustSetup(t, dir, args...)
			if env := read(t, dir, ".env"); !strings.Contains(env, "COMPOSE_PROFILES='"+tt.want+"'\n") {
				t.Errorf("after setup.sh %s and %q, the settings are\n%s", tt.first, args, env)
			}
		}
	}
}

func TestSetupMakesAKeyForSecrets(t *testing.T) {
	t.Parallel()
	dir, other := t.TempDir(), t.TempDir()
	mustSetup(t, dir, "--address", "192.0.2.10")
	mustSetup(t, other, "--address", "192.0.2.10")
	key := read(t, dir, "secrets", "secrets_key")
	if _, err := secrets.Parse(key); err != nil {
		t.Errorf("the services can't use the key: %v", err)
	}
	if key == read(t, other, "secrets", "secrets_key") {
		t.Error("two installations have the same key")
	}

	// What somebody has put there stays.
	token := filepath.Join(dir, "secrets", "matrix_access_token")
	if got := read(t, token); got != "" {
		t.Errorf("there's a token for Matrix from the start: %q", got)
	}
	optional := []string{filepath.Join(dir, "secrets", "oidc_client_secret"), filepath.Join(dir, "secrets", "extra_ca")}
	for _, path := range optional {
		if got := read(t, path); got != "" {
			t.Errorf("%s isn't empty from the start: %q", path, got)
		}
	}
	for _, path := range append(optional, token, filepath.Join(dir, "secrets", "secrets_key")) {
		if err := errors.Join(os.Remove(path), os.WriteFile(path, []byte("mine"), 0o444)); err != nil {
			t.Fatal(err)
		}
	}
	mustSetup(t, dir)
	if a, b := read(t, token), read(t, dir, "secrets", "secrets_key"); a != "mine" || b != "mine" {
		t.Errorf("running it again replaced a secret: %q and %q", a, b)
	}
	for _, path := range optional {
		if got := read(t, path); got != "mine" {
			t.Errorf("running it again replaced %s: %q", path, got)
		}
	}
}

// Other users of the host must not get at the secrets, and the containers' users, who are
// nobody on the host, have to.
func TestSetupProtectsTheSecrets(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mustSetup(t, dir, "--address", "192.0.2.10")
	err := filepath.WalkDir(filepath.Join(dir, "secrets"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		want := fs.FileMode(0o444)
		switch {
		case path == filepath.Join(dir, "secrets"):
			want = 0o700
		case d.IsDir():
			want = 0o755
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s has mode %o, want %o", path, info.Mode().Perm(), want)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if env := read(t, dir, ".env"); strings.Contains(env, "postgres://") || strings.Contains(env, "KEY") {
		t.Errorf(".env has a secret in it:\n%s", env)
	}
}

func TestSetupCanRunAgain(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mustSetup(t, dir, "--address", "192.0.2.10", "--name", "panoptes.example")
	added := "COMPOSE_PROFILES=search\n# a comment\n"
	env := filepath.Join(dir, ".env")
	if err := os.WriteFile(env, []byte(added+read(t, env)), 0o644); err != nil {
		t.Fatal(err)
	}

	before := tree(t, dir)
	mustSetup(t, dir)
	if names := changed(before, tree(t, dir)); len(names) > 0 {
		t.Errorf("running it again without arguments changed %q", names)
	}

	mustSetup(t, dir, "--address", "2001:DB8::10")
	after := tree(t, dir)
	for _, name := range changed(before, after) {
		switch name {
		case ".env", "secrets/nats/server.crt", "secrets/nats/server.key", "secrets/enrollment/server.crt", "secrets/enrollment/server.key",
			"secrets/panoptes/server.crt", "secrets/panoptes/server.key":
		default:
			t.Errorf("a new address changed %s", name)
		}
	}
	if !strings.Contains(after[".env"], "PANOPTES_MGMT_ADDR='2001:db8::10'\n") || !strings.HasPrefix(after[".env"], added) {
		t.Errorf(".env after a new address, want the new one and everything that was added:\n%s", after[".env"])
	}
	if !strings.Contains(after[".env"], "PANOPTES_MGMT_HOST='[2001:db8::10]'\n") {
		t.Errorf("an IPv6 address needs brackets in a URL:\n%s", after[".env"])
	}
	for _, service := range []string{"nats", "enrollment", "panoptes"} {
		cert := certificate(t, dir, "secrets", service, "server.crt")
		for _, host := range []string{"2001:db8::10", service, "panoptes.example"} {
			if err := cert.VerifyHostname(host); err != nil {
				t.Errorf("%s, after a new address: %v", service, err)
			}
		}
		if cert.VerifyHostname("192.0.2.10") == nil {
			t.Errorf("the certificate of %s still covers the old address", service)
		}
	}

	// A lost file that can be made again is, and nothing else changes.
	if err := os.Remove(filepath.Join(dir, "secrets", "nats", "server.crt")); err != nil {
		t.Fatal(err)
	}
	mustSetup(t, dir)
	for _, name := range changed(after, tree(t, dir)) {
		if !strings.HasPrefix(name, "secrets/nats/server.") {
			t.Errorf("replacing the certificate changed %s", name)
		}
	}
}

// Search is on from the start, and whoever turns it off isn't overruled later.
func TestSetupStartsWithSearch(t *testing.T) {
	t.Parallel()
	const profile, url = "COMPOSE_PROFILES='search'\n", "PANOPTES_OPENSEARCH_URL='http://opensearch:9200'\n"
	dir := t.TempDir()
	mustSetup(t, dir, "--address", "192.0.2.10", "--no-backups")
	env := filepath.Join(dir, ".env")
	got := read(t, env)
	if !strings.Contains(got, profile) || !strings.Contains(got, url) {
		t.Errorf("a new installation has no search:\n%s", got)
	}
	off := strings.NewReplacer(profile, "", url, "").Replace(got)
	if err := os.WriteFile(env, []byte(off), 0o644); err != nil {
		t.Fatal(err)
	}
	mustSetup(t, dir, "--address", "192.0.2.11")
	if got := read(t, env); strings.Contains(got, "OPENSEARCH") || strings.Contains(got, "COMPOSE_PROFILES") {
		t.Errorf("running it again turned search back on:\n%s", got)
	}

	without := t.TempDir()
	mustSetup(t, without, "--address", "192.0.2.10", "--no-search", "--no-backups")
	if got := read(t, without, ".env"); strings.Contains(got, "OPENSEARCH") || strings.Contains(got, "COMPOSE_PROFILES") {
		t.Errorf("--no-search leaves search on:\n%s", got)
	}

	// Later, it can be turned on and off, whatever else is on. Running it once more changes nothing.
	env = filepath.Join(without, ".env")
	if err := os.WriteFile(env, []byte(read(t, env)+"COMPOSE_PROFILES='worker,screenshots'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct{ option, profiles, url string }{
		{"--search", "search,worker,screenshots", "http://opensearch:9200"}, {"--search", "search,worker,screenshots", "http://opensearch:9200"},
		{"--no-search", "worker,screenshots", ""}, {"--no-search", "worker,screenshots", ""},
	} {
		mustSetup(t, without, step.option)
		got := read(t, env)
		if strings.Count(got, "COMPOSE_PROFILES=") != 1 || !strings.Contains(got, "COMPOSE_PROFILES='"+step.profiles+"'\n") || !strings.Contains(got, "PANOPTES_OPENSEARCH_URL='"+step.url+"'\n") {
			t.Errorf("after %s:\n%s", step.option, got)
		}
	}
	mustSetup(t, dir, "--search")
	if got := read(t, dir, ".env"); !strings.Contains(got, profile) || !strings.Contains(got, url) {
		t.Errorf("--search doesn't turn it on:\n%s", got)
	}
	mustSetup(t, dir, "--no-search")
	if got := read(t, dir, ".env"); !strings.Contains(got, "COMPOSE_PROFILES=''\n") {
		t.Errorf("--no-search doesn't turn it off:\n%s", got)
	}
	own := strings.Replace(read(t, dir, ".env"), "OPENSEARCH_URL=''", "OPENSEARCH_URL='https://search.example:9200'", 1)
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(own), 0o644); err != nil {
		t.Fatal(err)
	}
	mustSetup(t, dir, "--search")
	if got := read(t, dir, ".env"); !strings.Contains(got, "https://search.example:9200") {
		t.Errorf("--search replaces somebody's own OpenSearch:\n%s", got)
	}
}

func TestSetupNeverReplacesHalfOfAPair(t *testing.T) {
	t.Parallel()
	for _, lost := range []string{"postgres_owner_password", "db_owner_url", "ca/ca.key", "ca/ca.crt"} {
		t.Run(filepath.Base(lost), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			mustSetup(t, dir, "--address", "192.0.2.10")
			if err := os.Remove(filepath.Join(dir, "secrets", lost)); err != nil {
				t.Fatal(err)
			}
			before := tree(t, dir)
			out, err := setup(t, dir)
			if err == nil || !strings.Contains(out, "backup") {
				t.Errorf("without %s it says %q and returns %v, want an error about a backup", lost, out, err)
			}
			if names := changed(before, tree(t, dir)); len(names) > 0 {
				t.Errorf("without %s it changed %q", lost, names)
			}
		})
	}
}

func TestSetupRefusesBadAddresses(t *testing.T) {
	t.Parallel()
	for _, address := range []string{
		// Every interface, in many spellings.
		"0.0.0.0", "0", "0.0", "0x0", "000.0.0.0", "::", "[::]", "0:0:0:0:0:0:0:0", "::0", "::0.0.0.0", "::ffff:0.0.0.0", "::ffff:0:0",
		"*", " ", "192.0.2", "192.0.2.256", "192.0.2.010", "192.0.2.1.1", "192.0.2.10:4222", "224.0.0.1", "255.255.255.255",
		"fe80::1", "ff02::1", "2001:db8::10%eth0", "panoptes.example", "192.0.2.10'", "192.0.2.10\n0.0.0.0", "$(id)",
	} {
		dir := t.TempDir()
		if out, err := setup(t, dir, "--address", address); err == nil {
			t.Errorf("--address %q is accepted:\n%s", address, out)
		}
		if files := tree(t, dir); len(files) > 0 {
			t.Errorf("--address %q is refused, but leaves %d files", address, len(files))
		}
	}
	for _, args := range [][]string{nil, {"--address"}, {"--name", "a_b", "--address", "192.0.2.10"}, {"--elsewhere"}} {
		if out, err := setup(t, t.TempDir(), args...); err == nil {
			t.Errorf("setup.sh %q succeeds:\n%s", args, out)
		}
	}
}

func TestSetupCertificates(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mustSetup(t, dir, "--address", "192.0.2.10", "--name", "panoptes.example", "--name", "eyes.example")
	ca := certificate(t, dir, "secrets", "ca", "ca.crt")
	if !ca.IsCA || ca.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
		t.Errorf("the authority has IsCA %t and key usage %b", ca.IsCA, ca.KeyUsage)
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(dir, "secrets/ca/ca.crt"), filepath.Join(dir, "secrets/ca/ca.key")); err != nil {
		t.Errorf("the authority's key: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for _, service := range []string{"nats", "enrollment", "panoptes"} {
		cert := certificate(t, dir, "secrets", service, "server.crt")
		for _, host := range []string{"192.0.2.10", "127.0.0.1", service, "localhost", "panoptes.example", "eyes.example"} {
			_, err := cert.Verify(x509.VerifyOptions{
				DNSName: host, Roots: roots, CurrentTime: time.Now().AddDate(5, 0, 0),
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			if err != nil {
				t.Errorf("%s as %s, in five years: %v", service, host, err)
			}
		}
		if cert.IsCA {
			t.Errorf("the certificate of %s could sign others", service)
		}
	}
}

// TestNATSConfiguration starts a server from the configuration that ships and the files that
// setup.sh writes. What the service nats-auth writes is its own business, so there's a
// stand-in for that.
func TestNATSConfiguration(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mustSetup(t, dir, "--address", "192.0.2.10")

	// In the container, private/ and auth/ are next to the configuration.
	conf := read(t, "nats", "nats-server.conf")
	const mounted = "/etc/nats/private/"
	if strings.Count(conf, mounted) != 2 {
		t.Fatalf("the configuration names %d files in %s, want the certificate and its key", strings.Count(conf, mounted), mounted)
	}
	conf = strings.ReplaceAll(conf, mounted, filepath.Join(dir, "secrets", "nats")+"/")
	path := filepath.Join(dir, "nats-server.conf")
	if err := os.Mkdir(filepath.Join(dir, "auth"), 0o700); err != nil {
		t.Fatal(err)
	}
	for file, content := range map[string]string{
		path:                                    conf,
		filepath.Join(dir, "auth", "auth.conf"): `authorization { users: [{user: "someone", password: "secret"}] }`,
	} {
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	opts, err := server.ProcessConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if opts.HTTPHost != "127.0.0.1" || opts.HTTPPort != 8222 {
		t.Errorf("monitoring listens on %s:%d, want only the container's own loopback", opts.HTTPHost, opts.HTTPPort)
	}
	if opts.StoreDir != "/data" || !opts.JetStream {
		t.Errorf("JetStream is %t with its store in %q, want it in the volume at /data", opts.JetStream, opts.StoreDir)
	}
	opts.Host, opts.Port, opts.HTTPPort = "127.0.0.1", server.RANDOM_PORT, 0
	opts.StoreDir, opts.NoLog, opts.NoSigs = t.TempDir(), true, true
	srv, err := server.NewServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	t.Cleanup(func() { srv.Shutdown(); srv.WaitForShutdown() })
	if !srv.ReadyForConnections(20 * time.Second) {
		t.Fatal("the server didn't start")
	}

	roots := x509.NewCertPool()
	roots.AddCert(certificate(t, dir, "secrets", "ca", "ca.crt"))
	// The certificate has to be good for the name that the other containers use.
	secure := nats.Secure(&tls.Config{RootCAs: roots, ServerName: "nats", MinVersion: tls.VersionTLS12})
	at := "tls://" + srv.Addr().String()
	nc, err := nats.Connect(at, secure, nats.UserInfo("someone", "secret"))
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if _, err := js.CreateStream(ctx, jetstream.StreamConfig{Name: "TEST", Subjects: []string{"test.>"}}); err != nil {
		t.Errorf("creating a stream: %v", err)
	}
	if nc, err := nats.Connect(at, secure); !errors.Is(err, nats.ErrAuthorization) {
		if nc != nil {
			nc.Close()
		}
		t.Errorf("connecting without a login: %v, want an authorization error", err)
	}

	plain, err := new(net.Dialer).DialContext(ctx, "tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = plain.Close() }()
	info := make([]byte, 4096)
	n, err := plain.Read(info)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(info[:n], []byte(`"tls_required":true`)) {
		t.Errorf("the server doesn't insist on TLS: %s", info[:n])
	}
}
