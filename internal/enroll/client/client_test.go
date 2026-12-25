package client

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
)

// endpoint is a TLS server that has these certificates, and says no to everything. It counts
// the requests that get as far as that.
func endpoint(t *testing.T, cert tls.Certificate) (url string, requests func() int) {
	t.Helper()
	seen := make(chan struct{}, 100)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		seen <- struct{}{}
		w.WriteHeader(http.StatusTeapot)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL, func() int { return len(seen) }
}

// TestPinning checks that an eye never shows its token to a server other than the one that
// the token names.
func TestPinning(t *testing.T) {
	t.Parallel()
	ca, other := enrolltest.NewCA(t), enrolltest.NewCA(t)
	hour := time.Now().Add(time.Hour)
	chain := func(ca *enrolltest.CA, until time.Time, hosts ...string) tls.Certificate {
		t.Helper()
		certPEM, keyPEM := ca.Issue(t, until, hosts...)
		cert, err := tls.X509KeyPair([]byte(certPEM+ca.PEM), []byte(keyPEM))
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	good := chain(ca, hour, "127.0.0.1")
	alone := good
	alone.Certificate = good.Certificate[:1]
	// The right authority's certificate is public, so anyone can send it along.
	dressedUp := chain(other, hour, "127.0.0.1")
	dressedUp.Certificate = append(dressedUp.Certificate[:1:1], ca.Cert.Raw)

	// And of those from another one, some are no good for more than one reason.
	dressedUpOld := chain(other, time.Now().Add(-time.Minute), "192.0.2.1")
	dressedUpOld.Certificate = append(dressedUpOld.Certificate[:1:1], ca.Cert.Raw)

	const wrong = "isn't from the authority"
	for name, tt := range map[string]struct {
		cert tls.Certificate
		ok   bool
		says string
	}{
		"the right one":                         {good, true, ""},
		"the authority renewed its certificate": {chain(enrolltest.NewCAWithKey(t, ca.Key()), hour, "127.0.0.1"), true, ""},
		"another authority":                     {chain(other, hour, "127.0.0.1"), false, wrong},
		"another one, next to the right one":    {dressedUp, false, wrong},
		"another one, and old as well":          {dressedUpOld, false, wrong},
		"for another address":                   {chain(ca, hour, "192.0.2.1", "localhost"), false, "isn't for 127.0.0.1, but for localhost, 192.0.2.1. Use one of those"},
		"expired":                               {chain(ca, time.Now().Add(-time.Minute), "127.0.0.1"), false, "this machine's clock says " + time.Now().UTC().Format("2006-01-02")},
		"without the authority":                 {alone, false, wrong},
	} {
		url, requests := endpoint(t, tt.cert)
		_, err := Enroll(t.Context(), EnrollRequest{
			Dir: t.TempDir(), Server: url, Token: enroll.NewToken(ca.Cert).Text(), Name: "East",
		})
		if err == nil {
			t.Fatalf("%s: enrolled at a teapot", name)
		}
		if got := !errors.Is(err, ErrWrongServer); got != tt.ok {
			t.Errorf("%s: trusted is %v, want %v; the error is %v", name, got, tt.ok, err)
		}
		if !strings.Contains(err.Error(), tt.says) || tt.says != wrong && strings.Contains(err.Error(), wrong) {
			t.Errorf("%s: it says %q, want %q in it", name, err, tt.says)
		}
		if n := requests(); (n > 0) != tt.ok {
			t.Errorf("%s: the server got %d requests", name, n)
		}
	}
}

func TestEnrollChecksFirst(t *testing.T) {
	t.Parallel()
	ca := enrolltest.NewCA(t)
	token := enroll.NewToken(ca.Cert).Text()
	for _, url := range []string{
		"", "panoptes.example", "http://panoptes.example", "https://", "https://u:p@panoptes.example",
		"https://panoptes.example/path", "https://panoptes.example/?q",
	} {
		dir := t.TempDir()
		if _, err := Enroll(t.Context(), EnrollRequest{Dir: dir, Server: url, Token: token, Name: "x"}); err == nil {
			t.Errorf("enrolled at %q", url)
		}
		if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
			t.Errorf("%q: left %v behind, with the error %v", url, left, err)
		}
	}
	if _, err := Enroll(t.Context(), EnrollRequest{Dir: t.TempDir(), Server: "https://panoptes.example", Token: "x"}); err == nil {
		t.Error("enrolled with a bad token")
	}
}

// TestPendingKeys checks that keys survive a failed try, but not a change of token.
func TestPendingKeys(t *testing.T) {
	t.Parallel()
	ca, dir := enrolltest.NewCA(t), filepath.Join(t.TempDir(), "eye")
	token := enroll.NewToken(ca.Cert)
	first, err := pendingKeys(dir, token)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := pendingKeys(dir, token); err != nil || again != first {
		t.Errorf("the second try has other keys, or the error %v", err)
	}
	if other, err := pendingKeys(dir, enroll.NewToken(ca.Cert)); err != nil || other == first {
		t.Errorf("another token has the same keys, or the error %v", err)
	}
	path := filepath.Join(dir, pendingFile)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), token.Text()) {
		t.Error("the token is on disk")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the keys have the mode %v, want 0600", info.Mode())
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if k, err := pendingKeys(dir, token); err != nil || k == first {
		t.Errorf("a damaged file: %v", err)
	}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if out := fmt.Sprintf(format, Identity{Keys: first}); strings.Contains(out, first.User) || strings.Contains(out, first.Curve) {
			t.Errorf("%s prints the keys", format)
		}
	}
}

func TestOpenNeedsAnIdentity(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	log := slog.New(slog.DiscardHandler)
	if _, err := Open(dir, log); !errors.Is(err, ErrNotEnrolled) {
		t.Errorf("an empty directory: %v", err)
	}
	for _, content := range []string{"", "{", "{}"} {
		if err := os.WriteFile(filepath.Join(dir, identityFile), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(dir, log); err == nil || errors.Is(err, ErrNotEnrolled) {
			t.Errorf("%q was taken for an identity, or for none: %v", content, err)
		}
	}
}
