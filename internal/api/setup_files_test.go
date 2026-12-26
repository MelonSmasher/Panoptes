//nolint:misspell // the download is called panoptes-signins
package api

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// unzip returns what's in a zip by name.
func unzip(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, f := range z.File {
		if f.FileInfo().IsDir() {
			continue
		}
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name] = string(content)
	}
	return files
}

func TestSetupZip(t *testing.T) {
	t.Parallel()
	ask := func(returnURL, target, host string) *httptest.ResponseRecorder {
		t.Helper()
		s, err := New(Config{Log: slog.New(slog.DiscardHandler), argon2: cheap, ReturnURL: returnURL, Version: "v1.4.0/a b"})
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		mux.HandleFunc(setupPattern, s.setupZip)
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		r.Host = host
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	t.Run("the DHCP installer", func(t *testing.T) {
		w := ask("", "/api/v1/setup/panoptes-leases-v1.4.0-a-b.zip", "inventory.example.net")
		if w.Code != http.StatusOK {
			t.Fatalf("DHCP scripts: answered %d", w.Code)
		}
		files := unzip(t, w.Body.Bytes())
		want := []string{"Get-PanoptesDhcpLeases.ps1", "Install-PanoptesDhcpLeases.ps1", "Invoke-PanoptesSender.ps1", "OwnRoot.cs", "PanoptesDhcpLeases.ps1", "PanoptesSender.ps1", "Remove-PanoptesDhcpLeases.ps1", "Send-DhcpLeases.ps1", "address.txt"}
		for i, name := range want {
			want[i] = "panoptes-leases/" + name
		}
		if got := slices.Sorted(maps.Keys(files)); !slices.Equal(got, want) {
			t.Errorf("the DHCP zip has %q", got)
		}
		if got := files["panoptes-leases/address.txt"]; got != "https://inventory.example.net/api/v1/dhcp-leases\r\n" {
			t.Errorf("DHCP endpoint %q", got)
		}
	})
	const good = "/api/v1/setup/panoptes-signins-v1.4.0-a-b.zip"
	w := ask("", good, "inventory.example.net:8443")
	files := unzip(t, w.Body.Bytes())
	want := []string{"Get-PanoptesSignIns.ps1", "Install-PanoptesSignIns.ps1", "Invoke-PanoptesSender.ps1", "NpsAudit.cs", "OwnRoot.cs", "PanoptesSender.ps1", "PanoptesSignIns.ps1", "Remove-PanoptesSignIns.ps1", "Send-NetworkSignIns.ps1", "address.txt"}
	for i, name := range want {
		want[i] = "panoptes-signins/" + name
	}
	if got := slices.Sorted(maps.Keys(files)); w.Code != http.StatusOK || !slices.Equal(got, want) {
		t.Errorf("%d, and the zip has %q", w.Code, got)
	}
	if h := w.Header(); h.Get("Content-Type") != "application/zip" || h.Get("Content-Disposition") != `attachment; filename="panoptes-signins-v1.4.0-a-b.zip"` || h.Get("Cache-Control") != "no-store" {
		t.Errorf("headers: %v", h)
	}

	for _, c := range []struct{ name, returnURL, target, host, address string }{
		{"the name that the browser asked for", "", good, "inventory.example.net:8443", "https://inventory.example.net:8443/api/v1/network-signins\r\n"},
		{"the setting comes first", "https://pan.example.org/api/v1/sign-on/return", good, "10.0.0.7", "https://pan.example.org/api/v1/network-signins\r\n"},
		{"a setting that only the host itself can reach", "https://127.0.0.1:8443/api/v1/sign-on/return", good, "inventory.example.net", "https://inventory.example.net/api/v1/network-signins\r\n"},
		{"the same by name", "https://localhost/api/v1/sign-on/return", good, "inventory.example.net", "https://inventory.example.net/api/v1/network-signins\r\n"},
		{"a link can't say another one", "", good + "?host=other.example&address=https://other.example/", "inventory.example.net", "https://inventory.example.net/api/v1/network-signins\r\n"},
		{"an address of IPv6", "", good, "[2001:db8::7]:8443", "https://[2001:db8::7]:8443/api/v1/network-signins\r\n"},
	} {
		w := ask(c.returnURL, c.target, c.host)
		if w.Code != http.StatusOK {
			t.Errorf("%s: %d", c.name, w.Code)
		} else if got := unzip(t, w.Body.Bytes())["panoptes-signins/address.txt"]; got != c.address {
			t.Errorf("%s: %q", c.name, got)
		}
	}
	for _, host := range []string{"", "a.example/b", "sam@a.example", "a.example?x", "a.example#x"} {
		if w := ask("", good, host); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "PANOPTES_PUBLIC_URL") {
			t.Errorf("the host %q: %d, %s", host, w.Code, w.Body)
		}
	}
	for _, name := range []string{"other.zip", "panoptes-signins.zip", "panoptes-signins-v1.3.0.zip", "panoptes-signins-v1.4.0-a-b"} {
		if w := ask("", "/api/v1/setup/"+name, "inventory.example.net"); w.Code != http.StatusNotFound {
			t.Errorf("%s, which this version doesn't have: %d", name, w.Code)
		}
	}
}

// The root is only for scripts that need it. With a public certificate, or somebody else's, the zip stays as it is.
func TestSetupZipHasTheOwnRoot(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := func(name string, by *x509.Certificate, until time.Time) *x509.Certificate {
		t.Helper()
		c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: until, BasicConstraintsValid: true}
		if by == nil {
			by, c.IsCA, c.KeyUsage = c, true, x509.KeyUsageCertSign
		} else {
			c.DNSNames, c.IPAddresses = []string{"inventory.example.net"}, []net.IP{net.ParseIP("192.0.2.7"), net.ParseIP("2001:db8::7")}
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		raw, err := x509.CreateCertificate(rand.Reader, c, by, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		made, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return made
	}
	later := now.Add(time.Hour)
	own, public := certificate("Panoptes authority", nil, later), certificate("Somebody else", nil, later)
	ours := certificate("Panoptes api", own, later)
	for _, c := range []struct {
		name    string
		change  func(*Config)
		host    string
		hasRoot bool
	}{
		{"its own authority", func(*Config) {}, "inventory.example.net:8443", true},
		{"by its address", func(*Config) {}, "192.0.2.7:8443", true},
		{"by one of IPv6", func(*Config) {}, "[2001:db8::7]:8443", true},
		{"a public certificate", func(c *Config) { c.Certificate = certificate("Public", public, later) }, "inventory.example.net", false},
		{"a name that isn't in its certificate", func(*Config) {}, "pan.example.org", false},
		{"people come to another name", func(c *Config) { c.ReturnURL = "https://pan.example.org/api/v1/sign-on/return" }, "inventory.example.net", false},
		{"behind a proxy", func(c *Config) { c.Proxies = proxies{netip.MustParsePrefix("192.0.2.0/24")} }, "inventory.example.net", false},
		{"expired", func(c *Config) { c.Certificate = certificate("Old", own, now.Add(-time.Minute)) }, "inventory.example.net", false},
		{"no certificate", func(c *Config) { c.Certificate = nil }, "inventory.example.net", false},
		{"no authority", func(c *Config) { c.CA = nil }, "inventory.example.net", false},
	} {
		cfg := Config{Log: slog.New(slog.DiscardHandler), argon2: cheap, CA: own, Certificate: ours, now: func() time.Time { return now }}
		c.change(&cfg)
		s, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		mux.HandleFunc(setupPattern, s.setupZip)
		for folder := range setups {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/setup/"+s.setupName(folder), nil)
			r.Host = c.host
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != http.StatusOK {
				t.Errorf("%s, %s: %d", c.name, folder, w.Code)
				continue
			}
			root, there := unzip(t, w.Body.Bytes())[folder+"/root.cer"]
			if there != c.hasRoot || there && root != string(own.Raw) {
				t.Errorf("%s, %s: the zip has a root of %d bytes", c.name, folder, len(root))
			}
		}
	}
}

// Whatever a script loads from its own folder has to be in the zip, or somebody only finds out on their server.
func TestSetupZipHasWhatTheScriptsLoad(t *testing.T) {
	t.Parallel()
	near := regexp.MustCompile(`\$(?:PSScriptRoot|Source|senderShared|shared)[/\\]([A-Za-z-]+\.(?:ps1|cs))|Join-Path \$PSScriptRoot '([^']+)'`)
	for folder, scripts := range setups {
		if strings.EqualFold(folder, "Panoptes-NPS") || strings.EqualFold(folder, "Panoptes-DHCP") {
			t.Error("the zip unpacks into the folder of the installation")
		}
		var b bytes.Buffer
		if err := scripts.pack(&b, folder, "https://inventory.example.net"+scripts.path, nil, time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)); err != nil {
			t.Fatal(err)
		}
		files, found := unzip(t, b.Bytes()), 0
		for from, content := range files {
			for _, m := range near.FindAllStringSubmatch(content, -1) {
				found++
				// Authority.cs is for a certificate that somebody names by hand, which the installer never does.
				if file := m[1] + m[2]; file != "Authority.cs" && files[folder+"/"+file] == "" {
					t.Errorf("%s: %s loads %s, which isn't in there", folder, from, file)
				}
			}
			if strings.HasPrefix(strings.TrimPrefix(from, folder+"/"), "Test") {
				t.Errorf("%s has the test %s", folder, from)
			}
		}
		if found < 4 {
			t.Errorf("%s: this test only found %d files that the scripts load, so it can't read them any more", folder, found)
		}
	}
}
