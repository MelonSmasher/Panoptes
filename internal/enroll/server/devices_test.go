package server_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
)

// ring parses keys for secrets that are one byte over and over.
func ring(t *testing.T, bytes ...string) *secrets.Keyring {
	t.Helper()
	var text strings.Builder
	for _, b := range bytes {
		text.WriteString(strings.Repeat(b, secrets.KeySize) + "\n")
	}
	keys, err := secrets.Parse(text.String())
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func TestDeviceSecrets(t *testing.T) {
	t.Parallel()
	s := server.NewDeviceSecrets(ring(t, "5e"))
	want := user("reader")
	sealed, err := s.SealCredentials(want, "acme", "core")
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"reader", "auth of reader", "priv of reader"} {
		if bytes.Contains(sealed, []byte(secret)) {
			t.Errorf("%q can be read in what's kept", secret)
		}
	}
	got, err := s.OpenCredentials(sealed, "acme", "core")
	if err != nil || !proto.Equal(got, want) {
		t.Errorf("opening the credentials: %v, or they aren't the same", err)
	}
	community, err := s.SealCommunity("tenants only", "acme", "core", "tenants")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.OpenCommunity(community, "acme", "core", "tenants"); got != "tenants only" || err != nil {
		t.Errorf("opening the community string: %q, %v", got, err)
	}

	// Copied to another row, they don't open.
	for name, open := range map[string]func() error{
		"another organization's":  func() error { _, err := s.OpenCredentials(sealed, "globex", "core"); return err },
		"another device's":        func() error { _, err := s.OpenCredentials(sealed, "acme", "edge"); return err },
		"another VRF's":           func() error { _, err := s.OpenCommunity(community, "acme", "core", "guests"); return err },
		"a VRF's as a device's":   func() error { _, err := s.OpenCredentials(community, "acme", "core"); return err },
		"a device's as a login's": func() error { _, err := s.OpenLogin(sealed, "acme", "core"); return err },
		"with another key": func() error {
			_, err := server.NewDeviceSecrets(ring(t, "7a")).OpenCredentials(sealed, "acme", "core")
			return err
		},
	} {
		if err := open(); !errors.Is(err, secrets.ErrCantOpen) {
			t.Errorf("opening %s: %v, want %v", name, err, secrets.ErrCantOpen)
		}
	}
	none := server.NewDeviceSecrets(nil)
	if err := none.Usable(); !errors.Is(err, secrets.ErrNoKey) {
		t.Errorf("without a key: %v", err)
	}
	if _, err := none.SealCredentials(want, "acme", "core"); !errors.Is(err, secrets.ErrNoKey) {
		t.Errorf("sealing without a key: %v", err)
	}
}

// user is a v3 user whose secrets can be told apart.
func user(name string) *enrollv1.SnmpCredentials {
	return &enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_User{User: &enrollv1.SnmpUser{
		Name:         name,
		AuthProtocol: enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA256, AuthPassphrase: "auth of " + name,
		PrivProtocol: enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES128, PrivPassphrase: "priv of " + name,
	}}}
}
