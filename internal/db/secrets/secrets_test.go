package secrets

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/roles"
)

var (
	keyA = strings.Repeat("a1", KeySize)
	keyB = strings.Repeat("b2", KeySize)
)

func ring(t *testing.T, lines ...string) *Keyring {
	t.Helper()
	k, err := Parse(strings.Join(lines, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func seal(t *testing.T, b *Box, secret string, place ...string) []byte {
	t.Helper()
	sealed, err := b.Seal([]byte(secret), place...)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func TestSealAndOpen(t *testing.T) {
	t.Parallel()
	b := ring(t, keyA).For("tests")
	for _, secret := range []string{"", "hunter2", strings.Repeat("long ", 10_000)} {
		sealed := seal(t, b, secret, "acme", "c1")
		if secret != "" && bytes.Contains(sealed, []byte(secret)) {
			t.Error("the secret can be read in what was sealed")
		}
		got, err := b.Open(sealed, "acme", "c1")
		if err != nil || string(got) != secret {
			t.Errorf("Open = %d bytes, %v; want the %d that were sealed", len(got), err, len(secret))
		}
	}
	if one, two := seal(t, b, "same"), seal(t, b, "same"); bytes.Equal(one, two) {
		t.Error("sealing the same secret twice gives the same result, so equal secrets can be told")
	}
}

func TestOpensOnlyWhereItBelongs(t *testing.T) {
	t.Parallel()
	b := ring(t, keyA).For("tests")
	sealed := seal(t, b, "hunter2", "acme", "c1")
	for what, try := range map[string]func() ([]byte, error){
		"another row":              func() ([]byte, error) { return b.Open(sealed, "acme", "c2") },
		"the same letters, moved":  func() ([]byte, error) { return b.Open(sealed, "acmec", "1") },
		"a place with less to it":  func() ([]byte, error) { return b.Open(sealed, "acme") },
		"no place":                 func() ([]byte, error) { return b.Open(sealed) },
		"another purpose":          func() ([]byte, error) { return ring(t, keyA).For("other").Open(sealed, "acme", "c1") },
		"another key":              func() ([]byte, error) { return ring(t, keyB).For("tests").Open(sealed, "acme", "c1") },
		"nothing":                  func() ([]byte, error) { return b.Open(nil, "acme", "c1") },
		"only the start":           func() ([]byte, error) { return b.Open(sealed[:headerSize+nonceSize], "acme", "c1") },
		"less than that":           func() ([]byte, error) { return b.Open(sealed[:headerSize+3], "acme", "c1") },
		"what was never encrypted": func() ([]byte, error) { return b.Open([]byte(strings.Repeat("hunter2", 20)), "acme", "c1") },
	} {
		if got, err := try(); !errors.Is(err, ErrCantOpen) {
			t.Errorf("%s: Open = %q, %v; want ErrCantOpen", what, got, err)
		}
	}
	for i := range sealed {
		changed := bytes.Clone(sealed)
		changed[i] ^= 1
		if _, err := b.Open(changed, "acme", "c1"); !errors.Is(err, ErrCantOpen) {
			t.Errorf("with byte %d changed: %v, want ErrCantOpen", i, err)
		}
	}
}

func TestReplacingAKey(t *testing.T) {
	t.Parallel()
	before, during, after := ring(t, keyA).For("tests"), ring(t, keyB, "# the old one", keyA).For("tests"), ring(t, keyB).For("tests")
	old := seal(t, before, "hunter2", "acme")
	if before.Stale(old) || !during.Stale(old) {
		t.Errorf("Stale is %v before there's a new key and %v after, want false and true", before.Stale(old), during.Stale(old))
	}
	got, err := during.Open(old, "acme")
	if err != nil || string(got) != "hunter2" {
		t.Fatalf("with both keys, Open = %q, %v", got, err)
	}
	fresh := seal(t, during, string(got), "acme")
	if during.Stale(fresh) || !bytes.HasPrefix(fresh, during.Header()) || bytes.HasPrefix(old, during.Header()) {
		t.Error("the header doesn't tell what the new key sealed from what the old one did")
	}
	if got, err := after.Open(fresh, "acme"); err != nil || string(got) != "hunter2" {
		t.Errorf("without the old key, Open = %q, %v", got, err)
	}
	if _, err := after.Open(old, "acme"); !errors.Is(err, ErrCantOpen) {
		t.Errorf("what the old key sealed opens without it: %v", err)
	}
}

// What's in databases has to open with every later version.
func TestStamp(t *testing.T) {
	t.Parallel()
	stamp := func(k *Keyring, purpose, data string) string {
		t.Helper()
		got, err := k.Stamp(purpose, []byte(data))
		if err != nil || len(got) != 32 {
			t.Fatalf("%d bytes, %v", len(got), err)
		}
		return string(got)
	}
	k := ring(t, keyA)
	one := stamp(k, "tests", "hunter2")
	if stamp(ring(t, keyA), "tests", "hunter2") != one || stamp(ring(t, keyA, keyB), "tests", "hunter2") != one {
		t.Error("the same data has another stamp")
	}
	for what, other := range map[string]string{
		"other data": stamp(k, "tests", "hunter3"), "nothing": stamp(k, "tests", ""), "another purpose": stamp(k, "other", "hunter2"), "another key": stamp(ring(t, keyB), "tests", "hunter2"),
	} {
		if other == one {
			t.Errorf("%s has the same stamp", what)
		}
	}
	for _, none := range []*Keyring{nil, {}} {
		if _, err := none.Stamp("tests", nil); !errors.Is(err, ErrNoKey) {
			t.Errorf("without a key: %v", err)
		}
	}
}

func TestTheFormatStays(t *testing.T) {
	t.Parallel()
	const sealed = "012e47c83072f53ca2cd985f471d863cc6193d1e4b4ab832620fa6c0275865a4eede8e77baf29b45980e8bfbd547668645b9d649186e5b92"
	raw, err := hex.DecodeString(sealed)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ring(t, keyA).For("format").Open(raw, "acme", "c1")
	if err != nil || string(got) != "hunter2" {
		t.Errorf("Open = %q, %v; want hunter2", got, err)
	}
}

func TestWithoutAKey(t *testing.T) {
	t.Parallel()
	settings := roles.NewSettings(func(string) (string, bool) { return "", false })
	k, err := FromSettings(settings)
	if k != nil || err != nil || settings.Err() != nil {
		t.Fatalf("FromSettings = %v, %v; want no keyring and no error", k, err)
	}
	b := k.For("tests")
	if err := b.Usable(); !errors.Is(err, ErrNoKey) {
		t.Errorf("Usable: %v, want ErrNoKey", err)
	}
	if _, err := b.Seal([]byte("hunter2")); !errors.Is(err, ErrNoKey) {
		t.Errorf("Seal: %v, want ErrNoKey", err)
	}
	if _, err := b.Open([]byte("x")); !errors.Is(err, ErrNoKey) {
		t.Errorf("Open: %v, want ErrNoKey", err)
	}
	if b.Stale([]byte("x")) || b.Header() != nil {
		t.Error("without a key, something counts as sealed with an old one")
	}
}

func TestBadKeys(t *testing.T) {
	t.Parallel()
	for what, text := range map[string]string{
		"nothing":            "\n# only a comment\n",
		"too short":          keyA[:62],
		"too long":           keyA + "aa",
		"not hexadecimal":    strings.Repeat("zz", KeySize),
		"one of two is bad":  keyA + "\nsecret-passphrase",
		"two keys on a line": keyA + " " + keyB,
	} {
		_, err := Parse(text)
		if err == nil {
			t.Errorf("%s: no error", what)
			continue
		}
		if strings.Contains(err.Error(), "passphrase") || strings.Contains(err.Error(), keyA[:16]) {
			t.Errorf("%s: the error quotes the key: %v", what, err)
		}
	}
	if k, err := Parse("\r\n" + strings.ToUpper(keyA) + "\r\n\r\n"); err != nil || len(k.keys) != 1 {
		t.Errorf("a key in capitals, with blank lines around it: %v", err)
	}
}
