package bundle

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// keys are two pairs that are always the same.
var (
	trusted = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	other   = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
)

func public(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

// entry is a file in an archive.
type entry struct {
	header tar.Header
	body   []byte
}

func file(name string, body []byte) entry {
	return entry{tar.Header{Typeflag: tar.TypeReg, Name: name, Size: int64(len(body)), Mode: 0o644}, body}
}

func archive(t *testing.T, entries ...entry) *bytes.Reader {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range entries {
		if err := w.WriteHeader(&e.header); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(b.Bytes())
}

// good returns the files of a bundle that's fine, apart from there being nothing useful in it.
func good(t *testing.T, change func(*Manifest)) []entry {
	t.Helper()
	m := Manifest{Format: 1, Sequence: 7, MadeAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Files: map[string]Contents{}}
	var data []entry
	for _, p := range parts {
		body := []byte("this is " + p.name)
		digest := sha256.Sum256(body)
		m.Files[p.name] = Contents{int64(len(body)), hex.EncodeToString(digest[:])}
		data = append(data, file(p.name, body))
	}
	if change != nil {
		change(&m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return append([]entry{file(manifestName, raw), file(signature, ed25519.Sign(trusted, append([]byte(domain), raw...)))}, data...)
}

func TestVerify(t *testing.T) {
	t.Parallel()
	m, err := Verify(archive(t, good(t, nil)...), public(trusted))
	if err != nil || m.Sequence != 7 {
		t.Fatalf("a good bundle: %+v, %v", m, err)
	}
	if _, err := Verify(archive(t, good(t, nil)...), public(other)); !errors.Is(err, ErrSignature) {
		t.Errorf("with another key: %v, want ErrSignature", err)
	}
	if _, err := Verify(archive(t, good(t, nil)...), nil); !errors.Is(err, ErrSignature) {
		t.Errorf("without a key: %v, want ErrSignature", err)
	}

	for name, test := range map[string]struct {
		change func(e []entry) []entry
		want   error // nil: any
	}{
		"another manifest": {func(e []entry) []entry {
			e[0].body = bytes.Replace(e[0].body, []byte(`"sequence":7`), []byte(`"sequence":8`), 1)
			return e
		}, ErrSignature},
		"a signature without the domain": {func(e []entry) []entry {
			e[1].body = ed25519.Sign(trusted, e[0].body)
			return e
		}, ErrSignature},
		"no signature":           {func(e []entry) []entry { return append(e[:1:1], e[2:]...) }, nil},
		"an empty signature":     {func(e []entry) []entry { e[1] = file(signature, nil); return e }, ErrSignature},
		"a changed file":         {func(e []entry) []entry { e[2].body[0] ^= 1; return e }, ErrDamaged},
		"a changed last file":    {func(e []entry) []entry { e[4].body[0] ^= 1; return e }, ErrDamaged},
		"a shorter file":         {func(e []entry) []entry { e[3] = file(e[3].header.Name, e[3].body[:4]); return e }, ErrDamaged},
		"a file that's missing":  {func(e []entry) []entry { return e[:4] }, nil},
		"files in another order": {func(e []entry) []entry { e[2], e[3] = e[3], e[2]; return e }, nil},
		"one file too many":      {func(e []entry) []entry { return append(e, file("more", nil)) }, nil},
		"a file twice":           {func(e []entry) []entry { return append(e, e[4]) }, nil},
		"a path upwards":         {func(e []entry) []entry { e[2].header.Name = "../" + e[2].header.Name; return e }, nil},
		"an absolute path":       {func(e []entry) []entry { e[2].header.Name = "/" + e[2].header.Name; return e }, nil},
		"a symbolic link": {func(e []entry) []entry {
			e[2] = entry{tar.Header{Typeflag: tar.TypeSymlink, Name: e[2].header.Name, Linkname: "/etc/passwd"}, nil}
			return e
		}, nil},
		"a hard link": {func(e []entry) []entry {
			e[2] = entry{tar.Header{Typeflag: tar.TypeLink, Name: e[2].header.Name, Linkname: "manifest.json"}, nil}
			return e
		}, nil},
		"a manifest that's too long": {func(e []entry) []entry { e[0] = file(manifestName, make([]byte, maxManifest+1)); return e }, nil},
	} {
		m, err := Verify(archive(t, test.change(good(t, nil))...), public(trusted))
		if err == nil || test.want != nil && !errors.Is(err, test.want) {
			t.Errorf("%s: %+v, %v; want an error, %v", name, m, err, test.want)
		}
	}
	for name, change := range map[string]func(*Manifest){
		"a format from the future": func(m *Manifest) { m.Format = 3 },
		"a file it doesn't list":   func(m *Manifest) { delete(m.Files, parts[1].name) },
	} {
		if _, err := Verify(archive(t, good(t, change)...), public(trusted)); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
	whole := archive(t, good(t, nil)...)
	for _, size := range []int64{0, 100, 600, 1500, whole.Size() / 2} {
		b := make([]byte, size)
		if _, err := whole.ReadAt(b, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(bytes.NewReader(b), public(trusted)); err == nil {
			t.Errorf("the first %d bytes are accepted", size)
		}
	}
	if _, err := Verify(strings.NewReader("<html>not found</html>"), public(trusted)); err == nil {
		t.Error("a web page is accepted")
	}
}
