package main

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"
)

// pipe runs a command that reads its input.
func pipe(t *testing.T, env map[string]string, in []byte, args ...string) (code int, out []byte, errs string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code = run(t.Context(), args, lookupIn(env), bytes.NewReader(in), &stdout, &stderr)
	return code, stdout.Bytes(), stderr.String()
}

func backupKey(t *testing.T) string {
	t.Helper()
	code, out, errs := panoptes(t, nil, "backup-key")
	key := strings.TrimSpace(out)
	if code != 0 || !strings.HasPrefix(key, "AGE-SECRET-KEY-PQ-1") {
		t.Fatalf("backup-key exits with %d and says %q\n%s", code, out, errs)
	}
	return key
}

func with(key string) map[string]string { return map[string]string{"PANOPTES_BACKUP_KEY": key} }

func TestSealAndUnseal(t *testing.T) {
	t.Parallel()
	key := backupKey(t)
	big := make([]byte, 300<<10) // several of the format's pieces
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	for name, plain := range map[string][]byte{"nothing": nil, "a line": []byte("hello\n"), "a lot": big} {
		code, sealed, errs := pipe(t, with(key), plain, "seal")
		if code != 0 {
			t.Fatalf("%s: seal exits with %d\n%s", name, code, errs)
		}
		if len(plain) > 0 && bytes.Contains(sealed, plain) {
			t.Errorf("%s: it isn't encrypted", name)
		}
		// A key from a file ends with a newline.
		code, opened, errs := pipe(t, with(key+"\n"), sealed, "unseal")
		if code != 0 || !bytes.Equal(opened, plain) {
			t.Errorf("%s: unseal exits with %d, and gives %d bytes, not %d\n%s", name, code, len(opened), len(plain), errs)
		}
	}
}

func TestUnsealRefuses(t *testing.T) {
	t.Parallel()
	key, other := backupKey(t), backupKey(t)
	_, sealed, _ := pipe(t, with(key), bytes.Repeat([]byte("panoptes"), 20<<10), "seal")
	changed := bytes.Clone(sealed)
	changed[len(changed)-100] ^= 1
	for name, tt := range map[string]struct {
		key    string
		sealed []byte
		why    string
	}{
		"another key":          {other, sealed, "sealed with another key"},
		"half a key":           {key[:40], sealed, "isn't a backup key"},
		"no key":               {"", sealed, "BACKUP_KEY"},
		"something else":       {key, []byte("PGDMP and so on"), "isn't a sealed backup"},
		"nothing":              {key, nil, "isn't a sealed backup"},
		"one bit changed":      {key, changed, "damaged"},
		"cut short":            {key, sealed[:len(sealed)-1], "damaged"},
		"cut between pieces":   {key, sealed[:len(sealed)-(20<<10*8%(64<<10))-16], "damaged"},
		"something at the end": {key, append(bytes.Clone(sealed), 'x'), "damaged"},
	} {
		code, _, errs := pipe(t, with(tt.key), tt.sealed, "unseal")
		if code != 1 || !strings.Contains(errs, tt.why) {
			t.Errorf("%s: unseal exits with %d and says %q, want %q", name, code, errs, tt.why)
		}
		if strings.Contains(errs, key[:30]) {
			t.Errorf("%s: the key is in the log: %s", name, errs)
		}
	}
	if code, _, errs := pipe(t, with("a password"), nil, "seal"); code != 1 || !strings.Contains(errs, "isn't a backup key") {
		t.Errorf("sealing with something else exits with %d and says %q", code, errs)
	}
}
