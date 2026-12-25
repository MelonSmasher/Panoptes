package db_test

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/db"
)

func TestOpenRejectsBadURLs(t *testing.T) {
	t.Parallel()
	if _, err := db.Open(t.Context(), db.Config{}); err == nil {
		t.Error("Open accepted an empty URL")
	}
	_, err := db.Open(t.Context(), db.Config{URL: "postgres://app:hunter2@localhost:notaport/x"})
	if err == nil {
		t.Fatal("Open accepted a bad port")
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Errorf("the error leaks the password: %v", err)
	}
}

func TestOpenSetsSessionDefaults(t *testing.T) {
	t.Parallel()
	// Open doesn't connect, so nothing has to listen there.
	pool, err := db.Open(t.Context(), db.Config{
		URL: "postgres://app@127.0.0.1:1/x?sslmode=disable", MaxConns: 7, AppName: "relay",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	cfg := pool.Config()
	if cfg.MaxConns != 7 {
		t.Errorf("MaxConns = %d, want 7", cfg.MaxConns)
	}
	for name, want := range map[string]string{
		"application_name":                    "relay",
		"timezone":                            "UTC",
		"idle_in_transaction_session_timeout": "60000",
		"jit":                                 "off",
	} {
		if got := cfg.ConnConfig.RuntimeParams[name]; got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

func TestNewID(t *testing.T) {
	t.Parallel()
	valid := regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{26}$`)
	last := ""
	for range 1000 {
		id := db.NewID()
		if !valid.MatchString(id) {
			t.Fatalf("NewID() = %q, not a ULID", id)
		}
		if id <= last {
			t.Fatalf("NewID() = %q after %q; IDs made one after another must sort in order", id, last)
		}
		last = id
	}
}

func TestLatestVersionIsATimestamp(t *testing.T) {
	t.Parallel()
	if v := db.LatestVersion(); v < 20260101000000 || v > 99991231235959 {
		t.Errorf("LatestVersion() = %d, want a YYYYMMDDHHMMSS timestamp", v)
	}
}

func TestScramVerifier(t *testing.T) {
	t.Parallel()
	// The password, salt and iteration count of the example in RFC 7677, section 3.
	salt, err := base64.StdEncoding.DecodeString("W22ZaJ0SNY7soEsUEjb6gQ==")
	if err != nil {
		t.Fatal(err)
	}
	got, err := db.ScramVerifierWith("pencil", salt, 4096)
	if err != nil {
		t.Fatal(err)
	}
	const want = "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==" +
		"$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU="
	if got != want {
		t.Errorf("verifier\n got %s\nwant %s", got, want)
	}

	a, err := db.ScramVerifier("pencil")
	if err != nil {
		t.Fatal(err)
	}
	b, err := db.ScramVerifier("pencil")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Error("two verifiers of one password are equal; each needs its own salt")
	}
	for _, bad := range []string{"p\u00e4ssword", "tab\tbed", "nul\x00"} {
		if _, err := db.ScramVerifier(bad); err == nil {
			t.Errorf("ScramVerifier(%q) succeeded, want an error", bad)
		}
	}
}
