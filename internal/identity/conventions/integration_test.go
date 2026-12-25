//go:build integration

package conventions_test

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/identity/conventions"
)

func TestIntegrationRules(t *testing.T) {
	t.Parallel()
	pool := dbtest.New(t).App
	exec := func(sql string) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme'), ('other', 'Other')`)
	exec(`INSERT INTO mac_conventions (org_id, prefix) VALUES ('acme', '06:00:5e'), ('acme', '02:00:5e:10:00:00/28'), ('other', '0a:00:5e')`)
	for org, want := range map[string]map[string]identity.MACClass{
		"acme":  {"06:00:5e:00:53:01": identity.MACKnownLocal, "02:00:5e:1f:00:01": identity.MACKnownLocal, "02:00:5e:20:00:01": identity.MACRandomized, "0a:00:5e:00:53:01": identity.MACRandomized, "02:42:ac:11:00:02": identity.MACKnownLocal},
		"other": {"06:00:5e:00:53:01": identity.MACRandomized, "0a:00:5e:00:53:01": identity.MACKnownLocal},
		"none":  {"06:00:5e:00:53:01": identity.MACRandomized, "52:54:00:00:53:01": identity.MACKnownLocal, "00:00:5e:00:53:01": identity.MACUniversal},
	} {
		rules, err := conventions.Rules(t.Context(), pool, org)
		if err != nil {
			t.Fatal(err)
		}
		for mac, class := range want {
			if got := rules.Classify(identity.MustParseMAC(mac)); got != class {
				t.Errorf("for %s, %s is %s, want %s", org, mac, got, class)
			}
		}
	}
	// The database keeps out what nobody could read.
	for _, bad := range []string{"", "02", "02:00:5E", "02:00:5e:10:00:00/28x", "phones"} {
		if _, err := pool.Exec(t.Context(), `INSERT INTO mac_conventions (org_id, prefix) VALUES ('acme', $1)`, bad); err == nil {
			t.Errorf("%q can be stored", bad)
		}
	}
}
