package dbtest

import (
	"fmt"
	"strings"
	"testing"
)

func TestLockOrder(t *testing.T) {
	if got := acquisitions("select pg_advisory_xact_lock($1)", []any{int64(0x70616e6f_00000202)}, false); strings.Join(got, " ") != "people" {
		t.Fatal(got)
	}
	for sql, want := range map[string]string{
		"SELECT FROM enrichment_uploads WHERE NOT EXISTS (SELECT FROM web_pages) FOR UPDATE":                                          "",
		"WITH x AS (SELECT FROM devices) SELECT FROM other FOR UPDATE":                                                                "",
		"SELECT FROM sessions AS s JOIN users AS u USING (org_id) FOR SHARE OF s, u":                                                  "users sessions",
		"WITH x AS (UPDATE bindings SET x=1 RETURNING *) , y AS (DELETE FROM devices RETURNING *) UPDATE web_pages SET x=1":           "devices bindings web_pages",
		"WITH x AS (SELECT FROM devices FOR UPDATE) SELECT FROM users FOR SHARE":                                                      "users devices",
		"SELECT FROM devices ORDER BY device_id FOR NO KEY UPDATE":                                                                    "devices",
		"SELECT FROM users WHERE user_id=$1 FOR SHARE":                                                                                "users",
		"SELECT FROM devices FOR KEY SHARE":                                                                                           "devices",
		"SELECT 1 FROM organizations WHERE org_id = $1 FOR NO KEY UPDATE":                                                             "organizations",
		"SELECT FROM addresses a FOR UPDATE OF a":                                                                                     "addresses",
		"SELECT count(*) FROM (SELECT 1 FROM engine_looks WHERE org_id = $1 ORDER BY management_network_id, eye_id, ip FOR UPDATE) l": "engine_looks",
		"DELETE FROM public.web_pages":                                                                                                "web_pages",
		"UPDATE infrastructure_state SET name=$1":                                                                                     "infrastructure_children",
		"INSERT INTO enrichment_schedule VALUES (...) ON CONFLICT DO UPDATE SET due_at=$1":                                            "enrichment_schedule",
		"SELECT pg_advisory_xact_lock_shared(hashtextextended('pictures ' || $1, 0))":                                                 "pictures",
		"SELECT pg_try_advisory_xact_lock_shared(hashtextextended('deleting ' || $1, 0))":                                             "",
		"SELECT FROM devices": "",
	} {
		if got := strings.Join(acquisitions(strings.ToLower(sql), nil, true), " "); got != want {
			t.Errorf("%s got %q, want %q", sql, got, want)
		}
	}
	var warnings []string
	report := func(format string, a ...any) { warnings = append(warnings, fmt.Sprintf(format, a...)) }
	s := lockSet{}
	s.take("pictures", "start", true, false, report)
	s.take("enrichment_schedule", "sort", false, false, report)
	s.take("pictures", "again", true, false, report)
	s.take("devices", "results.(*Results).issueIn:204", true, false, report)
	if len(warnings) != 1 || !strings.Contains(warnings[0], "sort before devices at results.(*Results).issueIn") {
		t.Fatalf("warnings %v", warnings)
	}
	// Whoever takes turns with others in an organization does that before anything else is locked.
	warnings = nil
	s = lockSet{}
	s.take("settings", "start", true, false, report)
	s.take("organizations", "turn", true, false, report)
	s.take("devices", "device", true, false, report)
	if len(warnings) != 0 {
		t.Fatalf("warnings %v", warnings)
	}
	s = lockSet{}
	s.take("devices", "device", true, false, report)
	s.take("organizations", "turn", true, false, report)
	if len(warnings) != 1 {
		t.Fatalf("warnings %v", warnings)
	}
}

func TestLockExceptionNeedsCaller(t *testing.T) {
	const leaf = "ingest/inventory.(*Tx).Devices:10"
	if knownOrder("bindings", "ingest/inventory.absenceLoader.Bindings:2", "devices", leaf+" <- ingest.other:1") ||
		knownOrder("bindings", "ingest/inventory.absenceLoader.Bindings:2", "devices", leaf+" <- ingest/inventory.absenceLoader.Devices:1") ||
		knownOrder("devices", leaf+" <- ingest/inventory.absenceLoader.Devices:1", "addresses", "ingest/inventory.(*Tx).Addresses:1 <- identity.(*Engine).LoadAbsence:1") {
		t.Fatal("absence must lock addresses before devices and bindings")
	}
	const pollDev = leaf + " <- identity.(*Engine).LoadPoll:241 <- ingest.(*switches).enroll:1081"
	const corrAddr = "ingest/inventory.(*Tx).Addresses:97 <- identity.(*Engine).Load:240 <- ingest.(*Ingest).correlate:391"
	if !knownOrder("devices", pollDev, "addresses", corrAddr) ||
		knownOrder("devices", leaf+" <- ingest.other:1", "addresses", corrAddr) ||
		knownOrder("devices", pollDev, "addresses", "ingest/inventory.(*Tx).Addresses:97 <- ingest.other:1") {
		t.Fatal("wrong LoadPoll -> correlate exemption")
	}
	const loadDev = leaf + " <- identity.(*State).fetchDevices:509 <- identity.(*Engine).loadDevices:70"
	const pass2Addr = "ingest/inventory.(*Tx).Addresses:97 <- identity.(*State).fetchAddresses:278 <- identity.(*Engine).loadDevices.func1:56"
	if knownOrder("devices", loadDev, "addresses", pass2Addr) ||
		knownOrder("devices", leaf+" <- ingest.other:1", "addresses", pass2Addr) ||
		knownOrder("devices", loadDev, "addresses", "ingest/inventory.(*Tx).Addresses:97 <- ingest.other:1") {
		t.Fatal("late address locks must fail even on the second pass")
	}
}
