//go:build integration

package api

import (
	"bytes"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// owner runs SQL as the owner of the tables, whom Panoptes itself never is.
func (s *stage) owner(sql string) {
	s.t.Helper()
	if _, err := s.db.Owner(s.t).Exec(s.t.Context(), sql); err != nil {
		s.t.Fatalf("%s: %v", sql, err)
	}
}

// withoutLog does something while nobody can write into the log of changes.
func (s *stage) withoutLog(do func()) {
	s.t.Helper()
	s.owner(`REVOKE INSERT ON audit_log FROM panoptes_app`)
	do()
	s.owner(repairedLog)
}

// repairedLog is what docs/operations.md says to do about it.
const repairedLog = `GRANT SELECT, INSERT ON audit_log TO panoptes_app; CREATE TABLE IF NOT EXISTS audit_log_default PARTITION OF audit_log DEFAULT`

// full makes a table refuse every row, as it does when the disk is full.
const full = `CREATE OR REPLACE FUNCTION no_room() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'could not extend file: No space left on device' USING ERRCODE = 'disk_full'; END $$;
	DO $$ DECLARE t text; BEGIN FOR t IN SELECT c.relname FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') AND NOT c.relispartition AND c.relname LIKE 'WHICH' LOOP
		EXECUTE format('CREATE TRIGGER no_room BEFORE INSERT OR UPDATE OR DELETE ON %I FOR EACH STATEMENT EXECUTE FUNCTION no_room()', t); END LOOP; END $$`

// If there can't be a row about something, it doesn't happen.
func TestIntegrationNothingHappensWithoutTheLog(t *testing.T) {
	t.Parallel()
	s := newStage(t)
	s.delivers()
	before := s.everything()
	s.withoutLog(func() {
		for _, name := range changesInTable() {
			if name == "NotificationService/RetryDeliveries" || name == "InfrastructureService/RestoreInfrastructureSuggestion" || name == "SettingsService/RestoreRangeOffer" {
				continue // nothing has failed, and nobody has dismissed anything
			}
			if name == "InfrastructureService/TestSingleSnmp" || name == "InfrastructureService/StopSingleSnmp" {
				continue // there's no bus to test over, so nothing is sent, and nothing is read that could be stopped
			}
			if status, code := s.try(s.admin, name); code != "failed_precondition" {
				t.Errorf("%s: %d %s", name, status, code)
			}
			for table, now := range s.everything() {
				if was := before[table]; now != was {
					t.Errorf("%s has changed %s: %s, and it was %s", name, table, now, was)
					before[table] = now
				}
			}
			// The hashes leave users out.
			if owners := s.text(`SELECT count(*)::text FROM users WHERE owner`); name == "UserService/BecomeOwner" && owners != "0" {
				t.Errorf("%s has made somebody the owner", name)
			}
		}
	})
}

// What goes on when nothing can be written into the log of changes, whatever the reason, is what
// docs/operations.md says.
func TestIntegrationWhatWorksWithoutTheLog(t *testing.T) {
	t.Parallel()
	for what, breaks := range map[string]string{
		"without the right to write": `REVOKE INSERT ON audit_log FROM panoptes_app`,
		"without a place to write":   `DO $$ DECLARE t text; BEGIN FOR t IN SELECT inhrelid::regclass::text FROM pg_inherits WHERE inhparent = 'audit_log'::regclass LOOP EXECUTE 'DROP TABLE ' || t; END LOOP; END $$`,
		"without room for it":        strings.ReplaceAll(full, "WHICH", "audit_log"),
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			x := newIndex(t)
			s := newStage(t, withIndex(x))
			x.store(searchable("acme", "dev", 0, nil))
			key := call(t, s.admin.keys().CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: "Programs", AddressSpaceIds: []string{"lan"}}).GetSecret()
			member := s.as("acme-member")
			s.owner(breaks)

			// Reading, also when it's time to write down that the session is in use.
			s.clock.advance(touchEvery + time.Minute)
			call(t, member.devices().GetDevice, &apiv1.GetDeviceRequest{DeviceId: "dev"})
			if n := len(call(t, member.search().Search, &apiv1.SearchRequest{}).GetHits()); n != 1 {
				t.Errorf("a search finds %d devices", n)
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.web.URL+"/api/v1/lookup/10.0.0.9", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+key)
			if resp, err := s.web.Client().Do(req); err != nil || resp.StatusCode != http.StatusOK {
				t.Errorf("a lookup: %+v, %v", resp, err)
			} else {
				_ = resp.Body.Close()
			}

			if what != "without a place to write" { // then what was in it is gone
				if n := len(call(t, s.admin.audit().ListAuditEntries, &apiv1.ListAuditEntriesRequest{}).GetEntries()); n < 15 {
					t.Errorf("the log has %d entries", n)
				}
			}

			// Signing in works, and so does not signing in.
			if _, err := s.browser().signIn("second", "wrong"); connect.CodeOf(err) != connect.CodeUnauthenticated {
				t.Errorf("a wrong password: %v", err)
			}
			second := s.as("second")
			s.srv.unfinished.Wait()
			if n := strings.Count(s.log.String(), "this isn't in the log of changes"); n != 1 {
				t.Errorf("the server says %d times that somebody signed in", n)
			}

			// Changes, exports and what eyes are asked to do don't.
			says := "written into the log of changes"
			if what == "without room for it" {
				says = "disk is full"
			}
			refused(t, "a change", second.settings().CreateSite, &apiv1.CreateSiteRequest{Name: "Mill", AddressSpaceId: "lan"}, connect.CodeFailedPrecondition, says)
			refused(t, "taking something away", second.settings().DeleteExclusion, &apiv1.DeleteExclusionRequest{ExclusionId: s.ids["exclusion"]}, connect.CodeFailedPrecondition, says)
			refused(t, "shutting somebody out", second.users().DisableUser, &apiv1.DisableUserRequest{UserId: "acme-member"}, connect.CodeFailedPrecondition, says)
			refused(t, "an eye", second.eyes().CollectNow, &apiv1.CollectNowRequest{EyeId: "east"}, connect.CodeFailedPrecondition, says)
			if got, err := second.download("", "csv", "device"); err != nil || got.status != http.StatusServiceUnavailable || !strings.Contains(got.body, says) {
				t.Errorf("an export: %+v, %v", got, err)
			}
			sw := ImportedSwitch{Address: netip.MustParseAddr("10.0.0.40"), Name: "sw", Access: v3("reader")}
			_, err = (&SwitchImport{infrastructureService{s.srv}}).Run(t.Context(), []ImportedSwitch{sw}, "", func([]ImportResult, []byte) bool { return true })
			if err == nil || slices.ContainsFunc(s.readOverSNMP(), func(l string) bool { return strings.Contains(l, "10.0.0.40") }) {
				t.Errorf("an import: %v", err)
			}

			// On the host, the owner can get a new password, and the command says that it isn't in the log.
			var out bytes.Buffer
			if err := s.srv.ownerPassword(t.Context(), "acme-admin", strings.NewReader("another password"), &out); err != nil || !strings.Contains(out.String(), "isn't in the log of changes") {
				t.Errorf("the owner's command: %v\n%s", err, &out)
			}
			owner := s.browser()
			if got, err := owner.signIn("acme-admin", "another password"); err != nil || !got.GetOwner() {
				t.Errorf("the owner is %v, %v", got, err)
			}

			// Once it's repaired, everything goes on, and what was only counted is written.
			if what == "without room for it" {
				s.owner(`DROP TRIGGER no_room ON audit_log`)
			}
			s.owner(repairedLog)
			s.entries()
			call(t, owner.settings().CreateSite, &apiv1.CreateSiteRequest{Name: "Mill", AddressSpaceId: "lan"})
			if got := s.entries(); len(got) != 1 || !strings.HasPrefix(got[0], "site.created") {
				t.Errorf("after the repair, the log has %q", got)
			}
		})
	}
}

// When the disk is full and nothing at all can be stored, those who are signed in can still read.
func TestIntegrationWhatWorksWithoutRoom(t *testing.T) {
	t.Parallel()
	s := newStage(t)
	member := s.as("acme-member")
	s.owner(strings.ReplaceAll(full, "WHICH", "%"))
	for range 3 {
		s.clock.advance(touchEvery + time.Minute)
		call(t, member.devices().GetDevice, &apiv1.GetDeviceRequest{DeviceId: "dev"})
		call(t, s.admin.settings().GetSettings, &apiv1.GetSettingsRequest{})
	}
	refused(t, "a change", s.admin.settings().CreateSite, &apiv1.CreateSiteRequest{Name: "Mill", AddressSpaceId: "lan"}, connect.CodeFailedPrecondition, "disk is full")
	if _, err := s.browser().signIn("second", password); connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "disk is full") {
		t.Errorf("signing in: %v", err)
	}
	if err := s.srv.ownerPassword(t.Context(), "acme-admin", strings.NewReader("another password"), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "make room first") {
		t.Errorf("the owner's command: %v", err)
	}
	s.owner(`DROP FUNCTION no_room CASCADE`)
	call(t, s.admin.settings().CreateSite, &apiv1.CreateSiteRequest{Name: "Mill", AddressSpaceId: "lan"})
}

// Every action has a name that the table takes. Otherwise nobody could ever do that.
func TestIntegrationEveryActionCanBeWritten(t *testing.T) {
	t.Parallel()
	s := newStage(t)
	for _, action := range auditActions {
		if err := s.srv.writeLogged(t.Context(), s.pool, "acme", "host", "", strings.Repeat("9", 200), logged{action, strings.Repeat("語", 300), strings.Repeat("\x00語", 300), nil}); err != nil {
			t.Errorf("%s: %v", action, err)
		}
	}
}
