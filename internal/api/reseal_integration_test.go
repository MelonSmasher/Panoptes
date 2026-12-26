//go:build integration

package api

import (
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
)

const (
	byAPI = "sealed: Server.reseal, which this test goes through"
	byOwn = "sealed: its own process does that, with a test there: "
)

// bytesIn has every column with bytes. Whoever adds one says here whether it's sealed with a key of the installation. If it is, it has to
// be sealed again once there's another key: without that, everything in it is lost with the old one.
var bytesIn = map[string]string{
	"infrastructure_snmp.credentials": byAPI, "infrastructure_snmp.old_credentials": byAPI, "infrastructure_vrfs.snmp_community": byAPI, "snmp_logins.credentials": byAPI, "single_snmp_logins.credentials": byAPI,
	"sign_on_providers.secret": byAPI, "sign_on_drafts.secret": byAPI, "sign_on_provider_drafts.secret": byAPI,
	"directory_computer_sources.secret": byAPI,
	"notification_channels.secret":      byOwn + "store_integration_test.go of notifier/channel", "notification_channels.address": byOwn + "the same",
	"matrix_crypto.value":            byOwn + "store.load of notifier/matrix",
	"infrastructure_snmp.login_copy": "a copy of credentials, only to see whether these have changed since. Nobody opens it",
}

// Every column that's sealed is sealed again with another key, and then opens without the old one.
func TestIntegrationEverySealedColumn(t *testing.T) {
	t.Parallel()
	s := newStage(t)
	rows, _ := s.db.Owner(t).Query(t.Context(), `SELECT c.relname || '.' || a.attname FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND NOT c.relispartition AND NOT a.attisdropped AND a.atttypid = 'bytea'::regtype ORDER BY 1`)
	columns, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	for _, column := range columns {
		_, name, _ := strings.Cut(column, ".")
		if bytesIn[column] == "" && !strings.HasSuffix(name, "hash") && !slices.Contains(notSealed, column) {
			t.Errorf("%s has bytes, and nobody has said whether they're sealed with PANOPTES_SECRETS_KEY. If they are, seal them again in Server.reseal, and add the column to bytesIn. Otherwise, add it to notSealed", column)
		}
	}
	for _, column := range slices.Concat(slices.Collect(keysOf(bytesIn)), notSealed) {
		if !slices.Contains(columns, column) {
			t.Errorf("there's no column %s any more", column)
		}
	}

	// The stage doesn't have a community string of a VRF, and no login that's being changed.
	s.exec(`UPDATE infrastructure_snmp SET login_change_id = 'c', old_credentials = credentials, old_version = version, old_priv_protocol = priv_protocol`)
	community, err := s.srv.access.SealCommunity("tenants only", "acme", s.ids["switch"], "tenants")
	if err != nil {
		t.Fatal(err)
	}
	s.exec(`INSERT INTO infrastructure_vrfs (org_id, infrastructure_device_id, vrf, address_space_id, snmp_community) VALUES ('acme', $1, 'tenants', 'lan', $2)`, s.ids["switch"], community)

	const older, newer = "a1", "b2"
	with := func(keys ...string) {
		t.Helper()
		var lines []string
		for _, k := range keys {
			lines = append(lines, strings.Repeat(k, secrets.KeySize))
		}
		ring, err := secrets.Parse(strings.Join(lines, "\n"))
		if err != nil {
			t.Fatal(err)
		}
		s.srv.cfg.Secrets, s.srv.access, s.srv.singleAccess = ring, server.NewDeviceSecrets(ring), server.NewSingleSecrets(ring)
		s.srv.reseal(t.Context())
	}
	head := func(key string) []byte {
		ring, err := secrets.Parse(strings.Repeat(key, secrets.KeySize))
		if err != nil {
			t.Fatal(err)
		}
		return ring.For("any").Header()
	}
	count := func(column, key string) (all, sealed int) {
		t.Helper()
		table, name, _ := strings.Cut(column, ".")
		if err := s.pool.QueryRow(t.Context(), `SELECT count(*), count(*) FILTER (WHERE substr(`+name+`, 1, octet_length($1::bytea)) = $1::bytea) FROM `+table+` WHERE octet_length(`+name+`) > 0`, head(key)).Scan(&all, &sealed); err != nil {
			t.Fatal(err)
		}
		return all, sealed
	}
	with(newer, older)
	for column, what := range bytesIn {
		if what != byAPI {
			continue
		}
		if all, sealed := count(column, newer); all == 0 || sealed != all {
			t.Errorf("%s: of %d, %d are sealed with the newer key\n%s", column, all, sealed, s.log)
		}
	}
	// The older one can go now.
	with(newer)
	if strings.Contains(s.log.String(), "can't be opened") {
		t.Errorf("without the older key, something is lost:\n%s", s.log)
	}
	for _, d := range call(t, s.admin.signInSettings().GetSignInSettings, &apiv1.GetSignInSettingsRequest{}).GetDirectories() {
		if d.GetSecretLost() {
			t.Errorf("the secret of %s is lost", d.GetSettings().GetName())
		}
	}
	for _, c := range call(t, s.admin.directoryComputers().ListDirectoryComputerSources, &apiv1.ListDirectoryComputerSourcesRequest{}).GetSources() {
		if c.GetSecretLost() {
			t.Errorf("the secret of directory computer source %s is lost", c.GetSettings().GetName())
		}
	}
}

// notSealed are the other columns with bytes, apart from those whose name says that they're a hash. Some of them are encrypted, but with
// other keys: eye_configs.payload with the eye's own, for example.
var notSealed = []string{
	"active_service_history.service", "active_services.service", "bus_set_aside.data", "deletion_keys.key", "device_last_services.signs", "dhcp_askers.event",
	"engine_answers.engine_id", "enrichment_jobs.job", "events.event", "eye_config_scopes.scope", "eye_configs.payload",
	"gear_choices.engine_id", "gear_tries.engine_id",
	"eye_configs.payload_sha256", "eye_heartbeats.applied_config_sha256", "eye_heartbeats.heartbeat", "infrastructure_former_engines.engine_id", "infrastructure_hardware.engine_id",
	"infrastructure_snapshots.snapshot", "infrastructure_snmp.engine_id", "infrastructure_snmp.told_engine", "outbox.payload",
	"passive_records.address", "passive_records.record", "sessions.confirmed_by", "sign_on_tries.account", "single_approvals.engine_id", "single_approvals.told_engine",
	"snapshot_chunks.chunk", "stand_ins.answer",
}

func keysOf[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// Without the old key, a secret is lost. Then the page says so, and somebody can enter it again, instead of having to add everything anew.
func TestIntegrationASecretThatsLost(t *testing.T) {
	t.Parallel()
	o := newDesk(t)
	o.turnsOn()
	o.linked("acme", "sam", "Sam", o.l.web.URL, "sub-1")
	other := o.settings(func(c *apiv1.OidcSettings) { c.ClientId = "another" })
	other.Name = "Another one"
	waiting := call(t, o.as("acme-admin").signInSettings().CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: other, Secret: "its secret"}).GetDraft()
	ring, err := secrets.Parse(strings.Repeat("b2", secrets.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	o.srv.cfg.Secrets, o.srv.access, o.srv.made.all = ring, server.NewDeviceSecrets(ring), nil // as after another start
	o.srv.reseal(t.Context())
	if said := o.log.String(); !strings.Contains(said, "can't be opened with PANOPTES_SECRETS_KEY") || !strings.Contains(said, "Company") || !strings.Contains(said, "Another one") {
		t.Errorf("the log has\n%s", said)
	}
	settings := o.as("acme-admin").signInSettings()
	now := call(t, settings.GetSignInSettings, &apiv1.GetSignInSettingsRequest{})
	if !now.GetDirectories()[0].GetSecretLost() || !now.GetDrafts()[0].GetSecretLost() {
		t.Errorf("the page has %v and %v", now.GetDirectories(), now.GetDrafts())
	}
	refused(t, "testing it", settings.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: waiting.GetDraftId(), Revision: 1}, connect.CodeFailedPrecondition, "enter it again")

	edit := call(t, settings.EditDirectory, &apiv1.EditDirectoryRequest{DirectoryId: o.id}).GetDraft()
	refused(t, "without the secret", settings.UpdateSignInDraft, &apiv1.UpdateSignInDraftRequest{DraftId: edit.GetDraftId(), Revision: 1, Settings: o.settings()}, connect.CodeInvalidArgument, "enter it again")
	secret := "the client's own secret"
	edit = call(t, settings.UpdateSignInDraft, &apiv1.UpdateSignInDraftRequest{DraftId: edit.GetDraftId(), Revision: 1, Settings: o.settings(), Secret: &secret}).GetDraft()
	o.freshly()
	b := o.as("acme-admin")
	call(t, b.signInSettings().TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: edit.GetDraftId(), Revision: edit.GetRevision()})
	b.backAt(o.id, o.l.visit(call(t, b.signInSettings().StartSignInTest, &apiv1.StartSignInTestRequest{DraftId: edit.GetDraftId(), Revision: edit.GetRevision()}).GetUrl(), "sub-admin", "boss"))
	if on := call(t, settings.TurnOnDirectory, &apiv1.TurnOnDirectoryRequest{DraftId: edit.GetDraftId(), Revision: edit.GetRevision()}).GetDirectory(); on.GetSecretLost() {
		t.Error("the secret is still lost")
	}
	if b, end := o.comes("sub-1", "sam"); end != "/x" || b.who() != "Sam" {
		t.Errorf("with the secret again, Sam ends at %s\n%s", end, o.log)
	}
}
