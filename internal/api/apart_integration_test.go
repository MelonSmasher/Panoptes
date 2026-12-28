//go:build integration

package api

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

// readsToTry are requests for all the calls that somebody who's signed in can make and that change
// nothing, as in changesToTry. Several requests for one call are on lines of their own.
var readsToTry = map[string]string{
	"SessionService/Confirm":            `{"currentPassword": "` + password + `"}`,
	"SessionService/StartConfirm":       `{"returnTo": "/confirmed"}`,
	"SessionService/StartLink":          `{}`,
	"SessionService/StartDirectoryLink": `{"providerId": "{directory}", "currentPassword": "a long enough password", "username": "sam", "password": "x"}`,
	"SessionService/GetPendingLink":     `{}`,
	"SessionService/CancelLink":         `{}`,

	"SearchService/ListFilters": `{}`,
	"SearchService/Parse":       `{"query": "port:22"}`,
	// What these find is in the index. TestIntegrationSearchStaysInTheOrganization and
	// TestIntegrationDevicesOfAnotherOrganization are about that.
	"SearchService/Count":       ``,
	"SearchService/Search":      ``,
	"SearchService/Report":      ``,
	"SearchService/ListFound":   ``,
	"DeviceService/GetDocument": ``,

	"DeviceService/GetDevice":            "{\"deviceId\": \"dev\"}\n{\"deviceId\": \"theirs\"}",
	"DeviceService/GetSwitch":            "{\"deviceId\": \"dev\"}\n{\"deviceId\": \"theirs\"}",
	"DeviceService/ListConnected":        "{\"deviceId\": \"dev\"}\n{\"deviceId\": \"theirs\"}",
	"DeviceService/ListWaitingAddresses": "{}\n{\"deviceId\": \"dev\"}\n{\"rangeId\": \"{range}\"}",
	"DeviceService/GetDeviceDays":        "{\"deviceId\": \"dev\"}\n{\"deviceId\": \"theirs\"}",
	"DeviceService/ListSystems":          `{}`,
	"DeviceService/ListTimeline":         "{\"deviceId\": \"dev\"}\n{\"deviceId\": \"theirs\"}",
	"DeviceService/PreviewDeletion":      "{\"deviceId\": \"dev\"}\n{\"deviceId\": \"theirs\"}",
	"DeviceService/ListHiddenDevices":    "{}\n{\"search\": \"192.0.2\"}",
	"OccupancyService/ListOccupancy":     `{}`,

	"SameDeviceService/ListLikelySame": "{\"deviceIds\": [\"{wired}\"]}\n{\"deviceIds\": [\"dev\", \"theirs\", \"{wireless}\"]}",
	"SameDeviceService/ListDecisions":  "{\"deviceId\": \"{double}\"}\n{\"deviceId\": \"theirs\"}",
	"SameDeviceService/PreviewMerge":   "{\"deviceId\": \"{wired}\", \"otherDeviceId\": \"{wireless}\"}\n{\"deviceId\": \"theirs\", \"otherDeviceId\": \"dev\"}",
	"SameDeviceService/PreviewSplit":   "{\"deviceId\": \"{double}\", \"off\": {\"macs\": [{\"mac\": \"00:00:5e:00:53:a6\"}]}}\n{\"deviceId\": \"theirs\", \"off\": {\"macs\": [{\"mac\": \"00:00:5e:00:53:a6\"}]}}",

	"AddressService/ListAddressHolders": "{\"ip\": \"192.0.2.1\"}\n{\"ip\": \"10.0.0.21\", \"at\": \"2026-11-01T00:00:00Z\"}\n{\"ip\": \"10.0.0.21\", \"addressSpaceId\": \"lan\"}",
	"AddressService/ListRangeAddresses": "{\"rangeId\": \"{range}\"}",
	"AddressService/LookUpNames":        "{\"rangeId\": \"{range}\", \"ip\": \"10.0.0.9\"}",

	"PortService/ListPorts":       "{}\n{\"siteId\": \"hq\", \"freeDays\": 1}\n{\"deviceId\": \"dev\", \"vlan\": 1}\n{\"deviceId\": \"theirs\"}\n{\"siteId\": \"{site}\"}\n{\"neighbor\": \"a\", \"text\": \"0\"}\n{\"mismatches\": [\"PORT_MISMATCH_VLAN\", \"PORT_MISMATCH_SPEED\", \"PORT_MISMATCH_DUPLEX\"]}",
	"PortService/ListPortHosts":   "{\"deviceId\": \"dev\", \"port\": \"80\"}\n{\"deviceId\": \"theirs\", \"port\": \"80\"}",
	"PortService/ListPortChanges": "{\"deviceId\": \"dev\", \"port\": \"80\"}\n{\"deviceId\": \"theirs\", \"port\": \"80\"}",
	"PortService/ListVlans":       "{}\n{\"siteId\": \"hq\"}\n{\"siteId\": \"{site}\"}",

	"ScanService/GetPictureSettings": `{}`,
	"ScanService/GetDeviceScans":     "{\"deviceId\": \"dev\"}\n{\"deviceId\": \"theirs\"}",

	"EventService/ListEvents":  "{}\n{\"deviceId\": \"dev\"}\n{\"siteIds\": [\"hq\"]}",
	"EventService/CountEvents": `{"from": "2026-11-20T00:00:00Z", "stepSeconds": 86400, "steps": 30}`,

	"AuditService/ListAuditEntries": "{}\n{\"userId\": \"acme-admin\"}\n{\"kind\": \"switch\", \"objectId\": \"{switch}\"}",

	"VulnerabilityService/GetVulnerabilityOverview":  `{}`,
	"VulnerabilityService/ListDeviceVulnerabilities": "{\"deviceId\": \"dev\"}\n{\"deviceId\": \"theirs\"}",
	"VulnerabilityService/ListUpdates":               `{}`,
	"VulnerabilityService/ListUpdateDevices":         `{"updateId": "0011223344556677", "all": true}`,
	"VulnerabilityService/ListVulnerabilitiesByName": "{\"deviceId\": \"dev\"}\n{\"deviceId\": \"theirs\"}",

	"TopologyService/ListTopologySites": `{}`,
	"TopologyService/GetTopology":       "{\"siteId\": \"hq\"}\n{\"siteId\": \"{site}\"}",
	"TopologyService/WhatIfPulled":      "{\"deviceId\": \"dev\"}\n{\"deviceId\": \"theirs\"}",

	"TrendService/ListTrends":  `{}`,
	"TrendService/GetTrend":    "{\"trendId\": \"status\", \"period\": {\"from\": \"2026-12-01\", \"until\": \"2026-12-22\"}}\n{\"trendId\": \"{tracked}\", \"filter\": \"vendor\", \"period\": {\"from\": \"2026-12-01\", \"until\": \"2026-12-22\"}}",
	"TrendService/CompareDays": "{\"from\": \"2026-11-28\", \"until\": \"2026-11-30\"}\n{\"from\": \"2026-11-28\", \"until\": \"2026-11-30\", \"trendIds\": [\"{tracked}\"]}",

	"SavedSearchService/ListSavedSearches": `{}`,
	"TagRuleService/ListTagRules":          `{}`,
	"TagRuleService/ListTagRuleDevices":    "{\"tagRuleId\": \"{tagrule}\"}\n{\"tagRuleId\": \"{tagrule}\", \"exceptions\": true}",
	"TagRuleService/PreviewTagRule":        "{\"tagRuleId\": \"{tagrule}\"}\n{\"settings\": {\"tag\": \"x\", \"query\": \"port:1\"}}",
	"AlertRuleService/ListAlertRules":      `{}`,
	"AlertRuleService/PreviewAlertRule":    `{"savedSearchId": "{search}"}`,

	"SignInSettingsService/GetSignInSettings":                `{}`,
	"DirectoryComputersService/ListDirectoryComputerSources": `{}`,
	"DirectoryComputersService/ListDirectoryComputers":       "{}\n{\"sourceId\": \"{compSource}\", \"search\": \"wkstn\"}",
	"DirectoryComputersService/GetComputerOfDevice":          `{"deviceId": "dev"}`,
	"NotificationService/GetNotifications":                   `{}`,
	"NotificationService/GetAlertsState":                     `{}`,
	"NotificationService/ListDeliveries":                     "{}\n{\"channelId\": \"{channel}\"}",

	"UserService/ListUsers":                               `{}`,
	"UserService/GetRoleByGroup":                          `{"userId": "acme-member"}`,
	"UserService/ListUserAccess":                          "{\"userId\": \"acme-admin\"}\n{\"userId\": \"other-admin\"}",
	"LookupKeyService/ListLookupKeys":                     `{}`,
	"ScriptKeyService/ListScriptKeys":                     `{}`,
	"NetworkSignInService/ListSignInServers":              `{}`,
	"ConnectionService/ListDeviceConnections":             "{\"deviceId\": \"dev\"}\n{\"deviceId\": \"theirs\"}",
	"ConnectionService/ListPersonConnections":             `{"accountId":"S-1-5-21-1","name":"x"}`,
	"DhcpLeaseService/ListLeaseServers":                   `{}`,
	"DhcpLeaseService/ListDeviceLeases":                   `{"deviceId":"dev"}`,
	"DhcpLeaseService/ListDhcpNetworks":                   `{"days":30}`,
	"WhoseService/GetDeviceWhose":                         `{"deviceId":"dev"}`,
	"WhoseService/ListPeople":                             `{}`,
	"WhoseService/GetPerson":                              `{"name":"x"}`,
	"WhoseService/FindAccounts":                           `{"search":"e"}`,
	"WhoseService/PreviewPolicy":                          `{"serverId":"x","policy":"x","personal":true}`,
	"WhoseService/GetWhoseSettings":                       `{}`,
	"NetworkSignInService/ListDeviceSignIns":              `{"deviceId":"dev"}`,
	"NetworkSignInService/ListRefusals":                   "{\"computers\": true}\n{\"deviceId\": \"dev\"}\n{\"deviceId\": \"theirs\"}",
	"SettingsService/GetSettings":                         `{}`,
	"SettingsService/GetEveryPort":                        `{}`,
	"SettingsService/ListDhcpServers":                     `{}`,
	"SettingsService/ForecastDeletion":                    `{}`,
	"SettingsService/ListVisitorNetworks":                 `{}`,
	"SettingsService/ListWifiNames":                       `{}`,
	"SettingsService/CheckVisitorNetwork":                 `{"addressSpaceId": "lan", "cidr": "10.0.0.0/25"}`,
	"SettingsService/ListRangeOffers":                     `{}`,
	"SettingsService/CheckRange":                          "{\"settings\": {\"eyeId\": \"east\", \"cidr\": \"10.0.0.0/24\", \"siteId\": \"hq\", \"addressSpaceId\": \"lan\", \"attached\": {\"interface\": \"eth0\", \"sweepMinutes\": 10}}}\n{\"rangeId\": \"{range}\"}",
	"EyeService/ListEyes":                                 `{}`,
	"EyeService/GetEye":                                   `{"eyeId": "east"}`,
	"EyeService/ListEnrollmentTokens":                     `{}`,
	"WorkerService/ListWorkers":                           `{}`,
	"WorkerService/ListScansBySite":                       `{}`,
	"InfrastructureService/ListInfrastructureDevices":     `{}`,
	"InfrastructureService/ListInfrastructureSuggestions": `{}`,
	"SettingsService/PreviewExclusion":                    `{"cidr": "0.0.0.0/0"}`,
	"InfrastructureService/ListGear":                      `{"managementNetworkId": "{management}"}`,
	"InfrastructureService/ListAllGear":                   `{}`,
	"InfrastructureService/ListManagementNetworks":        `{}`,
	"InfrastructureService/ListSnmpLogins":                `{}`,
	"InfrastructureService/ListSingleSnmpLogins":          `{}`,
	"InfrastructureService/GetSingleSnmp":                 "{\"deviceId\": \"dev\"}\n{\"deviceId\": \"theirs\"}",

	// Those that search are in the index, like above.
	"ProgramService/TryCall": "{\"call\": \"device\", \"parameters\": {\"id\": \"dev\"}, \"notes\": true, \"vulnerabilities\": true}\n{\"call\": \"device\", \"parameters\": {\"id\": \"theirs\"}}\n" +
		"{\"call\": \"lookup\", \"parameters\": {\"ip\": \"10.0.0.9\", \"aspace\": \"all\"}, \"services\": true, \"vulnerabilities\": true}\n{\"call\": \"lookupMany\", \"body\": \"{\\\"ips\\\": [\\\"10.0.0.9\\\", \\\"192.0.2.1\\\"]}\"}",
}

// Every call that shows something is tried here. Whoever adds one adds a line to readsToTry.
func TestEveryReadIsTried(t *testing.T) {
	t.Parallel()
	var known []string
	for name, c := range calls {
		if method, ok := strings.CutPrefix(name, "/panoptes.api.v1."); ok && !c.changes && c.least >= viewers {
			known = append(known, method)
		}
	}
	allTried(t, "readsToTry in internal/api/apart_integration_test.go", known, slices.Collect(maps.Keys(readsToTry)))
}

// allTried says which calls a table of requests lacks, to somebody who has never heard of it.
func allTried(t *testing.T, table string, known, tried []string) {
	t.Helper()
	slices.Sort(known)
	for _, name := range known {
		if !slices.Contains(tried, name) {
			t.Errorf("the call %s is new, so please add a request for it to %s:\n\t%q: `{}`,\nThat's all if it takes nothing. Otherwise, give it what makes it answer: "+
				"\"dev\" is a device, \"hq\" a site, \"lan\" an address space, \"east\" an eye, and {switch}, {channel} and others are in newStage. "+
				"With that, tests find out whether it shows or changes anything of another organization.", name, table, name)
		}
	}
	for _, name := range slices.Sorted(slices.Values(tried)) {
		if !slices.Contains(known, name) {
			t.Logf("%s has a request for %s, which internal/api/calls.go doesn't have, or not as one of these. That does no harm, but it can go.", table, name)
		}
	}
}

// ask makes a request, and returns everything that comes back.
func (s *stage) ask(b *browser, name, body string) string {
	s.t.Helper()
	for what, id := range s.ids {
		body = strings.ReplaceAll(body, "{"+what+"}", id)
	}
	req, err := http.NewRequestWithContext(s.t.Context(), http.MethodPost, b.f.web.URL+"/panoptes.api.v1."+name, strings.NewReader(body))
	if err != nil {
		s.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	resp, err := b.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		s.t.Fatal(err)
	}
	return fmt.Sprintf("%d %s", resp.StatusCode, raw)
}

// perOrganization are the tables with rows of organizations.
func (s *stage) perOrganization() []string {
	s.t.Helper()
	rows, _ := s.pool.Query(s.t.Context(), `SELECT c.relname FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'org_id' AND NOT a.attisdropped
		WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') AND NOT c.relispartition AND has_table_privilege(c.oid, 'SELECT') ORDER BY 1`)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(tables) < 50 {
		s.t.Fatalf("there are only %d tables: %v", len(tables), err)
	}
	return tables
}

// rowsOf is a hash of an organization's rows, by table.
func (s *stage) rowsOf(org string) map[string]string {
	s.t.Helper()
	var each []string
	for _, table := range s.perOrganization() {
		each = append(each, `SELECT '`+table+`', count(*) || ' ' || md5(coalesce(string_agg(t::text, ' ' ORDER BY t::text), '')) FROM `+pgx.Identifier{table}.Sanitize()+` t WHERE org_id = $1`)
	}
	rows, _ := s.pool.Query(s.t.Context(), strings.Join(each, " UNION ALL "), org)
	all := map[string]string{}
	var table, hash string
	if _, err := pgx.ForEachRow(rows, []any{&table, &hash}, func() error { all[table] = hash; return nil }); err != nil {
		s.t.Fatal(err)
	}
	return all
}

// column is one of a table with rows of organizations.
type column struct {
	Table, Name, Type string
	// Needed: it takes a value. Key: it's part of a key of the table, or points to another one.
	Needed, Key bool
	// Choice is the first of the values that it can have, if there are only a few.
	Choice string
}

// superuser runs statements that look at no foreign key, and that no trigger sees.
type superuser struct {
	*stage
	conn    *pgx.Conn
	columns map[string][]column
}

func (s *stage) superuser() *superuser {
	s.t.Helper()
	conn, err := pgx.Connect(s.t.Context(), s.db.SuperURL)
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { _ = conn.Close(context.WithoutCancel(s.t.Context())) })
	if _, err := conn.Exec(s.t.Context(), `SET session_replication_role = replica`); err != nil {
		s.t.Fatal(err)
	}
	rows, _ := conn.Query(s.t.Context(), `
		SELECT c.relname, a.attname, format_type(a.atttypid, NULL), a.attnotnull AND NOT a.atthasdef AND a.attidentity = '',
			EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = c.oid AND i.indisunique AND a.attnum = ANY (i.indkey))
				OR EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = c.oid AND k.contype = 'f' AND a.attnum = ANY (k.conkey)),
			coalesce((SELECT (regexp_match(pg_get_constraintdef(k.oid), $2 || a.attname || $3))[1] FROM pg_constraint k
				WHERE k.conrelid = c.oid AND k.contype = 'c' AND pg_get_constraintdef(k.oid) ~ ($2 || a.attname || $3) LIMIT 1), '')
		FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''
		WHERE c.relnamespace = 'public'::regnamespace AND c.relname = ANY ($1) ORDER BY 1, a.attnum`, s.perOrganization(), `\m`, ` = ANY \(+ARRAY\['([^']+)'`)
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[column])
	if err != nil {
		s.t.Fatal(err)
	}
	u := &superuser{s, conn, map[string][]column{}}
	for _, c := range all {
		u.columns[c.Table] = append(u.columns[c.Table], c)
	}
	return u
}

// vanish removes an organization with everything it has.
func (u *superuser) vanish(org string) {
	u.t.Helper()
	for table := range u.columns {
		if _, err := u.conn.Exec(u.t.Context(), `DELETE FROM `+pgx.Identifier{table}.Sanitize()+` WHERE org_id = $1`, org); err != nil {
			u.t.Fatalf("%s: %v", table, err)
		}
	}
}

// fill puts a row of acme's into every table that has none. It returns those where it doesn't know how.
func (u *superuser) fill() (left map[string]error) {
	u.t.Helper()
	left = map[string]error{}
	// What a column with this name has everywhere, so that the rows belong together.
	names := map[string]string{
		"org_id": "acme", "device_id": "dev", "old_device_id": "was", "new_device_id": "dev", "eye_id": "east", "poller_eye_id": "east", "site_id": "hq", "address_space_id": "lan",
		"ip": "10.0.0.9", "worker_id": "w-lan", "user_id": "acme-admin", "mac": "00:00:5e:00:53:01", "infrastructure_device_id": u.ids["switch"], "channel_id": u.ids["channel"],
		"range_id": u.ids["range"], "saved_search_id": u.ids["tracked"], "search_id": u.ids["tracked"], "alert_rule_id": u.ids["rule"], "key_id": u.ids["key"], "cve_id": "CVE-2024-0001",
		"management_network_id": u.ids["management"], "login_id": u.ids["login2"],
		"day": "2026-12-21", "trigger": "new_device", "port": "80", "transport": "tcp", "generation": "1", "sources": "[]", "reasons": "[]",
		"closed_at": "2026-12-22 11:30:00+00", "ended_at": "2026-12-22 11:30:00+00", "valid_to": "2026-12-22 11:30:00+00",
	}
	types := map[string]string{
		"text": "x", "bigint": "1", "integer": "1", "smallint": "1", "real": "1", "double precision": "1", "boolean": "false", "timestamp with time zone": "2026-12-22 11:00:00+00", "date": "2026-12-21",
		"json": "{}", "bytea": `\x` + strings.Repeat("00", 32), "inet": "10.0.0.9", "cidr": "10.0.0.0/24", "macaddr": "00:00:5e:00:53:01", "jsonb": "{}", "interval": "1 hour",
	}
	// What a few of them take, because they have a rule about it.
	exact := map[string]string{
		"alert_deliveries.state": "failed", "alert_deliveries.finished_at": "2026-12-22 11:30:00+00", "unsettled_addresses.ip": "10.0.0.200", "device_edits.fields": "{name}", "device_older_days.days": "{2026-10-01}", "infrastructure_dismissals.keys": "{x}",
		"eye_pauses.paused_until": "2026-12-22 11:30:00+00", "eye_watches.address_space_id": "lan", "eye_watches.cidr": "10.0.0.0/24", "snapshot_chunks.chunk_index": "0",
		"sign_on_trips.return_to": "/", "mac_conventions.prefix": "02:00:5e:20", "wifi_names.vlan": "30", "port_states.link_basis": "start", "bus_suspensions.worker_id": "", "bus_suspensions.until": "2026-12-22 13:00:00+00", "watch_posts.cidr": "10.0.0.0/24", "watch_posts.address_space_id": "lan", "worker_tokens.expires_at": "2036-12-22 11:00:00+00", "enrichment_runs.worker_id": "",
		"address_signs.listed_on": "2026-12-21", "deleted_gear.macs": "{00:00:5e:00:53:99}", "gear_daily.said": "other",
		"device_whose.ownership": "company", "device_whose.use": "main", "device_whose_choices.fact": "person", "device_whose_choices.set_aside": "false", "device_whose_choices.set_aside_at": "", "device_whose.policies": "[]", "signin_accounts.person": "true", "signin_taken.taken_at": "2026-12-22 11:00:00+00", "signin_taken.skipped_at": "2026-12-22 11:00:00+00",
		// Both tables describe the same IPv4 address as the live service.
		"device_last_scans.family": "4", "device_last_services.family": "4",
		"vuln_device_matches.kind": "last_service", "vuln_device_matches.confidence": "likely", "vuln_device_matches.platform": "confirmed",
		// Only a reason without a name of its own has a code.
		"signin_refusals.code": "0",
		// Something in the management network that has signed, and may be the switch. Somebody has said to leave it alone.
		"engine_answers.ip": "10.0.0.200", "gear_tries.ip": "10.0.0.200", "gear_tries.mac": "", "gear_tries.state": "unclear", "gear_tries.looks_like": u.ids["switch"], "gear_tries.answered_at": "2026-12-22 11:00:00+00",
		"gear_choices.ip": "10.0.0.200", "gear_choices.mac": "", "gear_choices.about": "10.0.0.200", "gear_choices.wanted": "leave",
	}
	for _, table := range slices.Sorted(maps.Keys(u.columns)) {
		var there bool
		if err := u.conn.QueryRow(u.t.Context(), `SELECT EXISTS (SELECT 1 FROM `+pgx.Identifier{table}.Sanitize()+` WHERE org_id = 'acme')`).Scan(&there); err != nil {
			u.t.Fatal(err)
		}
		if there {
			continue
		}
		var columns, values []string
		for _, c := range u.columns[table] {
			v, known := names[c.Name]
			if special, ok := exact[table+"."+c.Name]; ok {
				if special == "" {
					continue
				}
				v = special
			} else if !known && !c.Needed {
				continue
			} else if c.Choice != "" {
				v = c.Choice
			} else if !known {
				if v = types[c.Type]; strings.HasSuffix(c.Type, "[]") {
					v = "{}"
				}
			}
			if c.Type == "bit" { // the type doesn't say how many
				columns, values = append(columns, pgx.Identifier{c.Name}.Sanitize()), append(values, "'"+hostBits(9)+"'")
				continue
			}
			columns, values = append(columns, pgx.Identifier{c.Name}.Sanitize()), append(values, "'"+v+"'::"+c.Type)
		}
		if _, err := u.conn.Exec(u.t.Context(), `INSERT INTO `+pgx.Identifier{table}.Sanitize()+` (`+strings.Join(columns, ", ")+`) VALUES (`+strings.Join(values, ", ")+`)`); err != nil {
			left[table] = err
		}
	}
	return left
}

// world is how much two organizations have in common. A query that forgets about them shows in one of these:
// one that lists things finds too much, and one that looks something up takes the wrong row, or finds one
// where there's none.
type world struct {
	name string
	// Twins: the other organization has the same as acme, with the same IDs.
	twins bool
	// Different are the types of columns that have something else in acme's rows. If a flag or a kind is
	// different, a query may not find the row any more that it mustn't show, so there's a world without that.
	different []string
}

var worlds = []world{
	{name: "the other one has nearly nothing"},
	{name: "twins", twins: true},
	{name: "twins with other names", twins: true, different: []string{"text"}},
	{name: "twins that differ in everything", twins: true, different: []string{"text", "bigint", "integer", "smallint", "timestamp with time zone", "boolean", "date", "date[]", "text[]", "inet", "jsonb"}},
}

// twin makes two organizations into what a world is like. Then it gives acme more of each: on another day,
// at another address, or with another name. What can only be there once stays acme's.
func (u *superuser) twin(w world) {
	u.t.Helper()
	// other is an expression for another value than the one in a column, or "".
	other := func(c column) string {
		if c.Choice != "" || c.Name == "org_id" {
			return ""
		}
		column := pgx.Identifier{c.Name}.Sanitize()
		return map[string]string{
			"text": column + ` || '~'`, "bigint": column + ` + 1`, "integer": column + ` + 1`, "smallint": column + ` + 1`, "timestamp with time zone": column + ` - interval '1 minute'`,
			"boolean": `NOT ` + column, "date": column + ` - 2`, "date[]": column + ` || '{2026-10-05}'`, "text[]": column + ` || '{more}'`, "inet": column + ` + 1`, "jsonb": column + ` || '{"more": 1}'`,
		}[c.Type]
	}
	for table, all := range u.columns {
		name := pgx.Identifier{table}.Sanitize()
		// again copies the rows of acme's, with something else in one column. If it fails, that's something like
		// the key of an eye, which nobody else can have, or there's a rule about it.
		again := func(changed, value string) {
			var columns, values []string
			for _, c := range all {
				column := pgx.Identifier{c.Name}.Sanitize()
				columns = append(columns, column)
				if c.Name == changed {
					column = value
				}
				values = append(values, column)
			}
			_, _ = u.conn.Exec(u.t.Context(), `INSERT INTO `+name+` (`+strings.Join(columns, ", ")+`) SELECT `+strings.Join(values, ", ")+` FROM `+name+` WHERE org_id = 'acme' ON CONFLICT DO NOTHING`)
		}
		if w.twins {
			again("org_id", `'other'`)
		}
		if table == "users" || table == "sessions" {
			continue
		}
		for _, c := range all {
			if value := other(c); value != "" && !c.Key && slices.Contains(w.different, c.Type) {
				_, _ = u.conn.Exec(u.t.Context(), `UPDATE `+name+` SET `+pgx.Identifier{c.Name}.Sanitize()+` = `+value+` WHERE org_id = 'acme'`)
			}
		}
		for _, c := range all {
			if value := other(c); value != "" && c.Key && !strings.HasSuffix(c.Name, "_id") {
				again(c.Name, value)
			}
		}
	}
}

// The directory names in the fixtures always fail the same way in both organizations.
type missingTestHosts struct{}

func (missingTestHosts) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// organizationsIn is a stage with two organizations, as they are in a world.
func organizationsIn(t *testing.T, w world) (*stage, *superuser) {
	t.Helper()
	// Keep both forward and reverse lookups independent of the host's DNS.
	guard, err := outbound.New(outbound.Config{Resolver: missingTestHosts{}})
	if err != nil {
		t.Fatal(err)
	}
	s := newStage(t, func(c *Config) {
		c.Outbound = guard
		c.lookUp = func(context.Context, netip.Addr) ([]string, error) { return []string{"nine.example.com"}, nil }
	})
	s.srv.signIns = newLimiter(1000, time.Minute, s.clock.now)
	s.event(&eventsv1.Event{OrgId: "acme", EventId: "e", OccurredAt: at(-time.Hour), DeviceId: proto.String("dev"), Detail: &eventsv1.Event_DeviceNew{DeviceNew: &eventsv1.DeviceNew{}}})
	s.exec(`UPDATE infrastructure_devices SET device_id = 'dev' WHERE infrastructure_device_id = $1`, s.ids["switch"])
	u := s.superuser()
	var sources strings.Builder
	files, _ := filepath.Glob("*.go")
	for _, name := range files {
		if raw, err := os.ReadFile(name); err == nil && !strings.HasSuffix(name, "_test.go") { //nolint:gosec // our own files
			sources.Write(raw)
		}
	}
	for table, why := range u.fill() {
		if strings.Contains(sources.String(), table) { // or else it can't show here
			t.Errorf("there's nothing in the table %s, so nobody would notice if it were shown to others. Add what it takes to exact: %v", table, why)
		}
	}
	if !w.twins {
		s.device("other", "dev", "active")
		s.bind("other", "dev", "lan", "10.0.0.9", noon.Add(-time.Hour), "", time.Time{})
	}
	u.twin(w)
	return s, u
}

// took is how long a call took, which is different each time.
var took = regexp.MustCompile(`, ?"tookMs": ?\d+`)

// Whatever somebody asks for, the answer is the same as if there were no other organization.
func TestIntegrationNothingOfAnotherOrganization(t *testing.T) {
	t.Parallel()
	requests := map[string]string{}
	for name, bodies := range readsToTry {
		for body := range strings.Lines(bodies) {
			requests[name+" "+strings.TrimSpace(body)] = name
		}
	}
	for _, w := range worlds {
		t.Run(w.name, func(t *testing.T) {
			t.Parallel()
			s, u := organizationsIn(t, w)
			b := s.as("other-admin")
			answers := map[string]string{}
			for request, name := range requests {
				if answers[request] = took.ReplaceAllString(s.ask(b, name, strings.TrimPrefix(request, name+" ")), ""); strings.HasPrefix(answers[request], "500") {
					t.Errorf("%s: %s\n%s", request, answers[request], s.log)
				}
			}
			u.vanish("acme")
			for _, request := range slices.Sorted(maps.Keys(answers)) {
				name := requests[request]
				if alone := took.ReplaceAllString(s.ask(b, name, strings.TrimPrefix(request, name+" ")), ""); alone != answers[request] {
					t.Errorf("%s\nsays with the other organization\n  %s\nand without it\n  %s", request, answers[request], alone)
				}
			}
		})
	}
}

// once are the things that are different each time: IDs, times and secrets, and what's calculated from IDs. That a revision
// doesn't go by another organization shows where it's only read: there, both answers are about the same things.
var once = regexp.MustCompile(`(\b|_)(?i:01[0-9A-HJKMNP-TV-Z]{24})\b|\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d[.\d]*(Z|\+00)?|(nps|dhcp)_[A-Za-z0-9_-]{43}|panoptes[a-z0-9_]*_[A-Za-z0-9_-]{20,}|"networkRevision":"[0-9a-f]{32}"|"revision":"[A-Za-z0-9_-]{16}"`)

// Nobody can change anything of another organization either. What comes of a change, and what the log of
// changes says about it, is the same as if there were no other organization.
func TestIntegrationNothingChangesInAnotherOrganization(t *testing.T) {
	t.Parallel()
	for _, w := range worlds {
		t.Run(w.name, func(t *testing.T) {
			t.Parallel()
			nothingChanges(t, w)
		})
	}
}

func nothingChanges(t *testing.T, w world) {
	t.Helper()
	// try makes every change there is, and returns what came of each. If alone, acme is gone by then. If
	// each, it says which change did something to acme, and otherwise only whether any did.
	try := func(alone, each bool) (came map[string]string, changed bool) {
		s, u := organizationsIn(t, w)
		s.delivers()
		if alone {
			u.vanish("acme")
		}
		before, came := s.rowsOf("acme"), map[string]string{}
		b, worked := s.as("other-admin"), 0
		for i, name := range inOrder() {
			answer := s.ask(b, name, changesToTry[name])
			if strings.HasPrefix(answer, "401") { // the last ones shut everybody out
				b = s.as("other-admin")
				answer = s.ask(b, name, changesToTry[name])
			}
			if strings.HasPrefix(answer, "200") {
				worked++
			}
			// There's one clock for all organizations, so the log of each says that somebody has confirmed the date, and not who. That
			// one row is taken out again, and anything else shows.
			if name == "SettingsService/ConfirmClock" && !alone {
				gone, err := u.conn.Exec(t.Context(), `DELETE FROM audit_log WHERE org_id = 'acme' AND action = 'clock.confirmed' AND actor_kind = 'nobody' AND actor_id = '' AND client = '' AND object_id = $1 AND object_name = $1 AND details = '{}'`, s.ids["today"])
				if err != nil || gone.RowsAffected() != 1 || !strings.HasPrefix(answer, "200") {
					t.Errorf("confirming the date says so in %d rows of the other organization's log, want 1: %v, %s", gone.RowsAffected(), err, answer)
				}
			}
			rows, _ := s.pool.Query(t.Context(), `SELECT action || ' ' || object_id || ' ' || object_name || ' ' || details FROM audit_log WHERE org_id = 'other' ORDER BY at DESC, entry_id DESC LIMIT 1`)
			last, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				t.Fatal(err)
			}
			came[name] = once.ReplaceAllString(answer+"\nand the log says "+strings.Join(last, ""), "…")
			if !each && i+1 < len(changesToTry) {
				continue
			}
			for table, now := range s.rowsOf("acme") {
				if was := before[table]; now != was {
					if changed = true; each {
						t.Errorf("%s has changed %s of the other organization: %s, and it was %s", name, table, now, was)
					}
					before[table] = now
				}
			}
		}
		if w.twins && worked < len(changesToTry)/2 {
			t.Errorf("only %d of %d changes worked, so this says little", worked, len(changesToTry))
		}
		return came, changed
	}
	with, changed := try(false, false)
	if changed {
		if _, changed = try(false, true); !changed { // it takes a while to look after each
			t.Error("something of the other organization has changed, but not when each change is looked at")
		}
	}
	without, _ := try(true, false)
	for _, name := range inOrder() {
		if with[name] != without[name] {
			t.Errorf("%s says with the other organization\n  %s\nand without it\n  %s", name, with[name], without[name])
		}
	}
}
