//go:build integration

package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"maps"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// stage is an installation with one of everything that can be changed, by name.
type stage struct {
	*fixture
	db  *dbtest.DB
	ids map[string]string
	// admin is acme-admin.
	admin *browser
	// logged are the rows of the log of changes that entries has had.
	logged []string
}

// A change is a call that the table says changes something, as somebody would make it on a stage. The
// names in braces are replaced by IDs.
var changesToTry = map[string]string{
	"SessionService/ConfirmLink":       `{}`,
	"SessionService/SignOutEverywhere": `{}`,
	"SessionService/ChangePassword":    `{"currentPassword": "` + password + `", "newPassword": "another password"}`,

	"DeviceService/UpdateDevice":      `{"deviceId": "dev", "name": "Till", "known": true, "tags": {"tags": ["shop"]}}`,
	"DeviceService/UpdateDevices":     `{"deviceIds": ["dev", "spare", "theirs"], "addTag": "Sale"}`,
	"DeviceService/UndoUpdateDevices": `{"batchId": "{batch}"}`,
	"DeviceService/DeleteDevice":      `{"deviceId": "dev", "ownershipRevision": "{deleteRevision}"}`,

	"SameDeviceService/KeepApart":    `{"deviceId": "{wired}", "otherDeviceId": "{wireless}"}`,
	"SameDeviceService/MergeDevices": `{"deviceId": "{wired}", "otherDeviceId": "{wireless}"}`,
	"SameDeviceService/UndoDecision": `{"decisionId": "{merge}"}`,
	"SameDeviceService/SplitDevice":  `{"deviceId": "{double}", "off": {"macs": [{"mac": "00:00:5e:00:53:a6"}]}}`,

	"AddressService/ReserveAddresses":  `{"rangeId": "{range}", "first": "10.0.0.200", "last": "10.0.0.203", "purpose": "Rack 4"}`,
	"AddressService/CancelReservation": `{"reservationId": "{reservation}"}`,
	"AddressService/SetDhcpPart":       `{"rangeId": "{range}", "spans": [{"first": "10.0.0.100", "last": "10.0.0.199"}]}`,
	"AddressService/SetAllReachable":   `{"rangeId": "{range}", "reachable": true}`,
	"AddressService/LetGoOfAddress":    `{"rangeId": "{range}", "ip": "10.0.0.77"}`,

	"ScanService/ScanNow":               `{"deviceId": "dev"}`,
	"ScanService/AllowAllPorts":         `{"deviceId": "off"}`,
	"ScanService/ScanAllPorts":          `{"deviceId": "dev"}`,
	"ScanService/UpdateScanSettings":    `{"deviceId": "dev", "settings": {"everyHours": 48}}`,
	"ScanService/AllowVncPictures":      `{"deviceId": "dev", "allowed": true}`,
	"ScanService/AllowCameraPictures":   `{"deviceId": "dev", "allowed": true}`,
	"ScanService/UpdatePictureSettings": `{"camerasAllowed": true}`,
	"ScanService/SetOwnPort":            `{"deviceId": "dev", "transport": "udp", "port": 53, "own": true}`,
	"ScanService/CancelScan":            `{"deviceId": "dev"}`,

	"VulnerabilityService/SuppressVulnerability":   `{"deviceId": "dev", "cveId": "CVE-2024-0002", "reason": "SUPPRESSION_REASON_ACCEPTED"}`,
	"VulnerabilityService/UnsuppressVulnerability": `{"suppressionId": "{suppression}"}`,

	"TrendService/TrackSearch":   `{"savedSearchId": "{search}", "filters": ["vendor"]}`,
	"TrendService/UntrackSearch": `{"savedSearchId": "{tracked}"}`,

	"SavedSearchService/CreateSavedSearch": `{"settings": {"name": "Printers", "query": "port:9100", "shared": true}}`,
	"SavedSearchService/UpdateSavedSearch": `{"savedSearchId": "{search}", "settings": {"name": "SSH", "query": "port:2222", "shared": true}}`,
	"SavedSearchService/DeleteSavedSearch": `{"savedSearchId": "{search}"}`,

	"TagRuleService/CreateTagRule":       `{"settings": {"tag": "Plant", "query": "port:502", "enabled": true}}`,
	"TagRuleService/UpdateTagRule":       `{"tagRuleId": "{tagrule}", "settings": {"tag": "industrial", "query": "port:102", "enabled": false}}`,
	"TagRuleService/DeleteTagRule":       `{"tagRuleId": "{tagrule}"}`,
	"TagRuleService/SetTagRuleException": `{"tagRuleId": "{tagrule}", "deviceId": "dev", "excepted": true}`,
	"AlertRuleService/CreateAlertRule":   `{"settings": {"name": "New", "savedSearchId": "{watched}", "mode": "ALERT_RULE_MODE_NEW", "enabled": true}}`,
	"AlertRuleService/UpdateAlertRule":   `{"alertRuleId": "{rule}", "settings": {"name": "Changed", "savedSearchId": "{watched}", "mode": "ALERT_RULE_MODE_NEW"}}`,
	"AlertRuleService/DeleteAlertRule":   `{"alertRuleId": "{rule}"}`,

	"SignInSettingsService/CreateSignInDraft": `{"settings": {"name": "Directory", "ldap": {"directory": "KIND_OPENLDAP", "servers": ["ldap.invalid"], "serviceAccount": "cn=reader,dc=example,dc=com", "base": "dc=example,dc=com"}}, "secret": "correct horse"}`,
	"SignInSettingsService/UpdateSignInDraft": `{"draftId": "{draft}", "revision": 1, "settings": {"name": "Renamed", "ldap": {"directory": "KIND_OPENLDAP", "servers": ["ldap.invalid"], "serviceAccount": "cn=reader,dc=example,dc=com", "base": "dc=example,dc=com"}}}`,
	"SignInSettingsService/DeleteSignInDraft": `{"draftId": "{draft3}", "revision": 1}`,
	"SignInSettingsService/TestSignInDraft":   `{"draftId": "{draft2}", "revision": 1}`,
	"SignInSettingsService/StartSignInTest":   `{"draftId": "{provider}", "revision": 1}`,

	"SignInSettingsService/TurnOnDirectory":  `{"draftId": "{ready}", "revision": 1}`,
	"SignInSettingsService/EditDirectory":    `{"directoryId": "{directory}"}`,
	"SignInSettingsService/TurnOffDirectory": `{"directoryId": "{directory2}"}`,
	"SignInSettingsService/RemoveDirectory":  `{"directoryId": "{directory3}"}`,

	"DirectoryComputersService/CreateDirectoryComputerSource":  `{"settings": {"name": "Office AD", "servers": ["ldap.invalid"], "serviceAccount": "cn=reader,dc=example,dc=com", "base": "ou=computers,dc=example,dc=com"}, "secret": "correct horse"}`,
	"DirectoryComputersService/UpdateDirectoryComputerSource":  `{"sourceId": "{compSource}", "revision": 1, "settings": {"name": "Renamed AD", "servers": ["ldap.invalid"], "serviceAccount": "cn=reader,dc=example,dc=com", "base": "ou=computers,dc=example,dc=com"}}`,
	"DirectoryComputersService/DeleteDirectoryComputerSource":  `{"sourceId": "{compDelete}"}`,
	"DirectoryComputersService/TurnOnDirectoryComputerSource":  `{"sourceId": "{compReady}", "revision": 1}`,
	"DirectoryComputersService/TurnOffDirectoryComputerSource": `{"sourceId": "{compSource}"}`,
	"DirectoryComputersService/ReadDirectoryComputersNow":      `{"sourceId": "{compSource}"}`,

	"NotificationService/CreateChannel":    `{"settings": {"name": "Hook", "enabled": true, "webhook": {"url": "https://hooks.example.com/x"}}, "secret": "a secret for a webhook"}`,
	"NotificationService/UpdateChannel":    `{"channelId": "{channel}", "settings": {"name": "Other", "webhook": {"url": "https://hooks.example.com/panoptes"}}}`,
	"NotificationService/DeleteChannel":    `{"channelId": "{channel}"}`,
	"NotificationService/TestChannel":      `{"channelId": "{channel}"}`,
	"NotificationService/SetSubscriptions": `{"trigger": "new_device", "subscriptions": [{"channelId": "{channel}", "allSites": true}]}`,
	"NotificationService/RetryDeliveries":  `{"channelId": "{channel}"}`,

	"UserService/CreateUser":    `{"username": "kim", "password": "` + password + `", "role": "ROLE_MEMBER"}`,
	"UserService/SetUserRole":   `{"userId": "acme-member", "role": "ROLE_VIEWER"}`,
	"UserService/ResetPassword": `{"userId": "acme-member", "newPassword": "another password"}`,
	"UserService/LetIn":         `{"waitingId": "waits", "role": "ROLE_VIEWER"}`,
	"UserService/TurnAway":      `{"waitingId": "waits-too"}`,
	"UserService/RemoveLink":    `{"userId": "linked", "newPassword": "another password"}`,
	"UserService/DisableUser":   `{"userId": "acme-member"}`,
	"UserService/EnableUser":    `{"userId": "former"}`,
	"UserService/RemoveUser":    `{"userId": "leaver"}`,
	"UserService/BecomeOwner":   `{"newPassword": "another password"}`, // for whoever signs in through a provider by then

	"LookupKeyService/CreateLookupKey": `{"name": "Firewall", "addressSpaceIds": ["lan"]}`,
	"LookupKeyService/RevokeLookupKey": `{"keyId": "{key}"}`,

	"NetworkSignInService/CreateSignInServer": `{"name":"East"}`,
	"WhoseService/SetWhose":                   `{"deviceIds": ["dev"], "ownership": "OWNERSHIP_COMPANY", "person": "Room 12"}`,
	"WhoseService/MarkPolicy":                 `{"serverId": "{nps}", "policy": "Own", "personal": true}`,
	"WhoseService/DismissNames":               `{"deviceIds": ["dev"]}`,
	"WhoseService/AnswerComputers":            `{"onlyCompany": true}`,
	"WhoseService/MarkAccount":                `{"accountId": "S-1-5-21-1-2-3-9", "person": false}`,
	"NetworkSignInService/DeleteSignInServer": `{"serverId":"{npsDelete}"}`,
	"DhcpLeaseService/CreateLeaseServer":      `{"name":"DHCP 1","addressSpaceId":"lan"}`,
	"DhcpLeaseService/DeleteLeaseServer":      `{"serverId":"{leaseServer}"}`,
	"NetworkSignInService/RevokeSignInServer": `{"serverId":"{nps}"}`,
	"ScriptKeyService/CreateScriptKey":        `{"name": "Report", "notes": true}`,
	"ScriptKeyService/RevokeScriptKey":        `{"keyId": "{script}"}`,
	"ScriptKeyService/WakeScriptKey":          `{"keyId": "{yearly}"}`,

	"SettingsService/CreateSite":           `{"name": "Mill"}`,
	"SettingsService/UpdateSite":           `{"siteId": "{site}", "name": "Barn", "addressSpaceId": "lan"}`,
	"SettingsService/DeleteSite":           `{"siteId": "{site}"}`,
	"SettingsService/CreateAddressSpace":   `{"name": "Guests"}`,
	"SettingsService/UpdateAddressSpace":   `{"addressSpaceId": "{space}", "name": "Visitors"}`,
	"SettingsService/DeleteAddressSpace":   `{"addressSpaceId": "{space}"}`,
	"SettingsService/CreateRange":          `{"settings": {"eyeId": "east", "cidr": "10.0.7.0/24", "siteId": "hq", "addressSpaceId": "lan", "attached": {"interface": "eth7", "sweepMinutes": 10}}}`,
	"SettingsService/UpdateRange":          `{"rangeId": "{range}", "settings": {"eyeId": "east", "cidr": "10.0.0.0/24", "siteId": "hq", "addressSpaceId": "lan", "attached": {"interface": "eth0", "sweepMinutes": 20}}}`,
	"SettingsService/DeleteRange":          `{"rangeId": "{range}"}`,
	"SettingsService/CreateExclusion":      `{"cidr": "10.0.0.77", "addressSpaceId": "lan"}`,
	"SettingsService/UpdateExclusion":      `{"exclusionId": "{exclusion}", "cidr": "10.0.0.67", "addressSpaceId": "lan"}`,
	"SettingsService/DeleteExclusion":      `{"exclusionId": "{exclusion}"}`,
	"SettingsService/AddOwnedNetwork":      `{"cidr": "203.0.113.0/24"}`,
	"SettingsService/RemoveOwnedNetwork":   `{"cidr": "198.51.100.0/24"}`,
	"SettingsService/AddMacConvention":     `{"prefix": "02:00:5e:10"}`,
	"SettingsService/RemoveMacConvention":  `{"prefix": "02:00:5e:20"}`,
	"SettingsService/ConfirmClock":         `{"day": "{today}"}`,
	"SettingsService/SetDeletion":          `{"byAge": false}`, // only the owner can turn it on
	"SettingsService/AddWifiName":          `{"siteId": "hq", "vlan": 30, "name": "Guests"}`,
	"SettingsService/RemoveWifiName":       `{"siteId": "hq", "vlan": 30, "name": "Old guests"}`,
	"SettingsService/MarkVisitorNetwork":   `{"addressSpaceId": "lan", "cidr": "10.0.0.0/25", "vlans": [50]}`,
	"SettingsService/UpdateVisitorNetwork": `{"visitorNetworkId": "{visitors}", "scan": true}`,
	"SettingsService/UnmarkVisitorNetwork": `{"visitorNetworkId": "{visitors}"}`,
	"SettingsService/SetCommonPorts":       `{"siteId": "hq", "tcp": [22, 443]}`,
	"SettingsService/SetWholeBlocks":       `{"enabled": true}`,
	"SettingsService/SetRangeEveryPort":    `{"rangeId": "{range}", "off": true}`,
	"SettingsService/AllowDhcpServer":      `{"eyeId": "east", "interface": "eth0", "server": "10.0.0.254"}`,
	"SettingsService/RemoveDhcpServer":     `{"eyeId": "east", "interface": "eth0", "server": "10.0.0.253"}`,

	"EyeService/UpdateEye":             `{"eyeId": "east", "name": "Orient", "siteId": "hq", "routedAddressSpaceId": "lan"}`,
	"EyeService/RevokeEye":             `{"eyeId": "east"}`,
	"EyeService/CollectNow":            `{"eyeId": "east"}`,
	"EyeService/CreateEnrollmentToken": `{"siteId": "hq"}`,
	"EyeService/RevokeEnrollmentToken": `{"tokenId": "{token}"}`,

	"InfrastructureService/CreateInfrastructureDevice": `{"settings": {"name": "Attic", "address": "10.0.0.2", "port": 161, "siteId": "hq", "addressSpaceId": "lan", "pollerEyeId": "east", "profile": "auto"},
		"access": {"user": {"name": "reader", "authProtocol": "sha256", "authPassphrase": "correct horse", "privProtocol": "aes128", "privPassphrase": "battery staple"}}}`,
	"InfrastructureService/UpdateInfrastructureDevice":           `{"infrastructureDeviceId": "{switch}", "settings": {"name": "Center", "address": "10.0.0.1", "port": 161, "siteId": "hq", "addressSpaceId": "lan", "pollerEyeId": "east", "profile": "auto"}}`,
	"InfrastructureService/DeleteInfrastructureDevice":           `{"infrastructureDeviceId": "{switch}"}`,
	"InfrastructureService/TakeInfrastructureDeviceOutOfService": `{"infrastructureDeviceId": "{switch}"}`,
	"InfrastructureService/BringInfrastructureDeviceBack":        `{"infrastructureDeviceId": "{switch}"}`,
	"InfrastructureService/ApproveInfrastructureMac":             `{"infrastructureDeviceId": "{switch}", "mac": "00:00:5e:00:53:99"}`,
	"InfrastructureService/MarkInfrastructureDeviceReplaced":     `{"infrastructureDeviceId": "{switch}"}`,
	"InfrastructureService/ReadGearOverV2C":                      `{"managementNetworkId": "{oldgear}", "networkRevision": "{oldrevision}", "loginId": "{login3}", "choices": [{"ipAddress": "10.0.0.120", "mac": "00:00:5e:00:53:01", "eyeId": "east"}]}`,
	"InfrastructureService/RemoveInfrastructureMac":              `{"infrastructureDeviceId": "{switch}", "mac": "00:00:5e:00:53:88"}`,
	"InfrastructureService/TestInfrastructureDevice":             `{"infrastructureDeviceId": "{switch}"}`,
	"InfrastructureService/PollInfrastructureDevice":             `{"infrastructureDeviceId": "{switch}"}`,
	"SettingsService/DismissRangeOffer":                          `{"addressSpaceId": "lan", "cidr": "10.0.30.0/24"}`,
	"SettingsService/RestoreRangeOffer":                          `{"addressSpaceId": "lan", "cidr": "10.0.30.0/24"}`,
	"InfrastructureService/DismissInfrastructureSuggestion":      `{"suggestionId": "{suggestion}"}`,
	"InfrastructureService/RestoreInfrastructureSuggestion":      `{"suggestionId": "{suggestion}"}`,
	"InfrastructureService/CreateSnmpLogin":                      `{"name": "Annex", "access": {"community": {"community": "correct horse"}}}`,
	"InfrastructureService/UpdateSnmpLogin":                      `{"loginId": "{login}", "name": "Spare"}`,
	"InfrastructureService/PutSnmpLoginsTogether":                `{"infrastructureDeviceIds": ["{switch}"], "name": "Everywhere"}`,
	"InfrastructureService/CreateManagementNetwork":              `{"settings": {"cidr": "10.0.0.128/26", "addressSpaceId": "lan", "loginIds": ["{login2}"], "eyeIds": ["east"]}}`,
	"InfrastructureService/UpdateManagementNetwork":              `{"managementNetworkId": "{management}", "settings": {"cidr": "10.0.0.192/27", "addressSpaceId": "lan", "loginIds": ["{login2}", "{login}"], "eyeIds": ["east"]}}`,
	"InfrastructureService/AddManagementNetworks":                `{"loginId": "{login2}", "networks": [{"cidr": "10.0.9.0/28", "addressSpaceId": "lan"}]}`,
	"InfrastructureService/LeaveManagementNetworkAlone":          `{"managementNetworkId": "{management}", "alone": true}`,
	"InfrastructureService/StartAskingManagementNetwork":         `{"managementNetworkId": "{silent}"}`,
	"InfrastructureService/ReadGear":                             `{"managementNetworkId": "{management}", "networkRevision": "{revision}", "shortPassphrasesAccepted": true}`,
	"InfrastructureService/DeleteManagementNetwork":              `{"managementNetworkId": "{management}"}`,
	"InfrastructureService/DeleteSnmpLogin":                      `{"loginId": "{login}"}`,
	"InfrastructureService/CreateSingleSnmpLogin":                `{"name": "Printers", "access": {"community": {"community": "correct horse"}}}`,
	"InfrastructureService/UpdateSingleSnmpLogin":                `{"loginId": "{singleLogin}", "name": "Printers-2"}`,
	"InfrastructureService/DeleteSingleSnmpLogin":                `{"loginId": "{singleLogin}"}`,
	"InfrastructureService/TestSingleSnmp":                       `{"target": {"deviceId": "dev", "kind": "SINGLE_DEVICE_KIND_UPS", "addressSpaceId": "lan", "address": "10.0.0.9", "port": 161, "eyeId": "east", "loginId": "{singleLogin}"}}`,
	"InfrastructureService/SaveSingleSnmp":                       `{"target": {"deviceId": "dev", "kind": "SINGLE_DEVICE_KIND_UPS", "addressSpaceId": "lan", "address": "10.0.0.9", "port": 161, "eyeId": "east", "loginId": "{singleLogin}"}}`,
	"InfrastructureService/StopSingleSnmp":                       `{"deviceId": "dev"}`,

	"WorkerService/CreateWorker":      `{"name": "New", "addressSpaceIds": ["lan"]}`,
	"WorkerService/CreateWorkerToken": `{"workerId": "w-lan"}`,
	"WorkerService/UpdateWorker":      `{"workerId": "w-lan", "name": "Other", "addressSpaceIds": ["lan", "lab"]}`,
	"WorkerService/RevokeWorker":      `{"workerId": "w-lan"}`,
}

// needAnEye are the calls that can't end well without an eye that answers, or a provider of single sign-on.
var needAnEye = []string{"SignInSettingsService/StartSignInTest", "EyeService/CollectNow", "InfrastructureService/TestInfrastructureDevice", "InfrastructureService/PollInfrastructureDevice", "InfrastructureService/TestSingleSnmp"}

// changesInTable are the calls that change something, the way that they're written here.
func changesInTable() []string {
	var all []string
	for name, c := range calls {
		if c.changes {
			all = append(all, strings.TrimPrefix(name, "/panoptes.api.v1."))
		}
	}
	slices.Sort(all)
	return all
}

func newStage(t *testing.T, edit ...func(*Config)) *stage {
	t.Helper()
	d := dbtest.New(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureOn(t, d.App, append(edit, withKey(t), keepsSecrets(t), func(c *Config) { c.CA, c.ReturnURL, c.ReadsGear = ca, returnBase, true })...)
	f.networks()
	f.enrolled("acme", "east")
	f.staffed("lan")
	f.exec(`UPDATE workers SET checked_at = $1 WHERE org_id = 'acme' AND worker_id = 'w-lan'`, noon)
	// It's on, though nobody has decided that, so that saying yes is a change.
	f.exec(`UPDATE organizations SET whole_blocks = true WHERE org_id = 'acme'`)
	f.exec(`SELECT note_worker_blocks(nkey, true) FROM worker_keys WHERE org_id = 'acme' AND worker_id = 'w-lan' AND revoked_at IS NULL`)
	f.exec(`INSERT INTO deletion_settings (org_id, by_age, by_hand, set_at) VALUES ('acme', true, true, $1)`, noon)
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash, disabled_at) SELECT org_id, n, n, 'member', password_hash, now() FROM users, unnest(ARRAY['former', 'leaver']) n WHERE user_id = 'acme-member'`)
	f.linked("acme", "linked", "linked", "https://login.example.com/realms/acme", "sub-1")
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) SELECT org_id, 'second', 'second', 'admin', password_hash FROM users WHERE user_id = 'acme-admin'`)
	f.device("acme", "dev", "active")
	f.bind("acme", "dev", "lan", "10.0.0.9", noon.Add(-time.Hour), "", time.Time{})
	f.device("acme", "spare", "active")
	f.device("acme", "off", "active")
	f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', 'off', 'dhcp', 'Kiln', $1, $1)`, noon)
	f.exec(`INSERT INTO device_block_state (org_id, device_id, address_space_id, harm_count, blocked_off, blocked_reason) VALUES ('acme', 'off', 'lan', 3, true, 'harm_suspected')`)
	public := d.Vulndata(t)
	for _, cve := range []string{"CVE-2024-0001", "CVE-2024-0002"} {
		if _, err := public.Exec(t.Context(), `INSERT INTO vuln_cves (cve_id, published_at, modified_at, status, description, severity, cwes, links, configurations, match_hash)
			VALUES ($1, now(), now(), 'Analyzed', 'x', 'high', '{}', '{}', '[]', '')`, cve); err != nil {
			t.Fatal(err)
		}
	}
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, product, version, service, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'lan', '10.0.0.9', 'tcp', 80, 1, 'dev', 'Web', '1.4', '', 'w-lan', $1, $1, $1)`, noon)
	f.exec(`INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, evidence, first_matched_at)
		SELECT 'acme', 'lan', '10.0.0.9', 'tcp', 80, 'CVE-2024-000' || n, 'likely', '{}', '', 'x', '{}', 'x', $1 FROM generate_series(1, 2) n`, noon)
	f.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, system_name, capabilities, addresses, first_seen, last_seen)
		VALUES ('acme', 'east', 'eno2', 'lldp', 'Below', '1', 'Below', '{bridge}', '{10.0.0.3}', $1, $1)`, f.clock.now().Add(-time.Hour))

	b := f.as("acme-admin")
	saved := func(name string) string {
		return call(t, b.saved().CreateSavedSearch, &apiv1.CreateSavedSearchRequest{Settings: &apiv1.SavedSearchSettings{Name: name, Query: "port:22", Shared: true}}).GetSearch().GetSavedSearchId()
	}
	s := &stage{fixture: f, db: d, admin: b, logged: []string{}, ids: map[string]string{"search": saved("SSH"), "watched": saved("Watched"), "tracked": saved("Tracked")}}
	call(t, b.trends().TrackSearch, &apiv1.TrackSearchRequest{SavedSearchId: s.ids["tracked"]})
	f.exec(`INSERT INTO sign_on_waiting (org_id, waiting_id, issuer, subject, username, name, email, email_confirmed, first_seen, last_seen)
		SELECT 'acme', id, 'https://login.example.com/realms/acme', id, 'robin', '', '', false, $1, $1 FROM unnest(ARRAY['waits', 'waits-too']) id`, f.clock.now())
	f.exec(`INSERT INTO sign_on_providers (org_id, provider_id, issuer, from_files) VALUES ('acme', 'login', 'https://login.example.com/realms/acme', false)`)
	f.exec(`INSERT INTO sign_on_links (org_id, session_id, issuer, subject, username, name, email, email_confirmed, expires_at, provider_id, provider_revision)
		SELECT org_id, session_id, 'https://login.example.com/realms/acme', 'sub-admin', '', '', '', false, $1, 'login', 1 FROM sessions WHERE user_id = 'acme-admin'`, f.clock.now().Add(100*time.Hour))
	s.ids["batch"] = call(t, b.devices().UpdateDevices, &apiv1.UpdateDevicesRequest{DeviceIds: []string{"spare"}, Change: &apiv1.UpdateDevicesRequest_Known{Known: true}}).GetBatchId()
	s.ids["tagrule"] = call(t, b.tagRules().CreateTagRule, &apiv1.CreateTagRuleRequest{Settings: &apiv1.TagRuleSettings{Tag: "industrial", Query: "port:502", Enabled: true}}).GetRule().GetTagRuleId()
	set := b.settings()
	s.ids["today"] = time.Now().UTC().Format(time.DateOnly)
	s.ids["site"] = call(t, set.CreateSite, &apiv1.CreateSiteRequest{Name: "Annex", AddressSpaceId: "lan"}).GetSite().GetSiteId()
	s.ids["space"] = call(t, set.CreateAddressSpace, &apiv1.CreateAddressSpaceRequest{Name: "Spare"}).GetAddressSpace().GetAddressSpaceId()
	s.ids["range"] = call(t, set.CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "eth0", "10.0.0.0/24")}).GetRange().GetRangeId()
	s.ids["exclusion"] = call(t, set.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "10.0.0.66", AddressSpaceId: "lan"}).GetExclusion().GetExclusionId()
	s.ids["visitors"] = call(t, set.MarkVisitorNetwork, &apiv1.MarkVisitorNetworkRequest{AddressSpaceId: "lan", Cidr: "10.0.0.128/25"}).GetNetwork().GetVisitorNetworkId()
	call(t, set.AddOwnedNetwork, &apiv1.AddOwnedNetworkRequest{Cidr: "198.51.100.0/24"})
	call(t, set.AddMacConvention, &apiv1.AddMacConventionRequest{Prefix: "02:00:5e:20"})
	call(t, set.AddWifiName, &apiv1.AddWifiNameRequest{SiteId: "hq", Vlan: 30, Name: "Old guests"})
	call(t, set.AllowDhcpServer, &apiv1.AllowDhcpServerRequest{EyeId: "east", Interface: "eth0", Server: "10.0.0.253"})
	s.ids["switch"] = call(t, b.infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.1"), Access: v3("reader")}).GetDevice().GetInfrastructureDeviceId()
	call(t, b.infrastructure().ApproveInfrastructureMac, &apiv1.ApproveInfrastructureMacRequest{InfrastructureDeviceId: s.ids["switch"], Mac: "00:00:5e:00:53:88"})
	s.ids["login"] = call(t, b.infrastructure().CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Old", Access: v3("other")}).GetLogin().GetLoginId()
	s.ids["login2"] = call(t, b.infrastructure().CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Gear", Access: v3("gear")}).GetLogin().GetLoginId()
	s.ids["singleLogin"] = call(t, b.infrastructure().CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{Name: "UPS", Access: v3("ups-ro")}).GetLogin().GetLoginId()
	s.ids["management"] = call(t, b.infrastructure().CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: &apiv1.ManagementNetworkSettings{
		Cidr: "10.0.0.192/27", AddressSpaceId: "lan", LoginIds: []string{s.ids["login2"]}, EyeIds: []string{"east"},
	}}).GetNetwork().GetManagementNetworkId()
	s.ids["login3"] = call(t, b.infrastructure().CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Old gear", Access: v2c("made-up", nil)}).GetLogin().GetLoginId()
	s.ids["oldgear"] = call(t, b.infrastructure().CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: &apiv1.ManagementNetworkSettings{
		Cidr: "10.0.0.112/28", AddressSpaceId: "lan", LoginIds: []string{s.ids["login3"]}, EyeIds: []string{"east"},
	}}).GetNetwork().GetManagementNetworkId()
	s.oldGear("oldgear", "10.0.0.120")
	s.ids["oldrevision"] = call(t, b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: s.ids["oldgear"]}).GetNetworkRevision()
	s.ids["silent"] = call(t, b.infrastructure().CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: &apiv1.ManagementNetworkSettings{
		Cidr: "10.0.0.224/27", AddressSpaceId: "lan", LoginIds: []string{s.ids["login2"]}, EyeIds: []string{"east"},
	}}).GetNetwork().GetManagementNetworkId()
	s.ids["revision"] = call(t, b.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: s.ids["management"]}).GetNetworkRevision()
	s.exec(`UPDATE management_networks SET asks = false WHERE management_network_id = $1`, s.ids["silent"]) // from before eyes asked
	s.ids["suggestion"] = call(t, b.infrastructure().ListInfrastructureSuggestions, &apiv1.ListInfrastructureSuggestionsRequest{}).GetSuggestions()[0].GetSuggestionId()
	for id, name := range map[string]string{"draft": "Old directory", "draft2": "Tested directory", "draft3": "Deleted directory"} {
		s.ids[id] = call(t, b.signInSettings().CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Secret: "correct horse", Settings: ldapSettings(name, "ldap.invalid")}).GetDraft().GetDraftId()
	}
	// Without an owner, nothing can be turned on. It's somebody whom no test changes, because nobody can.
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash, owner) SELECT org_id, 'keeper', 'keeper', 'admin', password_hash, true FROM users WHERE user_id = 'acme-admin'`)
	// One that has passed its test, and three directories, as if each had been turned on.
	s.ids["provider"] = call(t, b.signInSettings().CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Secret: "correct horse", Settings: &apiv1.SignInDraftSettings{Name: "Company login", Kind: &apiv1.SignInDraftSettings_Oidc{Oidc: &apiv1.OidcSettings{Preset: apiv1.OidcSettings_PRESET_OTHER, Issuer: "https://login.invalid", ClientId: "panoptes"}}}}).GetDraft().GetDraftId()
	f.exec(`UPDATE sign_on_provider_drafts SET tested_revision = 1, passed = true, test_id = 'first', tested_at = $2 WHERE draft_id = $1`, s.ids["provider"], f.clock.now())
	s.ids["ready"] = call(t, b.signInSettings().CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Secret: "correct horse", Settings: ldapSettings("Ready directory", "ldap.invalid")}).GetDraft().GetDraftId()
	f.exec(`UPDATE sign_on_drafts SET tested_revision = 1, proved_revision = 1, passed = true, tested_at = $2, directory = 'ready' WHERE draft_id = $1`, s.ids["ready"], f.clock.now())
	for id, name := range map[string]string{"directory": "Edited", "directory2": "Busy", "directory3": "Unused"} {
		s.ids[id] = "dir-" + strings.ToLower(name)
		sealed, err := f.srv.directoryBox().Seal([]byte("correct horse"), "acme", s.ids[id])
		if err != nil {
			t.Fatal(err)
		}
		f.exec(`INSERT INTO sign_on_providers (org_id, provider_id, issuer, from_files, created_at, kind, name, config, secret, off_since)
			SELECT 'acme', $1, 'ldap:' || $1, false, $2, 'ldap', $3, config, $4, CASE WHEN $3 = 'Unused' THEN $2::timestamptz END FROM sign_on_drafts WHERE draft_id = $5`, s.ids[id], noon, name, sealed, s.ids["ready"])
	}
	s.ids["channel"] = call(t, b.notifications().CreateChannel, &apiv1.CreateChannelRequest{Settings: webhookSettings("Pager"), Secret: hookSecret}).GetChannel().GetChannelId()
	s.ids["rule"] = call(t, b.rules().CreateAlertRule, &apiv1.CreateAlertRuleRequest{Settings: &apiv1.AlertRuleSettings{
		Name: "Rule", SavedSearchId: s.ids["watched"], Mode: apiv1.AlertRuleMode_ALERT_RULE_MODE_NEW, Enabled: true,
	}}).GetRule().GetAlertRuleId()
	s.ids["reservation"] = call(t, b.addresses().ReserveAddresses, &apiv1.ReserveAddressesRequest{RangeId: s.ids["range"], First: "10.0.0.210", Purpose: "Old rack"}).GetReservation().GetReservationId()
	f.bind("acme", "dev", "lan", "10.0.0.77", daysAgo(200), "absent", daysAgo(100))
	s.ids["key"] = call(t, b.keys().CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: "DNS", AddressSpaceIds: []string{"lan"}}).GetKey().GetKeyId()
	s.ids["script"] = call(t, b.scripts().CreateScriptKey, &apiv1.CreateScriptKeyRequest{Name: "Backup"}).GetKey().GetKeyId()
	s.ids["leaseServer"] = call(t, b.dhcpLeases().CreateLeaseServer, &apiv1.CreateLeaseServerRequest{Name: "DHCP 2", AddressSpaceId: "lan"}).GetServerId()
	s.ids["npsDelete"] = call(t, b.networkSignIns().CreateSignInServer, &apiv1.CreateSignInServerRequest{Name: "North"}).GetServerId()
	s.ids["nps"] = call(t, b.networkSignIns().CreateSignInServer, &apiv1.CreateSignInServerRequest{Name: "West"}).GetServerId()
	for id, name := range map[string]string{"compSource": "Main AD", "compReady": "Ready AD", "compDelete": "Old AD"} {
		s.ids[id] = call(t, b.directoryComputers().CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
			Secret: "correct horse",
			Settings: &apiv1.DirectoryComputerSourceSettings{
				Name: name, Servers: []string{"ldap.invalid"}, ServiceAccount: "cn=reader,dc=example,dc=com", Base: "ou=computers,dc=example,dc=com",
			},
		}).GetSource().GetSourceId()
	}
	f.exec(`UPDATE directory_computer_sources SET enabled = true WHERE source_id = $1`, s.ids["compSource"])
	f.exec(`UPDATE directory_computer_sources SET turned_off = true WHERE source_id = $1`, s.ids["compReady"])
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '02:00:5e:00:53:77', 'dev')`)
	f.exec(`INSERT INTO signin_seen (org_id, server_id, mac, kind, identity_key, account, first_at, last_at, whole, policies)
		VALUES ('acme', $1, '02:00:5e:00:53:77', 'person', 'S-1-5-21-1-2-3-9', 'EXAMPLE\copier', now(), now(), true, '{"Own": "2026-12-22"}'),
		       ('acme', $1, '02:00:5e:00:53:77', 'hint', '', 'PC-9$', now(), now(), true, '{}')`, s.ids["nps"])
	f.exec(`INSERT INTO signin_days (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider)
		VALUES ('acme', $1, '02:00:5e:00:53:77', 'person', 'S-1-5-21-1-2-3-9', 'Own', now(), now(), now(), 1, 1, 1, 'EXAMPLE\copier', '', '', '', '', '')`, s.ids["nps"])
	s.ids["yearly"] = call(t, b.scripts().CreateScriptKey, &apiv1.CreateScriptKeyRequest{Name: "Yearly"}).GetKey().GetKeyId()
	s.ids["token"] = call(t, b.eyes().CreateEnrollmentToken, &apiv1.CreateEnrollmentTokenRequest{For: &apiv1.CreateEnrollmentTokenRequest_SiteId{SiteId: "hq"}}).GetToken().GetTokenId()
	s.ids["suppression"] = call(t, b.vulnerabilities().SuppressVulnerability, &apiv1.SuppressVulnerabilityRequest{
		DeviceId: "dev", CveId: "CVE-2024-0001", Reason: apiv1.SuppressionReason_SUPPRESSION_REASON_ACCEPTED,
	}).GetSuppression().GetSuppressionId()
	// No range waits here until all of its devices have been scanned, or else none could be tried on every port.
	if _, err := s.db.Owner(t).Exec(t.Context(), `UPDATE ranges SET whole_blocks_override = true WHERE org_id = 'acme'`); err != nil {
		t.Fatal(err)
	}
	s.decided()
	s.ids["deleteRevision"] = call(t, b.devices().PreviewDeletion, &apiv1.PreviewDeletionRequest{DeviceId: "dev"}).GetOwnershipRevision()
	return s
}

// try makes one of the changes.
func (s *stage) try(b *browser, name string) (status int, code string) {
	s.t.Helper()
	body := changesToTry[name]
	if name == "UserService/BecomeOwner" && s.text(`SELECT count(link_issuer)::text FROM users WHERE user_id = 'acme-admin'`) == "0" {
		body = `{}` // whoever has a password keeps it
	}
	return s.make(b, name, body)
}

// make is try with another request.
func (s *stage) make(b *browser, name, body string) (status int, code string) {
	s.t.Helper()
	for what, id := range s.ids {
		body = strings.ReplaceAll(body, "{"+what+"}", id)
	}
	if name == "UserService/BecomeOwner" { // the only change that takes an installation without one
		s.exec(`UPDATE users SET owner = false WHERE user_id = 'keeper'`)
	}
	return b.post("/panoptes.api.v1."+name, body, nil)
}

// delivers says that every alert has arrived, as the notifier would. Whoever tests a channel waits for it.
func (s *stage) delivers() {
	ctx, cancel := context.WithCancel(s.t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			_, _ = s.pool.Exec(ctx, `UPDATE alert_deliveries SET state = 'delivered', next_at = NULL, attempts = 1, finished_at = now() WHERE state = 'waiting'`)
			time.Sleep(20 * time.Millisecond)
		}
	}()
	s.t.Cleanup(func() { cancel(); <-done })
}

// everything is a hash of what's in the database, by table. It leaves out who can sign in and who did,
// which the tests change themselves, and what's on its way to other processes.
func (s *stage) everything() map[string]string {
	s.t.Helper()
	rows, _ := s.pool.Query(s.t.Context(), `SELECT c.relname FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') AND NOT c.relispartition
		AND has_table_privilege(c.oid, 'SELECT') AND c.relname NOT IN ('users', 'sessions', 'sign_on_links', 'outbox')`)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		s.t.Fatal(err)
	}
	for i, table := range tables {
		tables[i] = `SELECT '` + table + `', count(*) || ' ' || md5(coalesce(string_agg(t::text, ' ' ORDER BY t::text), '')) FROM ` + pgx.Identifier{table}.Sanitize() + ` t`
		if table == "audit_log" {
			tables[i] += ` WHERE action <> 'user.signed_in'`
		}
	}
	rows, _ = s.pool.Query(s.t.Context(), strings.Join(tables, " UNION ALL "))
	all := map[string]string{}
	var table, hash string
	if _, err := pgx.ForEachRow(rows, []any{&table, &hash}, func() error { all[table] = hash; return nil }); err != nil {
		s.t.Fatal(err)
	}
	return all
}

// entries are what's new in the log of changes, without what anybody can count on: who did it, and from where.
func (s *stage) entries() (out []string) {
	s.t.Helper()
	rows, _ := s.pool.Query(s.t.Context(), `SELECT entry_id, action || ' ' || object_kind || ' ' || object_id || ' "' || object_name || '" ' || details, actor_kind || ' ' || actor_id || ' from ' || client FROM audit_log WHERE entry_id <> ALL ($1) ORDER BY entry_id`, s.logged)
	var id, line, who string
	if _, err := pgx.ForEachRow(rows, []any{&id, &line, &who}, func() error {
		s.logged = append(s.logged, id)
		for what, id := range s.ids {
			line = strings.ReplaceAll(line, id, "{"+what+"}")
		}
		if who != "user acme-admin from 127.0.0.1" {
			line = who + ": " + line
		}
		out = append(out, line)
		return nil
	}); err != nil {
		s.t.Fatal(err)
	}
	return out
}

// inOrder are all changes, so that each can be made after those before it: what's needed is only taken
// away in the end.
func inOrder() []string {
	verbs := []string{"Read", "Create", "Update", "Scan", "Set", "Add", "Track", "Suppress", "Test", "Poll", "Take", "Bring", "Approve", "Put", "Collect", "Cancel", "Dismiss", "Restore", "Keep", "Merge", "Undo", "Split", "Reset", "Retry", "Let", "Turn", "Enable", "Untrack", "Unsuppress", "Leave", "Remove", "Replace", "Delete", "Disable", "Revoke", "Change", "Confirm", "Become", "Sign"}
	rank := func(name string) int {
		_, method, _ := strings.Cut(name, "/")
		method = strings.NewReplacer("Unmark", "Remove", "MarkInfrastructureDeviceReplaced", "Replace", "Mark", "Add", "SetRangeEveryPort", "EnableRangeEveryPort").Replace(method)
		return slices.IndexFunc(verbs, func(verb string) bool { return strings.HasPrefix(method, verb) })
	}
	all := changesInTable()
	slices.SortStableFunc(all, func(a, b string) int { return rank(a) - rank(b) })
	return all
}

// Every call that changes something is tried here. Whoever adds one adds a line to changesToTry.
func TestEveryChangeIsTried(t *testing.T) {
	t.Parallel()
	allTried(t, "changesToTry in internal/api/changes_integration_test.go", changesInTable(), slices.Collect(maps.Keys(changesToTry)))
}

// Somebody whose role is taken away, or who's shut out, while a call of theirs is on its way: whatever it
// is, nothing comes of it.
func TestIntegrationEveryChangeAsksAgain(t *testing.T) {
	t.Parallel()
	s := newStage(t)
	s.srv.signIns = newLimiter(1000, time.Minute, s.clock.now)
	before := s.everything()
	for _, name := range changesInTable() {
		for _, step := range []struct{ what, change, undo, code string }{
			{"disabled", `WITH s AS (DELETE FROM sessions WHERE user_id = 'acme-admin') UPDATE users SET disabled_at = now() WHERE user_id = 'acme-admin'`, `UPDATE users SET disabled_at = NULL WHERE user_id = 'acme-admin'`, "unauthenticated"},
			{"signed out everywhere", `WITH s AS (DELETE FROM sessions WHERE user_id = 'acme-admin') UPDATE users SET username = username WHERE user_id = 'acme-admin'`, ``, "unauthenticated"},
			{"without the role", `UPDATE users SET role = 'member' WHERE user_id = 'acme-admin'`, `UPDATE users SET role = 'admin' WHERE user_id = 'acme-admin'`, "permission_denied"},
		} {
			if step.code == "permission_denied" && calls["/panoptes.api.v1."+name].least < admins {
				continue // a member may do that
			}
			b := s.as("acme-admin")
			var status int
			var code string
			if err := s.meanwhile(step.change, nil, func() error { status, code = s.try(b, name); return nil }); err != nil {
				t.Fatal(err)
			}
			// Whose password was being checked doesn't get to know why it isn't right.
			if code != step.code && (name != "SessionService/ChangePassword" || code != "permission_denied") {
				t.Errorf("%s, %s: %d %s, want %s", name, step.what, status, code, step.code)
			}
			if step.undo != "" {
				s.exec(step.undo)
			}
		}
		for table, now := range s.everything() {
			if was := before[table]; now != was {
				t.Errorf("%s has changed %s: %s, and it was %s", name, table, now, was)
				before[table] = now
			}
		}
	}
}

// notTriedAgain are the changes about eyes, gear and settings that aren't tried again. None of them writes the config of an eye.
var notTriedAgain = []string{
	"SettingsService/AllowDhcpServer", "SettingsService/RemoveDhcpServer", "SettingsService/SetCommonPorts", "EyeService/CreateEnrollmentToken", "EyeService/RevokeEnrollmentToken",
	"EyeService/CollectNow", "InfrastructureService/TestInfrastructureDevice", "InfrastructureService/PollInfrastructureDevice",
}

// Ingest can have locks in another order than a change of the settings. If Postgres ends the change for that, it's tried again. The first
// time must leave nothing behind that the second one trips over, including any extra rows in the log. So each is ended here when
// it's nearly done.
func TestIntegrationEveryChangeIsTriedAgain(t *testing.T) {
	t.Parallel()
	s := newStage(t)
	s.delivers()
	s.exec(`INSERT INTO alerts (org_id, alert_id, type, created_at, content) VALUES ('acme', 'late', 'alert', $1, '{}')`, noon)
	s.exec(`INSERT INTO alert_deliveries (org_id, alert_id, channel_id, target, created_at, state, queued_at, finished_at) VALUES ('acme', 'late', $1, '', $2, 'failed', $2, $2)`, s.ids["channel"], noon)
	s.owner(`CREATE SEQUENCE tries; CREATE FUNCTION waits_for_another() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN
		IF nextval('public.tries') = 1 THEN RAISE EXCEPTION 'deadlock detected' USING ERRCODE = '40P01'; END IF; RETURN NEW; END $$;
		CREATE TRIGGER waits_for_another BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION waits_for_another()`)
	s.entries()
	again := 0
	for _, name := range inOrder() {
		service, _, _ := strings.Cut(name, "/")
		if service == "SessionService" {
			continue // these end the session that the rest is made with
		}
		s.owner(`ALTER SEQUENCE tries RESTART`)
		status, code := s.try(s.admin, name)
		var tries int
		if err := s.db.Owner(t).QueryRow(t.Context(), `SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM tries`).Scan(&tries); err != nil {
			t.Fatal(err)
		}
		rows := s.entries()
		switch {
		case tries == 0: // it hasn't come to a row, as if there's no eye
		case tries == 1:
			if (service == "SettingsService" || service == "InfrastructureService" || service == "EyeService") && !slices.Contains(notTriedAgain, name) {
				t.Errorf("%s isn't tried again: %d %s", name, status, code)
			}
			s.try(s.admin, name) // the others need it
			s.entries()
		case status != http.StatusOK && (!slices.Contains(needAnEye, name) || code != "unavailable"):
			t.Errorf("%s, the second time: %d %s", name, status, code)
		case len(rows) != 1+strings.Count(rowsOfChanges[name], "\n"): // confirming the clock writes one row per organization
			t.Errorf("%s, the second time: the log has %q", name, rows)
		default:
			again++
		}
	}
	if again < 40 {
		t.Errorf("only %d were tried again, so this says little", again)
	}
}
