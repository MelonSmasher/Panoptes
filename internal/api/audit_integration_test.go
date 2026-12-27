//go:build integration

package api

import (
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// rowsOfChanges is what the log has about each of changesToTry, made in the order of inOrder.
var rowsOfChanges = map[string]string{
	"TagRuleService/CreateTagRule":                          `tag_rule.created tag_rule * "Plant" {"tag": "Plant", "enabled": "yes"}`,
	"TagRuleService/UpdateTagRule":                          `tag_rule.changed tag_rule {tagrule} "industrial" {"query": true, "enabled": ["yes", "no"]}`,
	"TagRuleService/DeleteTagRule":                          `tag_rule.deleted tag_rule {tagrule} "industrial" {"tag": "industrial", "enabled": "no"}`,
	"TagRuleService/SetTagRuleException":                    `device.tag_declined device dev "Till" {"tag": "industrial"}`,
	"AlertRuleService/CreateAlertRule":                      `alert_rule.created alert_rule * "New" {"mode": "new", "name": "New", "search": "Watched", "enabled": "yes", "repeat_hours": "24"}`,
	"EyeService/CreateEnrollmentToken":                      `enrollment_token.created enrollment_token * "" {"site": "acme HQ", "until": "<time>"}`,
	"InfrastructureService/CreateInfrastructureDevice":      `switch.added switch * "Attic" {"eye": "acme East", "name": "Attic", "port": "161", "site": "acme HQ", "snmp": "v3", "address": "10.0.0.2", "profile": "auto", "address_space": "acme LAN", "topology_minutes": "0", "neighbors_minutes": "0", "forwarding_minutes": "0"}`,
	"LookupKeyService/CreateLookupKey":                      `lookup_key.created lookup_key * "Firewall" {"per_minute": "6000", "address_spaces": {"added": 1, "removed": 0}}`,
	"SignInSettingsService/CreateSignInDraft":               `sign_in_draft.created sign_in_draft * "Directory" {"kind": "openldap", "name": "Directory", "tries": "3", "servers": {"added": 1, "removed": 0}, "start_tls": "no", "quiet_minutes": "31"}`,
	"SignInSettingsService/UpdateSignInDraft":               `sign_in_draft.changed sign_in_draft {draft} "Old directory" {"name": ["Old directory", "Renamed"]}`,
	"SignInSettingsService/DeleteSignInDraft":               `sign_in_draft.deleted sign_in_draft {draft3} "Deleted directory" {"kind": "openldap", "name": "Deleted directory", "tries": "3", "servers": {"added": 0, "removed": 1}, "start_tls": "no", "quiet_minutes": "31"}`,
	"SignInSettingsService/TurnOnDirectory":                 `directory.turned_on directory * "Ready directory" {"kind": "openldap", "name": "Ready directory", "tries": "3", "servers": {"added": 1, "removed": 0}, "start_tls": "no", "quiet_minutes": "31"}`,
	"SignInSettingsService/EditDirectory":                   `sign_in_draft.created sign_in_draft * "Edited" {"kind": "openldap", "name": "Edited", "tries": "3", "servers": {"added": 1, "removed": 0}, "start_tls": "no", "quiet_minutes": "31"}`,
	"SignInSettingsService/TurnOffDirectory":                `directory.turned_off directory {directory2} "Busy" {"sessions": "0"}`,
	"SignInSettingsService/RemoveDirectory":                 `directory.removed directory {directory3} "Unused" {"kind": "openldap", "name": "Unused", "tries": "3", "servers": {"added": 0, "removed": 1}, "start_tls": "no", "quiet_minutes": "31"}`,
	"SignInSettingsService/TestSignInDraft":                 `sign_in_draft.tested sign_in_draft {draft2} "Tested directory" {}`,
	"SignInSettingsService/StartSignInTest":                 `sign_in_draft.tested sign_in_draft {provider} "Company login" {}`,
	"NotificationService/CreateChannel":                     `channel.created channel * "Hook" {"url": "https://hooks.example.com", "kind": "webhook", "name": "Hook", "enabled": "yes"}`,
	"SavedSearchService/CreateSavedSearch":                  `search.shared search * "Printers" {}`,
	"SettingsService/CreateAddressSpace":                    `address_space.created address_space * "Guests" {}`,
	"SettingsService/CreateExclusion":                       `exclusion.created exclusion * "10.0.0.77/32" {"network": "10.0.0.77/32", "address_space": "acme LAN"}`,
	"SettingsService/CreateRange":                           `range.created range * "10.0.7.0/24" {"eye": "acme East", "site": "acme HQ", "network": "10.0.7.0/24", "interface": "eth7", "port_scan": "yes", "ask_minutes": "0", "reverse_dns": "no", "address_space": "acme LAN", "sweep_minutes": "10", "refresh_minutes": "0", "ipv6_probe_minutes": "0", "packets_per_second": "0", "neighbor_table_minutes": "0"}`,
	"SettingsService/CreateSite":                            `site.created site * "Mill" {"name": "Mill", "address_space": "Mill"}`,
	"UserService/CreateUser":                                `user.created user * "kim" {"role": "member"}`,
	"WorkerService/CreateWorker":                            `worker.created worker * "New" {"name": "New", "address_spaces": {"added": 1, "removed": 0}}`,
	"WorkerService/CreateWorkerToken":                       `worker.token_created worker w-lan "Scanner lan" {"until": "<time>"}`,
	"AlertRuleService/UpdateAlertRule":                      `alert_rule.changed alert_rule {rule} "Rule" {"name": ["Rule", "Changed"], "enabled": ["yes", "no"]}`,
	"DeviceService/UpdateDevice":                            `device.changed device dev "Till" {"tag": ["", "shop"], "name": ["", "Till"], "known": ["", "yes"]}`,
	"DeviceService/UpdateDevices":                           `devices.tagged devices * "Sale" {"devices": "2"}`,
	"DeviceService/UndoUpdateDevices":                       `devices.change_undone devices {batch} "" {"was": "known", "devices": "1"}`,
	"EyeService/UpdateEye":                                  `eye.changed eye east "acme East" {"name": ["acme East", "Orient"]}`,
	"InfrastructureService/UpdateInfrastructureDevice":      `switch.changed switch {switch} "Core" {"name": ["Core", "Center"]}`,
	"NotificationService/UpdateChannel":                     `channel.changed channel {channel} "Pager" {"name": ["Pager", "Other"], "enabled": ["yes", "no"]}`,
	"SavedSearchService/UpdateSavedSearch":                  `search.changed search {search} "SSH" {"query": true}`,
	"ScanService/SetOwnPort":                                `device.port_own device dev "Till" {"port": "udp/53"}`,
	"ScanService/AllowVncPictures":                          `device.vnc_pictures_on device dev "10.0.0.9" {}`,
	"ScanService/AllowCameraPictures":                       `device.camera_pictures_on device dev "10.0.0.9" {}`,
	"ScanService/UpdatePictureSettings":                     `camera_pictures.on camera_pictures cameras "Pictures of cameras" {}`,
	"ScanService/UpdateScanSettings":                        `device.scans_changed device dev "Till" {"every_hours": ["0", "48"]}`,
	"SettingsService/UpdateAddressSpace":                    `address_space.changed address_space {space} "Spare" {"name": ["Spare", "Visitors"]}`,
	"SettingsService/UpdateExclusion":                       `exclusion.changed exclusion {exclusion} "10.0.0.66/32" {"network": ["10.0.0.66/32", "10.0.0.67/32"]}`,
	"SettingsService/UpdateRange":                           `range.changed range {range} "10.0.0.0/24" {"ask_minutes": ["15", "0"], "listens_for": {"added": 0, "removed": 9}, "reverse_dns": ["yes", "no"], "sweep_minutes": ["30", "20"], "refresh_minutes": ["5", "0"], "ipv6_probe_minutes": ["30", "0"], "neighbor_table_minutes": ["5", "0"]}`,
	"SettingsService/UpdateSite":                            `site.changed site {site} "Annex" {"name": ["Annex", "Barn"]}`,
	"WorkerService/UpdateWorker":                            `worker.changed worker w-lan "Scanner lan" {"name": ["Scanner lan", "Other"], "address_spaces": {"added": 1, "removed": 0}}`,
	"NotificationService/SetSubscriptions":                  `trigger.changed trigger new_device "New device" {"limits": true, "channels": {"added": 1, "removed": 0}}`,
	"SettingsService/SetCommonPorts":                        `site.common_ports_changed site hq "acme HQ" {"tcp": {"added": 2, "removed": 0}, "own_list": ["no", "yes"]}`,
	"SettingsService/SetWholeBlocks":                        `installation.whole_blocks_changed installation acme "Every TCP port" {"enabled": ["", "yes"]}`,
	"SettingsService/SetRangeEveryPort":                     `range.every_port_off range {range} "10.0.0.0/24" {}`,
	"UserService/SetUserRole":                               `user.role_changed user acme-member "acme-member" {"role": ["member", "viewer"]}`,
	"SettingsService/AddOwnedNetwork":                       `owned_network.added owned_network 203.0.113.0/24 "203.0.113.0/24" {}`,
	"SettingsService/AddMacConvention":                      `mac_convention.added mac_convention 02:00:5e:10 "02:00:5e:10" {}`,
	"SettingsService/SetDeletion":                           `old_devices.off old_devices old_devices "Old devices" {}`,
	"SettingsService/ConfirmClock":                          "nobody  from : clock.confirmed clock {today} \"{today}\" {}\nclock.confirmed clock {today} \"{today}\" {}",
	"SettingsService/RemoveMacConvention":                   `mac_convention.removed mac_convention 02:00:5e:20 "02:00:5e:20" {}`,
	"AddressService/ReserveAddresses":                       `address.reserved address * "10.0.0.200 to 10.0.0.203" {}`,
	"AddressService/CancelReservation":                      `address.reservation_canceled address {reservation} "10.0.0.210" {}`,
	"AddressService/SetDhcpPart":                            `address.dhcp_part_set address {range} "10.0.0.0/24" {"dhcp": ["unknown", "10.0.0.100 to 10.0.0.199"]}`,
	"AddressService/SetAllReachable":                        `address.all_reachable_said address {range} "10.0.0.0/24" {}`,
	"AddressService/LetGoOfAddress":                         `address.let_go address 10.0.0.77 "10.0.0.77" {}`,
	"SettingsService/AddWifiName":                           `wifi_name.added wifi_name Guests "Guests" {"site": "acme HQ", "vlan": "30"}`,
	"SettingsService/RemoveWifiName":                        `wifi_name.removed wifi_name Old guests "Old guests" {"site": "acme HQ", "vlan": "30"}`,
	"TrendService/TrackSearch":                              `search.tracked search {search} "SSH" {"filters": {"added": 1, "removed": 0}}`,
	"VulnerabilityService/SuppressVulnerability":            `device.vulnerability_suppressed device dev "Till" {"reason": "accepted", "vulnerability": "CVE-2024-0002"}`,
	"InfrastructureService/TestInfrastructureDevice":        `switch.tested switch {switch} "Center" {}`,
	"NotificationService/TestChannel":                       `channel.tested channel {channel} "Other" {}`,
	"NotificationService/RetryDeliveries":                   `channel.retried channel {channel} "Other" {"deliveries": "1"}`,
	"InfrastructureService/PollInfrastructureDevice":        `switch.polled switch {switch} "Center" {}`,
	"EyeService/CollectNow":                                 `eye.asked_to_collect eye east "Orient" {}`,
	"ScanService/ScanNow":                                   `device.scan_requested device dev "Till" {}`,
	"ScanService/AllowAllPorts":                             `device.all_ports_allowed device off "Kiln" {}`,
	"ScanService/ScanAllPorts":                              `device.scan_all_ports_requested device dev "Till" {}`,
	"ScanService/CancelScan":                                `device.scan_cancelled device dev "Till" {}`,
	"SettingsService/DismissRangeOffer":                     `range_offer.dismissed range_offer 10.0.30.0/24 "10.0.30.0/24" {"address_space": "acme LAN"}`,
	"SettingsService/RestoreRangeOffer":                     `range_offer.restored range_offer 10.0.30.0/24 "10.0.30.0/24" {"address_space": "acme LAN"}`,
	"InfrastructureService/DismissInfrastructureSuggestion": `suggestion.dismissed suggestion {suggestion} "Below" {}`,
	"InfrastructureService/RestoreInfrastructureSuggestion": `suggestion.restored suggestion {suggestion} "Below" {}`,
	"InfrastructureService/CreateSnmpLogin":                 `snmp_login.created snmp_login * "Annex" {"name": "Annex", "snmp": "v2c"}`,
	"InfrastructureService/UpdateSnmpLogin":                 `snmp_login.changed snmp_login {login} "Old" {"name": ["Old", "Spare"]}`,
	"InfrastructureService/PutSnmpLoginsTogether":           `snmp_login.put_together snmp_login * "Everywhere" {"switches": {"added": 1, "removed": 0}}`,
	"InfrastructureService/DeleteSnmpLogin":                 `snmp_login.deleted snmp_login {login} "Spare" {"name": "Spare", "snmp": "v3"}`,
	"InfrastructureService/CreateSingleSnmpLogin":           `single_snmp_login.created single_snmp_login * "Printers" {"name": "Printers", "snmp": "v2c"}`,
	"InfrastructureService/UpdateSingleSnmpLogin":           `single_snmp_login.changed single_snmp_login {singleLogin} "UPS" {"name": ["UPS", "Printers-2"]}`,
	"InfrastructureService/DeleteSingleSnmpLogin":           `single_snmp_login.deleted single_snmp_login {singleLogin} "Printers-2" {"name": "Printers-2", "snmp": "v3"}`,
	"InfrastructureService/TestSingleSnmp":                  `single_snmp.tested single_snmp dev "10.0.0.9" {"eye": "east", "port": "161", "login": "{singleLogin}", "address": "10.0.0.9"}`,
	"InfrastructureService/SaveSingleSnmp":                  `single_snmp.saved single_snmp dev "10.0.0.9" {"eye": "east", "port": "161", "login": "{singleLogin}", "address": "10.0.0.9"}`,
	"InfrastructureService/StopSingleSnmp":                  `single_snmp.stopped single_snmp dev "" {}`,
	"SameDeviceService/KeepApart":                           `device.kept_apart device {wired} "den-laptop" {"other": "Den-Laptop.local", "addresses": "00:00:5e:00:53:a2"}`,
	"SameDeviceService/MergeDevices":                        `device.merged device {wired} "den-laptop" {"other": "Den-Laptop.local", "addresses": "00:00:5e:00:53:a2"}`,
	"SameDeviceService/UndoDecision":                        `device.decision_undone device * "10.0.0.23" {"was": "merge", "other": "10.0.0.24", "addresses": "00:00:5e:00:53:a4"}`,
	"SameDeviceService/SplitDevice":                         `device.split device {double} "10.0.0.25" {"other": "10.0.0.26", "addresses": "00:00:5e:00:53:a6"}`,
	"UserService/ResetPassword":                             `user.password_reset user acme-member "acme-member" {}`,
	"UserService/EnableUser":                                `user.enabled user former "former" {"role": "member"}`,
	"TrendService/UntrackSearch":                            `search.untracked search {tracked} "Tracked" {}`,
	"VulnerabilityService/UnsuppressVulnerability":          `device.vulnerability_unsuppressed device dev "Till" {"vulnerability": "CVE-2024-0001"}`,
	"AlertRuleService/DeleteAlertRule":                      `alert_rule.deleted alert_rule {rule} "Changed" {"mode": "new", "name": "Changed", "search": "Watched", "enabled": "no", "repeat_hours": "24"}`,
	"InfrastructureService/DeleteInfrastructureDevice":      `switch.deleted switch {switch} "Center" {"eye": "Orient", "name": "Center", "port": "161", "site": "acme HQ", "snmp": "v3", "login": "Everywhere", "address": "10.0.0.1", "profile": "auto", "address_space": "acme LAN", "topology_minutes": "0", "neighbors_minutes": "0", "forwarding_minutes": "0"}`,
	"NotificationService/DeleteChannel":                     `channel.deleted channel {channel} "Other" {"url": "https://hooks.example.com", "kind": "webhook", "name": "Other", "enabled": "no"}`,
	"SavedSearchService/DeleteSavedSearch":                  `search.deleted search {search} "SSH" {}`,
	"SettingsService/DeleteAddressSpace":                    `address_space.deleted address_space {space} "Visitors" {}`,
	"SettingsService/DeleteExclusion":                       `exclusion.deleted exclusion {exclusion} "10.0.0.67/32" {"network": "10.0.0.67/32", "address_space": "acme LAN"}`,
	"SettingsService/AllowDhcpServer":                       `dhcp_server.allowed dhcp_server 10.0.0.254 "10.0.0.254" {"eye": "acme East", "server": "10.0.0.254", "interface": "eth0"}`,
	"SettingsService/RemoveDhcpServer":                      `dhcp_server.removed dhcp_server 10.0.0.253 "10.0.0.253" {"eye": "Orient", "server": "10.0.0.253", "interface": "eth0"}`,
	"SettingsService/DeleteRange":                           `range.deleted range {range} "10.0.0.0/24" {"eye": "Orient", "site": "acme HQ", "network": "10.0.0.0/24", "interface": "eth0", "port_scan": "yes", "ask_minutes": "0", "reverse_dns": "no", "address_space": "acme LAN", "sweep_minutes": "20", "refresh_minutes": "0", "ipv6_probe_minutes": "0", "packets_per_second": "0", "neighbor_table_minutes": "0"}`,
	"DeviceService/DeleteDevice":                            `device.deleted device dev "" {"last_seen": "2026-12-22", "first_seen": "2026-12-21"}`,
	"SettingsService/DeleteSite":                            `site.deleted site {site} "Barn" {"name": "Barn", "address_space": "acme LAN"}`,
	"SettingsService/RemoveOwnedNetwork":                    `owned_network.removed owned_network 198.51.100.0/24 "198.51.100.0/24" {}`,
	"UserService/LetIn":                                     `user.let_in user * "robin" {"role": "viewer", "provider": "https://login.example.com"}`,
	"UserService/TurnAway":                                  `user.turned_away user waits-too "robin" {"provider": "https://login.example.com"}`,
	"SessionService/ConfirmLink":                            `user.linked user acme-admin "acme-admin" {"provider": "https://login.example.com"}`,
	"UserService/RemoveLink":                                `user.link_removed user linked "linked" {"provider": "https://login.example.com"}`,
	"UserService/RemoveUser":                                `user.removed user leaver "leaver" {}`,
	"UserService/BecomeOwner": `user.link_removed user acme-admin "acme-admin" {"provider": "https://login.example.com"}
user.made_owner user acme-admin "acme-admin" {}`,
	"UserService/DisableUser":                 `user.disabled user acme-member "acme-member" {}`,
	"EyeService/RevokeEnrollmentToken":        `enrollment_token.revoked enrollment_token {token} "" {}`,
	"EyeService/RevokeEye":                    `eye.revoked eye east "Orient" {}`,
	"LookupKeyService/RevokeLookupKey":        `lookup_key.revoked lookup_key {key} "DNS" {}`,
	"DhcpLeaseService/CreateLeaseServer":      `lease_server.created lease_server * "DHCP 1" {"address_space": "acme LAN"}`,
	"DhcpLeaseService/DeleteLeaseServer":      `lease_server.deleted lease_server {leaseServer} "DHCP 2" {}`,
	"WhoseService/SetWhose":                   `device.whose_set device dev "Till" {"person": ["", "Room 12"], "ownership": ["", "company"]}`,
	"WhoseService/MarkPolicy":                 `signin_policy.marked signin_policy {nps} "Own" {"server": ["", "West"], "personal": ["no", "yes"]}`,
	"WhoseService/DismissNames":               `devices.names_dismissed devices dev "" {"devices": "1"}`,
	"WhoseService/AnswerComputers":            `domain_computers.answered domain_computers acme "Computers of the domain" {"only_company": ["", "yes"]}`,
	"WhoseService/MarkAccount":                `signin_account.marked signin_account S-1-5-21-1-2-3-9 "EXAMPLE\copier" {"person": ["", "no"]}`,
	"NetworkSignInService/CreateSignInServer": `signin_server.created signin_server * "East" {}`,
	"NetworkSignInService/DeleteSignInServer": `signin_server.deleted signin_server {npsDelete} "North" {}`,
	"NetworkSignInService/RevokeSignInServer": `signin_server.revoked signin_server {nps} "West" {}`,
	"ScriptKeyService/CreateScriptKey":        `script_key.created script_key * "Report" {"groups": "notes"}`,
	"ScriptKeyService/RevokeScriptKey":        `script_key.revoked script_key {script} "Backup" {}`,
	"ScriptKeyService/WakeScriptKey":          `script_key.woken script_key {yearly} "Yearly" {}`,
	"WorkerService/RevokeWorker":              `worker.revoked worker w-lan "Other" {}`,
	"SessionService/SignOutEverywhere":        `user.signed_out_everywhere user acme-admin "acme-admin" {}`,
	"SessionService/ChangePassword":           `user.password_changed user acme-admin "acme-admin" {}`,

	"InfrastructureService/TakeInfrastructureDeviceOutOfService": `switch.out_of_service switch {switch} "Center" {}`,
	"InfrastructureService/BringInfrastructureDeviceBack":        `switch.brought_back switch {switch} "Center" {"eye": "Orient", "address": "10.0.0.1"}`,
	"InfrastructureService/ApproveInfrastructureMac":             `switch.mac_approved switch {switch} "Center" {"mac": "00:00:5e:00:53:99"}`,
	"InfrastructureService/MarkInfrastructureDeviceReplaced":     `switch.replaced switch {switch} "Center" {}`,
	"InfrastructureService/ReadGearOverV2C":                      `switch.read_by_press switch * "10.0.0.120" {"eye": "acme East", "mac": "00:00:5e:00:53:01", "login": "Old gear", "address": "10.0.0.120", "network": "10.0.0.112/28"}`,
	"InfrastructureService/RemoveInfrastructureMac":              `switch.mac_removed switch {switch} "Center" {"mac": "00:00:5e:00:53:88"}`,
	"InfrastructureService/CreateManagementNetwork":              `management_network.added management_network * "10.0.0.128/26" {"eyes": {"added": 1, "removed": 0}, "site": "acme HQ", "logins": {"added": 1, "removed": 0}, "network": "10.0.0.128/26", "address_space": "acme LAN"}`,
	"InfrastructureService/UpdateManagementNetwork":              `management_network.changed management_network {management} "10.0.0.192/27" {"logins": {"added": 1, "removed": 0}}`,
	"InfrastructureService/ReadGear":                             `management_network.gear_chosen management_network {management} "10.0.0.192/27" {"read": 0, "left_alone": 0}`,
	"InfrastructureService/AddManagementNetworks":                `management_network.added management_network * "10.0.9.0/28" {"eyes": {"added": 1, "removed": 0}, "site": "acme HQ", "logins": {"added": 1, "removed": 0}, "network": "10.0.9.0/28", "address_space": "acme LAN"}`,
	"InfrastructureService/LeaveManagementNetworkAlone":          `management_network.left_alone management_network {management} "10.0.0.192/27" {}`,
	"InfrastructureService/StartAskingManagementNetwork":         `management_network.asked management_network {silent} "10.0.0.224/27" {}`,
	"InfrastructureService/DeleteManagementNetwork":              `management_network.deleted management_network {management} "10.0.0.192/27" {"eyes": {"added": 0, "removed": 1}, "site": "acme HQ", "logins": {"added": 0, "removed": 2}, "network": "10.0.0.192/27", "address_space": "acme LAN"}`,

	"DirectoryComputersService/CreateDirectoryComputerSource":  `directory_computers.created directory_computers * "Office AD" {"name": "Office AD", "servers": {"added": 1, "removed": 0}, "start_tls": "no", "reuse_login": "no"}`,
	"DirectoryComputersService/UpdateDirectoryComputerSource":  `directory_computers.changed directory_computers {compSource} "Main AD" {"name": ["Main AD", "Renamed AD"]}`,
	"DirectoryComputersService/DeleteDirectoryComputerSource":  `directory_computers.deleted directory_computers {compDelete} "Old AD" {"name": "Old AD", "servers": {"added": 0, "removed": 1}, "start_tls": "no", "reuse_login": "no"}`,
	"DirectoryComputersService/TurnOnDirectoryComputerSource":  `directory_computers.turned_on directory_computers {compReady} "Ready AD" {}`,
	"DirectoryComputersService/TurnOffDirectoryComputerSource": `directory_computers.turned_off directory_computers {compSource} "Renamed AD" {}`,
	"DirectoryComputersService/ReadDirectoryComputersNow":      `directory_computers.read directory_computers {compSource} "Main AD" {}`,
}

var (
	anID   = regexp.MustCompile(`\b[0-9A-Z]{26}\b`)
	aTime  = regexp.MustCompile(`(?:20\d\d-\d\d-\d\d|\{today\})T[0-9:]+Z`)
	repeat = []string{"Update", "Set", "Track", "Allow"} // what these change is as they say after the first time already
)

// Every change writes one row, which says what was done, to what, by whom, and from where. If the same is
// asked for again, there's nothing to write.
func TestIntegrationEveryChangeIsLogged(t *testing.T) {
	t.Parallel()
	s := newStage(t)
	s.delivers()
	s.exec(`INSERT INTO alerts (org_id, alert_id, type, created_at, content) VALUES ('acme', 'late', 'alert', $1, '{}')`, noon)
	s.exec(`INSERT INTO alert_deliveries (org_id, alert_id, channel_id, target, created_at, state, queued_at, finished_at) VALUES ('acme', 'late', $1, '', $2, 'failed', $2, $2)`, s.ids["channel"], noon)
	s.entries()
	for _, name := range inOrder() {
		for again := range 2 {
			_, method, _ := strings.Cut(name, "/")
			if again == 1 && name == "ScanService/AllowAllPorts" {
				break // there's nothing to allow any more, and it says so
			}
			if again == 1 && !slices.ContainsFunc(repeat, func(verb string) bool { return strings.HasPrefix(method, verb) }) {
				break
			}
			status, code := s.try(s.admin, name)
			if status != http.StatusOK && (!slices.Contains(needAnEye, name) || code != "unavailable") {
				t.Errorf("%s: %d %s", name, status, code)
			}
			var want []string
			if again == 0 {
				want = strings.Split(rowsOfChanges[name], "\n") // the clock is everybody's, so the other organization has a row, too
			}
			if name == "InfrastructureService/TestSingleSnmp" && code == "unavailable" {
				want = nil // there's no bus here, so no test has run. TestIntegrationSingleSnmpOneShotTestAndV2CWarnings has one
			}
			got := s.entries()
			for i := range got {
				got[i] = aTime.ReplaceAllString(anID.ReplaceAllString(got[i], "*"), "<time>")
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s, made %d times before: the log has\n%s\nwant\n%s", name, again, strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		}
	}
	if known, tried := slices.Sorted(maps.Keys(rowsOfChanges)), changesInTable(); !slices.Equal(known, tried) {
		t.Errorf("there are rows for\n%q\nand the changes are\n%q", known, tried)
	}
}

// The log may have what these fields say. IDs are fine too. Everything else that somebody can write in a
// change has a marker in it here, and none of those may be in the log, or in what the server prints.
var inTheLog = []string{
	"LdapGroup.name",                                                                                                                                 // who is let in by which group
	"OidcSettings.issuer", "OidcSettings.client_id", "OidcSettings.hosts", "OidcSettings.scopes", "OidcSettings.groups_claim", "OidcSettings.domain", // where people come from, and none of it is a secret
	"OidcSettings.secret_ends", // a date
	"LdapGroup.name",           // who is let in by which group
	"CreateSignInServerRequest.name", "CreateLeaseServerRequest.name",
	"SetWhoseRequest.person", "MarkPolicyRequest.policy",
	"ManagementNetworkSettings.cidr", "AddManagementNetworksRequest.Network.cidr", "AddManagementNetworksRequest.NewLogin.name",
	"AddMacConventionRequest.prefix", "RemoveMacConventionRequest.prefix", // hexadecimal digits
	"ConfirmClockRequest.day", // a date
	"AddOwnedNetworkRequest.cidr", "RemoveOwnedNetworkRequest.cidr", "DismissRangeOfferRequest.cidr", "RestoreRangeOfferRequest.cidr", "AlertRuleSettings.name", "ChannelSettings.name", "CreateAddressSpaceRequest.name", "UpdateAddressSpaceRequest.name",
	"CreateExclusionRequest.cidr", "UpdateExclusionRequest.cidr", "CreateLookupKeyRequest.name", "CreateSiteRequest.name", "UpdateSiteRequest.name", "CreateUserRequest.username",
	"AddWifiNameRequest.name", "RemoveWifiNameRequest.name", "CreateWorkerRequest.name", "UpdateWorkerRequest.name", "UpdateEyeRequest.name", "UpdateDeviceRequest.name", "UpdateDeviceRequest.type", "UpdateDeviceRequest.maker", "UpdateDeviceRequest.model", "UpdateDeviceRequest.system", "UpdateDeviceRequest.Tags.tags", "UpdateDeviceRequest.ChangeTags.add", "UpdateDeviceRequest.ChangeTags.remove", "TagRuleSettings.tag", "UpdateDevicesRequest.add_tag", "UpdateDevicesRequest.remove_tag", "SavedSearchSettings.name",
	"SignInDraftSettings.name", "LdapSettings.domain", "LdapSettings.ca", // that can only be a certificate, which is public
	"DirectoryComputerSourceSettings.name", "DirectoryComputerSourceSettings.ca",
	"EmailSettings.host", "InfrastructureSettings.name", "InfrastructureSettings.address", "CreateSnmpLoginRequest.name", "UpdateSnmpLoginRequest.name", "PutSnmpLoginsTogetherRequest.name", "CreateSingleSnmpLoginRequest.name", "UpdateSingleSnmpLoginRequest.name", "SingleSnmpTarget.address", "RangeSettings.cidr", "RangeSettings.Attached.interface", "RangeSettings.Routed.anchor",
	// These can only be one of a few.
	"UpdateDeviceRequest.reverse_proxy",                               // with what it answers for others, or that it doesn't; anything else is refused
	"UpdateDeviceRequest.virtual",                                     // what it runs on, or that it is none; anything else is refused
	"UpdateDeviceRequest.Disk.token",                                  // of a disk that the device has; anything else is refused
	"AllowDhcpServerRequest.server", "RemoveDhcpServerRequest.server", // an address, or hexadecimal digits
	"MarkVisitorNetworkRequest.cidr",
	"InfrastructureSettings.profile", "InfrastructureSettings.careful_neighbors", "InfrastructureSettings.Port.treat_as", "RangeSettings.Attached.listen", "SnmpAccess.User.auth_protocol", "SnmpAccess.User.priv_protocol",
	"SetOwnPortRequest.transport", "SetSubscriptionsRequest.trigger", "TrackSearchRequest.filters", "TrackSearchRequest.remove_filters",
	// These have to be there already. What they are is in what made them.
	"ReserveAddressesRequest.first", "ReserveAddressesRequest.last", "AddressSpan.first", "AddressSpan.last", "LetGoOfAddressRequest.ip",
	"ApproveInfrastructureMacRequest.mac", "ReadGearOverV2CRequest.Choice.ip_address", "ReadGearOverV2CRequest.Choice.mac", "ReadGearOverV2CRequest.Choice.eye_id", "ReadGearOverV2CRequest.network_revision", "RemoveInfrastructureMacRequest.mac",
	"AllowDhcpServerRequest.interface", "RemoveDhcpServerRequest.interface",
	"ReadGearRequest.network_revision", "ReadGearRequest.Choice.key", "ReadGearRequest.hand_over_keys", // as the list has them; the log says how many
	"RetryDeliveriesRequest.target", "IgnoredService.ip", "SubscriptionPort.port", "Named.name", "SplitOff.Mac.mac", "SplitOff.Address.ip", "CreateScriptKeyRequest.name",
}

// The markers.
const (
	marker   = "m4rk3r"
	markedIP = "192.0.2.231"
)

var withMarkers = []struct{ name, body string }{
	{"TagRuleService/UpdateTagRule", `{"tagRuleId": "{tagrule}", "settings": {"tag": "industrial", "query": "name:m4rk3r", "enabled": false}}`},
	{"SettingsService/AddOwnedNetwork", `{"cidr": "203.0.113.0/24", "note": "m4rk3r"}`},
	{"AddressService/ReserveAddresses", `{"rangeId": "{range}", "first": "10.0.0.204", "purpose": "m4rk3r"}`},
	{"SettingsService/AddMacConvention", `{"prefix": "02:00:5e:10", "note": "m4rk3r"}`},
	{"NotificationService/CreateChannel", `{"settings": {"name": "a", "webhook": {"url": "https://hooks.example.com/m4rk3r?x=m4rk3r"}}, "secret": "m4rk3r m4rk3r m4rk3r"}`},
	{"NotificationService/CreateChannel", `{"settings": {"name": "b", "email": {"host": "mail.example.com", "port": 587, "security": "SECURITY_TLS", "from": "m4rk3r@example.com", "username": "m4rk3r", "recipients": ["m4rk3r@example.org"]}}, "secret": "m4rk3r m4rk3r m4rk3r"}`},
	{"NotificationService/CreateChannel", `{"settings": {"name": "c", "matrix": {"roomIds": ["!m4rk3r:example.com"], "allowedUserIds": ["@m4rk3r:example.com"]}}, "secret": ""}`},
	{"SignInSettingsService/CreateSignInDraft", `{"settings": {"name": "a", "ldap": {"directory": "KIND_ACTIVE_DIRECTORY", "servers": ["m4rk3r.invalid"], "serviceAccount": "cn=m4rk3r,dc=example,dc=com", "base": "ou=m4rk3r,dc=example,dc=com"}}, "secret": "m4rk3r m4rk3r"}`},
	{"SignInSettingsService/TestSignInDraft", `{"draftId": "{draft2}", "revision": 1, "username": "m4rk3r", "password": "m4rk3r"}`},
	{"SignInSettingsService/UpdateSignInDraft", `{"draftId": "{draft}", "revision": 1, "settings": {"name": "Old directory", "ldap": {"directory": "KIND_OPENLDAP", "servers": ["m4rk3r.invalid"], "serviceAccount": "cn=m4rk3r,dc=example,dc=com", "base": "ou=m4rk3r,dc=example,dc=com"}}, "secret": "m4rk3r m4rk3r"}`},
	{"DirectoryComputersService/CreateDirectoryComputerSource", `{"settings": {"name": "Marked AD", "servers": ["m4rk3r.invalid"], "serviceAccount": "cn=m4rk3r,dc=example,dc=com", "base": "ou=m4rk3r,dc=example,dc=com"}, "secret": "m4rk3r m4rk3r"}`},
	{"DirectoryComputersService/UpdateDirectoryComputerSource", `{"sourceId": "{compSource}", "revision": 1, "settings": {"name": "Main AD", "servers": ["m4rk3r.invalid"], "serviceAccount": "cn=m4rk3r,dc=example,dc=com", "base": "ou=m4rk3r,dc=example,dc=com"}, "secret": "m4rk3r m4rk3r"}`},
	{"NotificationService/UpdateChannel", `{"channelId": "{channel}", "settings": {"name": "Pager", "webhook": {"url": "https://hooks.example.com/m4rk3r"}}, "secret": "m4rk3r m4rk3r m4rk3r"}`},
	{"SettingsService/CreateExclusion", `{"cidr": "10.0.0.70", "addressSpaceId": "lan", "reason": "m4rk3r"}`},
	{"SettingsService/UpdateExclusion", `{"exclusionId": "{exclusion}", "cidr": "10.0.0.66", "addressSpaceId": "lan", "reason": "m4rk3r"}`},
	{"SettingsService/UpdateRange", `{"rangeId": "{range}", "settings": {"eyeId": "east", "cidr": "10.0.0.0/24", "siteId": "hq", "addressSpaceId": "lan", "resolvers": ["192.0.2.231"], "attached": {"interface": "eth0", "sweepMinutes": 20}}}`},
	{"UserService/CreateUser", `{"username": "kim", "password": "m4rk3r m4rk3r m4rk3r", "role": "ROLE_MEMBER"}`},
	{"UserService/ResetPassword", `{"userId": "acme-member", "newPassword": "m4rk3r m4rk3r"}`},
	{"UserService/RemoveLink", `{"userId": "linked", "newPassword": "m4rk3r m4rk3r"}`},
	{"AlertRuleService/UpdateAlertRule", `{"alertRuleId": "{rule}", "settings": {"name": "Changed", "savedSearchId": "{watched}", "mode": "ALERT_RULE_MODE_NEW", "ignored": [{"ip": "10.0.0.9", "port": 22, "addressSpace": {"id": "lan"}, "note": "m4rk3r"}]}}`},
	{"InfrastructureService/CreateInfrastructureDevice", `{"settings": {"name": "Attic", "address": "10.0.0.2", "port": 161, "siteId": "hq", "addressSpaceId": "lan", "pollerEyeId": "east", "profile": "auto",
		"vrfs": [{"name": "m4rk3r", "context": "m4rk3r", "addressSpaceId": "lan"}], "ports": [{"name": "m4rk3r", "treatAs": "uplink"}]},
		"access": {"user": {"name": "m4rk3r", "authProtocol": "sha256", "authPassphrase": "m4rk3r m4rk3r", "privProtocol": "aes128", "privPassphrase": "m4rk3r m4rk3r"}}}`},
	{"InfrastructureService/CreateInfrastructureDevice", `{"settings": {"name": "Cellar", "address": "10.0.0.3", "port": 161, "siteId": "hq", "addressSpaceId": "lan", "pollerEyeId": "east", "profile": "auto",
		"vrfs": [{"name": "m4rk3r", "addressSpaceId": "lan"}]}, "access": {"community": {"community": "m4rk3r", "byVrf": {"m4rk3r": "m4rk3r too"}}}}`},
	{"InfrastructureService/CreateSnmpLogin", `{"name": "Annex", "access": {"user": {"name": "m4rk3r", "authPassphrase": "m4rk3r m4rk3r", "privPassphrase": "m4rk3r m4rk3r"}}}`},
	{"InfrastructureService/UpdateSnmpLogin", `{"loginId": "{login}", "name": "Old", "access": {"community": {"community": "m4rk3r"}}}`},
	{"InfrastructureService/CreateSingleSnmpLogin", `{"name": "SingleAnnex", "access": {"user": {"name": "m4rk3r", "authPassphrase": "m4rk3r m4rk3r", "privPassphrase": "m4rk3r m4rk3r"}}}`},
	{"InfrastructureService/UpdateSingleSnmpLogin", `{"loginId": "{singleLogin}", "name": "UPS", "access": {"community": {"community": "m4rk3r"}}}`},
	{"SavedSearchService/UpdateSavedSearch", `{"savedSearchId": "{search}", "settings": {"name": "SSH", "query": "vendor:m4rk3r", "description": "m4rk3r", "shared": true}}`},
	{"VulnerabilityService/SuppressVulnerability", `{"deviceId": "dev", "cveId": "CVE-2024-0002", "reason": "SUPPRESSION_REASON_ACCEPTED", "note": "m4rk3r"}`},
	{"DeviceService/UpdateDevice", `{"deviceId": "dev", "name": "Till", "notes": "m4rk3r", "tags": {"tags": ["shop"]}}`},
	{"SessionService/ChangePassword", `{"currentPassword": "` + password + `", "newPassword": "m4rk3r m4rk3r"}`},
}

// refusedWithMarkers are marked values that the server rejects before changing anything, such as a
// revision hash that can't match a device. Trying them still checks that neither the log nor the
// server's output prints the marked text.
var refusedWithMarkers = []struct{ name, body, code string }{
	{"InfrastructureService/UpdateManagementNetwork", `{"managementNetworkId": "{management}", "settings": {"cidr": "10.0.0.192/27", "addressSpaceId": "lan", "loginIds": ["{login2}"], "eyeIds": ["east"]}, "revision": "m4rk3r"}`, "aborted"},
	{"DeviceService/DeleteDevice", `{"deviceId": "dev", "ownershipRevision": "m4rk3r"}`, "failed_precondition"},
	{"DeviceService/UpdateDevice", `{"deviceId": "dev", "name": "Till", "revision": "m4rk3r"}`, "aborted"},
	{"AddressService/SetDhcpPart", `{"rangeId": "{range}", "spans": [{"first": "10.0.0.100", "last": "10.0.0.199"}], "revision": "m4rk3r"}`, "aborted"},
	{"ScanService/UpdateScanSettings", `{"deviceId": "dev", "settings": {"everyHours": 48}, "revision": "m4rk3r"}`, "aborted"},
	{"SavedSearchService/UpdateSavedSearch", `{"savedSearchId": "{search}", "settings": {"name": "SSH", "query": "port:2222", "shared": true}, "revision": "m4rk3r"}`, "aborted"},
	{"TagRuleService/UpdateTagRule", `{"tagRuleId": "{tagrule}", "settings": {"tag": "industrial", "query": "port:102", "enabled": false}, "revision": "m4rk3r"}`, "aborted"},
	{"AlertRuleService/UpdateAlertRule", `{"alertRuleId": "{rule}", "settings": {"name": "Changed", "savedSearchId": "{watched}", "mode": "ALERT_RULE_MODE_NEW"}, "revision": "m4rk3r"}`, "aborted"},
	{"NotificationService/UpdateChannel", `{"channelId": "{channel}", "settings": {"name": "Other", "webhook": {"url": "https://hooks.example.com/panoptes"}}, "revision": "m4rk3r"}`, "aborted"},
	{"NotificationService/SetSubscriptions", `{"trigger": "new_device", "subscriptions": [{"channelId": "{channel}", "allSites": true}], "revision": "m4rk3r"}`, "aborted"},
	{"SettingsService/UpdateSite", `{"siteId": "{site}", "name": "Barn", "addressSpaceId": "lan", "revision": "m4rk3r"}`, "aborted"},
	{"SettingsService/UpdateAddressSpace", `{"addressSpaceId": "{space}", "name": "Visitors", "revision": "m4rk3r"}`, "aborted"},
	{"SettingsService/UpdateRange", `{"rangeId": "{range}", "settings": {"eyeId": "east", "cidr": "10.0.0.0/24", "siteId": "hq", "addressSpaceId": "lan", "attached": {"interface": "eth0", "sweepMinutes": 20}}, "revision": "m4rk3r"}`, "aborted"},
	{"SettingsService/UpdateExclusion", `{"exclusionId": "{exclusion}", "cidr": "10.0.0.67", "addressSpaceId": "lan", "revision": "m4rk3r"}`, "aborted"},
	{"SettingsService/UpdateVisitorNetwork", `{"visitorNetworkId": "{visitors}", "scan": true, "revision": "m4rk3r"}`, "aborted"},
	{"SettingsService/SetCommonPorts", `{"siteId": "hq", "tcp": [22, 443], "revision": "m4rk3r"}`, "aborted"},
	{"EyeService/UpdateEye", `{"eyeId": "east", "name": "Orient", "siteId": "hq", "routedAddressSpaceId": "lan", "revision": "m4rk3r"}`, "aborted"},
	{"InfrastructureService/UpdateInfrastructureDevice", `{"infrastructureDeviceId": "{switch}", "settings": {"name": "Center", "address": "10.0.0.1", "port": 161, "siteId": "hq", "addressSpaceId": "lan", "pollerEyeId": "east", "profile": "auto"}, "revision": "m4rk3r"}`, "aborted"},
	{"InfrastructureService/UpdateSnmpLogin", `{"loginId": "{login}", "name": "Spare", "revision": "m4rk3r"}`, "aborted"},
	{"InfrastructureService/UpdateManagementNetwork", `{"managementNetworkId": "{management}", "settings": {"cidr": "10.0.0.192/27", "addressSpaceId": "lan", "loginIds": ["{login2}"], "eyeIds": ["east"]}, "revision": "m4rk3r"}`, "aborted"},
	{"WorkerService/UpdateWorker", `{"workerId": "w-lan", "name": "Other", "addressSpaceIds": ["lan", "lab"], "revision": "m4rk3r"}`, "aborted"},
	{"UserService/SetUserRole", `{"userId": "acme-member", "role": "ROLE_VIEWER", "revision": "m4rk3r"}`, "aborted"},
	{"WhoseService/SetWhose", `{"deviceIds": ["dev"], "person": "Room 13", "revision": "m4rk3r"}`, "aborted"},
	{"InfrastructureService/UpdateSingleSnmpLogin", `{"loginId": "{singleLogin}", "name": "UPS", "revision": "m4rk3r"}`, "aborted"},
	{"UserService/RemoveLink", `{"userId": "linked", "newPassword": "another password", "revision": "m4rk3r"}`, "failed_precondition"}, // the link is gone by then
	{"UserService/BecomeOwner", `{"newPassword": "m4rk3r m4rk3r"}`, "invalid_argument"},                                                // they have one already
}

func TestIntegrationWhatTheLogLeavesOut(t *testing.T) {
	t.Parallel()
	s := newStage(t)
	const api = "panoptes.api.v1."
	fields := map[string]bool{} // what somebody can write in a change, and whether there was a marker in it
	var known func(m protoreflect.MessageDescriptor)
	known = func(m protoreflect.MessageDescriptor) {
		for i := range m.Fields().Len() {
			f := m.Fields().Get(i)
			name := strings.TrimPrefix(string(f.FullName()), api)
			if _, ok := fields[name]; ok {
				continue
			}
			if f.Kind() == protoreflect.StringKind || f.Kind() == protoreflect.BytesKind {
				if !slices.Contains(inTheLog, name) && !strings.HasSuffix(name, "_id") && !strings.HasSuffix(name, ".id") && (!strings.HasSuffix(name, "_ids") || strings.HasPrefix(name, "MatrixSettings.")) {
					fields[name] = false
				}
			} else if f.Message() != nil {
				known(f.Message())
			}
		}
	}
	input := func(name string) protoreflect.MessageDescriptor {
		service, method, _ := strings.Cut(name, "/")
		d, err := protoregistry.GlobalFiles.FindDescriptorByName(protoreflect.FullName(api + service))
		if err != nil {
			t.Fatal(err)
		}
		return d.(protoreflect.ServiceDescriptor).Methods().ByName(protoreflect.Name(method)).Input()
	}
	for _, name := range changesInTable() {
		known(input(name))
	}
	var found func(m protoreflect.Message)
	see := func(f protoreflect.FieldDescriptor, v protoreflect.Value) {
		if f.Message() != nil {
			found(v.Message())
		} else if text := v.String(); strings.Contains(text, marker) || strings.Contains(text, markedIP) || text == password {
			fields[strings.TrimPrefix(string(f.FullName()), api)] = true
		}
	}
	found = func(m protoreflect.Message) {
		m.Range(func(f protoreflect.FieldDescriptor, v protoreflect.Value) bool {
			switch {
			case f.IsMap():
				v.Map().Range(func(k protoreflect.MapKey, one protoreflect.Value) bool {
					see(f.MapKey(), k.Value())
					see(f.MapValue(), one)
					return true
				})
			case f.IsList():
				for i := range v.List().Len() {
					see(f, v.List().Get(i))
				}
			default:
				see(f, v)
			}
			return true
		})
	}
	for _, m := range withMarkers {
		req := dynamicpb.NewMessage(input(m.name))
		if err := protojson.Unmarshal([]byte(m.body), req); err != nil {
			t.Fatalf("%s: %v", m.name, err)
		}
		found(req)
		if status, code := s.make(s.admin, m.name, m.body); status != http.StatusOK {
			t.Errorf("%s: %d %s", m.name, status, code)
		}
	}
	for _, m := range refusedWithMarkers {
		req := dynamicpb.NewMessage(input(m.name))
		if err := protojson.Unmarshal([]byte(m.body), req); err != nil {
			t.Fatalf("%s: %v", m.name, err)
		}
		found(req)
		if status, code := s.make(s.admin, m.name, m.body); code != m.code {
			t.Errorf("%s: %d %s, want %s", m.name, status, code, m.code)
		}
	}
	for name, seen := range fields {
		if !seen {
			t.Errorf("somebody can write something in %s: either it's in inTheLog, or a request in withMarkers has a marker in it", name)
		}
	}
	// What the server makes up is a secret as well.
	b := s.as("second")
	secrets := []string{
		marker, markedIP, password,
		call(t, b.keys().CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: "Firewall", AddressSpaceIds: []string{"lan"}}).GetSecret(),
		call(t, b.scripts().CreateScriptKey, &apiv1.CreateScriptKeyRequest{Name: "Report"}).GetSecret(),
		call(t, b.eyes().CreateEnrollmentToken, &apiv1.CreateEnrollmentTokenRequest{For: &apiv1.CreateEnrollmentTokenRequest_SiteId{SiteId: "hq"}}).GetSecret(),
		call(t, b.workers().CreateWorkerToken, &apiv1.CreateWorkerTokenRequest{WorkerId: "w-lan"}).GetToken().GetSecret(),
	}
	var all string
	if err := s.pool.QueryRow(t.Context(), `SELECT string_agg(l::text, E'\n') FROM audit_log l`).Scan(&all); err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if secret == "" {
			t.Error("there's a secret missing")
			continue
		}
		for where, text := range map[string]string{"the log": all, "what the server prints": s.log.String()} {
			for line := range strings.Lines(text) {
				if strings.Contains(line, secret) {
					t.Errorf("%s has %s: %s", where, secret, line)
				}
			}
		}
	}
}

// Somebody's private searches are nobody else's business. The log has them from when they're shared until
// they aren't any more.
func TestIntegrationPrivateSearchesArentLogged(t *testing.T) {
	t.Parallel()
	s := newStage(t)
	saved := s.admin.saved()
	set := func(name, query string, shared bool) *apiv1.SavedSearchSettings {
		return &apiv1.SavedSearchSettings{Name: name, Query: query, Shared: shared}
	}
	var id string
	s.entries()
	for _, step := range []struct {
		what string
		do   func()
		want string
	}{
		{"saved", func() {
			id = call(t, saved.CreateSavedSearch, &apiv1.CreateSavedSearchRequest{Settings: set("Mine", "port:22", false)}).GetSearch().GetSavedSearchId()
		}, ""},
		{"changed", func() {
			call(t, saved.UpdateSavedSearch, &apiv1.UpdateSavedSearchRequest{SavedSearchId: id, Settings: set("Still mine", "port:23", false)})
		}, ""},
		{"tracked", func() {
			call(t, s.admin.trends().TrackSearch, &apiv1.TrackSearchRequest{SavedSearchId: id, Filters: []string{"vendor"}})
		}, ""},
		{"not tracked any more", func() { call(t, s.admin.trends().UntrackSearch, &apiv1.UntrackSearchRequest{SavedSearchId: id}) }, ""},
		{"shared", func() {
			call(t, saved.UpdateSavedSearch, &apiv1.UpdateSavedSearchRequest{SavedSearchId: id, Settings: set("Ours", "port:23", true)})
		}, `search.shared search * "Ours" {}`},
		{"changed for all", func() {
			call(t, saved.UpdateSavedSearch, &apiv1.UpdateSavedSearchRequest{SavedSearchId: id, Settings: set("Ours", "port:24", true)})
		}, `search.changed search * "Ours" {"query": true}`},
		{"private again", func() {
			call(t, saved.UpdateSavedSearch, &apiv1.UpdateSavedSearchRequest{SavedSearchId: id, Settings: set("Secret again", "port:25", false)})
		}, `search.unshared search * "Ours" {}`},
		{"deleted", func() { call(t, saved.DeleteSavedSearch, &apiv1.DeleteSavedSearchRequest{SavedSearchId: id}) }, ""},
	} {
		step.do()
		if got := anID.ReplaceAllString(strings.Join(s.entries(), "\n"), "*"); got != step.want {
			t.Errorf("%s: the log has %q, want %q", step.what, got, step.want)
		}
	}
}
