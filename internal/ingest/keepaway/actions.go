package keepaway

// The reasons why the file doesn't have something that people can change.
const (
	// learned is about what scans have found out by themselves. Without this, a device goes on being left alone.
	learned = "it lifts what Panoptes has decided by itself, and not what somebody has"
	// elsewhere is for what has a file of its own, see the package deletion.
	elsewhere = "deletions have a journal of their own"
	// restored is for what restore.sh sees to.
	restored = "restore.sh takes care of it"
	// people is about who may do what in the web UI and over the API, and who hears of what.
	people = "it's about people, their keys and their messages"
	// knows is about what's known of devices, and how that's shown.
	knows = "it says something about devices, and nobody goes anywhere else because of it"
	// once is over with that.
	once = "it was done once"
)

// Actions are all that the log of changes knows, by their names there. For each that the file has, it's empty, and otherwise the reason why not.
var Actions = map[string]string{
	"exclusion.created": "", "exclusion.changed": "", "exclusion.deleted": "", "owned_network.added": "", "owned_network.removed": "",
	"range.created": "", "range.changed": "", "range.deleted": "", "range.every_port_off": "", "range.every_port_on": "",
	"management_network.added": "", "management_network.asked": "", "management_network.changed": "", "management_network.gear_chosen": "", "management_network.deleted": "",
	"management_network.added_by_itself": "", "management_network.left_alone": "", "management_network.looked_at_again": "",
	"snmp_login.created": "", "snmp_login.changed": "", "snmp_login.deleted": "", "snmp_login.put_together": "",
	"switch.added": "", "switch.changed": "", "switch.deleted": "", "switch.out_of_service": "", "switch.brought_back": "", "switch.mac_approved": "", "switch.replaced": "", "switch.read_by_press": "", "switch.mac_removed": "",
	"switch.read_by_itself": "", "switch.moved_by_itself": "", "switch.displaced": "",
	"eye.changed": "", "eye.revoked": "", "worker.revoked": "",

	"device.scans_changed": "", "device.all_ports_allowed": learned, "device.vnc_pictures_on": "", "device.vnc_pictures_off": "", "device.camera_pictures_on": "", "device.camera_pictures_off": "",
	"camera_pictures.on": "", "camera_pictures.off": "", "device.port_own": knows, "device.port_not_own": knows, "installation.whole_blocks_changed": "", "site.common_ports_changed": knows,
	"visitor_network.marked": "", "visitor_network.changed": "", "visitor_network.unmarked": "", "worker.changed": "", "worker.site_by_itself": "",

	"device.deleted": elsewhere,

	"single_snmp.saved": restored, "single_snmp.stopped": restored, "single_snmp.tested": restored, "single_snmp_login.changed": restored, "single_snmp_login.created": restored, "single_snmp_login.deleted": restored,
	"old_devices.on": restored, "old_devices.off": restored,

	"user.signed_in": people, "user.sign_in_failed": people, "user.confirmation_failed": people, "user.set_up": people, "user.created": people, "user.role_changed": people, "user.password_reset": people,
	"user.password_changed": people, "user.signed_out_everywhere": people, "user.let_in": people, "user.turned_away": people, "user.linked": people, "user.link_removed": people, "user.disabled": people,
	"user.enabled": people, "user.removed": people, "user.made_owner": people, "user.shut_out": people, "user.keys_resumed": people, "export.made": people, "lookup_key.created": people, "lookup_key.revoked": people,
	"script_key.created": people, "script_key.revoked": people, "script_key.woken": people, "enrollment_token.created": people, "enrollment_token.revoked": people, "worker.token_created": people,
	"worker.token_revoked": people, "directory.turned_on": people, "directory.changed": people, "directory.turned_off": people, "directory.removed": people, "sign_in_draft.created": people,
	"sign_in_draft.changed": people, "sign_in_draft.deleted": people, "sign_in_draft.tested": people, "directory_computers.created": people, "directory_computers.changed": people,
	"directory_computers.deleted": people, "directory_computers.turned_on": people, "directory_computers.turned_off": people, "directory_computers.read": people, "channel.created": people, "channel.changed": people,
	"channel.deleted": people, "channel.tested": people, "channel.retried": people, "trigger.changed": people, "alert_rule.created": people, "alert_rule.changed": people, "alert_rule.deleted": people,
	"device_deletion.on": people, "device_deletion.off": people, "signin_server.created": people, "signin_server.revoked": people, "signin_server.deleted": people, "lease_server.created": people, "lease_server.deleted": people,

	"device.changed": knows, "device.vulnerability_suppressed": knows, "device.vulnerability_unsuppressed": knows, "device.whose_set": knows, "devices.whose_set": knows, "devices.names_dismissed": knows,
	"signin_policy.marked": knows, "signin_account.marked": knows, "domain_computers.answered": knows, "devices.tagged": knows, "devices.untagged": knows, "devices.known": knows, "devices.not_known": knows,
	"devices.change_undone": knows, "device.merged": knows, "device.split": knows, "device.kept_apart": knows, "device.decision_undone": knows, "search.shared": knows, "search.changed": knows, "search.unshared": knows,
	"search.deleted": knows, "search.tracked": knows, "search.untracked": knows, "device.tag_declined": knows, "device.tag_allowed": knows, "tag_rule.created": knows, "tag_rule.changed": knows, "tag_rule.deleted": knows,
	"site.created": knows, "site.changed": knows, "site.deleted": knows, "address_space.created": knows, "address_space.changed": knows, "address_space.deleted": knows, "range_offer.dismissed": knows,
	"range_offer.restored": knows, "mac_convention.added": knows, "mac_convention.removed": knows, "wifi_name.added": knows, "wifi_name.removed": knows, "dhcp_server.allowed": knows, "dhcp_server.removed": knows,
	"address.reserved": knows, "address.reservation_canceled": knows, "address.dhcp_part_set": knows, "address.let_go": knows, "address.all_reachable_said": knows, "address.all_reachable_taken_back": knows,
	"suggestion.dismissed": knows, "suggestion.restored": knows,

	"device.scan_requested": once, "device.scan_all_ports_requested": once, "device.scan_cancelled": once, "eye.asked_to_collect": once, "switch.tested": once, "switch.polled": once, "clock.confirmed": once, "gear.goes_out_by_itself": once, "worker.created": once,
}
