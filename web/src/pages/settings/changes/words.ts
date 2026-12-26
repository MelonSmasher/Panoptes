import { roleNames, type Role } from "../../../auth/auth";
import { capital, counted } from "../../../parts/words";
import type { ChangeDetail, ChangeEntry } from "../data/types";

/** What each action is as a sentence about its object, and in a list of what can be done to it. */
const actions: Record<string, [sentence: string, short: string]> = {
  "user.signed_in": ["Signed in", "Signed in"],
  "user.sign_in_failed": ["Couldn't sign in as {}", "Couldn't sign in"],
  "user.confirmation_failed": ["Couldn't confirm being {}", "Couldn't confirm who they are"],
  "user.signed_out_everywhere": ["Signed out everywhere", "Signed out everywhere"],
  "user.let_in": ["Let {} in, who came from the provider", "Let in"],
  "user.turned_away": ["Turned {} away, who came from the provider", "Turned away"],
  "user.linked": ["Signs in through the provider from now on", "Linked to the provider"],
  "user.link_removed": ["Gave {} a password instead of the provider", "A password instead of the provider"],
  "user.set_up": ["Set up this installation", "Set up this installation"],
  "user.created": ["Added the user {}", "Added"],
  "user.role_changed": ["Gave {} another role", "Another role"],
  "user.password_reset": ["Gave {} another password", "Another password"],
  "user.password_changed": ["Changed their own password", "Changed their own password"],
  "user.shut_out": ["Shut out {}, because the directory has", "Shut out by the directory"],
  "user.keys_resumed": ["Had the keys of {} go on", "Keys went on"],
  "user.disabled": ["Disabled the user {}", "Disabled"],
  "user.enabled": ["Enabled the user {}", "Enabled"],
  "user.removed": ["Removed the user {}", "Removed"],
  "user.made_owner": ["Made {} the owner", "Another owner"],
  "export.made": ["Downloaded what a search found", "Downloaded"],
  "lookup_key.created": ["Made the lookup key {}", "Made"],
  "lookup_key.revoked": ["Revoked the lookup key {}", "Revoked"],
  "device.whose_set": ["Said whose {} is, or who has it", "Said whose a device is"],
  "devices.whose_set": ["Said whose several devices are", "Said whose several devices are"],
  "devices.names_dismissed": ["Said that several devices' computer names mean nothing", "Dismissed computers' names"],
  "signin_policy.marked": ["Said whether the policy {} is only for personal devices", "Marked a sign-in policy"],
  "signin_account.marked": ["Said whether the account {} counts for whose a device is", "Marked a sign-in account"],
  "domain_computers.answered": ["Said whether only the company's computers are in the domain", "Said whose the domain's computers are"],
  "signin_server.created": ["Added the sign-in server {}", "Added"],
  "signin_server.revoked": ["Revoked the key for {}", "Revoked"],
  "signin_server.deleted": ["Removed the sign-in server {}", "Removed"],
  "lease_server.created": ["Added the DHCP server {}, which sends its leases", "Added"],
  "lease_server.deleted": ["Removed the DHCP server {}, which sent its leases", "Removed"],
  "script_key.created": ["Made the script key {}", "Made"],
  "script_key.revoked": ["Revoked the script key {}", "Revoked"],
  "script_key.woken": ["Woke the script key {}", "Woken"],
  "device.changed": ["Changed what's said about {}", "Changed what's said"],
  "devices.tagged": ["Gave several devices the tag {}", "Gave several devices a tag"],
  "devices.untagged": ["Took the tag {} off several devices", "Took a tag off several devices"],
  "devices.known": ["Said that several devices belong here", "Said that several belong here"],
  "devices.not_known": ["Said that several devices don't belong here", "Said that several don't belong here"],
  "devices.change_undone": ["Took back what was done with the tag {} on several devices", "Took back a change to several"],
  "device.scan_requested": ["Asked for a scan of {}", "Asked for a scan"],
  "device.scan_all_ports_requested": ["Asked for every TCP port of {} to be scanned", "Asked to scan every port"],
  "device.all_ports_allowed": ["Allowed scanning every TCP port of {} again", "Allowed scanning every port again"],
  "device.scan_cancelled": ["Cancelled a scan of {}", "Cancelled a scan"],
  "device.scans_changed": ["Changed how {} is scanned", "Changed the scans"],
  "device.camera_pictures_on": ["Allowed pictures of the camera of {}", "Allowed pictures of a camera"],
  "device.camera_pictures_off": ["Stopped pictures of the camera of {}", "Stopped pictures of a camera"],
  "camera_pictures.on": ["Allowed pictures of all cameras", "Allowed pictures of all cameras"],
  "camera_pictures.off": ["Stopped pictures of cameras", "Stopped pictures of cameras"],
  "device.vnc_pictures_on": ["Allowed pictures of the VNC screen of {}", "Allowed pictures of a VNC screen"],
  "device.vnc_pictures_off": ["Stopped pictures of the VNC screen of {}", "Stopped pictures of a VNC screen"],
  "device.port_own": ["Said that {} really has a port", "Said that a port is its own"],
  "device.port_not_own": ["Took back that {} really has a port", "Took back that a port is its own"],
  "device.vulnerability_suppressed": ["Suppressed a vulnerability of {}", "Suppressed a vulnerability"],
  "device.vulnerability_unsuppressed": ["Stopped suppressing a vulnerability of {}", "Stopped suppressing one"],
  "device.merged": ["Said that {} and another one are one device", "Said that two are one"],
  "device.split": ["Split a part off from {}", "Split a part off"],
  "device.kept_apart": ["Said that {} and another one are two devices", "Said that two aren't one"],
  "device.decision_undone": ["Took back what was said about which device {} is", "Took that back"],
  "device.deleted": ["Deleted a device for good", "Deleted"],
  "search.shared": ["Shared the search {}", "Shared"],
  "search.changed": ["Changed the search {}", "Changed"],
  "search.unshared": ["Stopped sharing the search {}", "Stopped sharing"],
  "search.deleted": ["Deleted the search {}", "Deleted"],
  "search.tracked": ["Tracks the search {}", "Tracked"],
  "search.untracked": ["Stopped tracking the search {}", "Stopped tracking"],
  "device.tag_declined": ["Said that {} doesn't get a tag by itself", "Said that it doesn't get a tag by itself"],
  "device.tag_allowed": ["Lets {} get a tag by itself again", "Lets it get a tag by itself again"],
  "tag_rule.created": ["Has devices get the tag {} by themselves", "Added"],
  "tag_rule.changed": ["Changed who gets the tag {} by itself", "Changed"],
  "tag_rule.deleted": ["Stopped giving the tag {} by itself", "Deleted"],
  "alert_rule.created": ["Made the alert rule {}", "Made"],
  "alert_rule.changed": ["Changed the alert rule {}", "Changed"],
  "alert_rule.deleted": ["Deleted the alert rule {}", "Deleted"],
  "directory.turned_on": ["Had people sign in through {}", "Turned on"],
  "directory.changed": ["Changed how people sign in through {}", "Changed"],
  "directory.turned_off": ["Turned off signing in through {}", "Turned off"],
  "directory.removed": ["Removed the directory {}", "Removed"],
  "directory_computers.created": ["Added the directory {}", "Added"],
  "directory_computers.changed": ["Changed the directory {}", "Changed"],
  "directory_computers.deleted": ["Removed the directory {}", "Removed"],
  "directory_computers.turned_on": ["Turned on reading computers from {}", "Turned on"],
  "directory_computers.turned_off": ["Turned off reading computers from {}", "Turned off"],
  "directory_computers.read": ["Read the computers from {}", "Read"],
  "sign_in_draft.created": ["Added the draft {} for signing in", "Added"],
  "sign_in_draft.changed": ["Changed the draft {} for signing in", "Changed"],
  "sign_in_draft.deleted": ["Deleted the draft {} for signing in", "Deleted"],
  "sign_in_draft.tested": ["Tested the draft {} for signing in", "Tested"],
  "channel.created": ["Added the channel {}", "Added"],
  "channel.changed": ["Changed the channel {}", "Changed"],
  "channel.deleted": ["Deleted the channel {}", "Deleted"],
  "channel.tested": ["Sent a test through {}", "Sent a test"],
  "channel.retried": ["Sent failed alerts through {} again", "Sent failed alerts again"],
  "trigger.changed": ["Changed who hears of {}", "Changed who hears of it"],
  "site.created": ["Added the site {}", "Added"],
  "site.changed": ["Changed the site {}", "Changed"],
  "site.deleted": ["Deleted the site {}", "Deleted"],
  "site.common_ports_changed": ["Changed the common ports of {}", "Changed the common ports"],
  "address_space.created": ["Added the address space {}", "Added"],
  "address_space.changed": ["Changed the address space {}", "Changed"],
  "address_space.deleted": ["Deleted the address space {}", "Deleted"],
  "range.created": ["Added the range {}", "Added"],
  "range.changed": ["Changed the range {}", "Changed"],
  "range.deleted": ["Deleted the range {}", "Deleted"],
  "range.every_port_off": ["Left the range {} out of scanning every port", "Left out of scanning every port"],
  "range.every_port_on": ["Included the range {} in scanning every port again", "Included in scanning every port again"],
  "exclusion.created": ["Excluded {}", "Added"],
  "exclusion.changed": ["Changed the exclusion of {}", "Changed"],
  "exclusion.deleted": ["Stopped excluding {}", "Deleted"],
  "dhcp_server.allowed": ["Said that the DHCP server {} belongs there", "Belongs there"],
  "dhcp_server.removed": ["Took the DHCP server {} off the list", "Taken off the list"],
  "address.reserved": ["Reserved {}", "Reserved"],
  "address.reservation_canceled": ["Canceled the reservation of {}", "Reservation canceled"],
  "address.dhcp_part_set": ["Said which part of {} DHCP gives out", "DHCP's part"],
  "address.let_go": ["Said that whoever had {} doesn't need it any more", "No longer needed"],
  "address.all_reachable_said": ["Said that all devices in {} can reach each other", "All devices reach each other"],
  "address.all_reachable_taken_back": ["Took back that all devices in {} can reach each other", "Not all devices reach each other"],
  "owned_network.added": ["Added {} to the public networks you own", "Added"],
  "owned_network.removed": ["Removed {} from the public networks you own", "Removed"],
  "mac_convention.added": ["Added {} to the MAC addresses that are given out here", "Added"],
  "mac_convention.removed": ["Removed {} from the MAC addresses that are given out here", "Removed"],
  "clock.confirmed": ["Said that {} is the right date", "Confirmed"],
  "old_devices.on": ["Turned on that old devices are deleted by themselves", "Turned on"],
  "old_devices.off": ["Turned off that old devices are deleted by themselves", "Turned off"],
  "device_deletion.on": ["Let administrators delete devices", "Turned on"],
  "device_deletion.off": ["Kept administrators from deleting devices", "Turned off"],
  "wifi_name.added": ["Named a Wi-Fi {}", "Named"],
  "wifi_name.removed": ["Removed the Wi-Fi name {}", "Removed"],
  "visitor_network.marked": ["Marked {} as being for visitors", "Marked"],
  "visitor_network.changed": ["Changed what's done about visitors in {}", "Changed"],
  "visitor_network.unmarked": ["Said that {} isn't for visitors any more", "Unmarked"],
  "eye.changed": ["Changed the eye {}", "Changed"],
  "eye.revoked": ["Shut out the eye {}", "Shut out"],
  "eye.asked_to_collect": ["Had the eye {} look right away", "Had it look right away"],
  "enrollment_token.created": ["Made a token for an eye", "Made"],
  "enrollment_token.revoked": ["Revoked a token for an eye", "Revoked"],
  "switch.added": ["Added the switch {}", "Added"],
  "switch.changed": ["Changed the switch {}", "Changed"],
  "switch.deleted": ["Deleted the switch {}", "Deleted"],
  "switch.out_of_service": ["Took the switch {} out of service", "Taken out of service"],
  "switch.brought_back": ["Brought the switch {} back into service", "Brought back into service"],
  "switch.read_by_press": ["Had {} read over SNMPv2c", "Had gear read over SNMPv2c"],
  "switch.mac_approved": ["Approved a new MAC address for the switch {}", "Approved a new MAC"],
  "switch.replaced": ["Said that the switch {} was replaced", "Said that it was replaced"],
  "switch.mac_removed": ["Removed an approved MAC address from the switch {}", "Removed an approved MAC"],
  "switch.tested": ["Tested the switch {}", "Tested"],
  "switch.polled": ["Had the switch {} read right away", "Had it read right away"],
  "switch.read_by_itself": ["Began to read the switch {}, which is in a management network", "Read by itself"],
  "switch.moved_by_itself": ["Followed the switch {} to another address", "Followed to another address"],
  "switch.displaced": ["Stopped reading the switch {}, because another device is at its address", "Not at its address any more"],
  "range_offer.dismissed": ["Said that nobody wants the network {}", "Not wanted"],
  "range_offer.restored": ["Has the network {} offered again", "Offered again"],
  "suggestion.dismissed": ["Dismissed the suggested switch {}", "Dismissed"],
  "suggestion.restored": ["Restored the suggested switch {}", "Restored"],
  "snmp_login.created": ["Added the SNMP login {}", "Added"],
  "snmp_login.changed": ["Changed the SNMP login {}", "Changed"],
  "snmp_login.deleted": ["Deleted the SNMP login {}", "Deleted"],
  "single_snmp_login.created": ["Added the SNMP login {} for printers and the like", "Added"],
  "single_snmp_login.changed": ["Changed the SNMP login {} for printers and the like", "Changed"],
  "single_snmp_login.deleted": ["Deleted the SNMP login {} for printers and the like", "Deleted"],
  "single_snmp.tested": ["Tested reading the device at {} over SNMP", "Tested"],
  "single_snmp.saved": ["Has the device at {} read over SNMP", "Read from then on"],
  "single_snmp.stopped": ["Stopped reading a device over SNMP", "Stopped"],
  "management_network.added": ["Added the management network {}", "Added"],
  "management_network.added_by_itself": ["Began to look for gear in {}, because some was set up by hand there", "Added by itself"],
  "management_network.left_alone": ["Left the management network {} alone", "Left alone"],
  "management_network.looked_at_again": ["Had gear looked for in the management network {} again", "Looked for again"],
  "management_network.asked": ["Had the addresses of the management network {} asked", "Asked"],
  "management_network.changed": ["Changed the management network {}", "Changed"],
  "management_network.gear_chosen": ["Chose which gear in the management network {} is read", "Chose what's read"],
  "management_network.deleted": ["Took away the management network {}", "Deleted"],
  "snmp_login.put_together": ["Had switches share the SNMP login {}", "Had switches share it"],
  "worker.created": ["Added the worker {}", "Added"],
  "worker.changed": ["Changed the worker {}", "Changed"],
  "worker.site_by_itself": ["Has {} scan only where its firewall guard lets it", "Chose its sites"],
  "worker.token_created": ["Made a token for the worker {}", "Made a token"],
  "worker.token_revoked": ["Revoked a token for the worker {}", "Revoked a token"],
  "worker.revoked": ["Shut out the worker {}", "Shut out"],
  "installation.whole_blocks_changed": ["Decided whether every port is scanned", "Decided whether every port is scanned"],
  "gear.goes_out_by_itself": ["Takes {} out of service by itself from now on, after 2 weeks without a sign", "Goes out of service by itself"],
};

const kinds: Record<string, string> = {
  user: "People, and signing in",
  directory: "Directories",
  directory_computers: "Computers in the directory",
  sign_in_draft: "Drafts for signing in",
  export: "Downloads",
  lookup_key: "Lookup keys",
  script_key: "Script keys",
  signin_server: "Network sign-ins",
  lease_server: "Names from leases",
  signin_policy: "Network sign-in policies",
  signin_account: "Network sign-in accounts",
  domain_computers: "Computers of the domain",
  device: "Devices",
  devices: "Several devices at once",
  search: "Searches",
  tag_rule: "Automatic tags",
  alert_rule: "Alert rules",
  channel: "Alert channels",
  trigger: "Who hears of what",
  site: "Sites",
  address_space: "Address spaces",
  range: "Ranges",
  range_offer: "Networks to scan",
  exclusion: "Exclusions",
  dhcp_server: "DHCP servers",
  address: "Addresses",
  owned_network: "Public networks",
  mac_convention: "MAC addresses",
  clock: "The server's date",
  wifi_name: "Wi-Fi names",
  visitor_network: "Networks for visitors",
  eye: "Eyes",
  enrollment_token: "Tokens for eyes",
  switch: "Switches",
  suggestion: "Suggested switches",
  snmp_login: "SNMP logins",
  single_snmp_login: "Logins of printers and the like",
  single_snmp: "Reading printers and the like",
  management_network: "Management networks",
  worker: "Workers",
  camera_pictures: "Pictures of cameras",
  old_devices: "Deleting old devices",
  device_deletion: "Deleting devices by hand",
  installation: "Every port",
  gear: "Network gear",
};

/** What a newer server calls something, as words. */
const plain = (name: string) => name.replaceAll("_", " ");

/** The kind of thing that an action is about: the part before its first dot. */
export const kindOf = (action: string): string => action.split(".")[0]!;
export const kindName = (kind: string): string => kinds[kind] ?? capital(plain(kind));
export const shortName = (action: string): string => actions[action]?.[1] ?? capital(plain(action.slice(kindOf(action).length + 1)));

const detailOf = (details: ChangeDetail[], name: string) => details.flatMap((d) => (d.name === name && d.kind === "is" ? [Number(d.value)] : []))[0] ?? 0;
/** What was done, as a sentence with {} where its object goes. */
export function sentenceOf({ action, objectName, details }: ChangeEntry): string {
  if (action === "user.sign_in_failed") {
    const [more, unchecked] = [detailOf(details, "more"), detailOf(details, "not_checked")];
    const times = more > 0 ? ` ${counted(more, "more time")} within the hour` : "";
    return [
      (more > 0 || unchecked === 0) && (objectName ? `Couldn't sign in as {}${times}` : `Couldn't sign in${times}, with ${more > 1 ? "names" : "a name"} that nobody has`),
      unchecked > 0 && `${counted(unchecked, "try", "tries")} to sign in ${unchecked === 1 ? "wasn't" : "weren't"} even checked, because there were too many`,
    ].filter(Boolean).join(". ");
  }
  if (action === "user.confirmation_failed" && detailOf(details, "more") > 0) return `Couldn't confirm being {} ${counted(detailOf(details, "more"), "more time")} within the hour`;
  if (action === "devices.change_undone" && !objectName) return details.some((d) => d.name === "was" && d.kind === "is" && d.value === "whose") ? "Took back whose several devices are" : "Took back whether several devices belong here";
  const sentence = actions[action]?.[0] ?? `${capital(plain(kindOf(action)))} ${plain(action.slice(kindOf(action).length + 1))}: {}`;
  // The common ports of every site have no object.
  return objectName ? sentence : sentence.replace(/^Changed the common ports of \{\}$/, "Changed the common ports of every site").replace(/:? \{\}/, "");
}

const names: Record<string, string> = {
  all_ports: "all ports",
  also_sees: "what it also sees",
  every_hours: "hours between scans",
  off: "scans are off",
  on_home_page: "on the home page",
  own_list: "a list of its own",
  per: "one row for each",
  port_scan: "devices are port-scanned",
  per_minute: "lookups in a minute",
  refresh_minutes: "minutes between checks of known hosts",
  repeat_hours: "hours before it alerts again",
  snmp: "SNMP",
  sweep_minutes: "minutes between sweeps",
  tcp: "TCP ports",
  udp: "UDP ports",
  url: "URL",
  vlan: "VLAN",
  vrfs: "VRFs",
};

/** Numbers of something, which read better before it. */
const amounts: Record<string, string> = { deliveries: "delivery", devices: "device" };

const valueOf = (name: string, value: string) => (name === "role" ? (roleNames[value as Role] ?? value) : plain(value) === value || !/^[a-z_]+$/.test(value) ? value : plain(value));

/** Whether it's a virtual machine or a reverse proxy. The log has that in words, such as "virtual machine on VMware" or "no reverse proxy". */
function saidToBe(before: string, after: string): string {
  const a = (what: string) => (what.startsWith("no ") ? what : `a ${what}`);
  if (!after) return `no longer said to be ${a(before)}`;
  return `said to be ${a(after)}${before && `, and before that ${a(before)}`}`;
}

/** What a detail says. Its values can be from anybody, so they're shown as text that may be hostile. */
export function detailWords(detail: ChangeDetail): string {
  const name = names[detail.name] ?? plain(detail.name);
  switch (detail.kind) {
    case "is":
      return amounts[detail.name] ? `${detail.value} ${detail.value === "1" ? amounts[detail.name] : name}` : `${name} ${valueOf(detail.name, detail.value)}`;
    case "became": {
      if (detail.name === "virtual" || detail.name === "reverse_proxy") return saidToBe(detail.before, detail.after);
      const [before, after] = [detail.before, detail.after].map((v) => v && valueOf(detail.name, v));
      if (!before) return `${name} ${after}, which it didn't have`;
      return after ? `${name} from ${before} to ${after}` : `${name} ${before} is gone`;
    }
    case "count":
      return `${name}: ${[detail.added > 0 && `${detail.added.toLocaleString("en")} added`, detail.removed > 0 && `${detail.removed.toLocaleString("en")} removed`].filter(Boolean).join(" and ")}`;
    case "different":
      return `${name} changed`;
  }
}

/** The details that the sentence about an action has in it already. */
const inSentence: Record<string, string[]> = { "user.sign_in_failed": ["more", "not_checked"], "user.confirmation_failed": ["more"], "devices.change_undone": ["was"] };

/** What there is to say on top of the sentence. */
export const furtherDetails = ({ action, objectName, details }: ChangeEntry): ChangeDetail[] =>
  details.filter((d) => !(d.kind === "is" && d.value === objectName) && !inSentence[action]?.includes(d.name));
