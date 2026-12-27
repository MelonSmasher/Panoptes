// Package deletion knows everything that Panoptes stores about a device, and says what would go if old devices were
// deleted. It doesn't delete anything.
//
// Stores has every table there is. A test fails when there's a new one, or a new column that can hold a device or a MAC
// address, until somebody has written down here what's to become of it.
package deletion

import "strings"

// Fate is what becomes of the rows about a device when it's deleted.
type Fate string

const (
	// Goes with the device.
	Goes Fate = "goes"
	// Changes: the row is about something else, and loses what it says about the device.
	Changes Fate = "changes"
	// Stays as it is, and Why says why that's right, and for how long it stays.
	Stays Fate = "stays"
	// Apart has nothing about any device of an organization's network.
	Apart Fate = "apart"
)

// Store is a table, and what's in it about devices.
type Store struct {
	Table string
	Fate  Fate
	// What it is, for people, if it goes or changes. Otherwise the reason.
	What string
	// Of is an SQL condition for the rows t that are about the devices in the relation parts and the MAC addresses in macs.
	// It's empty for those that stay as they are.
	Of string
	// Set is what an UPDATE sets in the rows t that change.
	Set string
	// Columns are those that can hold a device, a MAC address or an IP address, or something with one of them in it. All
	// of them have been looked at.
	Columns []string
	// Coming is set while the table's migration is on its way, so it needn't be there yet.
	Coming bool
}

// The relations that the conditions use. $1 is the organization, and $2 its devices to delete.
//
//   - parts: those devices, and all that became a part of one of them.
//   - macs: their MAC addresses. An empty address space stands for all of them.
//   - span: until when they were seen. A table with a part for each day has nothing about them after that, and what's in it isn't
//     found by a MAC address, so this saves reading all of it.
//   - alone: those of the MAC addresses that no other device has in any address space. A split clone's isn't there.
const relations = `parts AS (
		SELECT d AS device_id FROM unnest($2::text[]) d
		UNION SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.new_device_id = ANY ($2)
		UNION SELECT d.device_id FROM devices d WHERE d.org_id = $1 AND d.merged_into = ANY ($2)),
	span AS (SELECT max(d.last_seen) + interval '1 day' AS until FROM devices d WHERE d.org_id = $1 AND d.device_id IN (SELECT device_id FROM parts)),
	macs AS (SELECT m.mac, m.address_space_id FROM device_macs m WHERE m.org_id = $1 AND m.device_id IN (SELECT device_id FROM parts)),
	alone AS (SELECT m.mac FROM macs m WHERE NOT EXISTS (
		SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.device_id NOT IN (SELECT device_id FROM parts)))`

// device is the condition that a column has one of the devices.
func device(column string) string {
	return "t." + column + " IN (SELECT device_id FROM parts)"
}

// mac is the condition that a column has a MAC address of one of the devices, in a table that doesn't say in which
// address space. If another device has it too, nobody can tell whose it is, so it stays.
func mac(column string) string { return "t." + column + " IN (SELECT mac FROM alone)" }

// macThere is the same in a table that has the address space. If the MAC address is another device's in some of them, only
// this one's part goes.
func macThere(column string) string {
	return `(` + mac(column) + ` OR EXISTS (SELECT 1 FROM macs m WHERE m.mac = t.` + column + ` AND (m.address_space_id = t.address_space_id
		OR m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.address_space_id = t.address_space_id))))`
}

// within is the condition that a text has one of the devices' IDs or MAC addresses in it. That reads every row, so it's only
// for tables that don't get long.
func within(text string) string {
	return `EXISTS (SELECT 1 FROM (SELECT device_id AS it FROM parts UNION ALL SELECT mac::text FROM alone) x WHERE position(x.it IN ` + text + `) > 0)`
}

// spelled is the condition that one of these texts has a MAC address of one of the devices in it, however it's written.
func spelled(columns ...string) string {
	return `EXISTS (SELECT 1 FROM alone a WHERE position(replace(a.mac::text, ':', '') IN translate(lower(concat_ws(' ', t.` + strings.Join(columns, ", t.") + `)), ':.-', '')) > 0)`
}

// macRawBytes is the raw 6-byte form of each deleted device's MAC address, used for protobuf tables
// whose MAC fields are always raw bytes (snmp_fdb, snmp_neighbors).
const macRawBytes = `SELECT decode(replace(m.mac::text, ':', ''), 'hex') AS b FROM (SELECT DISTINCT mac FROM macs) m`

// macBytes turns the deleted devices' MAC addresses into the raw 6-byte form and the eight text forms
// (colon, hyphen, bare hex, and Cisco dotted notation, lower and upper case) that text-bearing raw readings
// or set-aside messages can carry. Raw 6 bytes come first so binary protobuf payloads match at once.
const macBytes = macRawBytes + `
	UNION ALL SELECT v.b FROM (SELECT DISTINCT mac FROM macs) m, LATERAL (SELECT replace(m.mac::text, ':', '') AS h) s, LATERAL (VALUES
		(convert_to(m.mac::text, 'UTF8')),
		(convert_to(upper(m.mac::text), 'UTF8')),
		(convert_to(replace(m.mac::text, ':', '-'), 'UTF8')),
		(convert_to(upper(replace(m.mac::text, ':', '-')), 'UTF8')),
		(convert_to(s.h, 'UTF8')),
		(convert_to(upper(s.h), 'UTF8')),
		(convert_to(substr(s.h, 1, 4) || '.' || substr(s.h, 5, 4) || '.' || substr(s.h, 9, 4), 'UTF8')),
		(convert_to(upper(substr(s.h, 1, 4) || '.' || substr(s.h, 5, 4) || '.' || substr(s.h, 9, 4)), 'UTF8'))
	) v (b)`

func inRawBytes(column string) string {
	return `public.contains_any(t.` + column + `, ARRAY(` + macRawBytes + `))`
}

func inBytes(column string) string {
	return `public.contains_any(t.` + column + `, ARRAY(` + macBytes + `))`
}

func inBytesOrID(column string) string {
	return `public.contains_any(t.` + column + `, ARRAY(` + macBytes + ` UNION ALL SELECT convert_to(device_id, 'UTF8') FROM parts))`
}

func or(conditions ...string) string {
	out := "("
	for i, c := range conditions {
		if i > 0 {
			out += " OR "
		}
		out += c
	}
	return out + ")"
}

func goes(table, what, of string, columns ...string) Store {
	return Store{Table: table, Fate: Goes, What: what, Of: of, Columns: columns}
}

func changes(table, what, of, set string, columns ...string) Store {
	return Store{Table: table, Fate: Changes, What: what, Of: of, Set: set, Columns: columns}
}

// withoutTheirs is a list of objects without those that have a MAC address of one of the devices.
func withoutTheirs(column string) string {
	return `(SELECT coalesce(jsonb_agg(x.it ORDER BY x.n), '[]') FROM jsonb_array_elements(t.` + column + `) WITH ORDINALITY x (it, n) WHERE (x.it ->> 'mac')::macaddr NOT IN (SELECT mac FROM alone))`
}

func stays(table, why string, columns ...string) Store {
	return Store{Table: table, Fate: Stays, What: why, Columns: columns}
}

func apart(why string, tables ...string) []Store {
	var out []Store
	for _, t := range tables {
		out = append(out, Store{Table: t, Fate: Apart, What: why})
	}
	return out
}

// jobs is the condition for what belongs to a scan of one of the devices.
const jobs = `t.job_id IN (SELECT j.job_id FROM enrichment_jobs j WHERE j.org_id = $1 AND j.device_id IN (SELECT device_id FROM parts))`

// withoutMACs takes the MAC addresses out of an alert. They can be in a link as well.
const withoutMACs = `content = regexp_replace(t.content::text, (SELECT string_agg(replace(m.mac::text, ':', '(?::|%3A)'), '|') FROM alone m), '00:00:00:00:00:00', 'g')::json`

// The owner's choice goes with it. For a borrower, only its ID goes, even if it was the last borrower.
var waitingOwner = or(device("device_id"), "t.macs && ARRAY(SELECT mac FROM alone)")

// Reasons that several tables have.
const (
	ofAnAddress = "about an IP address, whoever has it. It says neither which device nor which MAC address"
	ofGear      = "about a network device in the settings. Those are never deleted before they're removed there"
)

// Stores has every table, by name within each group.
var Stores = append([]Store{
	// A clone makes attribution unsafe even after one of the two devices goes.
	// Also if another device has the MAC address: nobody can tell which of the two these sign-ins were on, so they mustn't say whose
	// that one is. The mark in signin_taken stays with it.
	goes("signin_days", "network sign-ins and refused computer names", "t.mac IN (SELECT mac FROM macs)", "mac"),
	goes("dhcp_leases", "what DHCP servers have leased to it", "t.mac IN (SELECT mac FROM macs)", "ip", "mac"),
	goes("lease_names", "the names that DHCP servers have had for it", "t.mac IN (SELECT mac FROM macs)", "mac"),
	goes("lease_parts", "a DHCP server's list that's still arriving", "EXISTS (SELECT 1 FROM macs x WHERE position(x.mac::text IN t.known::text) > 0)", "refused", "known", "unread", "kept"),
	goes("signin_seen", "who and what has signed in on it", "t.mac IN (SELECT mac FROM macs)", "mac", "account", "policies"),
	goes("signin_wifi", "which Wi-Fi it signed in to last", "t.mac IN (SELECT mac FROM macs)", "mac", "nas_address"),
	goes("wifi_seen", "in which VLANs it was when it signed in to a Wi-Fi", "t.mac IN (SELECT mac FROM macs)", "mac"),
	goes("signin_refusals", "where and why somebody was refused on it as they signed in to the network", "t.mac IN (SELECT mac FROM macs)", "mac", "nas", "nas_address", "account"),
	goes("signin_newcomers", "that it's in the inventory because somebody signed in to the network on it", "t.mac IN (SELECT mac FROM macs)", "mac", "identity_key"),
	goes("signin_let_in", "who was let into the network on it", "t.mac IN (SELECT mac FROM macs)", "mac", "account"),
	goes("signin_tries", "how many names were tried on it in the last two hours", "t.kind = 'device' AND t.about IN (SELECT mac::text FROM macs)", "about"),
	goes("signin_guesses", "that people were told of somebody guessing on it", "t.kind = 'device' AND t.about IN (SELECT mac::text FROM macs)", "about"),
	goes("signin_taken", "that something is missing of who signed in on it", mac("mac"), "mac"),
	goes("signin_names_dismissed", "that somebody has looked at the computer's name that it gave", mac("mac"), "mac"),
	goes("device_whose", "whose it is, and who mainly uses it", device("device_id"), "device_id", "computer", "policies"),
	goes("device_whose_choices", "what people said about whose it is", device("device_id"), "device_id"),
	goes("directory_computer_places", "which computer of a directory it probably is", "t.mac IN (SELECT mac FROM macs)", "mac"),
	goes("signin_waiting", "network sign-ins waiting for a device", "t.mac IN (SELECT mac FROM macs)", "mac", "record"),
	// What a device is.
	goes("single_alerts", "what reading rules remember", device("device_id"), "device_id", "states"),
	goes("single_reindex", "a change to its readings", device("device_id"), "device_id"),
	goes("single_values", "its current readings", device("device_id"), "device_id", "readings"),
	goes("single_approvals", "permission to read it", device("device_id"), "device_id", "ip", "approved_mac", "engine_id", "stamps", "told_engine", "told_mac", "check_mac", "disks", "projection"),
	goes("single_endings", "why it isn't read any more", device("device_id"), "device_id", "ip"),
	goes("single_kinds", "what it answers as when it's read", device("device_id"), "device_id"),
	goes("devices", "the device, and what became a part of it", device("device_id"), "device_id", "conflicts"),
	goes("device_macs", "its MAC addresses", device("device_id"), "device_id", "mac", "presence"),
	goes("device_aliases", "what it was called before it was merged", or(device("old_device_id"), device("new_device_id")), "old_device_id", "new_device_id", "ip"),
	goes("parted_devices", "that it had something once that's another one's now", device("device_id"), "device_id", "other_device_id"),
	changes("parted_devices", "that another one had something once that was this one's", device("other_device_id"), "other_device_id = '-' || md5(t.other_device_id)", "device_id", "other_device_id"),
	goes("device_decisions", "that people made it one with another, or two", or(device("device_id"), device("other_device_id")), "device_id", "other_device_id", "had", "past", "said", "record", "shared", "because"),
	goes("device_edits", "who edited it", device("device_id"), "device_id"),
	goes("device_batch_changes", "what was changed about it together with others", device("device_id"), "device_id", "parts", "said", "before"),
	goes("device_tags", "its tags", device("device_id"), "device_id"),
	goes("device_type_choices", "the type that somebody chose", device("device_id"), "device_id"),
	goes("device_fact_choices", "what people said about its maker, model and system", device("device_id"), "device_id"),
	goes("device_types", "its type, and why", device("device_id"), "device_id", "reasons"),
	goes("device_facts", "its maker, model and system", device("device_id"), "device_id", "reasons", "place"),
	goes("probable_makers", "who probably made it", device("device_id"), "device_id", "mac"),
	goes("search_gaps", "what the search doesn't have of it", device("device_id"), "device_id"),
	goes("search_differences", "that the search had it wrong", device("device_id"), "device_id"),
	goes("classify_queue", "that its type is to be worked out", device("device_id"), "device_id"),

	// Its names.
	goes("device_names", "its names", device("device_id"), "device_id", "mac"),
	goes("device_name_history", "the names it had", device("device_id"), "device_id", "mac"),

	// When and where it was.
	goes("bindings", "its IP addresses", device("device_id"), "device_id", "ip", "mac", "earlier_macs", "seen", "sources", "lookups", "blame"),
	goes("binding_history", "the IP addresses it had", device("device_id"), "device_id", "ip", "mac", "earlier_macs", "sources", "lookups"),
	goes("device_days", "the days on which it was there", device("device_id"), "device_id"),
	goes("device_older_days", "the days before that", device("device_id"), "device_id"),
	goes("sightings", "each time that somebody saw it", macThere("mac")+` AND t.seen_at <= (SELECT until FROM span)`, "mac", "ip"),
	goes("interface_sightings", "where its interfaces were seen", macThere("mac"), "mac", "ip"),
	goes("locations", "the switch ports it's on", mac("mac"), "mac", "infrastructure_device_id", "switch_device_id"),
	goes("location_history", "the switch ports it was on", mac("mac"), "mac", "infrastructure_device_id", "switch_device_id"),
	changes("location_history", "the moves of others from and to it, if it was a switch", device("switch_device_id"), "switch_device_id = ''", "mac", "infrastructure_device_id", "switch_device_id"),
	goes("forwarding_runs", "when switches had it in their tables", mac("mac"), "mac", "infrastructure_device_id"),
	goes("connections", "since when and until when it was connected", mac("mac"), "mac"),
	goes("router_listings", "when routers had it in theirs", macThere("mac"), "mac", "ip", "infrastructure_device_id"),
	goes("address_disputes", "that eyes don't agree about its address", or(device("device_id"), device("other_device_id")), "device_id", "other_device_id", "ip"),
	goes("events", "its timeline", device("device_id"), "device_id", "event"),
	changes("events", "that somebody was guessing names on it, before anybody knew it", `t.type = 'signin.guessing' AND t.device_id IS NULL AND EXISTS (SELECT 1 FROM alone m WHERE position(decode(replace(m.mac::text, ':', ''), 'hex') IN t.event) > 0)`,
		"event = blanked(t.event, ARRAY(SELECT decode(replace(m.mac::text, ':', ''), 'hex') FROM alone m))", "event"),

	// What it said.
	goes("dhcp_clients", "what it says to DHCP servers", macThere("mac"), "mac"),
	goes("dhcp_askers", "that it asked for an address", or(macThere("mac"), macThere("source_mac")), "mac", "source_mac", "source_ip", "event"),
	goes("address_askers", "whom it asked for", macThere("mac"), "ip", "mac"),
	goes("device_announcements", "what it announced itself", macThere("mac"), "mac", "said"),
	goes("passive_records", "the mDNS records that it sent", macThere("src_mac"), "src_mac", "address", "record"),
	goes("passive_services", "the services it announces", device("device_id"), "device_id", "ip", "fields"),
	goes("ended_announcements", "what it doesn't announce any more, while it's merged", device("device_id"), "device_id", "ip"),
	goes("passive_service_history", "the services it announced", device("device_id"), "device_id", "ip", "fields"),
	goes("responders", "that it speaks for others", macThere("mac"), "mac"),
	goes("eye_neighbors", "that it announced itself to an eye over LLDP or CDP", or(mac("mac"), mac("sender"), within("t.neighbor"), spelled("neighbor", "system_name", "remote_port")), "mac", "sender", "addresses"),
	goes("infrastructure_neighbors", "that it announced itself to a switch over LLDP or CDP", or(mac("mac"), mac("port_mac"), within("t.neighbor"), spelled("neighbor", "system_name", "remote_port")), "mac", "port_mac", "med", "addresses", "infrastructure_device_id", "remote_device_id"),
	goes("overheard", "what eyes overheard about it lately", or(within("t.subject"), within("t.said"))),

	// What scans found.
	goes("active_services", "its open ports, with their screenshots", device("device_id"), "device_id", "ip", "service"),
	goes("active_service_history", "the ports that were open", device("device_id"), "device_id", "ip", "service"),
	goes("shared_host_keys", "that others have its SSH host key", device("device_id"), "device_id"),
	goes("device_last_scans", "when its last known services were scanned", device("device_id"), "device_id", "settled_ips"),
	goes("device_last_services", "the services that its last scan found", device("device_id"), "device_id", "ip", "signs"),
	goes("tried_ports", "the ports that were tried", device("device_id"), "device_id", "ip"),
	goes("doubted_closings", "ports that may have closed", device("device_id"), "device_id", "ip"),
	goes("enrichment_settings", "how it's scanned", device("device_id"), "device_id"),
	goes("picture_choices", "whether pictures of its screen or camera are allowed", device("device_id"), "device_id"),
	goes("waiting_choices", "what was decided about it before a restore, until it's found again", waitingOwner, "device_id", "macs", "places", "vnc", "camera"),
	changes("waiting_choices", "that another device's restrictions applied to it", `(t.lent || t.applied) && ARRAY(SELECT device_id FROM parts) AND NOT `+waitingOwner,
		`lent = ARRAY(SELECT d FROM unnest(t.lent) WITH ORDINALITY u (d, n) WHERE d NOT IN (SELECT device_id FROM parts) ORDER BY n), applied = ARRAY(SELECT d FROM unnest(t.applied) WITH ORDINALITY u (d, n) WHERE d NOT IN (SELECT device_id FROM parts) ORDER BY n)`, "lent", "applied"),
	goes("camera_looks", "what came of asking its camera for a picture", device("device_id"), "device_id"),
	goes("screen_looks", "what came of looking at its screen", device("device_id"), "device_id", "ip"),
	goes("own_ports", "the ports that people said are its own", device("device_id"), "device_id"),
	goes("web_pages", "what its web pages were", device("device_id"), "device_id", "ip", "page", "other", "before"),
	goes("web_sites", "the sites of its web servers", device("device_id"), "device_id", "ip", "name", "title", "leads_to"),
	goes("port_questions", "what its silent ports were asked, and when", device("device_id"), "device_id"),
	goes("questions_asked", "what it was asked, and when", device("device_id"), "device_id"),
	goes("enrichment_schedule", "when it's scanned", device("device_id"), "device_id", "refusals", "withheld_ip"),
	goes("enrichment_jobs", "its scans", device("device_id"), "device_id", "job"),
	goes("enrichment_runs", "what came of its scans", jobs, "refusals", "pages", "block_ip"),
	goes("block_stops", "why it gets no whole-block scans right now", device("device_id"), "device_id"),
	goes("block_coverage", "how far whole-block port scanning got on it", device("device_id"), "device_id", "ip", "ips", "full_ips", "waiting_ip"),
	goes("device_block_state", "its whole-block scanning state and pauses", device("device_id"), "device_id", "told_network"),
	goes("block_harm_events", "when a whole-block scan stopped answering on it", device("device_id"), "device_id", "ip", "range_cidr"),
	goes("round_finds", "the open ports that a round over all of them came across", device("device_id"), "device_id", "ip"),
	// Whoever removes old uploads takes the file first and then the row, or nobody would know of the file any more.
	changes("enrichment_uploads", "the pictures of its scans, which go within the hour", jobs, "expires_at = '-infinity', uploaded_at = '-infinity', taken_at = '-infinity'", "secret_hash"),
	goes("vuln_device_cves", "its vulnerabilities", device("device_id"), "device_id"),
	goes("vuln_device_products", "its products", device("device_id"), "device_id"),
	goes("vuln_matches", "why it has them", `EXISTS (SELECT 1 FROM active_services s WHERE s.org_id = $1 AND s.address_space_id = t.address_space_id AND s.ip = t.ip
		AND s.transport = t.transport AND s.port = t.port AND s.device_id IN (SELECT device_id FROM parts))`, "ip", "criterion"),
	goes("vuln_device_matches", "why it has vulnerabilities from last-known software", device("device_id"), "device_id", "ip", "criterion"),
	goes("vuln_suppressions", "the vulnerabilities that somebody set aside", device("device_id"), "device_id"),
	goes("vuln_queue", "that its vulnerabilities are to be looked up", device("device_id"), "device_id"),
	goes("vuln_news", "that there's news about them", device("device_id"), "device_id"),
	goes("vuln_spent", "that looking them up took long", device("device_id"), "device_id"),

	// What people were told.
	goes("deletion_held", "that it waits for a notice of its own before it's deleted for its age", device("device_id"), "device_id"),
	goes("tag_rule_matches", "the tags that it got by itself", device("device_id"), "device_id"),
	goes("tag_rule_exceptions", "the tags that it never gets by itself", device("device_id"), "device_id"),
	goes("alert_rule_matches", "the alert rules that it matched", device("device_id"), "device_id"),
	goes("alerts", "the alerts about it", `EXISTS (SELECT 1 FROM parts p WHERE p.device_id = t.content -> 'event' -> 'device' ->> 'id')`, "content"),
	changes("alerts", "that people were told of somebody guessing on it, before anybody knew it", `(t.trigger = 'password_guessing' OR t.type = 'digest') AND EXISTS (SELECT 1 FROM alone m WHERE position(m.mac::text IN t.content::text) > 0)`, withoutMACs, "content"),
	goes("alert_deliveries", "who got those", `t.alert_id IN (SELECT a.alert_id FROM alerts a WHERE a.org_id = $1
		AND a.content -> 'event' -> 'device' ->> 'id' IN (SELECT device_id FROM parts))`),
	goes("alert_digest_items", "what waits for a digest about it", `EXISTS (SELECT 1 FROM parts p WHERE p.device_id = t.content -> 'device' ->> 'id')`, "content"),
	changes("alert_digest_items", "the same, while it waits for a digest", `t.trigger = 'password_guessing' AND EXISTS (SELECT 1 FROM alone m WHERE position(m.mac::text IN t.content::text) > 0)`, withoutMACs, "content"),

	// What's about something else, and names it. Nothing may still point to it: ingest couldn't work on any message about
	// such an address again.
	changes("addresses", "addresses that a router says it has, or that it's in dispute about", or(device("router_device_id"), device("provisional_device_id"), within("t.contests::text")),
		`router_device_id = CASE WHEN `+device("router_device_id")+` THEN NULL ELSE t.router_device_id END,
		provisional_device_id = CASE WHEN `+device("provisional_device_id")+` THEN NULL ELSE t.provisional_device_id END,
		contests = (SELECT coalesce(jsonb_agg(c.it ORDER BY c.n), '[]') FROM jsonb_array_elements(t.contests) WITH ORDINALITY c (it, n) WHERE NOT `+within("c.it::text")+`)`,
		"ip", "router_device_id", "provisional_device_id", "contests", "waiting_lookups", "apart_lookups", "applied_lookups"),
	goes("hidden_hosts", "that an eye got no answer from it", macThere("mac"), "ip", "mac"),
	goes("router_reached", "since when a router reaches it", macThere("mac"), "infrastructure_device_id", "ip", "mac"),
	changes("unsettled_addresses", "addresses that keep changing hands", device("announced_device_id"), "announced_device_id = NULL", "ip", "announced_device_id"),
	changes("eye_disagreements", "eyes that don't agree about several devices", `EXISTS (SELECT 1 FROM parts p WHERE p.device_id = ANY (t.device_ids))`,
		`device_ids = ARRAY(SELECT d FROM unnest(t.device_ids) WITH ORDINALITY u (d, n) WHERE d NOT IN (SELECT device_id FROM parts) ORDER BY n)`, "ip", "device_ids"),
	changes("eye_gateways", "that it's the gateway of an eye", or(device("device_id"), mac("mac"), mac("next_mac")),
		`mac = CASE WHEN `+or(device("device_id"), mac("mac"))+` THEN NULL ELSE t.mac END, device_id = CASE WHEN `+or(device("device_id"), mac("mac"))+` THEN NULL ELSE t.device_id END,
		next_mac = CASE WHEN `+mac("next_mac")+` THEN NULL ELSE t.next_mac END, next_since = CASE WHEN `+mac("next_mac")+` THEN NULL ELSE t.next_since END`, "ip", "mac", "next_mac", "device_id"),
	changes("eye_networks", "that an eye would recognize a network by it", `EXISTS (SELECT 1 FROM alone m WHERE position('"' || m.mac::text || '"' IN t.gateways::text || t.members::text || t.known::text) > 0)`,
		`gateways = `+withoutTheirs("gateways")+`, members = `+withoutTheirs("members")+`, known = `+withoutTheirs("known"), "gateways", "members", "known"),
	changes("eye_network_reports", "that it answers an eye as a gateway", `EXISTS (SELECT 1 FROM alone m WHERE position('"' || m.mac::text || '"' IN t.gateways::text) > 0)`,
		`gateways = `+withoutTheirs("gateways"), "gateways"),
	changes("dhcp_servers", "that it named a DHCP server", mac("named_by"), "named_by = NULL", "named_by"),
	goes("infrastructure_claims", "that a network device lists its MAC address", mac("mac"), "mac", "infrastructure_device_id", "listed_ip"),
	changes("address_signs", "that its MAC address was entered into a router by hand", macThere("entered_mac"), "entered_mac = NULL", "ip", "entered_mac"),

	// Raw readings and set-aside messages that mention the device.
	goes("infrastructure_snapshots", "the newest raw switch or router tables that mention its MAC address",
		`(t.method IN ('snmp_fdb', 'snmp_neighbors') AND `+inRawBytes("snapshot")+` OR t.method IN ('snmp_lldp', 'snmp_cdp', 'snmp_edp') AND `+inBytes("snapshot")+`)`,
		"infrastructure_device_id", "snapshot"),
	goes("snapshot_chunks", "parts of an incomplete snapshot that mention it", inBytesOrID("chunk"), "chunk"),
	goes("bus_set_aside", "set-aside bus messages that mention it", inBytesOrID("data"), "data"),

	// What names it and stays.
	stays("audit_log", "who did what in Panoptes. What's older than the deletion stays for as long as the log is kept, and the page says so before", "details"),
	stays("lease_servers", "DHCP servers that send their leases. Of what couldn't be used, it only has how many there were, by reason. The address is the one that its lists come from, whoever has it", "refused", "sent_from"),
	stays("signin_servers", "servers that send who signs in. The address is the one that their lists come from, whoever has it", "sent_from"),
	stays("dhcp_scopes", "how full the networks of DHCP servers are. The addresses are the first and the last that a server gives out, those that it leaves out or sets aside, and the DNS servers and gateways that it names, whoever has them", "first_ip", "last_ip", "dns", "gateways", "excluded_firsts", "excluded_lasts", "kept"),
	stays("outbox", "what waits for the message bus. It's gone in moments, and nobody may count on the device still being there", "payload"),
	stays("infrastructure_dismissals", "a suggestion that somebody turned down. Without it, it would be made again"),
	stays("deleted_devices", "that a device was deleted, when and by whom. It has its ID and nothing else of it", "device_id", "took"),
	stays("deleted_macs", "which MAC addresses were deleted, for 11 days, so that what eyes send late doesn't bring them back. They can't be read from it", "hash"),
	stays("deleted_entries", "at which IP addresses routers still had a deleted device, so that this doesn't bring it back. Its MAC address can't be read from it", "infrastructure_device_id", "ip", "hash"),
	stays("eye_cards", "the network cards of an eye's own host. They're there for as long as the eye", "mac"),
	stays("collection_runs", "when each look began and ended, for 14 days", "errors", "silent"),
	stays("script_log", "what scripts asked for, for 90 days. It has their queries, and the ID of a device if they asked for one"),
	stays("lookup_log", "what programs asked for. It has the addresses and not who had them, and is kept for as long as the settings say", "ips"),

	// About addresses and network devices.
	stays("address_answers", ofAnAddress, "ip"),
	stays("eye_answers", ofAnAddress),
	stays("router_answers", ofAnAddress, "infrastructure_device_id"),
	stays("range_days", "which networks were looked at, and when. Of MAC addresses, it has those of the eye's gateways, and hashes of a few of all that answered, which say nothing about any one of them", "gateways"),
	stays("dhcp_gateways", "the routers that DHCP names, by their addresses", "ip"),
	stays("dhcp_given", "the DNS servers and gateways that DHCP gives to a network, by their addresses", "ip"),
	stays("address_links", ofAnAddress, "ip"),
	stays("addresses_let_go", "that somebody has said that whoever had an address is gone for good, without who that was", "ip"),
	stays("all_reachable", "that somebody has said that all devices in a network reach each other"),
	stays("dhcp_parts", "which addresses DHCP gives out, as somebody has said", "firsts", "lasts"),
	stays("address_reservations", "for what somebody keeps an address, in their words. Those can have the name of a device", "first", "last"),
	stays("address_probes", ofAnAddress, "ip"),
	stays("enriched_addresses", ofAnAddress, "ip"),
	stays("virtual_gateways", "an address that several routers share, with a MAC address that no device has for itself", "ip", "mac"),
	stays("engine_answers", "which addresses of a management network answered over SNMPv3, for 30 days, with an engine ID that can hold a MAC", "ip", "engine_id"),
	stays("engine_looks", "which addresses of a management network an eye is to ask at once", "ip"),
	stays("engine_asked", "which addresses an eye has asked at once, for a day", "ip"),
	stays("address_looks", "on which days somebody or nobody answered at the address of a switch, a router or an access point, for 30 days", "ip"),
	stays("gear_choices", "what somebody has said about gear in a management network, by its MAC address or its address", "about", "ip", "mac", "engine_id", "despite"),
	// Which login it has turned down stays, or that would be tried on it once more. One that's still being tried needs what it has said.
	changes("gear_tries", "which logins were tried on gear in a management network, for 90 days after it's gone, without what it said about itself", "t.state <> 'trying' AND "+macThere("mac"),
		"system_name = '', serial_numbers = '{}', port_macs = '{}', own_addresses = '{}', engine_id = '', why = ''", "ip", "mac", "engine_id", "port_macs", "own_addresses", "looks_like", "trace_of", "hand_over"),
	stays("deleted_gear", "which switches, routers and access points somebody has deleted, so that no login goes to them until somebody has them read again", "macs", "engine_ids", "serial_numbers", "addresses", "records"),
	stays("gear_told", "what people have been told about gear in a management network", "about"),
	stays("eye_addresses", "the addresses of an eye's own host", "ip"),
	stays("alert_rule_ignored", "an address and a port that people told a rule to ignore", "ip"),
	stays("infrastructure_devices", ofGear, "device_id", "infrastructure_device_id", "address"),
	stays("infrastructure_silent_days", ofGear, "infrastructure_device_id"),
	stays("infrastructure_contact", ofGear, "infrastructure_device_id"),
	stays("gear_daily", ofGear, "infrastructure_device_id", "port_macs"),
	stays("gear_back", ofGear, "infrastructure_device_id", "address"),
	stays("infrastructure_sweep_replies", ofGear, "infrastructure_device_id"),
	stays("infrastructure_unanswered_days", ofGear, "infrastructure_device_id"),
	stays("infrastructure_addresses", ofGear, "infrastructure_device_id", "ip"),
	stays("infrastructure_named_addresses", ofGear, "infrastructure_device_id", "ip"),
	stays("infrastructure_default_routes", ofGear, "infrastructure_device_id", "next_hop"),
	stays("infrastructure_former_addresses", ofGear, "infrastructure_device_id", "ip"),
	stays("infrastructure_former_macs", ofGear, "infrastructure_device_id", "mac"),
	stays("infrastructure_former_engines", ofGear, "infrastructure_device_id", "engine_id"),
	stays("infrastructure_interfaces", ofGear, "infrastructure_device_id", "mac", "twin_device"),
	stays("infrastructure_snmp", ofGear, "infrastructure_device_id", "credentials", "login_copy", "old_credentials", "engine_id", "told_engine", "told_mac", "told_macs", "approved_macs", "own_macs", "told_own_macs"),
	stays("infrastructure_state", ofGear, "infrastructure_device_id", "mlag_peers", "carries", "answered_mac", "stp_bridge_mac", "stp_root_mac", "stp_root_infrastructure_device_id"),
	stays("infrastructure_units", ofGear, "infrastructure_device_id"),
	stays("infrastructure_wifi", ofGear, "infrastructure_device_id"),
	stays("infrastructure_vlans", ofGear, "infrastructure_device_id"),
	stays("infrastructure_vrfs", ofGear, "infrastructure_device_id", "snmp_community"),
	stays("infrastructure_watches", ofGear, "infrastructure_device_id"),
	stays("forwarding_polls", ofGear, "infrastructure_device_id"),
	stays("router_polls", ofGear, "infrastructure_device_id"),
	stays("router_days", ofGear, "infrastructure_device_id"),
	stays("router_states", ofGear, "infrastructure_device_id"),
	stays("infrastructure_starts", ofGear, "infrastructure_device_id"),
	stays("port_changes", ofGear, "infrastructure_device_id"),
	stays("port_counters", ofGear, "infrastructure_device_id"),
	stays("port_errors", ofGear, "infrastructure_device_id"),
	stays("port_overrides", ofGear, "infrastructure_device_id"),
	stays("port_power", ofGear, "infrastructure_device_id"),
	stays("port_states", ofGear, "infrastructure_device_id", "led"),
	stays("power_units", ofGear, "infrastructure_device_id"),
	stays("stp_port_states", ofGear, "infrastructure_device_id"),
	stays("notification_subscription_ports", ofGear, "infrastructure_device_id"),

	// Columns that look as if they had a device in them, and don't.
	{Table: "matrix_crypto", Fate: Apart, What: "the bot's keys. Its devices are Matrix's", Columns: []string{"device_id", "value"}},
	{Table: "matrix_devices", Fate: Apart, What: "the bot's sessions. Its devices are Matrix's", Columns: []string{"device_id"}},
	{Table: "management_network_eyes", Fate: Apart, What: "which eyes ask in a management network, and which addresses they leave alone because of an exclusion", Columns: []string{"left_alone"}},
	{Table: "paused_network_eyes", Fate: Apart, What: "the same for a management network that somebody has left alone", Columns: []string{"left_alone"}},
	{Table: "ranges", Fate: Apart, What: "the networks in the settings", Columns: []string{"anchor", "resolvers"}},
	{Table: "eye_configs", Fate: Apart, What: "settings", Columns: []string{"payload", "payload_sha256"}},
	{Table: "eye_config_scopes", Fate: Apart, What: "settings", Columns: []string{"scope"}},
	{Table: "eye_heartbeats", Fate: Apart, What: "how an eye is", Columns: []string{"heartbeat", "applied_config_sha256", "asks_for_own_macs"}},
	{Table: "collection_gaps", Fate: Apart, What: "what eyes lost, in numbers", Columns: []string{"losses"}},
	{Table: "disk_samples", Fate: Apart, What: "how full the disks are", Columns: []string{"parts"}},
	{Table: "deletion_keys", Fate: Apart, What: "a secret", Columns: []string{"key"}},
	{Table: "enrollment_tokens", Fate: Apart, What: "a secret", Columns: []string{"secret_hash", "paused_hash", "admin_hash"}},
	{Table: "lookup_keys", Fate: Apart, What: "a secret", Columns: []string{"secret_hash", "paused_hash", "admin_hash"}},
	{Table: "worker_tokens", Fate: Apart, What: "a secret", Columns: []string{"secret_hash", "paused_hash", "admin_hash"}},
	{Table: "sessions", Fate: Apart, What: "a secret", Columns: []string{"token_hash", "confirmed_by"}},
	{Table: "sign_on_trips", Fate: Apart, What: "a secret", Columns: []string{"state_hash", "nonce_hash"}},
	{Table: "sign_on_providers", Fate: Apart, What: "how people sign in", Columns: []string{"config", "secret"}},
	{Table: "directory_people", Fate: Apart, What: "what a directory says about a person who has signed in. It goes with their last sign-in"},
	{Table: "directory_people_changed", Fate: Apart, What: "whose devices have to be indexed again", Columns: []string{"after_device"}},
	{Table: "directory_computer_sources", Fate: Apart, What: "settings, and how reading went", Columns: []string{"config", "secret"}},
	stays("directory_computers", "a directory's own list of its computers, by their name there. It's read again every day, and one that's gone from there stays for a year", "dns_ips"),
	{Table: "sign_on_checks", Fate: Apart, What: "what a directory said about people"},
	{Table: "sign_on_lower_roles", Fate: Apart, What: "what a directory said about people"},
	{Table: "sign_on_resets", Fate: Apart, What: "what a directory said about people"},
	{Table: "sign_on_drafts", Fate: Apart, What: "settings", Columns: []string{"config", "secret"}},
	{Table: "sign_on_provider_drafts", Fate: Apart, What: "settings", Columns: []string{"config", "secret", "last_test"}},
	{Table: "sign_on_tries", Fate: Apart, What: "a hash of an account in a directory", Columns: []string{"account"}},
	{Table: "snmp_logins", Fate: Apart, What: "a secret", Columns: []string{"credentials"}},
	{Table: "single_snmp_logins", Fate: Apart, What: "a secret", Columns: []string{"credentials"}},
	{Table: "notification_channels", Fate: Apart, What: "settings", Columns: []string{"config", "secret", "address"}},
	{Table: "notification_channel_health", Fate: Apart, What: "how a channel is", Columns: []string{"warnings"}},
	{Table: "trend_counts", Fate: Apart, What: "numbers for each day", Columns: []string{"counts"}},
	{Table: "trend_days", Fate: Apart, What: "numbers for each day", Columns: []string{"outages"}},
	{Table: "single_caught_up", Fate: Apart, What: "when ingest caught up with observations"},
	{Table: "trend_search_counts", Fate: Apart, What: "numbers for each day", Columns: []string{"counts"}},
	{Table: "search_comparison", Fate: Apart, What: "how many devices the search index should have held", Columns: []string{"devices"}},
	{Table: "eye_last_watches", Fate: Apart, What: "how many devices an eye saw last", Columns: []string{"devices"}},
	{Table: "newcomer_budgets", Fate: Apart, What: "how many new devices an eye may still report", Columns: []string{"devices"}},
	{Table: "device_batches", Fate: Apart, What: "a change to many devices, with how many they were", Columns: []string{"devices"}},
	{Table: "workers", Fate: Apart, What: "how a worker is", Columns: []string{"guard_reach", "guard_reach_before"}},
	{Table: "vuln_support", Fate: Apart, What: "published support dates", Columns: []string{"data"}},
	{Table: "vuln_distro_fixes", Fate: Apart, What: "published distribution package repairs"},
	{Table: "vuln_cves", Fate: Apart, What: "published vulnerabilities", Columns: []string{"configurations", "vendor_configurations", "statements", "match_hash"}},
	{Table: "vuln_nvd_incoming", Fate: Apart, What: "published vulnerabilities", Columns: []string{"configurations", "vendor_configurations", "statements", "match_hash", "named"}},

	// Coming. Whoever finds that they're all there takes the mark off.
	{Table: "infrastructure_hardware", Fate: Stays, What: ofGear, Columns: []string{"infrastructure_device_id", "port_macs", "part_ports", "engine_id"}, Coming: true},
	{Table: "first_scan_allowances", Fate: Apart, What: "how many new devices may be scanned first", Coming: true},
	{Table: "range_offer_dismissals", Fate: Apart, What: "networks that somebody doesn't want to be offered", Coming: true},
	{Table: "named_dns_servers", Fate: Stays, What: ofAnAddress, Columns: []string{"ip"}},
	{Table: "stand_ins", Fate: Stays, What: ofAnAddress, Columns: []string{"ip", "answer"}},
}, concat(
	apart("which deletions of gear are over, mostly because somebody has chosen it again", "gear_chosen_again"),
	apart("where gear is managed", "management_networks", "management_network_logins", "paused_network_logins", "gear_pauses"),
	apart("the organization, its people and its settings", "organizations", "picture_settings", "sites", "address_spaces", "users", "exclusions", "exclusions_ended", "owned_networks", "mac_conventions", "visitor_networks", "common_ports", "site_common_ports",
		"saved_searches", "alert_rules", "tag_rules", "notification_subscriptions", "notification_subscription_sites", "trend_searches", "trend_search_queries", "wifi_names", "wifi_learned", "wifi_told", "lookup_key_spaces", "sign_on_links", "sign_on_waiting"),
	apart("eyes and workers, and how they are", "eyes", "eye_keys", "engine_lists", "eye_allowances", "eye_charges", "eye_collector_status", "eye_outages", "eye_pauses", "eye_reception", "eye_usage", "eye_watches", "dhcp_segments",
		"worker_address_spaces", "worker_sites", "worker_keys", "watch_posts"),
	apart("how full the networks of DHCP servers were each day, and which ones are nearly full", "dhcp_scope_days", "dhcp_scopes_full"),
	apart("which networks were looked at, and when", "arp_coverage", "arp_sweeps", "collection_coverage", "collection_run_counts"),
	apart("whom the last sweep of a management network has missed, by the ID of a binding. Without that, it's gone within a minute", "missed_bindings"),
	apart("published vulnerabilities", "vuln_bundle", "vuln_cve_named", "vuln_cve_products", "vuln_epss", "vuln_kev", "vuln_nvd_load", "vuln_rules", "vuln_sources"),
	apart("what administrators have said about all sign-ins, and when they were last gone through", "signin_policies", "signin_accounts", "whose_settings", "whose_runs"),
	apart("the log gaps, rate limits and record numbers of sign-in servers", "signin_posts", "signin_gaps", "signin_receipts", "signin_refused_days"),
	apart("how old devices are deleted", "device_stores", "deletion_settings", "deletion_state"),
	apart("on which days anybody was watching", "watched_days", "network_watches"),
	apart("how Panoptes itself is", "backups", "clock_state", "clock_gaps", "restores", "bus_attempts", "bus_guard", "bus_suspensions", "disk_alarms", "goose_db_version", "results_clock", "rules_since"),
)...)

func concat(lists ...[]Store) (out []Store) {
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}
