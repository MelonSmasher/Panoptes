//go:build integration

package keepaway

import (
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sys/unix"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// atTheBackup is an installation when the backup is made.
var atTheBackup = []string{
	`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
	`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
	`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
	`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan'), ('acme', 'west', 'hq', 'West', 'lan'), ('acme', 'south', 'hq', 'South', 'lan'), ('acme', 'lost', 'hq', 'Lost', 'lan')`,
	`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at, approved) VALUES ('acme', 'east', 'U' || repeat('A', 55), 'X' || repeat('A', 55), now(), true), ('acme', 'south', 'U' || repeat('B', 55), 'X' || repeat('B', 55), now(), true),
		('acme', 'lost', 'U' || repeat('F', 55), 'X' || repeat('F', 55), now(), true)`,
	`INSERT INTO workers (org_id, worker_id, name) VALUES ('acme', 'w', 'Worker'), ('acme', 'w2', 'Second worker')`,
	`INSERT INTO worker_keys (org_id, worker_id, nkey) VALUES ('acme', 'w', 'U' || repeat('C', 55)), ('acme', 'w2', 'U' || repeat('G', 55))`,
	`INSERT INTO exclusions (org_id, exclusion_id, cidr, reason) VALUES ('acme', 'x-wide', '192.0.2.80/29', ''), ('acme', 'x-gone', '192.0.2.96/28', ''), ('acme', 'x-a', '192.0.2.112/28', 'A'), ('acme', 'x-b', '192.0.2.128/28', 'B')`,
	`INSERT INTO owned_networks (org_id, cidr) VALUES ('acme', '198.51.100.0/24')`,
	`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r-large', 'hq', 'lan', 'east', 'attached', '10.0.0.0/16', 'eth0'), ('acme', 'r-scan', 'hq', 'lan', 'east', 'attached', '10.2.0.0/24', 'eth0'),
		('acme', 'r-slow', 'hq', 'lan', 'east', 'attached', '10.2.1.0/24', 'eth0'), ('acme', 'r-gone', 'hq', 'lan', 'east', 'attached', '10.2.2.0/24', 'eth0'), ('acme', 'r-moved', 'hq', 'lan', 'east', 'attached', '10.2.3.0/24', 'eth0'), ('acme', 'r-smaller', 'hq', 'lan', 'east', 'attached', '10.2.4.0/24', 'eth0')`,
	`INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol, entered_at) VALUES ('acme', 'l1', 'One', 'x', 'v3', 'reader', 'sha256', 'aes128', '2026-01-01'),
		('acme', 'l2', 'Two', 'x', 'v3', 'reader', 'sha256', 'aes128', '2026-01-01'), ('acme', 'l3', 'Three', 'x', 'v3', 'reader', 'sha256', 'aes128', '2026-01-01')`,
	`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks, reads_since, v2c_sent_by_itself_since) VALUES ('acme', 'm-less', 'lan', '10.1.0.0/24', 'hq', true, '2026-02-01', '2026-02-02'), ('acme', 'm-gone', 'lan', '10.1.1.0/24', 'hq', true, '2026-02-01', NULL),
		('acme', 'm-login', 'lan', '203.0.113.0/24', 'hq', true, '2026-02-01', NULL), ('acme', 'm-others', 'lan', '10.1.3.0/24', 'hq', true, '2026-02-01', NULL), ('acme', 'm-eye', 'lan', '10.1.4.0/24', 'hq', true, '2026-02-01', NULL)`,
	`INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'm-less', 'l1', 0), ('acme', 'm-less', 'l2', 1), ('acme', 'm-login', 'l3', 0), ('acme', 'm-others', 'l1', 0), ('acme', 'm-eye', 'l1', 0)`,
	`INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'm-less', 'east'), ('acme', 'm-less', 'west'), ('acme', 'm-login', 'east'), ('acme', 'm-others', 'west'), ('acme', 'm-eye', 'west')`,
	`UPDATE management_networks SET goes_on = true, sends_v2c = (management_network_id = 'm-less')`,
	`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks, reads_since, v2c_sent_by_itself_since, goes_on, by_itself, sends_v2c, left_alone_at) VALUES ('acme', 'm-stop', 'lan', '10.1.5.0/24', 'hq', true, '2026-02-01', NULL, true, true, false, NULL),
		('acme', 'm-again', 'lan', '10.1.6.0/24', 'hq', false, NULL, NULL, true, true, false, '2026-02-01'), ('acme', 'm-cut', 'lan', '10.1.7.0/24', 'hq', true, '2026-02-01', '2026-02-01', true, false, true, NULL)`,
	`INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'm-stop', 'l1', 0), ('acme', 'm-cut', 'l1', 0)`,
	`INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'm-stop', 'east'), ('acme', 'm-cut', 'east')`,
	`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks, reads_since, goes_on, by_itself) VALUES ('acme', 'm-near', 'lan', '10.3.7.0/24', 'hq', true, '2026-02-01', true, true), ('acme', 'm-followed', 'lan', '10.3.12.0/24', 'hq', true, '2026-02-01', true, true)`,
	`INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'm-near', 'l1', 0), ('acme', 'm-followed', 'l1', 0)`,
	`INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'm-near', 'east'), ('acme', 'm-followed', 'east')`,
	`INSERT INTO paused_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'm-again', 'l1', 0)`,
	`INSERT INTO paused_network_eyes (org_id, management_network_id, eye_id, left_alone) VALUES ('acme', 'm-again', 'east', '{}')`,
	`INSERT INTO gear_choices (org_id, management_network_id, about, ip, wanted, chosen_at, chosen_by) VALUES ('acme', 'm-less', '10.1.0.7', '10.1.0.7', 'read', '2026-02-03', 'u'), ('acme', 'm-less', '10.1.0.8', '10.1.0.8', 'leave', '2026-02-03', 'u')`,
	`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, by_network) VALUES ('acme', 'sw-out', 'Out', '10.1.0.1', 'hq', 'lan', 'east', true), ('acme', 'sw-back', 'Back', '10.1.0.2', 'hq', 'lan', 'east', true),
		('acme', 'sw-careful', 'Careful', '10.1.0.3', 'hq', 'lan', 'east', true), ('acme', 'sw-moved', 'Moved', '10.1.0.13', 'hq', 'lan', 'east', true), ('acme', 'sw-idle', 'Idle', '10.1.0.14', 'hq', 'lan', 'east', true),
		('acme', 'sw-unread', 'Unread', '10.1.0.15', 'hq', 'lan', 'east', true), ('acme', 'sw-west', 'West', '10.1.0.16', 'hq', 'lan', 'east', true),
		('acme', 'sw-far', 'Far', '10.1.0.17', 'hq', 'lan', 'east', true), ('acme', 'sw-walker', 'Walker', '10.1.0.18', 'hq', 'lan', 'east', true), ('acme', 'sw-own', 'Own', '10.1.0.19', 'hq', 'lan', 'east', true),
		('acme', 'sw-shared', 'Shared', '10.1.0.20', 'hq', 'lan', 'east', true), ('acme', 'sw-hand', 'Hand', '10.1.5.1', 'hq', 'lan', 'east', true), ('acme', 'sw-cut', 'Cut', '10.1.7.200', 'hq', 'lan', 'east', true),
		('acme', 'sw-changed', 'Changed', '10.3.0.1', 'hq', 'lan', 'east', false), ('acme', 'sw-maker', 'Maker', '10.3.4.1', 'hq', 'lan', 'east', false),
		('acme', 'sw-near', 'Near', '10.3.7.1', 'hq', 'lan', 'east', false), ('acme', 'sw-itself', 'Itself', '10.3.8.1', 'hq', 'lan', 'east', false), ('acme', 'sw-followed', 'Followed', '10.3.12.1', 'hq', 'lan', 'east', false)`,
	`UPDATE infrastructure_devices SET was_by_hand = true WHERE infrastructure_device_id IN ('sw-hand', 'sw-cut')`,
	`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol, port_health, engine_id) SELECT org_id, infrastructure_device_id, 'x', 'v3', 'reader', 'sha256', 'aes128', true, 'e' FROM infrastructure_devices`,
	`UPDATE infrastructure_devices SET out_of_service_at = now() WHERE infrastructure_device_id IN ('sw-back', 'sw-moved', 'sw-idle', 'sw-far', 'sw-own', 'sw-shared')`,
	`UPDATE infrastructure_snmp SET login_id = 'l3', login_copy = credentials WHERE infrastructure_device_id = 'sw-shared'`, `UPDATE infrastructure_snmp SET login_id = 'l1', login_copy = credentials WHERE infrastructure_device_id IN ('sw-changed', 'sw-near', 'sw-followed')`,
	`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'lab', 'Lab', 'lan')`, `INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'dmz', 'DMZ')`,
	`INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, vlans, scan, ask_names, marked_at, reviewed_at) VALUES ('acme', 'v-less', 'lan', '10.5.0.0/24', '{50}', true, true, '2026-02-01', '2026-02-01'),
		('acme', 'v-gone', 'lan', '10.5.1.0/24', '{}', false, false, '2026-02-01', '2026-02-01'), ('acme', 'v-inside', 'lan', '10.5.2.0/25', '{52}', true, false, '2026-02-01', '2026-02-01')`,
	`INSERT INTO workers (org_id, worker_id, name) VALUES ('acme', 'w-less', 'Less'), ('acme', 'w-moved', 'Moved worker'), ('acme', 'w-near', 'Near worker'), ('acme', 'w-all', 'All')`,
	`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w-less', 'lan'), ('acme', 'w-less', 'dmz'), ('acme', 'w-moved', 'lan'), ('acme', 'w-near', 'lan'), ('acme', 'w-all', 'lan')`,
	`INSERT INTO worker_sites (org_id, worker_id, site_id) VALUES ('acme', 'w-less', 'hq'), ('acme', 'w-less', 'lab'), ('acme', 'w-moved', 'hq'), ('acme', 'w-near', 'hq')`,
	`UPDATE organizations SET whole_blocks = true, every_port_answered = true, every_port_since = '2026-02-01'`,
	`INSERT INTO picture_settings (org_id, kind, allowed, said_by, said_at) VALUES ('acme', 'camera', true, 'u', '2026-02-01')`,
	`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'cam', 1, 'mac', 'active', now(), false, now(), now(), now())`,
	`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, service, screenshot_id, worker_id, first_seen, since, last_seen) VALUES ('acme', 'lan', '10.5.9.9', 'tcp', 554, 1, 'cam', 'rtsp', '', 'shot', 'w', now(), now(), now())`,
	`INSERT INTO enrichment_settings (org_id, device_id, profile) VALUES ('acme', 'cam', 'full')`,
	`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) SELECT 'acme', id, 1, 'mac', 'active', now(), false, now(), now(), now() FROM unnest('{d-less,d-again,d-twin}'::text[]) id`,
	`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ('acme', '00:00:5e:00:53:a1', '', 'd-less'), ('acme', '00:00:5e:00:53:a2', '', 'd-again'), ('acme', '00:00:5e:00:53:a4', '', 'd-twin')`,
	`INSERT INTO enrichment_settings (org_id, device_id, off) VALUES ('acme', 'd-again', true)`,
}

// byRestore is what restore.sh does, because it can't know what the file knows.
var byRestore = []string{
	`UPDATE management_networks SET reads_since = NULL, widened_at = statement_timestamp() WHERE reads_since IS NOT NULL`,
	`UPDATE management_networks SET v2c_sent_by_itself_since = NULL`,
}

// since is what people have done after the backup, and how it's after a restore.
var since = []struct {
	what  string
	does  []string
	check string
	want  string
	// as says that the backup had it that way already, and the file mustn't change that.
	as bool
}{
	{"they've excluded something", []string{`INSERT INTO exclusions (org_id, exclusion_id, cidr, reason) VALUES ('acme', 'x-new', '192.0.2.64/28', 'an old printer')`},
		`SELECT coalesce(string_agg(cidr || ' ' || reason, ','), '') FROM exclusions WHERE exclusion_id = 'x-new'`, "192.0.2.64/28 an old printer", false},
	{"an exclusion is wider", []string{`UPDATE exclusions SET cidr = '192.0.2.80/28' WHERE exclusion_id = 'x-wide'`}, `SELECT cidr::text FROM exclusions WHERE exclusion_id = 'x-wide'`, "192.0.2.80/28", false},
	{"an exclusion is lifted", []string{`DELETE FROM exclusions WHERE exclusion_id = 'x-gone'`}, `SELECT count(*)::text FROM exclusions WHERE exclusion_id = 'x-gone'`, "0", false},
	{"two exclusions have swapped", []string{
		`UPDATE exclusions SET cidr = '203.0.113.0/24' WHERE exclusion_id = 'x-a'`, `UPDATE exclusions SET cidr = '192.0.2.112/28' WHERE exclusion_id = 'x-b'`, `UPDATE exclusions SET cidr = '192.0.2.128/28' WHERE exclusion_id = 'x-a'`,
	}, `SELECT string_agg(exclusion_id || ' ' || cidr || ' ' || reason, ', ' ORDER BY exclusion_id) FROM exclusions WHERE exclusion_id IN ('x-a', 'x-b')`, "x-a 192.0.2.128/28 A, x-b 192.0.2.112/28 B", false},
	{"something is excluded in an address space that the backup doesn't know", []string{`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lab', 'Lab')`, `INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr) VALUES ('acme', 'x-lab', 'lab', '10.9.0.0/24')`},
		`SELECT count(*)::text FROM exclusions WHERE exclusion_id = 'x-lab'`, "0", true},
	{"a public network isn't theirs any more", []string{`DELETE FROM owned_networks`}, `SELECT count(*)::text FROM owned_networks`, "0", false},
	{"an eye sends less", []string{`UPDATE eyes SET routed_packets_per_second = 50 WHERE eye_id = 'west'`}, `SELECT routed_packets_per_second::text FROM eyes WHERE eye_id = 'west'`, "50", false},
	{"nothing is scanned in a range", []string{`UPDATE ranges SET port_scan = false, every_port_off = true WHERE range_id = 'r-scan'`}, `SELECT concat(port_scan, ' ', every_port_off) FROM ranges WHERE range_id = 'r-scan'`, "f t", false},
	{"a range is swept less", []string{`UPDATE ranges SET sweep_every = '6 hours', arp_refresh_every = NULL, packets_per_second = 5, listen = '{arp}', tcp_ports = '{22}' WHERE range_id = 'r-slow'`},
		`SELECT concat(sweep_every, ' ', arp_refresh_every IS NULL, ' ', packets_per_second, ' ', listen, ' ', tcp_ports) FROM ranges WHERE range_id = 'r-slow'`, "06:00:00 t 5 {arp} {22}", false},
	{"a range is gone", []string{`DELETE FROM ranges WHERE range_id = 'r-gone'`}, `SELECT count(*)::text FROM ranges WHERE range_id = 'r-gone'`, "0", false},
	{"a range has an eye that the backup doesn't know", []string{`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'north', 'hq', 'North', 'lan')`, `UPDATE ranges SET eye_id = 'north', port_scan = false WHERE range_id = 'r-moved'`},
		`SELECT concat(eye_id, ' ', sweep_every IS NOT NULL, ' ', port_scan) FROM ranges WHERE range_id = 'r-moved'`, "east t f", false},
	{"a range is smaller, too", []string{`UPDATE ranges SET eye_id = 'north', cidr = '10.2.4.0/25' WHERE range_id = 'r-smaller'`}, `SELECT concat(eye_id, ' ', cidr) FROM ranges WHERE range_id = 'r-smaller'`, "east 10.2.4.0/25", false},
	{"a new range isn't scanned", []string{`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, port_scan) VALUES ('acme', 'r-quiet', 'hq', 'lan', 'west', 'attached', '172.16.0.0/24', 'eth0', false)`},
		`SELECT coalesce(string_agg(concat(eye_id, ' ', cidr, ' ', port_scan), ','), '') FROM ranges WHERE range_id = 'r-quiet'`, "west 172.16.0.0/24 f", false},
	{"nor is one of an eye that the backup doesn't know", []string{`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, port_scan) VALUES ('acme', 'r-north', 'hq', 'lan', 'north', 'attached', '10.0.3.0/24', 'eth0', false)`},
		`SELECT coalesce(string_agg(concat(eye_id, ' ', cidr, ' ', port_scan, ' ', sweep_every IS NULL), ','), '') FROM ranges WHERE range_id = 'r-north'`, "east 10.0.3.0/24 f t", false},
	{"nor is one that nobody else looks after, but there's nobody who could say so", []string{`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, port_scan) VALUES ('acme', 'r-nobody', 'hq', 'lan', 'north', 'attached', '10.7.7.0/24', 'eth0', false)`},
		`SELECT count(*)::text FROM ranges WHERE range_id = 'r-nobody'`, "0", true},
	{"a new range is scanned", []string{`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r-new', 'hq', 'lan', 'west', 'attached', '172.16.1.0/24', 'eth0')`},
		`SELECT count(*)::text FROM ranges WHERE range_id = 'r-new'`, "0", true},
	{"every port is scanned in two new ones, whatever is there, and no eye or worker goes there because of that", []string{
		`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, whole_blocks_override) VALUES ('acme', 'r-lifted', 'hq', 'lan', 'west', 'attached', '172.16.2.0/24', 'eth0', true), ('acme', 'r-lifted-north', 'hq', 'lan', 'north', 'attached', '10.0.4.0/24', 'eth0', true)`,
	}, `SELECT count(*)::text FROM ranges WHERE range_id LIKE 'r-lifted%'`, "0", true},
	{"one that isn't scanned doesn't lift anything", []string{`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, port_scan, whole_blocks_override) VALUES ('acme', 'r-both', 'hq', 'lan', 'north', 'attached', '10.0.5.0/24', 'eth0', false, true)`},
		`SELECT coalesce(string_agg(concat(eye_id, ' ', port_scan, ' ', whole_blocks_override), ','), '') FROM ranges WHERE range_id = 'r-both'`, "east f f", false},
	{"a management network has less of everything", []string{
		`UPDATE management_networks SET cidr = '10.1.0.0/25', asks = false WHERE management_network_id = 'm-less'`, `DELETE FROM management_network_logins WHERE management_network_id = 'm-less' AND login_id = 'l2'`,
		`DELETE FROM management_network_eyes WHERE management_network_id = 'm-less' AND eye_id = 'west'`,
	}, `SELECT concat(cidr, ' ', asks, ' ', (SELECT string_agg(login_id, ',') FROM management_network_logins WHERE management_network_id = 'm-less'), ' ', (SELECT string_agg(eye_id, ',') FROM management_network_eyes WHERE management_network_id = 'm-less')) FROM management_networks WHERE management_network_id = 'm-less'`,
		"10.1.0.0/25 f l1 east", false},
	{"reading goes on there by itself, as before", nil, `SELECT concat(reads_since::date, ' ', v2c_sent_by_itself_since::date) FROM management_networks WHERE management_network_id = 'm-less'`, "2026-02-01 2026-02-02", false},
	{"a management network is gone", []string{`DELETE FROM management_networks WHERE management_network_id = 'm-gone'`}, `SELECT count(*)::text FROM management_networks WHERE management_network_id = 'm-gone'`, "0", false},
	{"a management network has a login and an eye that the backup doesn't know, so what's read there goes on, and nothing new is read", []string{
		`INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'l9', 'Nine', 'x', 'v3', 'reader', 'sha256', 'aes128')`, `UPDATE management_network_logins SET login_id = 'l9' WHERE management_network_id = 'm-others'`,
		`UPDATE management_network_eyes SET eye_id = 'north' WHERE management_network_id = 'm-others'`,
	}, `SELECT concat((SELECT string_agg(login_id, ',') FROM management_network_logins l WHERE l.management_network_id = m.management_network_id), ' ', (SELECT string_agg(eye_id, ',') FROM management_network_eyes e WHERE e.management_network_id = m.management_network_id), ' ', reads_since IS NULL, ' ', outdated) FROM management_networks m WHERE management_network_id = 'm-others'`,
		"l1 west t eye", false},
	{"a management network has an eye that the backup doesn't know, so the one before it doesn't try the login on anything new", []string{`UPDATE management_network_eyes SET eye_id = 'north' WHERE management_network_id = 'm-eye'`},
		`SELECT concat(reads_since IS NULL, ' ', outdated) FROM management_networks WHERE management_network_id = 'm-eye'`, "t eye", false},
	{"a login is another one, so nothing new gets the old one", []string{`UPDATE snmp_logins SET entered_at = now() WHERE login_id = 'l3'`}, `SELECT concat(reads_since IS NULL, ' ', outdated) FROM management_networks WHERE management_network_id = 'm-login'`, "t login", false},
	{"a management network is left alone, and it's the same as if somebody had just said so", []string{
		`UPDATE management_networks SET left_alone_at = now(), asks = false, reads_since = NULL WHERE management_network_id = 'm-stop'`, `DELETE FROM management_network_logins WHERE management_network_id = 'm-stop'`, `DELETE FROM management_network_eyes WHERE management_network_id = 'm-stop'`,
		`INSERT INTO paused_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'm-stop', 'l1', 0)`, `INSERT INTO paused_network_eyes (org_id, management_network_id, eye_id, left_alone) VALUES ('acme', 'm-stop', 'east', '{}')`,
		`UPDATE infrastructure_devices SET by_network = false, was_by_hand = false WHERE infrastructure_device_id = 'sw-hand'`,
	}, `SELECT concat(left_alone_at IS NOT NULL, ' ', asks, ' ', reads_since IS NULL, ' ', (SELECT count(*) FROM management_network_logins WHERE management_network_id = 'm-stop'), (SELECT count(*) FROM management_network_eyes WHERE management_network_id = 'm-stop'), ' ',
		(SELECT string_agg(login_id, ',') FROM paused_network_logins WHERE management_network_id = 'm-stop'), ' ', (SELECT string_agg(eye_id, ',') FROM paused_network_eyes WHERE management_network_id = 'm-stop')) FROM management_networks WHERE management_network_id = 'm-stop'`,
		"t f t 00 l1 east", false},
	{"what somebody has set up there is read all the same", nil, `SELECT concat(by_network, ' ', was_by_hand, ' ', poller_eye_id) FROM infrastructure_devices WHERE infrastructure_device_id = 'sw-hand'`, "f f east", false},
	{"another one isn't left alone any more", []string{
		`UPDATE management_networks SET left_alone_at = NULL, asks = true, by_itself = false, reads_since = '2026-02-05' WHERE management_network_id = 'm-again'`, `DELETE FROM paused_network_logins WHERE management_network_id = 'm-again'`, `DELETE FROM paused_network_eyes WHERE management_network_id = 'm-again'`,
		`INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'm-again', 'l1', 0)`, `INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'm-again', 'east')`,
	}, `SELECT concat(left_alone_at IS NULL, ' ', asks, ' ', by_itself, ' ', (SELECT string_agg(login_id, ',') FROM management_network_logins WHERE management_network_id = 'm-again'), ' ', (SELECT string_agg(eye_id, ',') FROM management_network_eyes WHERE management_network_id = 'm-again'), ' ',
		(SELECT count(*) FROM paused_network_logins WHERE management_network_id = 'm-again')) FROM management_networks WHERE management_network_id = 'm-again'`, "t t f l1 east 0", false},
	{"one that the backup doesn't know is left alone, or it would be made again because of what's set up there", []string{
		`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks, goes_on, by_itself, left_alone_at) VALUES ('acme', 'm-new', 'lan', '10.1.8.0/24', 'hq', false, true, true, now())`,
		`INSERT INTO paused_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'm-new', 'l1', 0)`, `INSERT INTO paused_network_eyes (org_id, management_network_id, eye_id, left_alone) VALUES ('acme', 'm-new', 'east', '{}')`,
	}, `SELECT coalesce(string_agg(concat(cidr, ' ', left_alone_at IS NOT NULL, ' ', (SELECT string_agg(login_id, ',') FROM paused_network_logins WHERE management_network_id = 'm-new'), ' ', (SELECT string_agg(eye_id, ',') FROM paused_network_eyes WHERE management_network_id = 'm-new')), ''), '')
		FROM management_networks WHERE management_network_id = 'm-new'`, "10.1.8.0/24 t l1 east", false},
	{"a new one isn't there, and nobody goes there because of it", []string{`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks, goes_on, reads_since) VALUES ('acme', 'm-added', 'lan', '10.1.9.0/24', 'hq', true, true, now())`},
		`SELECT count(*)::text FROM management_networks WHERE management_network_id = 'm-added'`, "0", true},
	{"a switch was taken out of its network, so nobody makes another one because of it", []string{
		`UPDATE management_networks SET cidr = '10.1.7.0/25', sends_v2c = false, v2c_sent_by_itself_since = NULL WHERE management_network_id = 'm-cut'`, `UPDATE infrastructure_devices SET by_network = false, was_by_hand = false, network_withdrawn = true WHERE infrastructure_device_id = 'sw-cut'`,
	}, `SELECT concat(d.by_network, ' ', d.was_by_hand, ' ', d.network_withdrawn, ' ', d.poller_eye_id, ' ', m.cidr, ' ', m.sends_v2c, ' ', m.v2c_sent_by_itself_since IS NULL) FROM infrastructure_devices d, management_networks m WHERE d.infrastructure_device_id = 'sw-cut' AND m.management_network_id = 'm-cut'`,
		"f f t east 10.1.7.0/25 f t", false},
	{"gear is to be left alone", []string{`INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, wanted, chosen_at, chosen_by) VALUES ('acme', 'm-less', '00:00:5e:00:53:09', '10.1.0.9', '00:00:5e:00:53:09', 'leave', now(), 'u')`},
		`SELECT coalesce(string_agg(concat(wanted, ' ', ip, ' ', mac), ','), '') FROM gear_choices WHERE about = '00:00:5e:00:53:09'`, "leave 10.1.0.9 00:00:5e:00:53:09", false},
	{"so is what was to be read", []string{`UPDATE gear_choices SET wanted = 'leave', chosen_at = now() WHERE about = '10.1.0.7'`}, `SELECT wanted FROM gear_choices WHERE about = '10.1.0.7'`, "leave", false},
	{"and something else isn't any more", []string{`DELETE FROM gear_choices WHERE about = '10.1.0.8'`}, `SELECT count(*)::text FROM gear_choices WHERE about = '10.1.0.8'`, "0", false},
	{"a switch is out of service", []string{`UPDATE infrastructure_devices SET out_of_service_at = now() WHERE infrastructure_device_id = 'sw-out'`},
		`SELECT concat(out_of_service_at IS NOT NULL, ' ', poller_eye_id, ' ', last_poller_eye_id) FROM infrastructure_devices WHERE infrastructure_device_id = 'sw-out'`, "t  east", false},
	{"a switch is back in service", []string{`UPDATE infrastructure_devices SET out_of_service_at = NULL, poller_eye_id = 'east' WHERE infrastructure_device_id = 'sw-back'`},
		`SELECT concat(d.out_of_service_at IS NULL, ' ', d.poller_eye_id, ' ', s.engine_id IS NULL, ' ', s.login_outdated) FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id) WHERE d.infrastructure_device_id = 'sw-back'`, "t east t f", false},
	{"a switch is back in service, with an eye that the backup doesn't know, so no other one gets its login", []string{`UPDATE infrastructure_devices SET out_of_service_at = NULL, poller_eye_id = 'north' WHERE infrastructure_device_id = 'sw-far'`},
		`SELECT concat(out_of_service_at IS NOT NULL, ' ', poller_eye_id) FROM infrastructure_devices WHERE infrastructure_device_id = 'sw-far'`, "t ", true},
	{"a switch is back in service, with another login of its own, so nobody gets the old one", []string{
		`UPDATE infrastructure_devices SET out_of_service_at = NULL, poller_eye_id = 'east' WHERE infrastructure_device_id = 'sw-own'`, `UPDATE infrastructure_snmp SET credentials = 'y', login_since = now() WHERE infrastructure_device_id = 'sw-own'`,
	}, `SELECT concat(d.poller_eye_id, ' ', s.login_outdated) FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id) WHERE d.infrastructure_device_id = 'sw-own'`, "east t", false},
	{"a switch is back in service, and its shared login is another one", []string{`UPDATE infrastructure_devices SET out_of_service_at = NULL, poller_eye_id = 'east' WHERE infrastructure_device_id = 'sw-shared'`},
		`SELECT concat(d.poller_eye_id, ' ', s.login_outdated) FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id) WHERE d.infrastructure_device_id = 'sw-shared'`, "east t", false},
	{"what somebody has set up has another login, so no network is made with the old one because of it", []string{`UPDATE infrastructure_snmp SET login_id = 'l2', login_since = now() WHERE infrastructure_device_id = 'sw-changed'`},
		`SELECT concat(d.poller_eye_id, ' ', d.network_withdrawn, ' ', s.login_id) FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id) WHERE d.infrastructure_device_id = 'sw-changed'`, "east t l1", false},
	{"a network was made because of what somebody has set up, and nobody makes it again without what's left alone there", []string{
		`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks, goes_on, by_itself, reads_since) VALUES ('acme', 'm-made', 'lan', '10.3.4.0/24', 'hq', true, true, true, now())`,
		`INSERT INTO gear_choices (org_id, management_network_id, about, ip, wanted, chosen_at, chosen_by) VALUES ('acme', 'm-made', '10.3.4.9', '10.3.4.9', 'leave', now(), 'u')`,
	}, `SELECT concat(d.poller_eye_id, ' ', d.network_withdrawn, ' ', (SELECT count(*) FROM management_networks WHERE management_network_id = 'm-made')) FROM infrastructure_devices d WHERE d.infrastructure_device_id = 'sw-maker'`, "east t 0", false},
	{"next to that, there's a network that the backup has, and it goes on", nil, `SELECT concat(d.poller_eye_id, ' ', d.network_withdrawn, ' ', m.outdated) FROM infrastructure_devices d, management_networks m WHERE d.infrastructure_device_id = 'sw-near' AND m.management_network_id = 'm-near'`, "east f ", true},
	{"another one was made by itself, and nobody has said anything about it, so it can be made again", []string{
		`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks, goes_on, by_itself, reads_since) VALUES ('acme', 'm-itself', 'lan', '10.3.8.0/24', 'hq', true, true, true, now())`,
	}, `SELECT concat(d.poller_eye_id, ' ', d.network_withdrawn, ' ', (SELECT count(*) FROM management_networks WHERE management_network_id = 'm-itself')) FROM infrastructure_devices d WHERE d.infrastructure_device_id = 'sw-itself'`, "east f 0", true},
	{"what somebody has set up has a login that the backup doesn't know, and its network, too, so that waits, and goes on with it later", []string{
		`UPDATE infrastructure_snmp SET login_id = 'l9', login_since = now() WHERE infrastructure_device_id = 'sw-followed'`, `UPDATE management_network_logins SET login_id = 'l9' WHERE management_network_id = 'm-followed'`,
	}, `SELECT concat(d.network_withdrawn, ' ', m.outdated) FROM infrastructure_devices d, management_networks m WHERE d.infrastructure_device_id = 'sw-followed' AND m.management_network_id = 'm-followed'`, "f login", false},
	{"a switch has moved, and it's read where the backup has it", []string{`UPDATE infrastructure_devices SET address = '10.1.0.44' WHERE infrastructure_device_id = 'sw-walker'`},
		`SELECT concat(address, ' ', poller_eye_id) FROM infrastructure_devices WHERE infrastructure_device_id = 'sw-walker'`, "10.1.0.18 east", true},
	{"a switch is never asked for its neighbors and how its ports are doing, and less often for the rest", []string{`UPDATE infrastructure_snmp SET careful_neighbors = 'never', fdb_every = '1 hour', port_health = false WHERE infrastructure_device_id = 'sw-careful'`},
		`SELECT concat(careful_neighbors, ' ', fdb_every, ' ', port_health) FROM infrastructure_snmp WHERE infrastructure_device_id = 'sw-careful'`, "never 01:00:00 f", false},
	{"a switch is back in service, and then it has another address, so nobody's login goes to the one before", []string{
		`UPDATE infrastructure_devices SET out_of_service_at = NULL, poller_eye_id = 'east' WHERE infrastructure_device_id = 'sw-moved'`, `UPDATE infrastructure_devices SET address = '10.1.0.23' WHERE infrastructure_device_id = 'sw-moved'`,
	}, `SELECT concat(out_of_service_at IS NOT NULL, ' ', poller_eye_id) FROM infrastructure_devices WHERE infrastructure_device_id = 'sw-moved'`, "t ", true},
	{"a switch is back in service, and nobody reads it", []string{`UPDATE infrastructure_devices SET out_of_service_at = NULL, by_network = false WHERE infrastructure_device_id = 'sw-idle'`},
		`SELECT concat(out_of_service_at IS NOT NULL, ' ', poller_eye_id) FROM infrastructure_devices WHERE infrastructure_device_id = 'sw-idle'`, "t ", true},
	{"somebody has taken the eye of a switch away, and its network doesn't give it another one", []string{`UPDATE infrastructure_devices SET poller_eye_id = NULL, by_network = false WHERE infrastructure_device_id = 'sw-unread'`},
		`SELECT concat(poller_eye_id, ' ', by_network, ' ', out_of_service_at IS NULL) FROM infrastructure_devices WHERE infrastructure_device_id = 'sw-unread'`, " f t", false},
	{"another eye reads a switch", []string{`UPDATE infrastructure_devices SET poller_eye_id = 'west' WHERE infrastructure_device_id = 'sw-west'`},
		`SELECT concat(d.poller_eye_id, ' ', s.engine_id IS NULL) FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id) WHERE d.infrastructure_device_id = 'sw-west'`, "west f", false},
	{"nobody reads a switch that the backup doesn't know", []string{`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'sw-shy', 'Shy', '10.1.0.6', 'hq', 'lan')`},
		`SELECT coalesce(string_agg(wanted, ','), '') FROM gear_choices WHERE about = '10.1.0.6'`, "leave", false},
	{"a switch that the backup doesn't know is out of service", []string{`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, by_network, out_of_service_at) VALUES ('acme', 'sw-new', 'New', '10.1.0.5', 'hq', 'lan', true, now())`},
		`SELECT coalesce(string_agg(wanted, ','), '') FROM gear_choices WHERE about = '10.1.0.5'`, "leave", false},
	// The message bus only hears of keys that were shut out lately. So that's from the restore on, whenever it was.
	{"an eye was shut out days ago", []string{`UPDATE eye_keys SET revoked_at = now() - interval '3 days' WHERE eye_id = 'south'`},
		`SELECT concat(revoked_at > now() - interval '1 minute', ' ', enrolled_again, ' ', (SELECT count(*) FROM eye_addresses), (SELECT count(*) FROM eye_networks), (SELECT count(*) FROM eye_network_reports)) FROM eye_keys WHERE eye_id = 'south'`, "t f 000", false},
	{"a worker was shut out days ago", []string{`UPDATE worker_keys SET revoked_at = now() - interval '3 days' WHERE worker_id = 'w'`},
		`SELECT concat(revoked_at > now() - interval '1 minute', ' ', enrolled_again) FROM worker_keys WHERE worker_id = 'w'`, "t f", false},
	{"an eye has enrolled again, and then somebody has shut it out", []string{`UPDATE eye_keys SET revoked_at = now() WHERE eye_id = 'lost'`,
		`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at, approved, revoked_at) VALUES ('acme', 'lost', 'U' || repeat('H', 55), 'X' || repeat('H', 55), now() + interval '1 second', true, now() + interval '2 seconds')`},
		`SELECT concat(bool_and(revoked_at IS NOT NULL), ' ', bool_or(enrolled_again)) FROM eye_keys WHERE eye_id = 'lost'`, "t f", false},
	{"and so has a worker", []string{`UPDATE worker_keys SET revoked_at = now() WHERE worker_id = 'w2'`,
		`INSERT INTO worker_keys (org_id, worker_id, nkey, enrolled_at, revoked_at) VALUES ('acme', 'w2', 'U' || repeat('J', 55), now() + interval '1 second', now() + interval '2 seconds')`},
		`SELECT concat(bool_and(revoked_at IS NOT NULL), ' ', bool_or(enrolled_again)) FROM worker_keys WHERE worker_id = 'w2'`, "t f", false},
	{"an eye has enrolled again", []string{`UPDATE eye_keys SET revoked_at = now() WHERE eye_id = 'east'`,
		`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at, approved) VALUES ('acme', 'east', 'U' || repeat('D', 55), 'X' || repeat('D', 55), now() + interval '1 second', true)`},
		`SELECT concat(count(*), ' ', bool_and(revoked_at IS NOT NULL AND enrolled_again)) FROM eye_keys WHERE eye_id = 'east'`, "1 t", false},
	{"visitors aren't scanned any more, and nobody asks what they're called", []string{`UPDATE visitor_networks SET vlans = '{50,51}', scan = false, ask_names = false WHERE visitor_network_id = 'v-less'`},
		`SELECT concat(vlans, ' ', scan, ' ', ask_names, ' ', reviewed_at IS NULL) FROM visitor_networks WHERE visitor_network_id = 'v-less'`, "{50,51} f f t", false},
	{"a network isn't for visitors any more", []string{`DELETE FROM visitor_networks WHERE visitor_network_id = 'v-gone'`}, `SELECT count(*)::text FROM visitor_networks WHERE visitor_network_id = 'v-gone' AND removed_at IS NULL`, "0", false},
	{"a larger network is for visitors, with the one inside of it", []string{`DELETE FROM visitor_networks WHERE visitor_network_id = 'v-inside'`,
		`INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, vlans, marked_at) VALUES ('acme', 'v-larger', 'lan', '10.5.2.0/24', '{52}', now())`},
		`SELECT string_agg(concat(cidr, ' ', vlans, ' ', scan), ', ' ORDER BY cidr) FROM visitor_networks WHERE cidr <<= '10.5.2.0/24' AND removed_at IS NULL`, "10.5.2.0/24 {52} f", false},
	{"one is in an address space that the backup doesn't know", []string{`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'new', 'New')`,
		`INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, marked_at) VALUES ('acme', 'v-new', 'new', '10.6.0.0/24', now())`}, `SELECT count(*)::text FROM visitor_networks WHERE visitor_network_id = 'v-new'`, "0", true},
	// If every port was tried at once for a device before, that mustn't come back with it.
	{"nobody tries every port any more", []string{`UPDATE organizations SET whole_blocks = false`, `UPDATE enrichment_settings SET profile = 'default'`},
		`SELECT concat(whole_blocks, ' ', (SELECT profile FROM enrichment_settings WHERE device_id = 'cam')) FROM organizations`, "f default", false},
	{"nobody takes pictures of cameras any more, and no device says that it has one", []string{`UPDATE picture_settings SET allowed = false, said_by = 'v', said_at = now()`, `UPDATE active_services SET screenshot_id = NULL`},
		`SELECT concat(allowed, ' ', said_by, ' ', (SELECT count(screenshot_id) FROM active_services), ' ', (SELECT version FROM devices WHERE device_id = 'cam'), ' ', (SELECT count(*) FROM outbox WHERE subject = 'idx.acme.cam')) FROM picture_settings`, "f v 0 2 1", false},
	{"a worker is for less", []string{`DELETE FROM worker_sites WHERE worker_id = 'w-less' AND site_id = 'hq'`, `DELETE FROM worker_address_spaces WHERE worker_id = 'w-less' AND address_space_id = 'dmz'`},
		workerAt + `'w-less'`, "people lan lab", false},
	{"a worker was for everything, and it isn't any more", []string{`INSERT INTO worker_sites (org_id, worker_id, site_id) VALUES ('acme', 'w-all', 'lab')`}, workerAt + `'w-all'`, "people lan lab", false},
	{"a worker is only for what the backup doesn't know, so it goes nowhere, and has a site all the same, or it would be for everything", []string{
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'new-site', 'New', 'new')`, `UPDATE worker_sites SET site_id = 'new-site' WHERE worker_id = 'w-moved'`, `UPDATE worker_address_spaces SET address_space_id = 'new' WHERE worker_id = 'w-moved'`,
	}, workerAt + `'w-moved'`, "people  hq", false},
	{"a device isn't scanned any more, and there are no pictures of its screen", []string{`INSERT INTO enrichment_settings (org_id, device_id, off, every) VALUES ('acme', 'd-less', true, '7 days')`,
		`INSERT INTO picture_choices (org_id, device_id, kind, allowed, said_by, said_at) VALUES ('acme', 'd-less', 'vnc', false, 'u', now())`},
		`SELECT concat((SELECT off FROM enrichment_settings WHERE device_id = 'd-less'), ' ', (SELECT allowed FROM picture_choices WHERE device_id = 'd-less'))`, "t f", false},
	{"another device is scanned again", []string{`DELETE FROM enrichment_settings WHERE device_id = 'd-again'`}, `SELECT count(*)::text FROM enrichment_settings WHERE device_id = 'd-again'`, "0", false},
	{"a device was only found after the backup, and it isn't scanned, so that waits for it", []string{newDevice("d-new", "mac"), `INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ('acme', '00:00:5e:00:53:a3', '', 'd-new')`,
		`INSERT INTO enrichment_settings (org_id, device_id, off) VALUES ('acme', 'd-new', true)`}, `SELECT coalesce(string_agg(concat(off, ' ', macs), ','), '') FROM waiting_choices WHERE device_id = 'd-new'`, "t {00:00:5e:00:53:a3}", false},
	{"so does what was decided about a device that nobody knows more of than its address", []string{newDevice("d-address", "provisional"), `INSERT INTO enrichment_settings (org_id, device_id, off) VALUES ('acme', 'd-address', true)`,
		`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval) VALUES ('acme', 'b-address', 'lan', '10.6.1.9', 'd-address', 1, now(), now(), '5 minutes')`},
		`SELECT coalesce(string_agg(concat(off, ' ', macs, ' ', places -> 0 ->> 'ip'), ','), '') FROM waiting_choices WHERE device_id = 'd-address'`, "t {} 10.6.1.9", false},
	{"a device has the MAC address of one that the backup knows by another ID, and it isn't scanned", []string{newDevice("d-other", "mac"), `UPDATE device_macs SET device_id = 'd-other' WHERE device_id = 'd-twin'`,
		`INSERT INTO enrichment_settings (org_id, device_id, off, every) VALUES ('acme', 'd-other', true, '7 days')`}, `SELECT coalesce(string_agg(concat(off, ' ', every), ','), '') FROM enrichment_settings WHERE device_id = 'd-twin'`, "t ", false},
	{"another worker is only at a site that the backup doesn't know, in the same address space", []string{`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'annex', 'Annex', 'lan')`,
		`INSERT INTO worker_sites (org_id, worker_id, site_id) VALUES ('acme', 'w-near', 'annex')`, `DELETE FROM worker_sites WHERE worker_id = 'w-near' AND site_id = 'hq'`}, workerAt + `'w-near'`, "people  hq", false},
}

func newDevice(id, kind string) string {
	return `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', '` + id + `', 1, '` + kind + `', 'active', now(), false, now(), now(), now())`
}

// workerAt is what a worker is for.
const workerAt = `SELECT concat(site_choice, ' ', (SELECT string_agg(address_space_id, ',') FROM worker_address_spaces a WHERE a.worker_id = w.worker_id), ' ', (SELECT string_agg(site_id, ',') FROM worker_sites s WHERE s.worker_id = w.worker_id)) FROM workers w WHERE worker_id = `

type installation struct {
	*testing.T
	pool *pgxpool.Pool
}

// installed returns one as it was when the backup was made.
func installed(t *testing.T) installation {
	t.Helper()
	i := installation{t, dbtest.New(t).Owner(t)}
	i.do(atTheBackup...)
	return i
}

func (i installation) do(all ...string) {
	i.Helper()
	for _, sql := range all {
		if _, err := i.pool.Exec(i.Context(), sql); err != nil {
			i.Fatalf("%s: %v", sql, err)
		}
	}
}

// says does something, and the log of changes has it.
func (i installation) says(action, id string, all ...string) {
	i.Helper()
	i.do(all...)
	kind, _, _ := strings.Cut(action, ".")
	if _, err := i.pool.Exec(i.Context(), `INSERT INTO audit_log (org_id, entry_id, at, actor_kind, actor_id, action, object_kind, object_id) VALUES ('acme', gen_random_uuid()::text, clock_timestamp(), 'user', 'u', $1, $2, $3)`, action, kind, id); err != nil {
		i.Fatal(err)
	}
}

func (i installation) is(sql string) (is string) {
	i.Helper()
	if err := i.pool.QueryRow(i.Context(), sql).Scan(&is); err != nil {
		i.Fatalf("%s: %v", sql, err)
	}
	return is
}

func (i installation) now() (now time.Time) {
	i.Helper()
	if err := i.pool.QueryRow(i.Context(), `SELECT clock_timestamp()`).Scan(&now); err != nil {
		i.Fatal(err)
	}
	return now
}

func (i installation) sync(f File) {
	i.Helper()
	if err := f.Sync(i.Context(), i.pool, "acme"); err != nil {
		i.Fatal(err)
	}
}

// put notes that this one was restored from a backup, as restore.sh does, and nothing more.
func (i installation) put(backup time.Time) {
	i.Helper()
	i.do(byRestore...)
	if _, err := i.pool.Exec(i.Context(), `INSERT INTO restores (org_id, restored_at, backup_from) VALUES ('acme', clock_timestamp(), $1)`, backup); err != nil {
		i.Fatal(err)
	}
}

// restore has it restored from a backup. The installation before it has stopped just now. It returns what whoever does that sees.
func (i installation) restore(f File, backup time.Time) string {
	i.Helper()
	i.put(backup)
	return i.bring(f, i.now())
}

// bring is the part that comes after restore.sh has put the database back, or at a start.
func (i installation) bring(f File, stopped time.Time) string {
	i.Helper()
	var said strings.Builder
	if err := f.Restore(i.Context(), i.pool, "acme", stopped, slog.New(slog.NewTextHandler(&said, nil))); err != nil {
		i.Fatal(err)
	}
	return said.String()
}

// start has it start again, without anybody restoring it.
func (i installation) start(f File) string {
	i.Helper()
	var said strings.Builder
	if err := f.CatchUp(i.Context(), i.pool, "acme", slog.New(slog.NewTextHandler(&said, nil))); err != nil {
		i.Fatal(err)
	}
	return said.String()
}

func (i installation) check(what, sql, want string) {
	i.Helper()
	if got := i.is(sql); got != want {
		i.Errorf("%s: %q, want %q", what, got, want)
	}
}

const (
	excluded = `SELECT count(*)::text FROM exclusions WHERE exclusion_id = 'x-new'`
	scanned  = `SELECT concat(eye_id, ' ', port_scan) FROM ranges WHERE range_id = 'r-scan'`
	reads    = `SELECT (reads_since IS NOT NULL)::text FROM management_networks WHERE management_network_id = 'm-less'`
)

// An interrupted restore can leave a different database's selected limits beside the local file.
func TestIntegrationSelectedBackupBelongsToOneReplay(t *testing.T) {
	t.Parallel()
	const replay = "11111111-1111-1111-1111-111111111111"
	for _, scenario := range []string{"paired", "other replay", "local wins", "paired wins over stale newer"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			f := File{Dir: t.TempDir()}
			live, back := installed(t), installed(t)
			backup := live.now()
			if scenario == "local wins" {
				live.sync(f)
			}
			live.do(`INSERT INTO enrichment_settings (org_id, device_id, off) VALUES ('acme', 'd-less', true)`,
				`UPDATE picture_settings SET allowed = true, said_at = clock_timestamp() WHERE kind = 'camera'`)
			back.do(`UPDATE picture_settings SET allowed = false, said_at = clock_timestamp() WHERE kind = 'camera'`)
			stage := f.selected(replay)
			if scenario == "other replay" {
				stage = f.selected("22222222-2222-2222-2222-222222222222")
			}
			live.sync(stage)
			if scenario == "paired wins over stale newer" {
				back.sync(f.next())
			}
			back.put(backup)
			back.do(`UPDATE restores SET replay_id = '` + replay + `'`)
			said := back.bring(f, back.now())
			want := "0"
			if strings.HasPrefix(scenario, "paired") {
				want = "1"
			}
			back.check("device restriction", `SELECT count(*)::text FROM enrichment_settings WHERE device_id = 'd-less' AND off`, want)
			if scenario == "local wins" {
				back.check("only the current installation's own file can resume a paused network", reads, "true")
			} else {
				back.check("the camera opt-out in the database stands", `SELECT allowed::text FROM picture_settings WHERE kind = 'camera'`, "false")
				back.check("no automatic resume from staged limits", reads, "false")
			}
			if strings.Contains(said, "limits from the selected backup") != (want == "1") {
				t.Errorf("unexpected restore report: %s", said)
			}
		})
	}
}

func TestIntegrationARestoreBringsBackWhatKeepsAway(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	live, back := installed(t), installed(t)
	live.sync(f)
	backup := live.now()
	for _, s := range since {
		live.do(s.does...)
	}
	for action, ids := range map[string][]string{"exclusion.deleted": {"x-gone"}, "range.deleted": {"r-gone"}, "management_network.deleted": {"m-gone"}, "owned_network.removed": {"198.51.100.0/24"}, "visitor_network.unmarked": {"v-gone", "v-inside"}} {
		for _, id := range ids {
			live.says(action, id)
		}
	}
	live.sync(f)
	back.do(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'south', 'eth0', '10.0.0.5', 24, true, false, now())`,
		`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) SELECT org_id, 'around', site_id, 'lan', eye_id, 'attached', '10.0.0.0/24', 'eth0' FROM eyes WHERE eye_id = 'south'`,
		`INSERT INTO eye_networks (org_id, range_id, eye_id, cidr, since) VALUES ('acme', 'around', 'south', '10.0.0.0/24', now())`,
		`INSERT INTO eye_network_reports (org_id, eye_id, network_id, interface, state, since, members_there) VALUES ('acme', 'south', 'around', 'eth0', 'own', now(), 0)`,
		`INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, guard_state, config_behind_since) VALUES ('acme', 'east', now(), now(), 'ok', now() - interval '1 hour')`,
		`INSERT INTO outbox (id, org_id, subject, latest_only, shard, payload) VALUES ('old', 'acme', '$KV.eye-config.acme.east', true, 0, 'x')`)
	for _, s := range since {
		if got := back.is(s.check); !s.as && s.does != nil && got == s.want {
			t.Errorf("%s: that's so without the file, too, so this shows nothing", s.what)
		}
	}
	said := back.restore(f, backup)
	for _, s := range since {
		back.check(s.what, s.check, s.want)
	}
	// An eye that was away has the same config as the backup, so nobody would send it another one.
	back.check("eyes that get no new config, old ones on their way, and eyes that ask for one",
		`SELECT concat((SELECT count(*) FROM eyes WHERE config_incomplete_since IS NULL), ' ', (SELECT count(*) FROM outbox WHERE id = 'old'), ' ', (SELECT count(config_behind_since) FROM eye_heartbeats))`, "0 0 0")

	// Whoever restores it sees what came back, what's gone again, and what couldn't be brought back.
	for _, line := range [][]string{
		{"as people have said since", "192.0.2.64/28 (an old printer)", "10.2.0.0/24", "Out (10.1.0.1)", "South", "East", "10.1.0.9 (leave)", "10.1.5.0/24", "10.1.8.0/24"},
		{"is gone again", "192.0.2.96/28", "10.2.2.0/24", "10.1.1.0/24", "198.51.100.0/24"},
		{"couldn't be brought back", "10.1.3.0/24", "10.7.7.0/24", "Moved (10.1.0.23): the backup has it at 10.1.0.13", "Walker (10.1.0.44): the backup has it at 10.1.0.18",
			"Far (10.1.0.17): the backup doesn't know its eye", "Own (10.1.0.19): its login has changed since the backup", "203.0.113.0/24: its login has changed since the backup", "10.1.4.0/24: the backup doesn't know its eye",
			"Changed (10.3.0.1): its login has changed since the backup", "10.3.4.0/24", "10.6.0.0/24", "Moved worker: the backup doesn't know where it's for by now, so it scans nothing until somebody says where"},
	} {
		n := 0
		for text := range strings.Lines(said) {
			if !strings.Contains(text, line[0]) {
				continue
			}
			n++
			for _, name := range line[1:] {
				if !strings.Contains(text, name) {
					t.Errorf("%q isn't in the line %s", name, text)
				}
			}
		}
		if n != 1 {
			t.Errorf("%d lines say %q, want one:\n%s", n, line[0], said)
		}
	}
	if strings.Contains(said, "172.16.1.0/24") {
		t.Errorf("it names a range that doesn't keep anybody away:\n%s", said)
	}

	// The same once more: that changes nothing, and what the backup didn't have hasn't been taken away by anybody.
	back.sync(f)
	back.restore(f, backup)
	for _, s := range since {
		back.check("after another restore, "+s.what, s.check, s.want)
	}
	// Nor does it if the database is a new one, as it is each time that somebody restores it. It has nothing of what the first restore has said.
	fresh := installed(t)
	fresh.restore(f, backup)
	for _, s := range since {
		fresh.check("after the same restore from the start, "+s.what, s.check, s.want)
	}
	_, is, _, err := f.read("acme", 0)
	if err != nil {
		t.Fatal(err)
	}
	if e := is.kinds["ranges"].Is["r-new"]; !e.Lost || len(is.kinds["ranges"].Gone) != 1 {
		t.Errorf("the range that the backup doesn't know: %+v, and gone are %v, want only r-gone", e, is.kinds["ranges"].Gone)
	}
}

// A new host has no file of its own, and there's one in a newer backup. That one can be from a copy that somebody has tried something with. So it only
// makes things stricter, whatever else it says.
func TestIntegrationANewerBackupOnlyMakesThingsStricter(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	name := filepath.Join(f.Dir, "acme.limits")
	live, back := installed(t), installed(t)
	live.sync(f)
	backup := live.now()
	for _, s := range since {
		live.do(s.does...)
	}
	for action, id := range map[string]string{"exclusion.deleted": "x-gone", "range.deleted": "r-gone", "management_network.deleted": "m-gone", "owned_network.removed": "198.51.100.0/24", "visitor_network.unmarked": "v-gone"} {
		live.says(action, id)
	}
	live.sync(f)
	if err := os.Rename(name, name+".backup"); err != nil {
		t.Fatal(err)
	}
	back.put(backup)
	before := map[string]string{}
	for _, s := range since {
		before[s.what] = back.is(s.check)
	}
	// What isn't stricter stays as it was, and what's only stricter in part comes back in part. All the rest is as after any other restore.
	other := map[string]string{
		"a management network has less of everything":                                                        strings.Replace(before["a management network has less of everything"], " t ", " f ", 1), // nobody asks there any more
		"a switch is never asked for its neighbors and how its ports are doing, and less often for the rest": "never  f",
		"a switch was taken out of its network, so nobody makes another one because of it":                   "f f t east 10.1.7.0/24 f t",
		"a larger network is for visitors, with the one inside of it":                                        "10.5.2.0/24 {52} f, 10.5.2.0/25 {52} f",
	}
	for _, what := range []string{
		"an exclusion is lifted", "two exclusions have swapped", "a public network isn't theirs any more", "a range is gone", "a range is smaller, too",
		"reading goes on there by itself, as before", "a management network is gone", "another one isn't left alone any more", "and something else isn't any more", "a switch is back in service",
		"a switch is back in service, with another login of its own, so nobody gets the old one", "a switch is back in service, and its shared login is another one", "another eye reads a switch",
		"another device is scanned again", "a network isn't for visitors any more",
	} {
		other[what] = before[what]
	}
	used := map[string]bool{}
	checked := func(i installation, when string) {
		t.Helper()
		for _, s := range since {
			want, is := other[s.what]
			if used[s.what] = true; !is {
				want = s.want
			}
			i.check(when+s.what, s.check, want)
		}
	}
	said := back.bring(f, back.now())
	checked(back, "")
	for what := range other {
		if !used[what] {
			t.Errorf("nothing is called %q", what)
		}
	}
	// Something fails after that, and somebody restores the same backup once more. By now, this host has a file of its own.
	again := installed(t)
	again.restore(f, backup)
	checked(again, "after the same restore from the start, ")
	if !strings.Contains(said, "192.0.2.64/28 (an old printer)") || strings.Contains(said, "is gone again") {
		t.Errorf("whoever restores it reads\n%s", said)
	}
	if _, err := os.Stat(name + ".backup"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("what was in the backup is still there: %v", err)
	}
	if at, err := f.Checked("acme"); err != nil || at.IsZero() {
		t.Errorf("this host has no file of its own after that: %v", err)
	}
}

// Somebody has changed the file by hand, or a later version has written it. That doesn't stop a restore, and what makes sense counts.
func TestIntegrationANewerBackupThatMakesNoSense(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	one := func(kind, key, is string) string {
		return `"` + kind + `":{"checked":"` + at + `","is":{"` + key + `":{"at":"` + at + `","is":` + is + `}}}`
	}
	excludes := one("exclusions", "x-new", `{"space":null,"cidr":"192.0.2.64/28","reason":""}`)
	for name, c := range map[string]struct{ file, want string }{
		"null": {`null`, "0"}, "nothing": {`{}`, "0"}, "cut off": {`{"exclusions":{"is"`, "0"}, "only what a later version knows": {`{"later":{"checked":"` + at + `"}}`, "0"},
		"a range that's nothing":    {`{` + excludes + `,` + one("ranges", "r-x", `null`) + `}`, "1"},
		"a range that's a word":     {`{` + excludes + `,` + one("ranges", "r-x", `"no"`) + `}`, "1"},
		"a range that's nowhere":    {`{` + excludes + `,` + one("ranges", "r-x", `{"site_id":"hq","address_space_id":"lan","eye_id":"east","kind":"attached","interface":"eth0","cidr":"here","port_scan":false}`) + `}`, "1"},
		"an eye that sends nothing": {`{` + excludes + `,` + one("eyes", "west", `{"packets":0}`) + `}`, "1"},
		"a time that's none":        {`{` + excludes + `,` + one("management networks", "m-less", `{"alone":"always"}`) + `}`, "1"},
		"an eye that isn't there":   {`{` + excludes + `,` + one("eyes", "nobody", `{"packets":"many"}`) + `}`, "1"},
		"a key that's shut out":     {`{` + excludes + `,` + one("eyes that were shut out", "U"+strings.Repeat("A", 55), `{"name":"East","again":"maybe"}`) + `}`, "1"},
		"a VLAN that isn't one":     {`{` + excludes + `,` + one("networks for visitors", "v-less", `{"vlans":[9000],"scan":false}`) + `}`, "1"},
		"a yes at no time":          {`{` + excludes + `,` + one("pictures of cameras", "cameras", `{"allowed":true,"by":"v","at":"never"}`) + `}`, "1"},
		"a device with a word":      {`{` + excludes + `,` + one("single devices", "d-less", `{"off":true,"macs":"all"}`) + `}`, "1"},
		"a device at no address":    {`{` + excludes + `,` + one("single devices", "nobody", `{"off":true,"macs":["here"],"places":[{"space":"lan","ip":"there"}]}`) + `}`, "1"},
		"a worker at a number":      {`{` + excludes + `,` + one("where workers are for", "w-all", `{"spaces":"all","sites":[5],"choice":"nobody"}`) + `}`, "1"},
		"an ID that isn't one":      {`{` + one("exclusions", "x new", `{"space":null,"cidr":"192.0.2.96/29","reason":""}`) + `}`, "0"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, back := File{Dir: t.TempDir()}, installed(t)
			if err := os.WriteFile(filepath.Join(f.Dir, "acme.limits.backup"), []byte(c.file), 0o600); err != nil {
				t.Fatal(err)
			}
			back.restore(f, back.now())
			back.check("what's excluded", excluded, c.want)
			back.check("nothing else is there", `SELECT concat((SELECT count(*) FROM ranges WHERE range_id = 'r-x'), ' ', (SELECT routed_packets_per_second FROM eyes WHERE eye_id = 'west'), ' ', (SELECT count(*) FROM management_networks WHERE left_alone_at IS NOT NULL),
				' ', (SELECT concat(vlans, ' ', scan) FROM visitor_networks WHERE visitor_network_id = 'v-less'), ' ', (SELECT concat(allowed, ' ', said_by) FROM picture_settings), ' ', (SELECT count(*) FROM worker_sites WHERE worker_id = 'w-all'))`, "0 1000 1 {50} t t u 0")
			// By now, this host has a file of its own. If what makes no sense were in there, each restore from then on would stop, also of a backup that has
			// that eye.
			again := installed(t)
			again.do(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'nobody', 'hq', 'Nobody', 'lan')`)
			again.restore(f, again.now().Add(-24*time.Hour))
			again.check("what's excluded after another restore", excluded, c.want)
		})
	}
}

// A new range in the newer backup says that nobody scans there. Nobody sweeps it either, also if it doesn't say so.
func TestIntegrationANewRangeOnlySaysNo(t *testing.T) {
	t.Parallel()
	f, back := File{Dir: t.TempDir()}, installed(t)
	at := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	if err := os.WriteFile(filepath.Join(f.Dir, "acme.limits.backup"), []byte(`{"ranges":{"checked":"`+at+`","is":{"r-x":{"at":"`+at+`","is":{"site_id":"hq","address_space_id":"lan","eye_id":"west","kind":"attached",
		"interface":"eth0","cidr":"172.16.9.0/24","port_scan":false,"whole_blocks_override":true}}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	back.restore(f, back.now())
	back.check("a range from the newer backup", `SELECT coalesce(string_agg(concat(eye_id, ' ', num_nonnulls(sweep_every, arp_refresh_every, ipv6_probe_every, neighbor_table_every, ask_every), ' ', listen, ' ', reverse_dns, ' ', port_scan, ' ', whole_blocks_override), ','), '') FROM ranges WHERE range_id = 'r-x'`,
		"west 0 {} f f f")
}

// Each field that the file has needs a rule for which value is the stricter one, so that nobody has to remember that.
func TestIntegrationEveryFieldHasARule(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	live := installed(t)
	for _, s := range since {
		live.do(s.does...)
	}
	live.sync(f)
	_, is, _, err := f.read("acme", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range kinds {
		has := map[string]bool{}
		for _, e := range is.kinds[k.name].Is {
			for name := range fields(e.Is) {
				has[name] = true
			}
		}
		for name := range has {
			if r, ok := k.rules[name]; !ok {
				t.Errorf("%s: which value of %s is the stricter one? See the rules in stricter.go", k.name, name)
			} else if (r.pick == nil) == (r.why == "") {
				t.Errorf("%s: the rule for %s needs either a way to pick a value, or a reason why the database's stays", k.name, name)
			}
		}
		for name := range k.rules {
			if !has[name] {
				t.Errorf("%s: there's a rule for %s, and the file doesn't have that", k.name, name)
			}
		}
	}
}

// notInTheFile are the columns that the file doesn't have, by why it doesn't.
var notInTheFile = map[string]map[string]string{
	"which one it is, and since when": {
		"exclusions": "org_id exclusion_id created_at", "owned_networks": "org_id created_at", "eyes": "org_id eye_id site_id routed_address_space_id created_at", "ranges": "org_id range_id created_at routed_address_space_id",
		"management_networks": "org_id management_network_id created_at", "management_network_eyes": "org_id management_network_id", "gear_choices": "org_id management_network_id about",
		"infrastructure_devices": "org_id infrastructure_device_id site_id device_id created_at", "infrastructure_snmp": "org_id infrastructure_device_id", "eye_keys": "org_id eye_id nkey curve_key enrolled_at", "worker_keys": "org_id worker_id nkey enrolled_at",
		"visitor_networks": "org_id visitor_network_id", "worker_sites": "org_id worker_id added_at", "worker_address_spaces": "org_id worker_id", "picture_settings": "org_id kind revision", "organizations": "org_id created_at",
		"enrichment_settings": "org_id device_id", "picture_choices": "org_id device_id kind revision", "waiting_choices": "org_id device_id",
		"workers": "org_id worker_id created_at",
	},
	"it only says something about that":                     {"owned_networks": "note", "infrastructure_devices": "name_by_hand"},
	"whether an eye has its newest config":                  {"eyes": "config_reconciled_at config_incomplete_since config_above"},
	"nobody lets a key in with that that was shut out":      {"eye_keys": "approved"},
	"an older version goes by it, or it's worked out":       {"management_networks": "v2c_by_itself outdated"},
	"it follows from the exclusions, which are in the file": {"management_network_eyes": "left_alone"},
	"Panoptes has found that out by itself, and does so again": {
		"infrastructure_devices": "last_poller_eye_id same_as displaced_at other_at moved_after hand_over_at split_into retired_after retirement_question retirement_waiting_since partner_id followed_id way_back way_back_since unheard_since",
		"infrastructure_snmp":    "withheld withheld_since withheld_told engine_id engine_after told_engine told_mac told_macs contest_held_at sent_by_itself first_look stopped_by_itself next_withheld told_maker own_macs told_own_macs told_tied",
	},
	"how a login is sent, and there are none in the file": {
		"infrastructure_snmp": "port profile credentials version username auth_protocol priv_protocol login_copy login_change_id login_changed_at old_credentials old_version old_priv_protocol",
	},
	"another device only has that for the time being":         {"waiting_choices": "lent applied", "enrichment_settings": "waiting_off", "picture_choices": "waiting_revision waiting_prior_by waiting_prior_at"},
	"it's about what's shown, or deleted by its age":          {"organizations": "name searches_added_at days_known_since gear_silent_weeks"},
	"it goes with a yes to every port, and only a no is back": {"organizations": "every_port_answered every_port_names every_port_results every_port_since"},
	"ingest goes through its visitors again":                  {"visitor_networks": "reviewed_at removed_at"},
	"a worker says that again itself, or it's worked out": {
		"workers":               "checked_at program_version jobs bus_names guard_problem guard_problem_since guard_told guard_reach guard_reach_at guard_reach_before places joined_at supports_blocks shut_out_told knows_sites waits_for_guard steady_until",
		"worker_address_spaces": "routed joining_since",
	},
	"somebody has pressed for whoever has the address, and restore.sh ends that": {"infrastructure_snmp": "pressed_address_at pressed_attached address_approved_at"},
}

// inTheFile are the others, by what they're called there if that's something else.
var inTheFile = map[string]string{
	"exclusions": "address_space_id cidr reason", "owned_networks": "cidr", "eyes": "name routed_packets_per_second", "ranges": strings.Join(rangeColumns, " "), "gear_choices": strings.Join(choiceColumns, " "),
	"management_networks":     "address_space_id cidr site_id asks asked_once_a_day reads_since widened_at v2c_sent_by_itself_since goes_on by_itself left_alone_at sends_v2c outdated_logins outdated_eyes",
	"management_network_eyes": "eye_id", "infrastructure_devices": "name address address_space_id poller_eye_id out_of_service_at by_network was_by_hand network_withdrawn",
	"infrastructure_snmp": "topology_every fdb_every neighbors_every login_id approved_macs careful_neighbors port_health login_since login_outdated", "eye_keys": "revoked_at enrolled_again", "worker_keys": "revoked_at enrolled_again",
	"visitor_networks": "address_space_id cidr vlans scan ask_names marked_at", "worker_sites": "site_id", "worker_address_spaces": "address_space_id", "picture_settings": "allowed said_by said_at", "organizations": "whole_blocks", "workers": "name site_choice",
	"enrichment_settings": "off every profile", "picture_choices": "allowed said_by said_at", "waiting_choices": "off every profile vnc camera macs places",
}

// Somebody adds a column to one of these tables, and it can keep eyes or workers away. Then a restore has to bring it back.
func TestIntegrationEveryColumnIsThoughtOf(t *testing.T) {
	t.Parallel()
	i := installed(t)
	for table, there := range inTheFile {
		known := map[string]int{}
		for _, name := range strings.Fields(there) {
			known[name]++
		}
		for _, tables := range notInTheFile {
			for _, name := range strings.Fields(tables[table]) {
				known[name]++
			}
		}
		for _, name := range strings.Fields(i.is(`SELECT string_agg(column_name, ' ') FROM information_schema.columns WHERE table_schema = 'public' AND table_name = '` + table + `'`)) {
			switch known[name] {
			case 0:
				t.Errorf("%s.%s: does it keep eyes or workers away from something? Then the file needs it, see kinds, and a rule in stricter.go. Otherwise, notInTheFile says why not", table, name)
			case 1:
			default:
				t.Errorf("%s.%s is there twice", table, name)
			}
			delete(known, name)
		}
		for name := range known {
			t.Errorf("%s has no column %s any more", table, name)
		}
	}
}

// Whoever has a file of their own needs none from a backup.
func TestIntegrationItsOwnFileCounts(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	name := filepath.Join(f.Dir, "acme.limits")
	copied, live, back := installed(t), installed(t), installed(t)
	backup := live.now()
	copied.do(`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x-new', '192.0.2.64/28')`)
	copied.sync(f)
	if err := os.Rename(name, name+".backup"); err != nil {
		t.Fatal(err)
	}
	live.sync(f)
	back.restore(f, backup)
	back.check("what somebody has excluded on a copy", excluded, "0")
	if _, err := os.Stat(name + ".backup"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("what was in the backup is still there: %v", err)
	}
}

// The wrong backup was restored, and somebody has made a management network again there, with another login, and with gear to leave alone. Then the right
// backup is restored, which has the first one.
func TestIntegrationMadeAgainAfterTheWrongBackup(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	first := []string{`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks, goes_on, reads_since) VALUES ('acme', 'm-first', 'lan', '10.4.0.0/24', 'hq', true, true, '2026-02-01')`,
		`INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'm-first', 'l1', 0)`, `INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'm-first', 'east')`,
		`INSERT INTO gear_choices (org_id, management_network_id, about, ip, wanted, chosen_at, chosen_by) VALUES ('acme', 'm-first', '10.4.0.9', '10.4.0.9', 'read', '2026-02-03', 'u'), ('acme', 'm-first', '10.4.0.8', '10.4.0.8', 'read', '2026-02-03', 'u')`}
	const is = `SELECT concat(outdated, ' ', reads_since IS NULL, ' ', (SELECT string_agg(concat(about, ' ', wanted), ', ' ORDER BY about) FROM gear_choices g WHERE g.management_network_id = m.management_network_id)) FROM management_networks m WHERE cidr = '10.4.0.0/24'`
	live, wrong, right := installed(t), installed(t), installed(t)
	before := live.now()
	live.do(first...)
	right.do(first...)
	live.sync(f)
	backup := live.now()
	wrong.restore(f, before)
	wrong.sync(f)
	wrong.says("management_network.added", "m-second", `INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks, goes_on, reads_since) VALUES ('acme', 'm-second', 'lan', '10.4.0.0/24', 'hq', true, true, now())`,
		`INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'm-second', 'l2', 0)`, `INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'm-second', 'east')`)
	wrong.says("management_network.gear_chosen", "m-second", `INSERT INTO gear_choices (org_id, management_network_id, about, ip, wanted, chosen_at, chosen_by) VALUES ('acme', 'm-second', '10.4.0.9', '10.4.0.9', 'leave', now(), 'u')`)
	wrong.sync(f)
	name := filepath.Join(f.Dir, "acme.limits")
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	const want = "login t 10.4.0.8 read, 10.4.0.9 leave"
	right.restore(f, backup)
	right.check("the right backup", is, want)
	right.sync(f)
	again := installed(t)
	again.do(first...)
	again.restore(f, backup)
	again.check("the right backup once more", is, want)
	// On a new host, it's in a newer backup.
	g := File{Dir: t.TempDir()}
	if err := os.WriteFile(filepath.Join(g.Dir, "acme.limits.backup"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	fresh := installed(t)
	fresh.do(first...)
	fresh.restore(g, backup)
	fresh.check("the right backup on a new host", is, want)
}

// What somebody has allowed for one that they've taken away since never comes back for the one that they've made after it.
func TestIntegrationWhatWasAllowedStaysWithTheFirstOne(t *testing.T) {
	t.Parallel()
	const (
		second = `INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks) VALUES ('acme', 'm-second', 'lan', '10.4.0.0/24', 'hq', false)`
		is     = `SELECT concat((SELECT asks FROM management_networks WHERE management_network_id = 'm-second'), ' ', (SELECT count(*) FROM gear_choices WHERE management_network_id = 'm-second'), ' ',
			(SELECT string_agg(concat(range_id, ' ', port_scan), ',') FROM ranges WHERE cidr = '10.4.1.0/24'))`
		want = "f 0 r-second f"
	)
	first := []string{`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks) VALUES ('acme', 'm-first', 'lan', '10.4.0.0/24', 'hq', true)`,
		`INSERT INTO gear_choices (org_id, management_network_id, about, ip, wanted, despite, chosen_at, chosen_by) VALUES ('acme', 'm-first', '10.4.0.9', '10.4.0.9', 'read', '{10.4.0.9}', now(), 'u')`,
		`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r-first', 'hq', 'lan', 'east', 'attached', '10.4.1.0/24', 'eth0')`}
	made := func(i installation) {
		i.says("management_network.added", "m-second", second)
		i.says("range.created", "r-second", `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, port_scan) VALUES ('acme', 'r-second', 'hq', 'lan', 'east', 'attached', '10.4.1.0/24', 'eth0', false)`)
	}
	live := installed(t)
	backup := live.now()
	live.do(first...)

	// An older version has restored the backup, and somebody has made them after that.
	f := File{Dir: t.TempDir()}
	live.sync(f)
	since := installed(t)
	since.put(backup)
	made(since)
	since.start(f)
	since.check("made after the restore", is, want)

	// The backup is newer than the file, and it has them. The clock may have been wrong, so nobody can tell that it's newer.
	for what, ahead := range map[string]time.Duration{"a newer backup": 0, "a newer backup, and a clock that was wrong": 24 * time.Hour} {
		g := File{Dir: t.TempDir()}
		live.sync(g)
		back := installed(t)
		back.do(first...)
		back.says("management_network.deleted", "m-first", `DELETE FROM management_networks WHERE management_network_id = 'm-first'`)
		back.says("range.deleted", "r-first", `DELETE FROM ranges WHERE range_id = 'r-first'`)
		made(back)
		back.restore(g, back.now().Add(ahead))
		back.check(what, is, want)
	}
}

// Nobody can tell when somebody has turned off pictures of cameras, but they have.
func TestIntegrationANoAtNoTime(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"acme.limits", "acme.limits.backup"} {
		f, back := File{Dir: t.TempDir()}, installed(t)
		at := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
		if err := os.WriteFile(filepath.Join(f.Dir, name), []byte(`{"pictures of cameras":{"checked":"`+at+`","is":{"cameras":{"at":"`+at+`","is":{"allowed":false,"at":"never"}}}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		back.restore(f, back.now())
		back.check(name, `SELECT concat(allowed, '|', said_by, '|', said_at > now() - interval '1 minute') FROM picture_settings`, "f||t")
	}
	// A yes doesn't count then, and whoever restores it hears of that.
	f, back := File{Dir: t.TempDir()}, installed(t)
	back.do(`UPDATE picture_settings SET allowed = false`)
	at := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	if err := os.WriteFile(filepath.Join(f.Dir, "acme.limits"), []byte(`{"pictures of cameras":{"checked":"`+at+`","is":{"cameras":{"at":"`+at+`","is":{"allowed":true,"by":"u","at":"never"}}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	said := back.restore(f, back.now())
	back.check("a yes at no time", `SELECT allowed::text FROM picture_settings`, "false")
	if !strings.Contains(said, "couldn't be brought back") || !strings.Contains(said, "pictures of all cameras") {
		t.Errorf("whoever restores it reads\n%s", said)
	}
}

// Whoever says yes to every port says that to what the page tells them. Pictures of cameras come back as they've said, either way.
func TestIntegrationOnlyANoToEveryPortComesBack(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	live, back := installed(t), installed(t)
	off := []string{`UPDATE organizations SET whole_blocks = false`, `UPDATE picture_settings SET allowed = false`}
	live.do(off...)
	back.do(off...)
	live.sync(f)
	backup := live.now()
	live.says("installation.whole_blocks_changed", "acme", `UPDATE organizations SET whole_blocks = true`)
	live.says("camera_pictures.on", "cameras", `UPDATE picture_settings SET allowed = true, said_at = now()`)
	live.sync(f)
	const is = `SELECT concat(whole_blocks, ' ', (SELECT allowed FROM picture_settings)) FROM organizations`
	said := back.restore(f, backup)
	back.check("every port and cameras", is, "f t")
	if !strings.Contains(said, "every TCP port of all devices: somebody has to turn that on again") {
		t.Errorf("whoever restores it reads\n%s", said)
	}
	// Somebody turns it on again, and off after that. Then that's the newest word, whatever the next backup says.
	back.says("installation.whole_blocks_changed", "acme", `UPDATE organizations SET whole_blocks = true`)
	back.sync(f)
	back.says("installation.whole_blocks_changed", "acme", `UPDATE organizations SET whole_blocks = false`)
	back.sync(f)
	fresh := installed(t)
	fresh.restore(f, backup)
	fresh.check("after a no", is, "f t")
}

// Somebody has restored the wrong backup, and then the right one. The first one didn't have all that people had said something about, so it could only
// take a part of that. The right one takes all of it.
func TestIntegrationTheWrongBackupAndThenTheRightOne(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	live, wrong, right := installed(t), installed(t), installed(t)
	live.sync(f)
	first := live.now()
	added := []string{
		`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r-new', 'hq', 'lan', 'west', 'attached', '172.16.1.0/24', 'eth0')`, `UPDATE ranges SET sweep_every = '2 hours' WHERE range_id = 'r-slow'`,
		`UPDATE exclusions SET cidr = '192.0.2.88/29' WHERE exclusion_id = 'x-wide'`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'north', 'hq', 'North', 'lan')`, `UPDATE ranges SET eye_id = 'north' WHERE range_id = 'r-scan'`,
		`UPDATE infrastructure_devices SET address = '10.1.0.33' WHERE infrastructure_device_id = 'sw-out'`,
	}
	live.do(added...)
	live.sync(f)
	second := live.now()
	live.do(`UPDATE ranges SET port_scan = false WHERE range_id = 'r-scan'`, `UPDATE infrastructure_devices SET out_of_service_at = now() WHERE infrastructure_device_id = 'sw-out'`)
	live.sync(f)

	wrong.restore(f, first)
	wrong.check("the wrong one knows no eye north, and scans nothing all the same", scanned, "east f")
	wrong.sync(f)
	right.do(added...)
	right.restore(f, second)
	right.check("after the right one", scanned, "north f")
	right.check("what only the right one has, what it has as the file, and a switch that's out of service", `SELECT concat((SELECT count(*) FROM ranges WHERE range_id = 'r-new'), ' ', (SELECT sweep_every FROM ranges WHERE range_id = 'r-slow'), ' ',
		(SELECT cidr FROM exclusions WHERE exclusion_id = 'x-wide'), ' ', (SELECT concat(address, ' ', out_of_service_at IS NOT NULL) FROM infrastructure_devices WHERE infrastructure_device_id = 'sw-out'))`, "1 02:00:00 192.0.2.88/29 10.1.0.33 t")
}

// After the wrong backup, somebody says something else about what it could only take a part of. That's the newest word.
func TestIntegrationSomebodyChangesWhatCameBackInPart(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	live, back, again := installed(t), installed(t), installed(t)
	live.sync(f)
	backup := live.now()
	live.do(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'north', 'hq', 'North', 'lan')`, `UPDATE ranges SET eye_id = 'north', port_scan = false WHERE range_id = 'r-scan'`)
	live.sync(f)
	back.restore(f, backup)
	back.sync(f)
	back.says("range.changed", "r-scan", `UPDATE ranges SET port_scan = true WHERE range_id = 'r-scan'`)
	back.sync(f)
	again.restore(f, backup)
	again.check("somebody wants it scanned again", scanned, "east t")
}

// If the file is older than the backup, the backup counts. But what only the file has comes back all the same, and nothing is read by itself.
func TestIntegrationAFileThatIsOlderThanTheBackup(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	live, back := installed(t), installed(t)
	live.do(`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x-file', '192.0.2.200/32')`)
	live.sync(f)
	backup := live.now()
	for _, s := range since {
		back.do(s.does...)
	}
	back.put(backup)
	var before []string
	for _, s := range since {
		before = append(before, back.is(s.check))
	}
	back.bring(f, back.now())
	for n, s := range since {
		want := before[n]
		switch {
		case strings.Contains(s.what, "is lifted"), strings.Contains(s.what, "something else isn't any more"), strings.Contains(s.what, "isn't for visitors any more"), strings.Contains(s.what, "device is scanned again"):
			want = "1"
		case strings.Contains(s.what, "with the one inside of it"): // where visitors are scanned, but not if they aren't around it
			want += ", 10.5.2.0/25 {52} f"
		}
		if got := back.is(s.check); got != want {
			t.Errorf("%s: the backup has %q, and after the restore, it's %q, want %q", s.what, before[n], got, want)
		}
	}
	// Nobody knows whether these were lifted, or are missing for another reason. So nothing goes there.
	back.check("of what only the file has, there's", `SELECT concat((SELECT count(*) FROM exclusions WHERE exclusion_id IN ('x-gone', 'x-file')), ' ', (SELECT count(*) FROM gear_choices WHERE about = '10.1.0.8'))`, "2 1")
}

// Somebody has lifted an exclusion, and it couldn't be written down. The backup is from after that, and its own log of changes has it.
func TestIntegrationTheBackupKnowsThatItWasLifted(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	live, back, older := installed(t), installed(t), installed(t)
	first := live.now()
	add := `INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x-new', '192.0.2.64/28')`
	live.do(add)
	live.sync(f)
	back.says("exclusion.deleted", "x-new", add, `DELETE FROM exclusions WHERE exclusion_id = 'x-new'`)
	back.restore(f, back.now())
	back.check("an exclusion that somebody has lifted before the backup is there", excluded, "0")
	// It's lifted for good, also for a backup that has it.
	older.do(add)
	older.restore(f, first)
	older.check("and after an older backup", excluded, "0")
}

// A version that doesn't know the file has restored the database, and has run for a while. The next start of this one brings it back, but for what
// people have changed since. That's their word from then on, also for the next restore.
func TestIntegrationAnOlderVersionHasRestoredIt(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	live, back, again := installed(t), installed(t), installed(t)
	live.sync(f)
	backup := live.now()
	for _, s := range since {
		live.do(s.does...)
	}
	live.says("exclusion.deleted", "x-gone")
	live.says("range.deleted", "r-gone")
	live.says("management_network.deleted", "m-gone")
	live.says("owned_network.removed", "198.51.100.0/24")
	live.says("visitor_network.unmarked", "v-gone")
	live.says("visitor_network.unmarked", "v-inside")
	live.sync(f)
	back.put(backup)
	if err := f.Sync(t.Context(), back.pool, "acme"); !errors.Is(err, errNotReplayed) {
		t.Fatalf("what's lost is taken for lifted: %v", err)
	}
	back.says("range.changed", "r-slow", `UPDATE ranges SET sweep_every = '3 hours' WHERE range_id = 'r-slow'`)
	back.says("range.every_port_off", "r-large", `UPDATE ranges SET every_port_off = true WHERE range_id = 'r-large'`)
	back.says("exclusion.deleted", "x-a", `DELETE FROM exclusions WHERE exclusion_id = 'x-a'`)
	back.says("management_network.deleted", "m-login", `DELETE FROM management_networks WHERE management_network_id = 'm-login'`)
	// Testing a switch and choosing gear says nothing about the rest.
	back.says("switch.tested", "sw-out")
	back.says("management_network.gear_chosen", "m-less", `UPDATE gear_choices SET wanted = 'wait', chosen_at = clock_timestamp() WHERE about = '10.1.0.7'`)
	back.start(f)
	checked := func(i installation, when string) {
		t.Helper()
		for _, s := range since {
			want := s.want
			switch {
			case strings.Contains(s.what, "swept less"): // by somebody since
				want = "03:00:00 f  " + i.is(`SELECT concat(listen, ' ', tcp_ports) FROM ranges WHERE range_id = 'r-large'`)
			case strings.Contains(s.what, "reading goes on"): // somebody has seen for a while that it doesn't
				want = " "
			case strings.Contains(s.what, "have swapped"):
				want = "x-b 192.0.2.112/28 B"
			case strings.Contains(s.what, "a login is another one"):
				continue // its network is gone
			case strings.Contains(s.what, "so is what was to be read"):
				want = "wait"
			}
			i.check(when+", "+s.what, s.check, want)
		}
		i.check(when+", what people have done under the older version", `SELECT concat((SELECT every_port_off FROM ranges WHERE range_id = 'r-large'), ' ', (SELECT count(*) FROM exclusions WHERE exclusion_id = 'x-a'), ' ', (SELECT count(*) FROM management_networks WHERE management_network_id = 'm-login'))`, "t 0 0")
	}
	checked(back, "at the next start")
	if said := back.start(f); said != "" {
		t.Errorf("it's brought back twice:\n%s", said)
	}
	back.sync(f)
	again.restore(f, backup)
	checked(again, "after another restore")
}

// Another version has written down something that this one doesn't know, and knows nothing of something else.
func TestIntegrationVersionsThatKnowOtherKinds(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	name := filepath.Join(f.Dir, "acme.limits")
	read := func() map[string]json.RawMessage {
		t.Helper()
		raw, err := os.ReadFile(name) //nolint:gosec // it's this test's own
		all := map[string]json.RawMessage{}
		if err = errors.Join(err, json.Unmarshal(raw, &all)); err != nil {
			t.Fatal(err)
		}
		return all
	}
	write := func(all map[string]json.RawMessage) {
		t.Helper()
		raw, err := json.Marshal(all)
		if err = errors.Join(err, os.WriteFile(name, raw, 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	live, back := installed(t), installed(t)
	live.sync(f)
	backup := live.now()
	live.do(`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x-new', '192.0.2.64/28')`, `UPDATE ranges SET port_scan = false WHERE range_id = 'r-scan'`)
	live.sync(f)
	const later = `{"checked":"2026-12-26T12:00:00Z","is":{"dev":{"at":"2026-12-26T11:00:00Z","is":{"off":true}}}}`
	all := read()
	all["devices that aren't scanned"] = json.RawMessage(later)
	write(all)
	live.do(`UPDATE exclusions SET reason = 'A printer' WHERE exclusion_id = 'x-new'`)
	live.sync(f)
	if got := string(read()["devices that aren't scanned"]); got != later {
		t.Fatalf("a version that doesn't know it has made this of it: %s", got)
	}

	// A version that doesn't know the ranges has restored the database. It has left their part of the file as it was.
	before := read()["ranges"]
	back.restore(f, backup)
	back.do(`UPDATE ranges SET port_scan = true WHERE range_id = 'r-scan'`)
	back.says("exclusion.deleted", "x-new", `DELETE FROM exclusions WHERE exclusion_id = 'x-new'`)
	back.sync(f)
	all = read()
	if got := string(all["devices that aren't scanned"]); got != later {
		t.Errorf("a restore has made this of it: %s", got)
	}
	all["ranges"] = before
	write(all)
	if err := f.Sync(t.Context(), back.pool, "acme"); !errors.Is(err, errNotReplayed) {
		t.Errorf("the scans of the ranges are taken for turned on: %v", err)
	}
	back.start(f)
	back.check("only the ranges weren't back yet", scanned, "east f")
	back.check("the rest is as people have said since", excluded, "0")
}

// A file from before networks could be left alone says nothing about that. The backup's word on it stays, and the rest comes back.
func TestIntegrationAFileFromBeforeNetworksCouldBeLeftAlone(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	live, back := installed(t), installed(t)
	live.sync(f)
	backup := live.now()
	live.do(`UPDATE management_networks SET cidr = '10.1.0.0/25' WHERE management_network_id = 'm-less'`, `UPDATE management_networks SET asked_once_a_day = true WHERE management_network_id = 'm-again'`,
		`UPDATE management_network_logins SET login_id = 'l2' WHERE management_network_id = 'm-stop'`, `UPDATE infrastructure_devices SET poller_eye_id = 'west' WHERE infrastructure_device_id IN ('sw-west', 'sw-hand')`,
		`UPDATE infrastructure_devices SET by_network = false, was_by_hand = false WHERE infrastructure_device_id = 'sw-cut'`)
	live.sync(f)
	_, is, _, err := f.read("acme", 0)
	if err != nil {
		t.Fatal(err)
	}
	for name, fields := range map[string][]string{"management networks": {"alone", "goes_on", "by_itself", "sends_v2c", "old_logins", "old_eyes"}, "switches": {"by_hand", "withdrawn"}} {
		for key, e := range is.kinds[name].Is {
			var all map[string]json.RawMessage
			if err := json.Unmarshal(e.Is, &all); err != nil {
				t.Fatal(err)
			}
			for _, field := range fields {
				if _, ok := all[field]; !ok {
					t.Fatalf("%s has no %s, so this shows nothing", name, field)
				}
				delete(all, field)
			}
			if e.Is, err = json.Marshal(all); err != nil {
				t.Fatal(err)
			}
			is.kinds[name].Is[key] = e
		}
	}
	if err := is.write(filepath.Join(f.Dir, "acme.limits")); err != nil {
		t.Fatal(err)
	}
	back.do(`UPDATE management_networks SET outdated_eyes = '{east}' WHERE management_network_id = 'm-stop'`, `UPDATE infrastructure_devices SET network_withdrawn = true WHERE infrastructure_device_id = 'sw-west'`)
	back.restore(f, backup)
	const network = `SELECT concat(cidr, ' ', asked_once_a_day, ' ', left_alone_at IS NOT NULL, ' ', goes_on, ' ', by_itself, ' ', sends_v2c, ' ', outdated, ' ', (SELECT string_agg(login_id, ',' ORDER BY login_id) FROM management_network_logins l WHERE l.management_network_id = m.management_network_id), ' ',
		(SELECT string_agg(login_id, ',') FROM paused_network_logins l WHERE l.management_network_id = m.management_network_id)) FROM management_networks m WHERE management_network_id = `
	back.check("a smaller network", network+`'m-less'`, "10.1.0.0/25 f f t f t  l1,l2 ")
	back.check("one that the backup has left alone", network+`'m-again'`, "10.1.6.0/24 t t t t f   l1")
	back.check("one with another login, whose eye the backup had as an old one", network+`'m-stop'`, "10.1.5.0/24 f f t t f eye l2 ")
	const read = `SELECT concat(poller_eye_id, ' ', by_network, ' ', was_by_hand, ' ', network_withdrawn) FROM infrastructure_devices WHERE infrastructure_device_id = `
	back.check("a switch with another eye", read+`'sw-west'`, "west t f t")
	back.check("one that somebody has set up, with another eye", read+`'sw-hand'`, "west t t f")
	back.check("one that its network doesn't look after any more", read+`'sw-cut'`, "east f f f")
}

// Panoptes changes networks by itself, because of what somebody has set up there. That's nobody's word, so it doesn't undo what somebody has said.
func TestIntegrationWhatPanoptesChangesIsNobodysWord(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	live, back := installed(t), installed(t)
	live.sync(f)
	backup := live.now()
	live.says("management_network.left_alone", "m-stop", `UPDATE management_networks SET left_alone_at = now(), asks = false, reads_since = NULL WHERE management_network_id = 'm-stop'`,
		`DELETE FROM management_network_logins WHERE management_network_id = 'm-stop'`, `DELETE FROM management_network_eyes WHERE management_network_id = 'm-stop'`)
	// Other hardware is where somebody has set a switch, so that has gone out of service. The backup has it in service, and there, that's found out again.
	live.do(`UPDATE infrastructure_devices SET out_of_service_at = now(), displaced_at = now(), other_at = now(), by_network = false WHERE infrastructure_device_id = 'sw-out'`)
	live.sync(f)
	back.put(backup) // by a version that doesn't know the file
	back.do(`INSERT INTO audit_log (org_id, entry_id, at, actor_kind, actor_id, action, object_kind, object_id) VALUES ('acme', 'itself', clock_timestamp(), 'nobody', '', 'management_network.changed', 'management_network', 'm-stop')`)
	back.start(f)
	back.check("somebody has left it alone, and Panoptes has changed it after that", `SELECT (left_alone_at IS NOT NULL)::text FROM management_networks WHERE management_network_id = 'm-stop'`, "true")
	back.check("a switch that has given way to other hardware", `SELECT concat(out_of_service_at IS NULL, ' ', poller_eye_id) FROM infrastructure_devices WHERE infrastructure_device_id = 'sw-out'`, "t east")
}

// After the wrong backup, the same network was made again, and somebody has left that one alone. The right backup has the first one, under another ID.
func TestIntegrationLeftAloneUnderAnotherID(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	const alone = `SELECT concat(left_alone_at IS NOT NULL, ' ', asks, ' ', (SELECT count(*) FROM management_network_logins WHERE management_network_id = 'm-stop'), ' ', (SELECT count(*) FROM paused_network_logins WHERE management_network_id = 'm-stop'), ' ',
		(SELECT concat(by_network, ' ', poller_eye_id) FROM infrastructure_devices WHERE infrastructure_device_id = 'sw-hand')) FROM management_networks WHERE management_network_id = 'm-stop'`
	live := installed(t)
	backup := live.now()
	live.do(`DELETE FROM management_networks WHERE management_network_id = 'm-stop'`,
		`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks, goes_on, by_itself, left_alone_at) VALUES ('acme', 'm-other', 'lan', '10.1.5.0/24', 'hq', false, true, true, now())`)
	live.sync(f)
	g := File{Dir: t.TempDir()}
	live.sync(g)
	for _, when := range []string{"after the right backup", "after the same one again"} {
		back := installed(t)
		back.restore(f, backup)
		back.check(when, alone, "t f 0 1 f east")
		back.sync(f)
	}
	// Somebody has had gear looked for there since the restore. That's the newest word.
	back := installed(t)
	back.put(backup)
	back.says("management_network.looked_at_again", "m-stop")
	back.start(g)
	back.check("somebody has said something else since", alone, "f t 1 0 t east")
}

// Somebody has taken something away and made it again since the backup, so it has another ID. If the restore doesn't know that, what the backup has is
// still in its place. Whatever is stricter by now counts for that one, and nothing else does.
func TestIntegrationMadeAgainUnderAnotherID(t *testing.T) {
	t.Parallel()
	again := []string{
		`DELETE FROM ranges WHERE range_id = 'r-scan'`, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, port_scan) VALUES ('acme', 'r-again', 'hq', 'lan', 'east', 'attached', '10.2.0.0/24', 'eth0', false)`,
		`DELETE FROM visitor_networks`, `INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, vlans, scan, ask_names, marked_at) VALUES ('acme', 'v-again', 'lan', '10.5.0.0/24', '{51}', false, false, now()),
			('acme', 'v-scanned', 'lan', '10.5.1.0/24', '{}', true, true, now())`,
		`DELETE FROM management_networks WHERE management_network_id = 'm-login'`,
		`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks, goes_on) VALUES ('acme', 'm-again2', 'lan', '203.0.113.0/24', 'hq', false, true)`,
		`INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'l8', 'Eight', 'x', 'v3', 'reader', 'sha256', 'aes128')`,
		`INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'm-again2', 'l8', 0)`, `INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'm-again2', 'east')`,
		`INSERT INTO gear_choices (org_id, management_network_id, about, ip, wanted, chosen_at, chosen_by) VALUES ('acme', 'm-again2', '203.0.113.9', '203.0.113.9', 'leave', now(), 'u')`,
	}
	const (
		ranges   = `SELECT string_agg(concat(range_id, ' ', port_scan), ', ') FROM ranges WHERE cidr = '10.2.0.0/24'`
		visitors = `SELECT string_agg(concat(visitor_network_id, ' ', vlans, ' ', scan, ' ', ask_names), ', ' ORDER BY cidr) FROM visitor_networks WHERE cidr IN ('10.5.0.0/24', '10.5.1.0/24') AND removed_at IS NULL`
		network  = `SELECT concat(asks, ' ', outdated, ' ', (SELECT string_agg(concat(about, ' ', wanted), ', ') FROM gear_choices g WHERE g.management_network_id = m.management_network_id)) FROM management_networks m WHERE cidr = '203.0.113.0/24'`
	)
	live := installed(t)
	backup := live.now()
	live.do(again...)
	// This host has only had a file since then.
	f := File{Dir: t.TempDir()}
	live.sync(f)
	for _, when := range []string{"on the same host", "after the same restore once more"} {
		back := installed(t)
		said := back.restore(f, backup)
		back.check(when+", a range", ranges, "r-scan f")
		back.check(when+", networks for visitors", visitors, "v-less {50,51} f f, v-gone {} f f")
		back.check(when+", a management network", network, "f login 203.0.113.9 leave")
		if !strings.Contains(said, `ranges=10.2.0.0/24`) || strings.Contains(said, "couldn't be brought back") {
			t.Errorf("%s, whoever restores it reads\n%s", when, said)
		}
		back.sync(f)
	}
	// Somebody says something else about it after the restore. That's the newest word.
	back := installed(t)
	back.put(backup)
	back.says("range.changed", "r-scan", `UPDATE ranges SET packets_per_second = 7 WHERE range_id = 'r-scan'`)
	g := File{Dir: t.TempDir()}
	live.sync(g)
	back.says("management_network.changed", "m-login")
	back.start(g)
	back.check("somebody has said something else since", ranges, "r-scan t")
	back.check("somebody has said something else since", network, "t  ")

	// On a new host, it's in a newer backup.
	name := filepath.Join(g.Dir, "acme.limits")
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	live.sync(g)
	if err := os.Rename(name, name+".backup"); err != nil {
		t.Fatal(err)
	}
	for _, when := range []string{"on a new host", "after the same restore there once more"} {
		back := installed(t)
		back.restore(g, backup)
		back.check(when+", a range", ranges, "r-scan f")
		back.check(when+", networks for visitors", visitors, "v-less {50,51} f f, v-gone {} f f")
		back.check(when+", a management network", network, "f login 203.0.113.9 leave")
	}
}

// A network has a login from before the backup, and somebody changes something else about it. Another backup that has the new login isn't held up by that,
// and whatever another version says there never stops a restore.
func TestIntegrationWhichLoginIsAnOldOne(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	const old, enter = `SELECT outdated FROM management_networks WHERE management_network_id = 'm-login'`, `UPDATE snmp_logins SET entered_at = now() WHERE login_id = 'l3'`
	live, wrong, right, again := installed(t), installed(t), installed(t), installed(t)
	first := live.now()
	live.do(enter)
	second := live.now()
	live.sync(f)
	wrong.restore(f, first)
	wrong.check("after the wrong backup", old, "login")
	wrong.sync(f)
	wrong.says("management_network.asked", "m-login", `UPDATE management_networks SET asked_once_a_day = true WHERE management_network_id = 'm-login'`)
	wrong.sync(f)
	again.restore(f, first)
	again.check("after the wrong one again", old, "login")
	right.do(`UPDATE snmp_logins SET entered_at = '` + live.is(`SELECT entered_at::text FROM snmp_logins WHERE login_id = 'l3'`) + `' WHERE login_id = 'l3'`)
	right.restore(f, second)
	right.check("after the right one, which has the new login", old, "")

	_, is, _, err := f.read("acme", 0)
	if err != nil {
		t.Fatal(err)
	}
	for key, e := range is.kinds["management networks"].Is {
		var all map[string]json.RawMessage
		if err := json.Unmarshal(e.Is, &all); err != nil {
			t.Fatal(err)
		}
		all["old_logins"], all["old_eyes"], all["outdated"] = json.RawMessage(`"later"`), json.RawMessage(`{"x":1}`), json.RawMessage(`"later"`)
		if e.Is, err = json.Marshal(all); err != nil {
			t.Fatal(err)
		}
		e.At = live.now().Add(time.Second)
		is.kinds["management networks"].Is[key] = e
	}
	if err := is.write(filepath.Join(f.Dir, "acme.limits")); err != nil {
		t.Fatal(err)
	}
	strange := installed(t)
	strange.restore(f, first)
	strange.check("another version says something that this one doesn't know", `SELECT concat(outdated <> '', ' ', reads_since IS NULL) FROM management_networks WHERE management_network_id = 'm-less'`, "t t")
}

// Somebody enters a login again after a restore, as the page says, and changes it once more later. The log of changes has that under the login. A backup
// from in between has the older one.
func TestIntegrationALoginThatChangesAfterARestore(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	const marks = `SELECT concat((SELECT outdated FROM management_networks WHERE management_network_id = 'm-login'), ' ', (SELECT concat(outdated_eyes, ' ', outdated_logins) FROM management_networks WHERE management_network_id = 'm-others'))`
	enter := func(i installation, id string) (at string) {
		t.Helper()
		i.do(`UPDATE snmp_logins SET entered_at = clock_timestamp() WHERE login_id = '`+id+`'`, `UPDATE management_networks SET outdated_logins = array_remove(outdated_logins, '`+id+`')`)
		return i.is(`SELECT entered_at::text FROM snmp_logins WHERE login_id = '` + id + `'`)
	}
	set := func(i installation, id, at string) {
		i.do(`UPDATE snmp_logins SET entered_at = '` + at + `' WHERE login_id = '` + id + `'`)
	}
	live, first, between, last, old := installed(t), installed(t), installed(t), installed(t), installed(t)
	backup := live.now()
	enter(live, "l3")
	live.do(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'north', 'hq', 'North', 'lan')`, `UPDATE management_network_eyes SET eye_id = 'north' WHERE management_network_id = 'm-others'`)
	enter(live, "l1")
	live.sync(f)
	first.restore(f, backup)
	first.check("after the first restore", marks, "login {west} {l1}")
	l1, l3 := enter(first, "l1"), enter(first, "l3")
	first.sync(f)
	first.check("once somebody has entered both again", marks, " {west} {}")
	second := first.now()
	third := enter(first, "l3")
	first.sync(f)

	between.do(`UPDATE management_networks SET outdated_eyes = '{west}' WHERE management_network_id = 'm-others'`)
	set(between, "l1", l1)
	set(between, "l3", l3)
	between.restore(f, second)
	between.check("a backup from before the login has changed once more", marks, "login {west} {}")
	old.restore(f, backup)
	old.check("the first backup again: its eye is still another one", marks, "login {west} {l1}")
	now := first.now()
	last.do(`UPDATE management_networks SET outdated_eyes = '{west}' WHERE management_network_id = 'm-others'`)
	set(last, "l1", l1)
	set(last, "l3", third)
	last.restore(f, now)
	last.check("a backup with the newest login", marks, " {west} {}")
}

// New gear is read at once, as before, only if the file knows what people have said until the installation stopped. Otherwise, the api sees to it later.
func TestIntegrationWhetherReadingGoesOn(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		stopped func(checked time.Time) time.Time
		want    string
	}{
		"it has stopped a minute after the file was checked": {func(at time.Time) time.Time { return at.Add(time.Minute) }, "true"},
		"the disk was full for hours before that":            {func(at time.Time) time.Time { return at.Add(5 * time.Hour) }, "false"},
		"nobody knows when":                                  {func(time.Time) time.Time { return time.Time{} }, "false"},
		"it has never run":                                   {func(time.Time) time.Time { return time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC) }, "false"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := File{Dir: t.TempDir()}
			live, back := installed(t), installed(t)
			backup := live.now()
			live.sync(f)
			checked, err := f.Checked("acme")
			if err != nil {
				t.Fatal(err)
			}
			back.put(backup)
			back.bring(f, c.stopped(checked))
			back.check("it's read by itself", reads, c.want)
		})
	}
}

// A file that can't be read right now can be there again later, so nobody writes over it. One that makes no sense is put aside.
func TestIntegrationAFileThatCannotBeRead(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	name := filepath.Join(f.Dir, "acme.limits")
	live, back := installed(t), installed(t)
	if err := os.Symlink(name, name); err != nil { // nobody gets to the end of this one
		t.Fatal(err)
	}
	if err := f.Sync(t.Context(), live.pool, "acme"); err == nil {
		t.Error("nobody hears that the file can't be read")
	}
	if info, err := os.Lstat(name); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("it was written over: %v", err)
	}
	back.put(live.now())
	if err := f.Restore(t.Context(), back.pool, "acme", time.Time{}, slog.New(slog.DiscardHandler)); err == nil {
		t.Error("a restore goes on without the file, and nobody hears of it")
	}
	if at, err := f.Damaged("acme"); err != nil || !at.IsZero() {
		t.Errorf("it counts as damaged: %s, %v", at, err)
	}

	if err := errors.Join(os.Remove(name), os.WriteFile(name, []byte(`{"exclusions":`), 0o600)); err != nil {
		t.Fatal(err)
	}
	if said := back.bring(f, time.Time{}); !strings.Contains(said, "was damaged") {
		t.Errorf("nobody hears that it's damaged: %s", said)
	}
	raw, err := os.ReadFile(name + damaged) //nolint:gosec // it's this test's own
	if err != nil || string(raw) != `{"exclusions":` {
		t.Errorf("nobody can look at it any more: %s, %v", raw, err)
	}
	if at, err := f.Damaged("acme"); err != nil || time.Since(at) > time.Minute {
		t.Errorf("it was put aside at %s (%v)", at, err)
	}
	live.sync(f)
	if at, err := f.Checked("acme"); err != nil || at.IsZero() {
		t.Errorf("there's no new one: %v", err)
	}
}

// A clock that was wrong doesn't make a restore forget anything.
func TestIntegrationAClockThatWasWrong(t *testing.T) {
	t.Parallel()
	const off, exclude = `UPDATE ranges SET port_scan = false WHERE range_id = 'r-scan'`, `INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('acme', 'x-new', '192.0.2.64/28')`
	t.Run("it was ahead when the backup was made", func(t *testing.T) {
		t.Parallel()
		f := File{Dir: t.TempDir()}
		live, back, right := installed(t), installed(t), installed(t)
		live.sync(f)
		backup := live.now()
		live.do(off)
		live.sync(f)
		back.restore(f, back.now().Add(2*time.Hour))
		back.check("after a backup that seems to be from later", scanned, "east f")
		back.check("whether reading goes on, though nobody knows what's newer", reads, "false")
		back.sync(f)
		right.restore(f, backup)
		right.check("and after the right one", scanned, "east f")
	})
	t.Run("it was ahead when the backup was made, and somebody restores that days later", func(t *testing.T) {
		t.Parallel()
		f := File{Dir: t.TempDir()}
		live, back := installed(t), installed(t)
		live.sync(f)
		_, is, _, err := f.read("acme", 0)
		if err != nil {
			t.Fatal(err)
		}
		ahead := live.now().Add(2 * time.Hour)
		for _, s := range is.kinds { // it was, for a while
			s.Checked, s.Clock = ahead.Add(time.Minute), ahead.Add(time.Minute)
		}
		if err := is.write(filepath.Join(f.Dir, "acme.limits")); err != nil {
			t.Fatal(err)
		}
		live.sync(f)
		live.do(off)
		live.sync(f)
		back.do(byRestore...)
		if _, err := back.pool.Exec(t.Context(), `INSERT INTO restores (org_id, restored_at, backup_from) VALUES ('acme', $1, $2)`, ahead.Add(48*time.Hour), ahead); err != nil {
			t.Fatal(err)
		}
		back.start(f)
		back.check("what somebody has said once the clock was right again", scanned, "east f")
	})
	t.Run("it's behind at the restore", func(t *testing.T) {
		t.Parallel()
		f := File{Dir: t.TempDir()}
		live, back := installed(t), installed(t)
		back.says("range.changed", "r-scan") // before the backup
		live.sync(f)
		backup := live.now()
		live.do(off)
		live.sync(f)
		back.do(byRestore...)
		if _, err := back.pool.Exec(t.Context(), `INSERT INTO restores (org_id, restored_at, backup_from) VALUES ('acme', $1::timestamptz - interval '1 day', $1)`, backup); err != nil {
			t.Fatal(err)
		}
		back.bring(f, time.Time{})
		back.check("what the backup's log has from before it isn't from after the restore", scanned, "east f")
	})
	t.Run("it was ahead at an earlier restore", func(t *testing.T) {
		t.Parallel()
		f := File{Dir: t.TempDir()}
		live, back := installed(t), installed(t)
		live.do(`INSERT INTO restores (org_id, restored_at, backup_from) VALUES ('acme', now() + interval '1 day', now() - interval '1 day')`)
		live.sync(f)
		backup := live.now()
		live.do(exclude)
		live.sync(f)
		back.restore(f, backup)
		back.check("that an earlier one seems to be later doesn't matter", excluded, "1")
		// Whoever restores it has to hear if nothing was done.
		if err := f.Restore(t.Context(), back.pool, "acme", time.Time{}, slog.New(slog.DiscardHandler)); !errors.Is(err, errNothingDone) {
			t.Errorf("nobody hears that nothing was compared: %v", err)
		}
	})
}

// Something was lifted, and was there again after an older backup. The log of the first time says nothing about the second.
func TestIntegrationLiftedAndThereAgain(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	live, back, older := installed(t), installed(t), installed(t)
	first := live.now()
	back.says("exclusion.deleted", "x-wide", `DELETE FROM exclusions WHERE exclusion_id = 'x-wide'`)
	backup := back.now()
	live.says("exclusion.changed", "x-wide", `UPDATE exclusions SET cidr = '192.0.2.80/28' WHERE exclusion_id = 'x-wide'`)
	live.sync(f)
	back.restore(f, backup)
	back.check("an exclusion that somebody has changed after it was lifted", `SELECT coalesce(string_agg(cidr::text, ','), '') FROM exclusions WHERE exclusion_id = 'x-wide'`, "192.0.2.80/28")

	// The clock was ahead when the file got this one, so the log seems to be from before that. It's gone all the same.
	name := filepath.Join(f.Dir, "acme.limits")
	_, is, _, err := f.read("acme", 0)
	if err != nil {
		t.Fatal(err)
	}
	const network = "198.51.100.0/24"
	owned := is.kinds["owned networks"]
	e := owned.Is[network]
	e.At = live.now().Add(24 * time.Hour)
	owned.Is[network] = e
	if err := is.write(name); err != nil {
		t.Fatal(err)
	}
	back.says("owned_network.removed", network, `DELETE FROM owned_networks`)
	back.sync(f)
	older.restore(f, first)
	older.check("a public network that somebody has taken away", `SELECT count(*)::text FROM owned_networks`, "0")
}

// Nobody lets a key in again. If one that was shut out isn't any more, the database is an older one.
func TestIntegrationAKeyStaysShutOut(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	live, old := installed(t), installed(t)
	backup := live.now()
	live.do(`UPDATE eye_keys SET revoked_at = now() WHERE eye_id = 'south'`)
	live.sync(f)
	old.sync(f) // somebody has put its volume back by themselves
	old.restore(f, backup)
	old.check("the key is shut out", `SELECT (revoked_at IS NOT NULL)::text FROM eye_keys WHERE eye_id = 'south'`, "true")
}

// After the wrong backup, a switch only came back in part. What changes about it by itself is no newer word on it.
func TestIntegrationWhatChangesByItselfSaysNothing(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	live, wrong, right := installed(t), installed(t), installed(t)
	first := live.now()
	const moves = `UPDATE infrastructure_devices SET address = '10.1.0.23' WHERE infrastructure_device_id = 'sw-moved'`
	live.do(moves)
	second := live.now()
	live.do(`UPDATE infrastructure_devices SET out_of_service_at = NULL, poller_eye_id = 'east' WHERE infrastructure_device_id = 'sw-moved'`)
	live.sync(f)
	const moved = `SELECT concat(address, ' ', out_of_service_at IS NOT NULL, ' ', poller_eye_id) FROM infrastructure_devices WHERE infrastructure_device_id = 'sw-moved'`
	wrong.restore(f, first)
	wrong.check("the wrong one has it at another address", moved, "10.1.0.13 t ")
	wrong.do(`UPDATE infrastructure_snmp SET approved_macs = '{00:00:5e:00:53:17}' WHERE infrastructure_device_id = 'sw-moved'`)
	wrong.sync(f)
	right.do(moves)
	right.restore(f, second)
	right.check("the right one has it where it was brought back", moved, "10.1.0.23 f east")
}

// An installation starts without the file if its disk doesn't answer.
func TestIntegrationADiskThatDoesNotAnswer(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir(), patience: 200 * time.Millisecond}
	name := filepath.Join(f.Dir, "acme.limits")
	if err := unix.Mkfifo(name, 0o600); err != nil { // reading it waits until somebody writes
		t.Fatal(err)
	}
	i := installed(t)
	i.put(i.now())
	start := time.Now()
	if err := f.CatchUp(t.Context(), i.pool, "acme", slog.New(slog.DiscardHandler)); !errors.Is(err, errSlow) || time.Since(start) > 5*time.Second {
		t.Errorf("after %s: %v", time.Since(start), err)
	}
	pipe, err := os.OpenFile(name, os.O_WRONLY, 0) //nolint:gosec // it's this test's own
	if err = errors.Join(err, pipe.Close()); err != nil {
		t.Fatal(err)
	}
}
