//go:build integration

package senders

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

const (
	dc    = "192.0.2.53"
	other = "192.0.2.54"
	front = "203.0.113.7" // the configured proxy
)

type world struct {
	*testing.T
	pool *pgxpool.Pool
	now  time.Time
	n    int
}

func (w *world) exec(sql string, args ...any) {
	w.Helper()
	if _, err := w.pool.Exec(w.Context(), sql, args...); err != nil {
		w.Fatalf("%s: %v", sql, err)
	}
}

func (w *world) ago(d time.Duration) time.Time { return w.now.Add(-d) }

// device has an address since a while ago, and a name if it's called anything.
func (w *world) device(id, space, ip, name string, since time.Duration) {
	w.Helper()
	w.n++
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', $1, 1, 'mac', 'active', $2, false, $2, $2, $2) ON CONFLICT DO NOTHING`, id, w.ago(since))
	w.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources, relevant_until)
		VALUES ('acme', $1, $2, $3, $4::text::macaddr, $5, 1, $6, $6, $6, '15 minutes', '[]', NULL)`, fmt.Sprint("b", w.n), space, ip, fmt.Sprintf("00:00:5e:00:53:%02x", w.n), id, w.ago(since))
	if name != "" {
		w.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', $1, 'dhcp', $2, $3, $3)`, id, name, w.ago(since))
	}
}

func (w *world) dhcp(id, name, space, from string, heard time.Duration) {
	w.Helper()
	w.exec(`INSERT INTO lease_servers (org_id, server_id, name, address_space_id, key_hash, heard_at, sent_from, sent_from_since) VALUES ('acme', $1, $2, $3, 'd' || $1, $4, nullif($5, '')::inet, $4)`, id, name, space, w.ago(heard), from)
}

func (w *world) signIn(id, name, from string, heard time.Duration) {
	w.Helper()
	w.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash, heard, sent_from, sent_from_since) VALUES ('acme', $1, $2, 's' || $1, $3, nullif($4, '')::inet, $3)`, id, name, w.ago(heard), from)
}

func (w *world) typed(device, kind string) {
	w.Helper()
	w.exec(`INSERT INTO device_type_choices (org_id, device_id, type, chosen_by, chosen_at) VALUES ('acme', $1, $2, 'admin', now())`, device, kind)
}

// gives has an eye hear that somebody gives out addresses in the office.
func (w *world) gives(server string, last time.Duration) {
	w.Helper()
	w.exec(`INSERT INTO dhcp_servers (org_id, eye_id, interface, server, allowed, first_seen, last_seen) VALUES ('acme', 'east', 'vlan30', $1, true, $2, $2)`, server, w.ago(last))
}

func TestIntegrationWhichDeviceAServerIs(t *testing.T) {
	t.Parallel()
	const hour, day = time.Hour, 24 * time.Hour
	usual := func(w *world) {
		w.device("dc", "lan", dc, "dhcp-02.example.com", 30*day)
		w.dhcp("one", "DHCP-02", "lan", dc, hour)
	}
	for name, tt := range map[string]struct {
		do   func(w *world)
		want string // "server: device", or the reason in brackets
	}{
		"it has the server's name": {usual, "one: dc"},
		"it's called something else": {func(w *world) {
			w.device("dc", "lan", dc, "srv-9", 30*day)
			w.dhcp("one", "DHCP East", "lan", dc, hour)
		}, "one: probably dc"},
		"the same name in another domain": {func(w *world) {
			w.device("dc", "lan", dc, "dhcp-02.example.com", 30*day)
			w.dhcp("one", "dhcp-02.example.net", "lan", dc, hour)
		}, "one: probably dc"},
		"another device has the name": {func(w *world) {
			w.device("dc", "lan", dc, "", 30*day)
			w.device("namesake", "lan", other, "dhcp-02", 30*day)
			w.dhcp("one", "dhcp-02", "lan", dc, hour)
		}, "one: probably dc"},
		"an eye has heard it give out addresses": {func(w *world) {
			w.device("dc", "lan", dc, "", 30*day)
			w.dhcp("one", "East", "lan", dc, hour)
			w.gives(dc, day)
		}, "one: dc"},
		"an eye heard somebody else there before": {func(w *world) {
			w.device("dc", "lan", dc, "", 30*day)
			w.dhcp("one", "East", "lan", dc, hour)
			w.gives(dc, 40*day)
		}, "one: probably dc"},
		"somebody has only entered that it may": {func(w *world) {
			w.device("dc", "lan", dc, "", 30*day)
			w.dhcp("one", "East", "lan", dc, hour)
			w.exec(`INSERT INTO dhcp_servers (org_id, eye_id, interface, server, allowed, times_seen) VALUES ('acme', 'east', 'vlan30', $1, true, 0)`, dc)
		}, "one: probably dc"},
		"that says nothing about sign-ins": {func(w *world) {
			w.device("dc", "lan", dc, "", 30*day)
			w.signIn("nps", "East", dc, hour)
			w.gives(dc, day)
		}, "nps: probably dc"},
		"it hasn't sent anything since the update": {func(w *world) {
			w.device("dc", "lan", dc, "dhcp-02", 30*day)
			w.dhcp("one", "dhcp-02", "lan", "", hour)
		}, "one: (not yet)"},
		"a proxy that doesn't say from whom": {func(w *world) {
			w.device("web", "lan", front, "dhcp-02", 30*day)
			w.dhcp("one", "dhcp-02", "lan", front, hour)
		}, "one: (a proxy)"},
		"a proxy that isn't configured, and is known as one": {func(w *world) {
			usual(w)
			w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', 'dc', 'reverse_proxy', 'caddy', 0.9, true, '', '', '[]')`)
		}, "one: (passes on)"},
		"it may be one of two proxies": {func(w *world) {
			usual(w)
			w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, several, confidence, probably, clue, rule, reasons) VALUES ('acme', 'dc', 'reverse_proxy', '', '{caddy,nginx}', 0.5, true, '', '', '[]')`)
		}, "one: (passes on)"},
		"somebody says that it's no proxy": {func(w *world) {
			usual(w)
			w.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', 'dc', 'reverse_proxy', 'caddy', 0.9, true, '', '', '[]')`)
			w.exec(`INSERT INTO device_fact_choices (org_id, device_id, fact, value, chosen_by, chosen_at) VALUES ('acme', 'dc', 'reverse_proxy', 'no', 'admin', now())`)
		}, "one: dc"},
		"a router":               {func(w *world) { usual(w); w.typed("dc", "router") }, "one: (passes on)"},
		"the router at home":     {func(w *world) { usual(w); w.typed("dc", "broadband router") }, "one: (passes on)"},
		"a firewall":             {func(w *world) { usual(w); w.typed("dc", "firewall") }, "one: (passes on)"},
		"a load balancer":        {func(w *world) { usual(w); w.typed("dc", "load balancer") }, "one: (passes on)"},
		"a proxy by its type":    {func(w *world) { usual(w); w.typed("dc", "proxy server") }, "one: (passes on)"},
		"a computer by its type": {func(w *world) { usual(w); w.typed("dc", "general purpose") }, "one: dc"},
		"nobody has the address": {func(w *world) { w.dhcp("one", "dhcp-02", "lan", dc, hour) }, "one: (nobody)"},
		"nobody has it any more": {func(w *world) {
			usual(w)
			w.exec(`UPDATE bindings SET closed_at = now(), close_reason = 'absent', relevant_until = now()`)
		}, "one: (nobody)"},
		"several use the address": {func(w *world) { usual(w); w.exec(`UPDATE bindings SET contested = true`) }, "one: (several)"},
		"it's in another address space": {func(w *world) {
			w.device("dc", "lab", dc, "dhcp-02", 30*day)
			w.dhcp("one", "dhcp-02", "lan", dc, hour)
		}, "one: (nobody)"},
		"a sign-in server can be in any": {func(w *world) { w.device("dc", "lab", dc, "nps-1", 30*day); w.signIn("nps", "NPS-1", dc, hour) }, "nps: dc"},
		"two address spaces have the address": {func(w *world) {
			w.device("dc", "lan", dc, "srv-1", 30*day)
			w.device("copy", "lab", dc, "srv-1", 30*day)
			w.dhcp("one", "srv-1", "lan", dc, hour)
			w.signIn("nps", "srv-1", dc, hour)
		}, "one: dc; nps: (several)"},
		"one device has it in both": {func(w *world) {
			w.device("dc", "lan", dc, "srv-1", 30*day)
			w.device("dc", "lab", dc, "", 30*day)
			w.signIn("nps", "srv-1", dc, hour)
		}, "nps: dc"},
		"somebody else has the address since": {func(w *world) {
			w.device("new", "lan", dc, "dhcp-02", hour)
			w.dhcp("one", "dhcp-02", "lan", dc, 2*day)
		}, "one: (later)"},
		"a switch says that it's its own": {func(w *world) {
			w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'sw', 1, 'infrastructure', 'active', now(), false, now(), now(), now())`)
			w.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, device_id, site_id, address_space_id, name, address) VALUES ('acme', 'gear', 'sw', 'hq', 'lan', 'sw', '192.0.2.1')`)
			w.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) VALUES ('acme', 'gear', 'lan', $1, 1)`, dc)
			w.dhcp("one", "East", "lan", dc, hour)
			w.typed("sw", "router")
		}, "one: (passes on)"},
		"DHCP and sign-ins on one machine":  {func(w *world) { usual(w); w.signIn("nps", "nps-02", dc, hour) }, "one: dc; nps: probably dc"},
		"two DHCP servers from one address": {func(w *world) { usual(w); w.dhcp("two", "dhcp-03", "lan", dc, 2*hour) }, "one: (shared); two: (shared)"},
		"two sign-in servers from one address": {func(w *world) {
			w.device("dc", "lan", dc, "nps-1", 30*day)
			w.signIn("a", "nps-1", dc, hour)
			w.signIn("b", "nps-2", dc, hour)
		}, "a: (shared); b: (shared)"},
		"the same address in two address spaces": {func(w *world) {
			usual(w)
			w.device("lab", "lab", dc, "dhcp-lab", 30*day)
			w.dhcp("two", "dhcp-lab", "lab", dc, hour)
		}, "one: dc; two: lab"},
		"one that was set up anew, and the old one is still there": {func(w *world) { usual(w); w.dhcp("old", "dhcp-01", "lan", dc, 30*day) }, "old: (shared); one: dc"},
		"one that's removed or revoked": {func(w *world) {
			usual(w)
			w.dhcp("gone", "dhcp-01", "lan", dc, hour)
			w.exec(`UPDATE lease_servers SET removed_at = now(), key_hash = NULL WHERE server_id = 'gone'`)
			w.signIn("nps", "dhcp-02", dc, hour)
			w.signIn("revoked", "nps-0", dc, hour)
			w.exec(`UPDATE signin_servers SET key_hash = NULL WHERE server_id = 'revoked'`)
		}, "one: dc; nps: dc"},
		"another organization has the address": {func(w *world) {
			w.dhcp("one", "dhcp-02", "lan", dc, hour)
			w.device("dc", "lan", dc, "dhcp-02", 30*day)
			w.exec(`INSERT INTO organizations (org_id, name) VALUES ('other', 'Other')`)
			w.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash, heard, sent_from) VALUES ('other', 'theirs', 'dhcp-02', 'x', now(), $1)`, dc)
		}, "one: dc"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := &world{T: t, pool: dbtest.New(t).App, now: time.Now().UTC().Truncate(time.Second)}
			w.exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
			w.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'admin', 'admin', 'admin', '$argon2id$')`)
			w.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN'), ('acme', 'lab', 'Lab')`)
			w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
			w.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`)
			w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'office', 'hq', 'lan', 'east', 'attached', '192.0.2.0/24', 'vlan30')`)
			w.exec(`INSERT INTO dhcp_segments (org_id, eye_id, interface) VALUES ('acme', 'east', 'vlan30')`)
			tt.do(w)
			list, err := Find(t.Context(), w.pool, "acme", func(a netip.Addr) bool { return a == netip.MustParseAddr(front) })
			if err != nil {
				t.Fatal(err)
			}
			if name == "it has the server's name" && (len(list) != 1 || list[0].Space != "lan" || list[0].From != netip.MustParseAddr(dc) || !list[0].Heard.Equal(w.ago(hour))) {
				t.Fatalf("wrong source or timestamp for the DHCP list: %v", list)
			}
			var got []string
			for _, s := range list {
				says := s.Device
				if says == "" {
					says = "(" + string(s.Why) + ")"
				} else if !s.Confirmed {
					says = "probably " + says
				}
				if (s.Device == "") != (s.Why != "") || s.Device == "" && s.Confirmed {
					t.Errorf("that doesn't go together: %+v", s)
				}
				got = append(got, s.ID+": "+says)
			}
			if strings.Join(got, "; ") != tt.want {
				t.Errorf("%q, want %q", strings.Join(got, "; "), tt.want)
			}
		})
	}
}
