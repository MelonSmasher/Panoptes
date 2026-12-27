//go:build integration

package api

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"connectrpc.com/connect"
	gocmp "github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// inShort is a brief in one line.
func inShort(b *apiv1.Brief) string {
	if b == nil {
		return "nobody knows it"
	}
	probably := ""
	if b.GetMakerProbable() {
		probably = "probably "
	}
	return fmt.Sprintf("%s, %s%s, %s, %s", b.GetType(), probably, b.GetMaker(), b.GetPerson(), b.GetPersonFullName())
}

func TestIntegrationWhatAListSaysAboutItsDevices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.campus()
	kind := func(device, typ string) {
		f.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', $1, $2, 0.9, 'x', '[]', 1, $3)`, device, typ, noon)
	}
	maker := func(device, value string, probably bool) {
		f.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', $1, 'maker', $2, 0.9, $3, '', '', '[]')`, device, value, probably)
	}
	vendor := func(device, value string) {
		f.exec(`UPDATE device_macs SET vendor = $2 WHERE org_id = 'acme' AND device_id = $1`, device, value)
	}
	kind("phone", "phone")
	maker("phone", "Meridian", false)
	f.mainlyUses("phone", inDomain(2001), `ACME\jane`)
	vendor("tablet", "Corvid Systems")
	kind("laptop", "computer")
	maker("laptop", "Northgate", true)
	vendor("laptop", "Whoever made its network card")
	maker("watch", "Northgate", false)
	f.exec(`INSERT INTO device_fact_choices (org_id, device_id, fact, value, chosen_by, chosen_at) VALUES ('acme', 'watch', 'maker', 'Corvid', 'acme-member', $1)`, noon)
	f.exec(`INSERT INTO directory_computer_sources (org_id, source_id, name, config, secret, enabled) VALUES ('acme', 'ad', 'Office AD', '{}', '\x00', true)`)
	f.exec(`INSERT INTO directory_people (org_id, identity_key, source_id, full_name, asked_at, found_at) VALUES ('acme', $1, 'ad', 'Jane Doe', now(), now())`, inDomain(2001))

	want := map[string]string{
		"phone":  `phone, Meridian, ACME\jane, Jane Doe`,
		"tablet": ", Corvid Systems, , ",
		"laptop": "computer, probably Northgate, , ",
		"watch":  ", Corvid, , ",
		"guest":  "nobody knows it",
		"barn":   "WAP, , , ",
		"":       "nobody knows it",
	}
	for _, who := range []string{"acme-admin", "acme-member"} {
		if who != "acme-admin" {
			want["phone"] = "phone, Meridian, , " // whose it is, only administrators see
		}
		b := f.as(who).devices()
		resp, err := b.ListConnected(t.Context(), connect.NewRequest(&apiv1.ListConnectedRequest{DeviceId: "attic-dev"}))
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, c := range slices.Concat(resp.Msg.GetNow(), resp.Msg.GetLately()) {
			got[c.GetDevice().GetId()] = inShort(c.GetAbout())
		}
		if diff := gocmp.Diff(want, got); diff != "" {
			t.Errorf("an access point, for %s (-want +got):\n%s", who, diff)
		}
		// The same for a port of a switch, which only has those that were there lately.
		sw, err := b.GetSwitch(t.Context(), connect.NewRequest(&apiv1.GetSwitchRequest{DeviceId: "core-dev"}))
		if err != nil {
			t.Fatal(err)
		}
		seen := 0
		for _, p := range sw.Msg.GetPorts() {
			for _, a := range p.GetAttached() {
				if line, ok := want[a.GetDevice().GetId()]; ok {
					seen++
					if got := inShort(a.GetAbout()); got != line {
						t.Errorf("%s on port %s, for %s: %s, want %s", a.GetDevice().GetId(), p.GetName(), who, got, line)
					}
				}
			}
		}
		if seen < 4 {
			t.Errorf("only %d of them are on the switch's ports", seen)
		}
	}
}

// However long the list is, it's one question.
func TestIntegrationAListAsksOnceAboutItsDevices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'd' || i, 1, 'mac', 'active', $1, false, 'hq', $1, $1, $1, $1 FROM generate_series(1, 600) i`, noon)
	f.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) SELECT 'acme', 'd' || i, 'phone', 0.9, 'x', '[]', 1, $1 FROM generate_series(1, 600) i`, noon)
	queries := 0
	cfg := f.pool.Config().ConnConfig.Copy()
	cfg.Tracer = countsQueries{&queries}
	conn, err := pgx.ConnectConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	for _, n := range []int{0, 1, 600} {
		ids := make([]string, 0, 2*n)
		for i := range n {
			ids = append(ids, fmt.Sprintf("d%d", i+1), fmt.Sprintf("d%d", i+1)) // one that's in two VLANs is there twice
		}
		queries = 0
		about, err := inBrief(t.Context(), conn, "acme", ids, true)
		if err != nil {
			t.Fatal(err)
		}
		if len(about) != n || queries != min(n, 1) {
			t.Errorf("for %d devices, it asks %d times, and knows %d", n, queries, len(about))
		}
	}
}
