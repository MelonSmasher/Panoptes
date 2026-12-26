//go:build integration

package api

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
)

// Whoever decides about an answer and finds that nobody can tell, and whoever looks at it again, have to say the same as long as nothing has changed.
// Otherwise it's asked again without end. The worlds are random and small, so that stacks, parts and copies come up a lot.
func TestIntegrationWhatIsUnclearStaysSo(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	now := y.clock.now()
	y.exec(`UPDATE management_networks SET reads_since = $1`, now.Add(-100*24*time.Hour))
	y.there(9, "10.0.0.9", true)
	y.answers("10.0.0.9", engineNo(9))
	over := errors.New("the next world")
	unclear, parts, reasons := 0, 0, map[string]int{}
	for seed := range uint64(300) {
		r := rand.New(rand.NewPCG(seed, 1))
		ago := func(least, most time.Duration) time.Time {
			return now.Add(-least - time.Duration(r.Int64N(int64(most-least))))
		}
		some := func(of int) bool { return r.IntN(of) == 0 }
		made := func(units int) (serials, ports string) {
			var list []int
			for _, u := range r.Perm(6)[:units] {
				list = append(list, u+1)
			}
			if serials, ports = unitsOf(list...); some(6) {
				serials = "{}"
			} else if some(6) {
				ports = "{}"
			}
			return serials, ports
		}
		err := pgx.BeginFunc(t.Context(), y.pool, func(tx pgx.Tx) error {
			exec := func(sql string, args ...any) {
				t.Helper()
				if _, err := tx.Exec(t.Context(), sql, args...); err != nil {
					t.Fatalf("seed %d: %s: %v", seed, sql, err)
				}
			}
			for i, at := range r.Perm(6)[:1+r.IntN(4)] {
				id, ip := db.NewID(), fmt.Sprintf("10.0.0.%d", at+1)
				serials, ports := made(1 + r.IntN(4))
				exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, by_network) VALUES ('acme', $1, $2, $3, 'hq', 'lan', 'east', $4)`, id, fmt.Sprint("known ", i), ip, !some(3))
				exec(`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', $1, 'x', 'v3', 'gear', 'sha256', 'aes128')`, id)
				exec(`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs, engine_id, engine_boots, engine_started_at, identity_at) VALUES ('acme', $1, $2, $2, $3::text::text[], $4::text::macaddr[], $5, 3, $2, $2)`,
					id, now.Add(-90*24*time.Hour), serials, ports, []byte(engineNo(r.IntN(3))))
				exec(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, answered_at) VALUES ('acme', $1, $2)`, id, ago(0, []time.Duration{10 * time.Minute, 72 * time.Hour}[r.IntN(2)]))
				if some(2) {
					exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index) VALUES ('acme', $1, 'lan', $2, 1)`, id, ip)
				}
				if some(2) {
					exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, since, last_started_at, last_completed_at, last_ok, last_error) VALUES ('acme', 'east', 'snmp_interfaces', 'device', $1, $2, $2, $2, false, $3)`,
						id, ago(0, 90*time.Minute), []string{"timeout: nobody", "auth: it turns down the login"}[r.IntN(2)])
				}
				switch {
				case some(5):
					exec(`UPDATE infrastructure_devices SET displaced_at = $2::timestamptz, other_at = CASE WHEN $3::boolean THEN $2::timestamptz END, poller_eye_id = NULL WHERE infrastructure_device_id = $1`, id, ago(0, 72*time.Hour), some(2))
				case some(6):
					exec(`UPDATE infrastructure_devices SET out_of_service_at = $2, poller_eye_id = NULL WHERE infrastructure_device_id = $1`, id, ago(0, 72*time.Hour))
				}
			}
			if !some(3) {
				exec(`INSERT INTO collection_coverage (org_id, eye_id, method, target_kind, target, address_space_id, cidr, since, last_started_at, last_completed_at, last_ok, first_ok_started_at, first_ok_completed_at, last_ok_started_at, last_ok_completed_at)
					VALUES ('acme', 'east', 'engine_discovery', 'range', $1, 'lan', '10.0.0.0/24', $2, $2, $2, true, $2, $2, $2, $2)`, y.id, ago(20*time.Minute, time.Hour))
			}
			// The first one is what's decided. The others have answered, and haven't said yet what they're made of.
			for i := range 1 + r.IntN(3) {
				serials, ports := made(1 + r.IntN(3))
				ip, first, read := "10.0.0.9", ago(10*time.Minute, 72*time.Hour), any(now.Add(-8*time.Minute))
				if i > 0 {
					ip, first, read = fmt.Sprintf("10.0.0.%d", 20+i), ago(0, time.Minute), nil
				}
				own := "{}"
				if some(2) {
					own = "{" + []string{ip, "10.0.0.1," + ip, "10.0.0.2"}[r.IntN(3)] + "}"
				}
				exec(`INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, mac, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at, first_answered_at, answered_at, interfaces_at, addresses_at, units_at, boots, started_at, serial_numbers, port_macs, own_addresses)
					SELECT 'acme', $1, $2, 'lan', $3::text::inet, CASE WHEN $3 = '10.0.0.9' THEN '00:00:5e:00:09:01'::macaddr END, 'east', login_id, entered_at, $4, false, 'trying', $5, $5, $5, $6, $6, $6, 3, $7, $8::text::text[], $9::text::macaddr[], $10::text::inet[] FROM snmp_logins WHERE login_id = $11`,
					db.NewID(), y.id, ip, []byte(engineNo(r.IntN(3))), first, read, first.Add(-time.Hour), serials, ports, own, y.login)
			}
			says := func() (state, all string) {
				t.Helper()
				if err := tx.QueryRow(t.Context(), `SELECT state, concat_ws(', ', state, why, looks_like, judged_as) FROM gear_tries WHERE host(ip) = '10.0.0.9'`).Scan(&state, &all); err != nil {
					t.Fatalf("seed %d: %v", seed, err)
				}
				return state, all
			}
			ctx := context.WithoutCancel(t.Context())
			tender, err := infrastructureService{y.srv}.newTender(ctx, tx, "acme")
			if err != nil {
				return err
			}
			if err := tender.decide(ctx); err != nil {
				return err
			}
			state, before := says()
			if state != "unclear" {
				return over
			}
			m, err := getManagementNetwork(ctx, tx, "acme", y.id)
			if err != nil {
				return err
			}
			n, err := tender.loadGearNetwork(ctx, tx, "acme", m, tender.round)
			if err != nil {
				return err
			}
			list, err := tender.gearIn(ctx, tx, "acme", n)
			if err != nil {
				return err
			}
			for _, f := range list {
				if f.at[0].String() == "10.0.0.9" && f.GetState() == apiv1.GearState_GEAR_STATE_UNCLEAR {
					unclear++
				}
			}
			if err := tender.settle(ctx, n, list); err != nil {
				return err
			}
			if _, after := says(); after != before {
				t.Errorf("seed %d: it was %q, and right after that %q", seed, before, after)
			}
			for _, word := range []string{"set up by hand", "out of service", "more than one", "still answers", "no eye has been able"} {
				if strings.Contains(before, word) {
					reasons[word]++
				}
			}
			if len(tender.devices) > 0 {
				answered, err := tender.answeredTries(ctx, "host(x.ip) = $2", "10.0.0.9")
				if err != nil {
					return err
				}
				for _, k := range knownOnes(tender.devices) {
					if k.MayBePart(answered[0].Facts) {
						parts++
						break
					}
				}
			}
			return over
		})
		if !errors.Is(err, over) {
			t.Fatalf("seed %d: %v", seed, err)
		}
	}
	if unclear < 40 || parts < 15 || len(reasons) < 4 {
		t.Errorf("only %d were unclear, %d of them may be parts of a stack, and the reasons were %v", unclear, parts, reasons)
	}
	t.Logf("%d were unclear, %d of them may be parts of a stack, and the reasons were %v", unclear, parts, reasons)
}
