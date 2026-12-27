//go:build integration

package api

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// building is one way in which the switches of a building are read, and so how they come back.
type building struct {
	name string
	// seen says that an eye sees their MAC addresses, and network that their management network has found them and looks for them.
	seen, network bool
	// others is how many more are out of service, silent, and haven't been asked for a day when the building is back.
	others int
	// within is how long it may take until the last one is back, once an eye has noticed the first.
	within time.Duration
}

// A building is cut off for 16 days, and shares its network with switches that still answer. Its 25 switches go out of service together, and once the
// connection is back, each of them is read again as the device that it was. Nobody does anything for that, and people get one message about each.
func TestIntegrationABuildingComesBack(t *testing.T) {
	t.Parallel()
	for _, b := range []building{
		{name: "set up by hand, and an eye sees their MAC addresses", seen: true, within: time.Hour},
		{name: "set up by hand, behind a router", within: time.Hour},
		{name: "set up by hand, behind a router, and many others are due", within: time.Hour, others: 60},
		{name: "found by their network", network: true, within: 10 * time.Minute},
	} {
		t.Run(b.name, func(t *testing.T) {
			t.Parallel()
			b.play(t)
		})
	}
}

func (b building) play(t *testing.T) {
	const many = 25
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App, withKey(t), keepsSecrets(t), readsGear)
	super, err := pgx.Connect(t.Context(), d.SuperURL)
	if err != nil {
		t.Fatal(err)
	}
	defer super.Close(context.WithoutCancel(t.Context())) //nolint:errcheck // it's over then
	var ids []string
	f, _, old, spare, witness, _ := retirementSetup(t, f, func(add func(string, string, *apiv1.SnmpAccess) string) {
		login := call(t, f.as("acme-admin").infrastructure().CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Building", Access: longV3()}).GetLogin().GetLoginId()
		if b.network {
			f.exec(`INSERT INTO management_networks(org_id,management_network_id,site_id,address_space_id,cidr,asks,reads_since) VALUES('acme','building','hq','lan','192.0.2.0/24',true,now()-interval '60 days')`)
			f.exec(`INSERT INTO management_network_eyes(org_id,management_network_id,eye_id) VALUES('acme','building','east')`)
			f.exec(`INSERT INTO management_network_logins(org_id,management_network_id,login_id,place) VALUES('acme','building',$1,0)`, login)
		}
		for n := range many {
			id := add(fmt.Sprintf("Closet %d", n+1), fmt.Sprintf("192.0.2.%d", 100+n), takes(login))
			ids = append(ids, id)
			device := fmt.Sprintf("closet-%d", n+1)
			f.device("acme", device, "active")
			f.exec(`UPDATE devices SET notes=$2 WHERE device_id=$1`, device, "Key number "+fmt.Sprint(n))
			f.exec(`UPDATE infrastructure_devices SET device_id=$2,by_network=$3 WHERE infrastructure_device_id=$1`, id, device, b.network)
		}
	})
	f.exec(`UPDATE organizations SET gear_silent_weeks=2 WHERE org_id='acme'`)
	f.exec(`UPDATE infrastructure_state SET answered_at=now(),read_here_at=now() WHERE infrastructure_device_id IN ($1,$2,$3)`, old, spare, witness)
	f.exec(`UPDATE infrastructure_state SET read_here_days=datemultirange(daterange((now() AT TIME ZONE 'UTC')::date-14,(now() AT TIME ZONE 'UTC')::date,'[]')) WHERE infrastructure_device_id=$1`, witness)

	number := func(sql string, args ...any) (n int) {
		t.Helper()
		if err := f.pool.QueryRow(t.Context(), sql, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return n
	}
	// What there is about each of them, apart from when it was read and by whom.
	entries := func() string {
		t.Helper()
		var all string
		if err := f.pool.QueryRow(t.Context(), `SELECT string_agg(concat_ws(' | ',d.infrastructure_device_id,d.name,d.address,d.site_id,d.device_id,v.notes,s.login_id,s.version,d.by_network,h.serials), E'\n' ORDER BY d.infrastructure_device_id)
			FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id,infrastructure_device_id) LEFT JOIN devices v ON v.org_id=d.org_id AND v.device_id=d.device_id
			LEFT JOIN LATERAL (SELECT string_agg(array_to_string(serial_numbers,',')||' '||array_to_string(port_macs,','),';' ORDER BY first_at) AS serials FROM infrastructure_hardware h WHERE h.infrastructure_device_id=d.infrastructure_device_id) h ON true WHERE d.infrastructure_device_id NOT LIKE 'gone-%'`).Scan(&all); err != nil {
			t.Fatal(err)
		}
		return all
	}
	messages := func(cause string) (each []int) {
		t.Helper()
		for _, e := range call(t, f.as("acme-admin").events().ListEvents, &apiv1.ListEventsRequest{Types: []string{"gear.question"}}).GetEvents() {
			if q := e.GetGearQuestion(); q.GetCause() == cause {
				each = append(each, int(q.GetTotal()))
			}
		}
		slices.Reverse(each)
		return each
	}

	// The server goes by the database's clock here, so time goes by in that everything stored gets older.
	var older []string
	rows, err := super.Query(t.Context(), `SELECT c.table_name, string_agg(format('%I=%I-$1::interval',c.column_name,c.column_name),',')
		FROM information_schema.columns c JOIN information_schema.tables b USING (table_schema,table_name)
		WHERE c.table_schema='public' AND b.table_type='BASE TABLE' AND c.data_type='timestamp with time zone' AND c.is_generated='NEVER'
			AND (c.table_name LIKE 'infrastructure\_%' OR c.table_name IN ('gear_daily','gear_tries','gear_told','gear_pauses','engine_answers','bindings','gear_back','address_probes','snmp_logins','management_networks')) GROUP BY 1 ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var table, set string
		if err := rows.Scan(&table, &set); err != nil {
			t.Fatal(err)
		}
		older = append(older, "UPDATE "+table+" SET "+set)
	}
	if err := rows.Err(); err != nil || len(older) < 8 {
		t.Fatalf("%q: %v", older, err)
	}
	var asked time.Duration // since the net was asked, which is once an hour
	back := false
	round := func(step time.Duration) {
		t.Helper()
		for _, sql := range older {
			if _, err := super.Exec(t.Context(), sql, step); err != nil {
				t.Fatalf("%s: %v", sql, err)
			}
		}
		if asked += step; asked >= netEvery {
			f.srv.netAsked.Delete("acme")
			asked = 0
		}
		f.clock.advance(time.Since(f.clock.now()))
		if err := f.srv.checkReturns(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := f.srv.TendGear(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !back {
			return
		}
		if !b.seen && !b.network { // behind a router, a sweep hears who answers
			f.exec(`INSERT INTO address_probes(org_id,address_space_id,ip,tcp_port,answered_at) SELECT org_id,address_space_id,address,0,now() FROM infrastructure_devices WHERE name LIKE 'Closet %'
				ON CONFLICT (org_id,address_space_id,ip) DO UPDATE SET answered_at=now() WHERE address_probes.answered_at<now()-interval '30 minutes'`)
		}
		// The eye has its answer within the minute, and the server decides in its next round.
		f.exec(`UPDATE gear_daily g SET system_at=now(),interfaces_at=now(),serial_numbers=h.serial_numbers,port_macs=h.port_macs FROM infrastructure_hardware h
			WHERE h.infrastructure_device_id=g.infrastructure_device_id AND NOT g.closed AND g.last_version IS NULL AND h.infrastructure_device_id NOT LIKE 'gone-%'`)
		f.exec(`UPDATE gear_tries t SET answered_at=now(),system_name='back',boots=4,started_at=now()-interval '1 hour',units_at=now(),interfaces_at=now(),addresses_at=now(),serial_numbers=h.serial_numbers,port_macs=h.port_macs,own_addresses=ARRAY[t.ip]
			FROM infrastructure_devices d JOIN infrastructure_hardware h USING (org_id,infrastructure_device_id) WHERE d.address=t.ip AND t.state='trying' AND t.answered_at IS NULL`)
	}
	const out = `SELECT count(*) FROM infrastructure_devices WHERE out_of_service_at IS NOT NULL AND infrastructure_device_id NOT LIKE 'gone-%'`
	const open = `SELECT count(*) FROM gear_daily WHERE NOT closed`

	before := entries()
	if err := f.srv.retireGear(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n, told := number(out), messages("retired"); n != many || !slices.Equal(told, []int{many}) {
		t.Fatalf("%d are out of service, and people were told %v, want %d in one message", n, told, many)
	}
	for range 2 * 24 * 6 {
		round(10 * time.Minute)
	}
	if n := number(out); n != many {
		t.Fatalf("%d are out of service while the building is cut off", n)
	}
	// It takes longest if all of them were asked in vain just before.
	for n, was := 0, 0; !b.network && (was == 0 || n > 0) && !t.Failed(); {
		was = max(was, n)
		round(10 * time.Minute)
		n = number(open)
	}

	if b.others > 0 {
		f.goneToo(ids[0], b.others)
	}
	back = true
	if b.seen {
		f.exec(`INSERT INTO bindings (org_id,binding_id,address_space_id,ip,mac,device_id,generation,opened_at,last_bound,last_observed,last_confirmed_alive,source_interval,sources)
			SELECT 'acme','back '||d.infrastructure_device_id,'lan',d.address,h.port_macs[1],d.device_id,1,now(),now(),now(),now(),'15 minutes',jsonb_build_array(jsonb_build_object('method','arp_sweep','reporter','east','first',now(),'last',now()))
			FROM infrastructure_devices d JOIN infrastructure_hardware h USING (org_id,infrastructure_device_id) WHERE d.out_of_service_at IS NOT NULL`)
	}
	if b.network {
		f.exec(`INSERT INTO engine_answers(org_id,address_space_id,ip,eye_id,engine_id,boots,started_at,first_at,answered_at)
			SELECT 'acme','lan',d.address,'east',h.engine_id,4,now()-interval '1 hour',now(),now() FROM infrastructure_devices d JOIN infrastructure_hardware h USING (org_id,infrastructure_device_id) WHERE d.out_of_service_at IS NOT NULL`)
	}
	var took time.Duration
	var course []string
	for left := many; left > 0 && took < 30*time.Hour; {
		step := time.Minute
		if took >= 2*time.Hour {
			step = 10 * time.Minute
		}
		round(step)
		took += step
		if n := number(out); n != left {
			course = append(course, fmt.Sprintf("%d after %v", left-n, took))
			left = n
		}
	}
	if told := messages("returned"); len(told) > 0 {
		t.Errorf("people were told about %v before the last one was back", told)
	}
	for range 13 {
		round(time.Minute)
	}
	told := messages("returned")
	t.Logf("back were %s; people were told in messages about %v", strings.Join(course, ", "), told)
	if !slices.Equal(told, []int{many}) {
		t.Errorf("people were told about %v, want one message about all %d", told, many)
	}
	if took > b.within {
		t.Errorf("it has taken %v until the last one was back, want %v at most", took, b.within)
	}
	if after := entries(); after != before {
		t.Errorf("they aren't the entries that they were:\n%s\n\nand they were\n%s", after, before)
	}
	for n, id := range ids {
		requireBack(t, f, id, fmt.Sprintf("Closet %d", n+1), fmt.Sprintf("192.0.2.%d", 100+n))
	}
}

// goneToo adds others that went out of service by themselves a day ago or more, gone-1 and so on at 192.0.2.131 and on, read like the switch with that ID.
func (f *fixture) goneToo(like string, n int) {
	f.t.Helper()
	for _, sql := range []string{
		`INSERT INTO infrastructure_devices(org_id,infrastructure_device_id,name,address,site_id,address_space_id,poller_eye_id) SELECT d.org_id,'gone-'||n,'Gone '||n,'192.0.2.130'::inet+n,d.site_id,d.address_space_id,'east' FROM infrastructure_devices d, generate_series(1,$2::int) n WHERE d.infrastructure_device_id=$1`,
		`INSERT INTO infrastructure_snmp(org_id,infrastructure_device_id,port,version,username,auth_protocol,priv_protocol,credentials,engine_id) SELECT s.org_id,'gone-'||n,s.port,s.version,s.username,s.auth_protocol,s.priv_protocol,s.credentials,convert_to('gone-'||n,'UTF8') FROM infrastructure_snmp s, generate_series(1,$2::int) n WHERE s.infrastructure_device_id=$1`,
		`INSERT INTO infrastructure_hardware(org_id,infrastructure_device_id,first_at,last_at,engine_id,serial_numbers) SELECT s.org_id,'gone-'||n,now()-interval '90 days',now()-interval '60 days',convert_to('gone-'||n,'UTF8'),ARRAY['GONE'||n] FROM infrastructure_snmp s, generate_series(1,$2::int) n WHERE s.infrastructure_device_id=$1`,
	} {
		f.exec(sql, like, n)
	}
	f.exec(`UPDATE infrastructure_devices SET out_of_service_at=now()-interval '26 hours',retired_after=14,way_back=true,way_back_since=now()-interval '26 hours' WHERE infrastructure_device_id LIKE 'gone-%'`)
}
