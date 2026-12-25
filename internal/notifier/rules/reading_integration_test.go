//go:build integration

package rules

import (
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func TestIntegrationPendingPower(t *testing.T) {
	base := dbtest.New(t)
	ctx := t.Context()
	exec := func(sql string) {
		t.Helper()
		if _, err := base.Owner(t).Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO organizations(org_id,name) VALUES('acme','Acme');
 INSERT INTO address_spaces(org_id,address_space_id,name) VALUES('acme','lan','LAN'); INSERT INTO sites(org_id,site_id,name,address_space_id) VALUES('acme','hq','Headquarters','lan');
 INSERT INTO eyes(org_id,site_id,eye_id,name,routed_address_space_id) VALUES('acme','hq','east','East','lan');
 INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen)
 VALUES('acme','ups',1,'mac','active',now(),false,now(),now(),now());
 INSERT INTO single_approvals(org_id,device_id,generation,address_space_id,ip,port,eye_id,login_id,kind,v3)
 VALUES('acme','ups','gen','lan','192.0.2.1',161,'east','meter',2,false);
 INSERT INTO saved_searches(org_id,search_id,name,query,normalized,shared) VALUES('acme','power','Battery','power:battery','power:battery',true);
 INSERT INTO alert_rules(org_id,rule_id,name,search_id,mode,enabled) VALUES('acme','watch','Battery','power','new',true);
 INSERT INTO single_alerts(org_id,device_id,generation,rule_id,states) VALUES('acme','ups','gen','watch','{"[]":{"Active":false,"Pending":true,"Recovery":2}}')`)
	// The poll committed and the process died before the first rule check.
	// Even a failure after the pending bit is cleared must roll it back.
	exec(`ALTER TABLE events ADD CONSTRAINT crash CHECK (type <> 'rule.matched')`)
	now := time.Now()
	check := func() error { return (&Runner{Pool: base.App, Now: func() time.Time { return now }}).Check(ctx) }
	if check() == nil {
		t.Fatal("missing simulated failure")
	}
	exec(`ALTER TABLE events DROP CONSTRAINT crash`)
	for range 2 {
		now = now.Add(3 * time.Minute)
		if err := check(); err != nil {
			t.Fatal(err)
		}
	}
	var n, count int
	if err := base.Seen.QueryRow(ctx, `SELECT matches,(SELECT count(*) FROM events WHERE type='rule.matched') FROM alert_rules WHERE rule_id='watch'`).Scan(&count, &n); err != nil || n != 1 || count != 0 {
		t.Fatal(err, n, count)
	}
}

func TestIntegrationReadingSilence(t *testing.T) {
	base := dbtest.New(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := base.Owner(t).Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO organizations(org_id,name) VALUES('acme','Acme');
 INSERT INTO address_spaces(org_id,address_space_id,name) VALUES('acme','lan','LAN');
 INSERT INTO sites(org_id,site_id,name,address_space_id) VALUES('acme','hq','Headquarters','lan');
 INSERT INTO eyes(org_id,site_id,eye_id,name,routed_address_space_id) VALUES('acme','hq','east','East','lan');
 INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen)
 VALUES('acme','ups',1,'mac','active',now(),false,now(),now(),now());
 INSERT INTO single_approvals(org_id,device_id,generation,address_space_id,ip,port,eye_id,login_id,kind,v3,last_read_at)
 VALUES('acme','ups','gen','lan','192.0.2.1',161,'east','meter',2,false,now()-interval '1 hour');
 INSERT INTO saved_searches(org_id,search_id,name,query,normalized,shared) VALUES('acme','stale','Late','snmp:stale','snmp:stale',true);
 INSERT INTO alert_rules(org_id,rule_id,name,search_id,mode,enabled,repeat_every) VALUES('acme','watch','Late','stale','every_time',true,interval '1 hour')`)
	r := Runner{Pool: base.App, Now: func() time.Time { return now }}
	check := func(want int) {
		t.Helper()
		if err := r.Check(ctx); err != nil {
			t.Fatal(err)
		}
		var got int
		if err := base.Seen.QueryRow(ctx, `SELECT count(*) FROM events WHERE type='rule.matched'`).Scan(&got); err != nil || got != want {
			t.Fatalf("at %v got %d want %d: %v", now, got, want, err)
		}
	}
	check(0)
	var problem string
	if err := base.Seen.QueryRow(ctx, "SELECT problem FROM alert_rules").Scan(&problem); err != nil || problem != "Waiting for readings to catch up" {
		t.Error(problem, err)
	}
	now = now.Add(3 * time.Minute)
	exec(`INSERT INTO single_caught_up VALUES(true,$1,$1)`, now)
	check(0)
	// Ingest catches up with the backlog. A single missing minute is harmless.
	exec(`UPDATE single_approvals SET last_read_at=$1`, now)
	tick := func(d time.Duration, want int) {
		t.Helper()
		now = now.Add(d)
		exec("UPDATE single_caught_up SET seen=$1", now)
		check(want)
	}
	tick(2*time.Minute, 0)
	tick(8*time.Minute, 1)
	tick(58*time.Minute, 1)
	tick(2*time.Minute, 2)
	exec(`UPDATE single_approvals SET last_read_at=$1`, now)
	tick(2*time.Minute, 2)
	tick(8*time.Minute, 3)
	exec("UPDATE single_approvals SET kind=1,last_read_at=$1", now)
	tick(2*time.Minute, 3)
	tick(75*time.Minute, 3)
	tick(23*time.Hour, 4)
	tick(2*time.Hour, 4)
	// In once mode a printer switched off every night must not alert daily.
	exec("UPDATE alert_rules SET mode='new'")
	tick(2*time.Minute, 5)
	readFor := func(hours int, want int) {
		for range hours {
			exec("UPDATE single_approvals SET last_read_at=$1", now)
			tick(time.Hour, want)
		}
	}
	readFor(12, 5)
	tick(12*time.Hour, 5)
	readFor(13, 5)
	tick(11*time.Hour, 5)
	readFor(25, 5)
	tick(75*time.Minute, 6)
}
