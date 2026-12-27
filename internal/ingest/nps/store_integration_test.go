//go:build integration

package nps

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func setup(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := dbtest.New(t).App
	_, err := pool.Exec(t.Context(), `INSERT INTO organizations(org_id,name) VALUES('acme','Example');
 INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen)
 SELECT 'acme',id,1,'mac','active',now(),false,now(),now(),now() FROM unnest(ARRAY['a','b']) id;
 INSERT INTO device_macs(org_id,mac,device_id) VALUES('acme','02:00:5e:00:53:01','a'),('acme','02:00:5e:00:53:02','b');
 INSERT INTO signin_servers(org_id,server_id,name,key_hash) VALUES('acme','one','One','one'),('acme','two','Two','two')`)
	if err != nil {
		t.Fatal(err)
	}
	return pool
}
func sample(at time.Time) Record { return sampleRecord(at) }
func post(t *testing.T, records ...Record) Post {
	p := Post{Oldest: time.Now().Add(-day)}
	for _, r := range records {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		p.Records = append(p.Records, b)
	}
	return p
}

// Import does what the handler does with a post, without anything from the posts before it.
func Import(ctx context.Context, pool *pgxpool.Pool, hash string, p Post, now time.Time) (Answer, error) {
	return NewImporter(pool).Import(ctx, hash, p, now)
}

func TestIntegrationSignInStore(t *testing.T) {
	pool := setup(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	exec := func(sql string) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	read := func(id string) []SignIn {
		t.Helper()
		a, err := Device(ctx, pool, "acme", id)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	send := func(key string, records ...Record) {
		t.Helper()
		if a, err := Import(ctx, pool, key, post(t, records...), now); err != nil || a.Accepted != len(records) {
			t.Fatalf("%+v %v", a, err)
		}
	}
	first := sample(now.Add(-3 * day))
	next := sample(now) // Same number after clearing the log.
	other := next
	other.Number = 2
	other.Account = `EXAMPLE\lee`
	other.SID += "2"
	other.MAC = "02:00:5e:00:53:02"
	computer := next
	computer.Account = `EXAMPLE\PC-042$`
	computer.Number = 3
	computer.SID += "3"
	hint := next
	hint.Event = 6273
	hint.Host = "host/PC-042.example.net"
	hint.Number = 4
	old := next
	old.At = now.Add(100 * time.Nanosecond)
	old.Account = `EXAMPLE\sam2`
	records := []Record{first, next, other, computer, hint, old}
	send("one", records...)
	send("one", records...)
	want := read("a")
	if len(want) != 3 || want[0].Account != old.Account || want[0].Days != 2 {
		t.Fatalf("%+v", want)
	}
	var total int
	if err := pool.QueryRow(ctx, "SELECT sum(total) FROM signin_days").Scan(&total); err != nil || total != 6 {
		t.Fatal(total, err)
	}
	slices.Reverse(records)
	send("two", records...)
	exec("DELETE FROM signin_servers WHERE server_id='one'")
	if got := read("a"); !reflect.DeepEqual(got, want) {
		t.Fatal(got, want)
	}
	exec("UPDATE device_macs SET device_id='a' WHERE device_id='b'")
	if len(read("a")) != 4 || len(read("b")) != 0 {
		t.Fatal("merge")
	}
	exec("UPDATE device_macs SET device_id='b' WHERE mac='02:00:5e:00:53:02'")
	if len(read("a")) != 3 || len(read("b")) != 1 {
		t.Fatal("undo")
	}
	exec("INSERT INTO device_macs(org_id,mac,device_id,address_space_id) VALUES('acme','02:00:5e:00:53:01','b','other')")
	next.Number = 10
	send("two", next)
	if len(read("a")) != 0 || len(read("b")) != 1 {
		t.Fatal("clone")
	}
	exec("DELETE FROM device_macs WHERE address_space_id='other'; UPDATE devices SET visitor_since=now() WHERE device_id='a'")
	exec("DELETE FROM signin_taken")
	next.Number++
	send("two", next)
	if len(read("a")) != 0 {
		t.Fatal("visitor")
	}
	// What a visitor does isn't stored, but that something is missing is.
	var marks int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM signin_taken WHERE mac='02:00:5e:00:53:01' AND skipped_at IS NOT NULL AND taken_at IS NULL").Scan(&marks); err != nil || marks != 1 {
		t.Fatal("a visitor's mark", marks, err)
	}
	exec("UPDATE devices SET visitor_since=NULL; DELETE FROM device_macs WHERE device_id='a'")
	next.Number++
	send("two", next)
	exec("INSERT INTO device_macs(org_id,mac,device_id) VALUES('acme','02:00:5e:00:53:01','a')")
	if err := Maintain(ctx, pool, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "SELECT sum(total) FROM signin_days").Scan(&total); err != nil || total != 7 {
		t.Fatal(total, err)
	}
	exec("UPDATE signin_days SET day=day-91,first_at=first_at-interval '91 days',last_at=last_at-interval '91 days'")
	if err := Maintain(ctx, pool, now); err != nil {
		t.Fatal(err)
	}
	// People's days go by count, see package whose. Those of computers and refused names go by age.
	var people, others int
	if err := pool.QueryRow(ctx, "SELECT count(*) FILTER (WHERE kind='person'), count(*) FILTER (WHERE kind<>'person') FROM signin_days").Scan(&people, &others); err != nil || people == 0 || others != 0 {
		t.Fatal(people, others, err)
	}
}

// If the clock jumps ahead, nobody's sign-ins are old because of it. Once the date is right, those of computers go by age, and those of
// people don't.
func TestIntegrationSignInsAndAClockThatJumps(t *testing.T) {
	db := dbtest.New(t)
	ctx := t.Context()
	exec := func(sql string) {
		t.Helper()
		if _, err := db.Owner(t).Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO organizations(org_id,name) VALUES('acme','Example');
 INSERT INTO signin_servers(org_id,server_id,name,key_hash) VALUES('acme','one','One','one');
 INSERT INTO signin_days(org_id,server_id,mac,kind,identity_key,policy,day,first_at,last_at,total,number,ticks,account,nas,nas_address,port,authentication,provider)
 SELECT 'acme','one','02:00:5e:00:53:01',kind,kind,'',(now() AT TIME ZONE 'UTC')::date-120,now()-interval '120 days',now()-interval '120 days',1,1,1,kind,'','','','','' FROM unnest('{person,computer,hint}'::text[]) kind;
 INSERT INTO signin_refusals(org_id,server_id,day,mac,kind,identity_key,account,reason,code,nas,nas_address,port,wifi,nas_port,first_at,last_at,total)
 VALUES('acme','one',(now() AT TIME ZONE 'UTC')::date-120,'02:00:5e:00:53:01','unknown','','','wrong password',0,'','','Wi-Fi','',0,now()-interval '120 days',now()-interval '120 days',1)`)
	for _, c := range []struct{ what, clock, want string }{
		{"while there's doubt", `UPDATE clock_state SET trusted=(now() AT TIME ZONE 'UTC')::date-120,last=(now() AT TIME ZONE 'UTC')::date,watched=1,skipped=119,person=true`, "computer hint person refusal"},
		{"once the date is right", `SELECT clock_right((now() AT TIME ZONE 'UTC')::date)`, "person"},
	} {
		exec(c.clock)
		if err := Maintain(ctx, db.App, time.Now()); err != nil {
			t.Fatal(err)
		}
		var left string
		if err := db.App.QueryRow(ctx, "SELECT coalesce(string_agg(kind,' ' ORDER BY kind),'') FROM (SELECT kind FROM signin_days UNION ALL SELECT 'refusal' FROM signin_refusals) x").Scan(&left); err != nil || left != c.want {
			t.Errorf("%s, there's %q, want %q: %v", c.what, left, c.want, err)
		}
	}
}

func TestIntegrationSignInRate(t *testing.T) {
	pool := setup(t)
	now := time.Now().UTC()
	var records []Record
	for i := range 100 {
		r := sample(now)
		r.Number = int64(i + 1)
		records = append(records, r)
	}
	for range 50 {
		if _, err := Import(t.Context(), pool, "one", post(t, records...), now); err != nil {
			t.Fatal(err)
		}
		for i := range records {
			records[i].Number += 100
		}
	}
	records[0].Number = 1
	if _, err := Import(t.Context(), pool, "one", post(t, records[0]), now); err != nil {
		t.Errorf("duplicate charged at limit: %v", err)
	}
	records[0].Number = 5001
	for _, c := range []struct {
		key  string
		at   time.Time
		want error
	}{{"one", now.Add(59 * time.Second), errBusy}, {"two", now, nil}, {"one", now.Add(time.Minute), nil}} {
		if _, err := Import(t.Context(), pool, c.key, post(t, records[0]), c.at); !errors.Is(err, c.want) {
			t.Fatal(err, c.want)
		}
	}
}

func TestIntegrationSignInPost(t *testing.T) {
	pool := setup(t)
	now := time.Now().UTC()
	if _, err := pool.Exec(t.Context(), "UPDATE signin_servers SET key_hash=$1 WHERE server_id='one'", Hash("nps_example")); err != nil {
		t.Fatal(err)
	}
	send := func(body []byte, want int) string {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), "POST", "/", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer nps_example")
		w := httptest.NewRecorder()
		Handler(NewImporter(pool), func(string, string) func(error) { return func(error) {} }, nil)(w, req)
		if w.Code != want {
			t.Fatal(w.Code, want)
		}
		return w.Body.String()
	}
	send(make([]byte, 65537), 413)
	b, _ := json.Marshal(post(t, make([]Record, 101)...))
	send(b, 400)
	vpn := sample(now)
	vpn.Port = "Virtual"
	bad := sample(now)
	bad.Account = "02005e005301"
	refused := sample(now)
	refused.Event = 6273
	refused.Host = "sam"
	p := post(t, sample(now), vpn, bad, refused, sample(now.Add(-8*day)), sample(now.Add(2*time.Hour)))
	p.Records = append(p.Records, json.RawMessage("false"))
	p.Gap = &Gap{now.Add(-3 * day), now.Add(-day)}
	b, _ = json.Marshal(p)
	if got := send(b, 200); got != "{\"accepted\":1,\"refused\":6}\n" {
		t.Fatal(got)
	}
	clock = func() time.Time { return now }
	t.Cleanup(func() { clock = time.Now })
	var logs bytes.Buffer
	okKey := map[string]func(error){Hash("nps_example"): func(error) {}, Hash("nps_unknown"): func(error) {}}
	h := Handler(NewImporter(pool), func(k, _ string) func(error) { return okKey[k] }, slog.New(slog.NewTextHandler(&logs, nil)))
	run := func(tok, ip, body string, want int) {
		r := httptest.NewRequestWithContext(t.Context(), "POST", "/", bytes.NewBufferString(body))
		r.RemoteAddr, r.Header = ip, map[string][]string{"Authorization": {"Bearer " + tok}}
		w := httptest.NewRecorder()
		if h(w, r); w.Code != want {
			t.Fatalf("%d != %d (%s)", w.Code, want, logs.String())
		}
	}
	ps51 := fmt.Sprintf(`{"Records":[],"Gap":{},"Oldest":%q}`, now.Add(-time.Hour).Format(time.RFC3339Nano))
	run("nps_example", "192.0.2.50:1", ps51, 200)
	for i := range 100 {
		run(fmt.Sprintf("nps_fake_%d", i), "192.0.2.50:2", `{bad`, 400)
	}
	run("nps_example", "[2001:db8:1:2::1]:1", fmt.Sprintf(`{"Records":[{"Account":"EXAMPLE\\sam"}],"Gap":{"Since":%q},"Oldest":%q}`, now.Add(-time.Hour).Format(time.RFC3339), now.Add(-time.Hour).Format(time.RFC3339)), 400)
	run("nps_example", "[2001:db8:1:2::2]:2", `{bad`, 400)
	run("nps_other", "192.0.2.51:1", ps51, 429)
	for i := range 23 {
		run("nps_unknown", fmt.Sprintf("192.0.2.%d:1", 100+i), ps51, 401)
	}
	var gaps int
	err := pool.QueryRow(t.Context(), "SELECT count(*) FROM signin_gaps").Scan(&gaps)
	now = now.Add(time.Minute)
	pool.Close()
	run("nps_example", "192.0.2.50:5", ps51, 503)
	if out := logs.Bytes(); err != nil || gaps != 1 || bytes.Count(out, []byte("\n")) != 22 || !bytes.Contains(out, []byte("reason=coverage")) || !bytes.Contains(out, []byte("reason=throttled")) || !bytes.Contains(out, []byte(`reason="bad JSON"`)) || !bytes.Contains(out, []byte(`reason="unknown key"`)) || !bytes.Contains(out, []byte("reason=database")) || !bytes.Contains(out, []byte("2001:db8:1:2::/64")) || bytes.Contains(out, []byte("nps_")) || bytes.Contains(out, []byte("sam")) {
		t.Fatalf("gaps=%d err=%v logs(%d)=%s", gaps, err, bytes.Count(out, []byte("\n")), out)
	}
}

func TestIntegrationSignInLimits(t *testing.T) {
	pool := setup(t)
	ctx := t.Context()
	now := time.Now().UTC()
	if _, err := pool.Exec(ctx, `UPDATE signin_servers SET budget_day=$1,new_people=$2 WHERE server_id='one'`, now, newPeople-1); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO signin_waiting SELECT 'acme','one','02:00:5e:00:53:03',now()+interval '1 day',n,n,'{}' FROM generate_series(1,19999) n`); err != nil {
		t.Fatal(err)
	}
	a := sample(now)
	b := a
	b.Number++
	b.SID += "1"
	c := a
	c.MAC = "02:00:5e:00:53:04"
	c.Number = 3
	d := c // somebody else, or it would be added to the one before
	d.Number++
	d.SID += "1"
	if result, err := Import(ctx, pool, "one", post(t, a, b, c, d), now); err != nil || result.Accepted != 4 {
		t.Fatal(result, err)
	}
	var waiting, stored int
	if err := pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM signin_waiting),(SELECT count(*) FROM signin_days)").Scan(&waiting, &stored); err != nil || waiting != 20000 || stored != 1 {
		t.Fatal(waiting, stored, err)
	}
	if _, err := pool.Exec(ctx, "UPDATE signin_waiting SET expires=expires-interval '25 hours'"); err != nil {
		t.Fatal(err)
	}
	if err := Maintain(ctx, pool, now); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM signin_waiting").Scan(&waiting); err != nil || waiting != 0 {
		t.Fatal(waiting, err)
	}
}

// A sign-in that waits for a device in vain, and one whose device somebody deletes while it's being filed, have reached no limit.
func TestIntegrationSignInWithoutADeviceIsNoLimit(t *testing.T) {
	pool := setup(t)
	ctx := t.Context()
	now := time.Now().UTC()
	none := func(what string) {
		t.Helper()
		var waiting, limited int
		if err := pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM signin_waiting),(SELECT count(*) FROM signin_servers WHERE limited_at IS NOT NULL)").Scan(&waiting, &limited); err != nil || waiting != 0 || limited != 0 {
			t.Errorf("%s: %d still wait, %d servers have reached a limit, %v", what, waiting, limited, err)
		}
	}
	a := sample(now)
	a.MAC = "02:00:5e:00:53:04"
	wait := func() {
		t.Helper()
		a.Number++
		if result, err := Import(ctx, pool, "one", post(t, a), now); err != nil || result.Accepted != 1 {
			t.Fatal(result, err)
		}
	}
	wait()
	if _, err := pool.Exec(ctx, "UPDATE signin_waiting SET expires=expires-interval '25 hours'"); err != nil {
		t.Fatal(err)
	}
	if err := Maintain(ctx, pool, now); err != nil {
		t.Fatal(err)
	}
	none("it has waited for a day")

	wait()
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		w := writer{Tx: tx, org: "acme", server: "one", now: now}
		if err := w.batch(ctx, []Record{a}, nil, false); err != nil {
			return err
		}
		if w.discarded != 1 {
			t.Errorf("%d are left out", w.discarded)
		}
		return w.finish(ctx, 0, 0, nil, netip.Addr{})
	}); err != nil {
		t.Fatal(err)
	}
	none("its device is gone")
}

func TestIntegrationSignInLostReply(t *testing.T) {
	pool := setup(t)
	ctx := t.Context()
	if _, err := pool.Exec(ctx, "UPDATE signin_servers SET key_hash=$1 WHERE server_id='one'", Hash("nps_example")); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(post(t, sample(time.Now().UTC())))
	for attempt := range 2 {
		req := httptest.NewRequestWithContext(t.Context(), "POST", "/", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer nps_example")
		w := httptest.NewRecorder()
		Handler(NewImporter(pool), func(string, string) func(error) { return func(error) {} }, nil)(w, req)
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
		if attempt == 0 {
			// A proxy loses the upstream answer after commit and sends 503 instead.
			w = httptest.NewRecorder()
			w.WriteHeader(503)
		}
		if w.Code == 200 {
			break
		}
	}
	var count int
	if err := pool.QueryRow(ctx, "SELECT sum(total) FROM signin_days").Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
}

func TestIntegrationSignInReview(t *testing.T) {
	t.Run("limits", checkLimits)
	pool := setup(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	count := func(sql string, want int) {
		t.Helper()
		var got int
		if err := pool.QueryRow(ctx, sql).Scan(&got); err != nil || got != want {
			t.Errorf("%s = %d, want %d (%v)", sql, got, want, err)
		}
	}
	exec("INSERT INTO signin_posts VALUES ('acme','one',$1,4999)", now)
	if _, err := Import(ctx, pool, "one", post(t), now); err != nil {
		t.Fatal(err)
	}
	if _, err := Import(ctx, pool, "one", post(t), now); !errors.Is(err, errBusy) {
		t.Errorf("empty post did not cost one: %v", err)
	}
	exec(`INSERT INTO signin_gaps SELECT 'acme','two',now()-n*interval '1 hour',now()-n*interval '1 hour'+interval '1 minute' FROM generate_series(1,200) n`)
	p := post(t)
	p.Gap = &Gap{now.Add(-2 * time.Minute), now.Add(-time.Minute)}
	if _, err := Import(ctx, pool, "two", p, now); err != nil {
		t.Fatal(err)
	}
	count("SELECT count(*) FROM signin_gaps", 100)
	for _, invalid := range []Post{
		{Oldest: now, Gap: &Gap{now, now.Add(11 * time.Minute)}},
		{Oldest: now, Gap: &Gap{now.Add(-91 * day), now}},
		{Oldest: now.Add(11 * time.Minute)},
		{Oldest: now.Add(-91 * day)},
	} {
		if _, err := Import(ctx, pool, "two", invalid, now); err == nil {
			t.Errorf("took invalid span %+v", invalid)
		}
	}
	exec("UPDATE devices SET visitor_since=now(),known=true WHERE device_id='a'")
	if _, err := Import(ctx, pool, "two", post(t, sample(now)), now); err != nil {
		t.Fatal(err)
	}
	got, err := Device(ctx, pool, "acme", "a")
	if err != nil || len(got) != 1 {
		t.Errorf("kept device lost its sign-ins: %v %v", got, err)
	}
	count("SELECT count(*) FROM pg_views WHERE viewname='signin_latest'", 0)
}

func TestSignInAccountForms(t *testing.T) {
	for _, c := range []struct {
		name     string
		computer bool
		want     string
	}{
		{`EXAMPLE\sam`, false, "person"}, {"sam@example.net", false, "person"},
		{"EXAMPLE/People/sam", false, "person"}, {"example.net/People/sam", false, "person"}, {"example.net/Computers/PC-042", true, "computer"},
		{`EXAMPLE\sam`, true, "person"}, {"sam@example.net", true, "person"}, {`EXAMPLE\PC-042$`, false, "computer"},
		{"sam", false, ""}, {"host/PC-042", false, ""}, {`EXAMPLE\02005e005301`, true, ""},
	} {
		r := sample(time.Now())
		r.Account = c.name
		if c.computer {
			if err := json.Unmarshal([]byte(`{"Computer":true}`), &r); err != nil {
				t.Fatal(err)
			}
		}
		if got, _ := r.classify(); got != c.want {
			t.Errorf("%s computer=%v got %q want %q", c.name, c.computer, got, c.want)
		}
	}
}

func TestIntegrationSignInSilence(t *testing.T) {
	pool := setup(t)
	ctx := t.Context()
	check := func(want bool) {
		t.Helper()
		var got bool
		if err := pool.QueryRow(ctx, "SELECT silent FROM signin_status WHERE server_id='one'").Scan(&got); err != nil || got != want {
			t.Errorf("silent = %v, want %v (%v)", got, want, err)
		}
	}
	check(false)
	for _, q := range []string{"UPDATE signin_servers SET created_at=now()-interval '11 minutes'", "UPDATE signin_servers SET heard=now()-interval '10 minutes'"} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Error(err)
		}
		check(true)
	}
	if _, err := Import(ctx, pool, "one", post(t), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	check(false)
}

func TestIntegrationSignInDailyWrites(t *testing.T) {
	db := dbtest.New(t)
	ctx := t.Context()
	_, err := db.Owner(t).Exec(ctx, `
 INSERT INTO organizations(org_id,name) VALUES('acme','Example');
 INSERT INTO signin_servers(org_id,server_id,name,key_hash) VALUES('acme','one','One','one');
 INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen)
 VALUES('acme','a',1,'mac','active',now(),false,now(),now(),now());
 INSERT INTO device_macs(org_id,mac,device_id) VALUES('acme','02:00:5e:00:53:01','a');
 CREATE SEQUENCE public.day_writes;
 GRANT USAGE,SELECT ON SEQUENCE public.day_writes TO panoptes_app;
 CREATE FUNCTION public.count_writes() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN PERFORM nextval('public.day_writes'); RETURN NEW; END $$;
 CREATE TRIGGER count_writes AFTER INSERT OR UPDATE ON public.signin_days FOR EACH ROW EXECUTE FUNCTION public.count_writes()`)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	start := now.Truncate(day).Add(-day)
	var records []Record
	for i := range 20 {
		r := sample(start.Add(time.Duration(19-i) * time.Minute))
		r.Number = int64(i + 1)
		records = append(records, r)
	}
	for range 2 {
		if _, err = Import(ctx, db.App, "one", post(t, records...), now); err != nil {
			t.Fatal(err)
		}
	}
	var writes, total, number int
	var first, last time.Time
	err = db.App.QueryRow(ctx, "SELECT (SELECT last_value FROM public.day_writes),total,number,first_at,last_at FROM signin_days").Scan(&writes, &total, &number, &first, &last)
	if err != nil || writes != 1 || total != 20 || number != 1 || !first.Equal(start) || !last.Equal(records[0].At) {
		t.Fatal(writes, total, number, first, last, err)
	}
}

func TestIntegrationSignInReceiptDays(t *testing.T) {
	db := dbtest.New(t)
	ctx := t.Context()
	now := time.Now().UTC()
	start := now.Truncate(day).Add(-8 * day)
	old := "signin_receipts_p" + start.Format("20060102")
	_, err := db.Owner(t).Exec(ctx, fmt.Sprintf(`CREATE TABLE public.%s PARTITION OF public.signin_receipts FOR VALUES FROM (%d) TO (%d)`, old, ticks(start), ticks(start.Add(day))))
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.App.Exec(ctx, `INSERT INTO organizations(org_id,name) VALUES('acme','Example');
 INSERT INTO signin_servers(org_id,server_id,name,key_hash) VALUES('acme','one','One','one')`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.App.Exec(ctx, "INSERT INTO signin_receipts VALUES('acme','one',1,$1),('acme','one',2,$2)", ticks(start), ticks(now.Add(-7*day))); err != nil {
		t.Fatal(err)
	}
	if err = Maintain(ctx, db.App, now); err != nil {
		t.Fatal(err)
	}
	var gone bool
	var count int
	if err = db.App.QueryRow(ctx, "SELECT to_regclass($1) IS NULL,count(*) FROM signin_receipts", old).Scan(&gone, &count); err != nil || !gone || count != 1 {
		t.Fatal(gone, count, err)
	}
}

func checkLimits(t *testing.T) {
	pool := setup(t)
	ctx := t.Context()
	now := time.Now().UTC()
	send := func(records ...Record) {
		t.Helper()
		if _, err := Import(ctx, pool, "one", post(t, records...), now); err != nil {
			t.Fatal(err)
		}
	}
	count := func(q string, want int) {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, q).Scan(&n); err != nil || n != want {
			t.Errorf("%s = %d, want %d: %v", q, n, want, err)
		}
	}
	r := sample(now)
	r.Event = 6273
	for i := range 6 {
		r.Number = int64(20 - i)
		r.Host = fmt.Sprintf("host/PC-%03d", 20-i)
		send(r)
	}
	count("SELECT count(*) FROM signin_days WHERE kind='hint'", 1)
	count("SELECT count(*) FROM signin_days WHERE account='PC-020'", 1)
	count("SELECT sum(records) FROM signin_posts", 6)
	r = sample(now)
	for i := range 7 {
		r.Number = int64(100 + i)
		r.Policy = fmt.Sprintf("%d%099d", i, i)
		send(r)
	}
	count("SELECT count(*) FROM signin_days WHERE kind='person'", 5)
	count("SELECT sum(total) FROM signin_days WHERE policy='(other)'", 3)
	count("SELECT max(length(policy)) FROM signin_days", 100)
	if _, err := pool.Exec(ctx, "UPDATE signin_servers SET day_rows=50000, hint_rows=5000 WHERE server_id='one'"); err != nil {
		t.Fatal(err)
	}
	r = sample(now)
	r.Account = "EXAMPLE\\PC-042$"
	r.Number = 500
	count("SELECT count(*) FROM signin_taken", 0)
	send(r)
	count("SELECT count(*) FROM signin_days WHERE kind='computer'", 0)
	count("SELECT count(*) FROM signin_taken WHERE skipped_at IS NOT NULL", 1) // above the limit
	count("SELECT count(*) FROM signin_servers WHERE limited_at IS NOT NULL", 1)
}

// On the first day of a large place, thousands of people are new. All of them are there on that day, and whoever comes after the last one that fits
// is left out at that server, and at no other.
func TestIntegrationHowManyPeopleCanBeNew(t *testing.T) {
	pool, now := setup(t), time.Now().UTC().Truncate(time.Second)
	who := func(when string, want ...string) {
		t.Helper()
		rows, _ := pool.Query(t.Context(), `SELECT DISTINCT server_id || ' ' || account FROM signin_days ORDER BY 1`)
		if got, err := pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q, %v", when, got, want, err)
		}
		rows, _ = pool.Query(t.Context(), `SELECT server_id FROM signin_servers WHERE limited_at IS NOT NULL`)
		if got, err := pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || len(got) > 0 != (when == "above the limit") || len(got) > 1 {
			t.Errorf("%s: the servers %q are at a limit, %v", when, got, err)
		}
	}
	send := func(server string, number int64) {
		t.Helper()
		r := sample(now)
		r.Number, r.SID, r.Account = number, fmt.Sprintf("S-1-5-21-1-2-3-%d", 5000+number), fmt.Sprintf(`EXAMPLE\new%d`, number)
		if a, err := Import(t.Context(), pool, server, post(t, r), now); err != nil || a.Accepted != 1 {
			t.Fatalf("%+v %v", a, err)
		}
	}
	if _, err := pool.Exec(t.Context(), `UPDATE signin_servers SET budget_day = $1, new_people = $2 WHERE server_id = 'one'`, now, newPeople-1); err != nil {
		t.Fatal(err)
	}
	send("one", 1)
	who("the last one that fits", `one EXAMPLE\new1`)
	send("one", 2)
	send("one", 1)
	send("two", 2)
	who("above the limit", `one EXAMPLE\new1`, `two EXAMPLE\new2`)
}

func TestIntegrationSignInRoundTwo(t *testing.T) {
	pool := setup(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	r := sample(now.Add(time.Hour))
	r.Account = "example.net/People/sam"
	for i := range 2 {
		if _, err := Import(ctx, pool, "one", post(t, r), now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Device(ctx, pool, "acme", "a")
	if err != nil || len(got) != 1 || got[0].Account != "sam" || !got[0].Last.Equal(now) {
		t.Errorf("clock adjustment: %v %v", got, err)
	}
	var skew bool
	if err := pool.QueryRow(ctx, "SELECT clock_ahead_at IS NOT NULL FROM signin_servers WHERE server_id='one'").Scan(&skew); err != nil || !skew {
		t.Error("no clock warning", err)
	}
	r = sample(now)
	r.Account = "example.net/Devices/PC-042"
	if err := json.Unmarshal([]byte(`{"HostSyntax":true}`), &r); err != nil {
		t.Fatal(err)
	}
	if kind, _ := r.classify(); kind != "hint" {
		t.Errorf("outer host became %q", kind)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO signin_posts VALUES('acme','two',$1,0,5000)", now); err != nil {
		t.Fatal(err)
	}
	r.Event = 6273
	r.Host = "host/PC-042"
	p := post(t, r)
	p.Gap = &Gap{now.Add(-day), now.Add(10 * time.Minute)}
	if _, err := Import(ctx, pool, "two", p, now); err != nil {
		t.Error("clock tolerance", err)
	}
	var cost, gaps int
	if err := pool.QueryRow(ctx, "SELECT sum(records),(SELECT count(*) FROM signin_gaps) FROM signin_posts WHERE server_id='two'").Scan(&cost, &gaps); err != nil || cost != 1 || gaps != 1 {
		t.Error("over-budget hint lost gap", cost, gaps, err)
	}
}

func TestIntegrationSignInTemporaryFailure(t *testing.T) {
	pool := setup(t)
	pool.Close()
	raw, _ := json.Marshal(post(t))
	req := httptest.NewRequestWithContext(t.Context(), "POST", "/", bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer nps_example")
	response := httptest.NewRecorder()
	bad := false
	Handler(NewImporter(pool), func(string, string) func(error) { return func(result error) { bad = errors.Is(result, pgx.ErrNoRows) } }, nil)(response, req)
	if response.Code != 503 || bad {
		t.Fatal(response.Code, bad)
	}
}

// Where a server sends from is kept once a post is taken, and since when that's so. What waits and is filed later says nothing about it.
func TestIntegrationWhereSignInsComeFrom(t *testing.T) {
	pool := setup(t)
	ctx := t.Context()
	at := func(minute int) time.Time {
		return time.Now().UTC().Truncate(day).Add(-12*time.Hour + time.Duration(minute)*time.Minute)
	}
	send := func(minute int, key, from string, want error) {
		t.Helper()
		p := Post{Oldest: at(-60), From: Sender(from)}
		if _, err := Import(ctx, pool, key, p, at(minute)); !errors.Is(err, want) {
			t.Fatal(err)
		}
	}
	since := func(what, want string) {
		t.Helper()
		var got string
		if err := pool.QueryRow(ctx, `SELECT coalesce(host(sent_from) || ' ' || round(extract(epoch FROM sent_from_since - $1) / 60), '-') FROM signin_servers WHERE server_id = 'one'`, at(0)).Scan(&got); err != nil || got != want {
			t.Errorf("%s: %q, want %q, %v", what, got, want, err)
		}
	}
	since("at first", "-")
	send(0, "wrong", "192.0.2.99:5", pgx.ErrNoRows)
	since("a wrong key", "-")
	send(1, "one", "192.0.2.53:5", nil)
	since("a post", "192.0.2.53 1")
	send(2, "one", "[::ffff:192.0.2.53]:6", nil)
	send(1500, "one", "192.0.2.53:7", nil)
	since("the same address a day later", "192.0.2.53 1")
	send(1501, "one", "192.0.2.54:5", nil)
	since("another address", "192.0.2.54 1501")
	if err := Maintain(ctx, pool, at(1502)); err != nil {
		t.Fatal(err)
	}
	send(1503, "one", "nowhere", nil)
	since("nobody knows from where", "192.0.2.54 1501")
	send(1504, "one", "[fe80::1%eth0]:5", nil)
	since("over IPv6", "fe80::1 1504")
	var others int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM signin_servers WHERE server_id <> 'one' AND sent_from IS NOT NULL`).Scan(&others); err != nil || others != 0 {
		t.Errorf("%d others have an address, %v", others, err)
	}
	r := httptest.NewRequestWithContext(ctx, "POST", "/", bytes.NewBufferString(fmt.Sprintf(`{"Oldest":%q,"Records":[],"From":"192.0.2.1"}`, time.Now().UTC().Format(time.RFC3339))))
	r.Header.Set("Authorization", "Bearer nps_example")
	r.RemoteAddr = "192.0.2.77:9"
	if _, err := pool.Exec(ctx, `UPDATE signin_servers SET key_hash = $1 WHERE server_id = 'two'`, Hash("nps_example")); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	Handler(NewImporter(pool), func(string, string) func(error) { return func(error) {} }, nil)(w, r)
	var from string
	if err := pool.QueryRow(ctx, `SELECT host(sent_from) FROM signin_servers WHERE server_id = 'two'`).Scan(&from); err != nil || w.Code != 200 || from != "192.0.2.77" {
		t.Errorf("a post says itself where it's from: %d, %q, %v", w.Code, from, err)
	}
}

// A computer proves who it is with EAP or PEAP. What comes on the same day without that takes nothing away, whichever is first, and whether or
// not they come together. Nobody else has such a time.
func TestIntegrationWhenAComputerProvedIt(t *testing.T) {
	t.Parallel()
	day := time.Now().UTC().Truncate(24 * time.Hour).Add(-24 * time.Hour)
	at := func(hour int) time.Time { return day.Add(time.Duration(hour) * time.Hour) }
	one := func(number, hour int, how string) Record {
		r := sample(at(hour))
		r.Number, r.Account, r.SID, r.Authentication = int64(number), `EXAMPLE\PC-1$`, "S-1-5-21-1-2-3-1104", how
		return r
	}
	morning, noon, evening := one(1, 8, "peap"), one(2, 12, "Unauthenticated"), one(3, 20, "EAP")
	for name, tt := range map[string]struct {
		posts [][]Record
		want  time.Time
		last  string
	}{
		"a proof, then none, in one post":  {[][]Record{{morning, noon}}, at(8), "Unauthenticated"},
		"a proof, then none, in two posts": {[][]Record{{morning}, {noon}}, at(8), "Unauthenticated"},
		"none, then a proof, in two posts": {[][]Record{{noon}, {evening}}, at(20), "EAP"},
		"the proof comes in late":          {[][]Record{{noon}, {morning}}, at(8), "Unauthenticated"},
		"two proofs":                       {[][]Record{{evening}, {morning}}, at(20), "EAP"},
		"none at all":                      {[][]Record{{noon}}, time.Time{}, "Unauthenticated"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pool := setup(t)
			for _, records := range tt.posts {
				p := post(t, records...)
				p.Oldest = day
				if _, err := Import(t.Context(), pool, "one", p, time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			var got *time.Time
			var last string
			if err := pool.QueryRow(t.Context(), `SELECT proven_at, authentication FROM signin_days WHERE kind = 'computer'`).Scan(&got, &last); err != nil {
				t.Fatal(err)
			}
			if last != tt.last || (got == nil) != tt.want.IsZero() || got != nil && !got.Equal(tt.want) {
				t.Errorf("proven at %v, and the last one by %s; want %v and %s", got, last, tt.want, tt.last)
			}
		})
	}
	pool := setup(t)
	person := sample(at(9))
	person.Authentication = "PEAP"
	if _, err := Import(t.Context(), pool, "one", post(t, person), time.Now()); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM signin_days WHERE kind = 'person' AND proven_at IS NULL`).Scan(&n); err != nil || n != 1 {
		t.Errorf("a person has a time, or isn't there: %d, %v", n, err)
	}
}
