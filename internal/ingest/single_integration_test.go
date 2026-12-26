//go:build integration

package ingest

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	cfg "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	pb "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion/deletiontest"
	"github.com/melonsmasher/panoptes/internal/ingest/single"
)

func TestIntegrationSingle(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	i := w.ingest(t, Config{})
	const ip = "192.0.2.19"
	w.deliver(t, i, w.arp(w.at(2), macA, ip))
	device := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
	w.exec(t, `INSERT INTO eye_keys(org_id,eye_id,nkey,curve_key,approved) VALUES('acme','east','U'||repeat('A',55),'X'||repeat('A',55),true)`)
	approve := func() *pb.SingleTarget {
		var target *pb.SingleTarget
		if err := pgx.BeginFunc(ctx, w.pool, func(tx pgx.Tx) error {
			var err error
			target, err = single.Approve(ctx, tx, single.Approval{Org: "acme", Eye: "east", Device: device, Space: "lan", IP: netip.MustParseAddr(ip), Port: 161, Kind: cfg.SingleDevice_KIND_UPS, Login: "meter", V3: true})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		raw, err := proto.Marshal(&cfg.EyeConfig{SingleDevices: []*cfg.SingleDevice{{Target: target}}})
		if err != nil {
			t.Fatal(err)
		}
		w.exec(t, "DELETE FROM eye_config_scopes WHERE org_id='acme'")
		w.exec(t, `INSERT INTO eye_config_scopes(org_id,eye_id,version,scope) VALUES('acme','east',1,$1)`, raw)
		return target
	}
	target := approve()
	at := time.Now().UTC()
	poll := func(seq uint64, charge int64) *pb.Envelope {
		return w.run("east", at, pb.Method_METHOD_SINGLE, &pb.Target{Target: &pb.Target_Single{Single: target}}, func(c *pb.SnapshotChunk) {
			c.Header.SnmpEngine = &pb.SnmpEngine{Id: []byte("meter")}
			r := &pb.SingleRows{Sequence: seq}
			c.Rows = &pb.SnapshotChunk_Single{Single: r}
			if charge < 0 {
				c.Header.Complete = false
				c.Header.Errors = []*pb.SnapshotError{{Code: pb.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH}}
				return
			}
			const name = "upsEstimatedChargeRemaining"
			r.Groups = []*pb.Group{{MibObject: name, Complete: true, ObservedAt: timestamppb.New(at), Sequence: seq, Cells: []*pb.Cell{{Column: name, Value: &pb.Cell_Number{Number: charge}}}}}
		})
	}
	check := func(value string) {
		t.Helper()
		lines, err := single.Current(ctx, w.pool, "acme", device, at.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if value == "" && len(lines) == 0 {
			return
		}
		if len(lines) != 1 || lines[0].Value != value || !lines[0].Stale {
			t.Fatalf("got %+v, want %q", lines, value)
		}
	}
	// A claimed sequence must not consume the next valid one.
	for _, bad := range []func(*pb.Envelope){
		func(e *pb.Envelope) { e.ConfigVersion = nil },
		func(e *pb.Envelope) { e.GetSnapshot().Header.Target.GetSingle().Port++ },
		func(e *pb.Envelope) { e.GetSnapshot().Header.StartedAt = timestamppb.New(at.Add(-time.Hour)) },
		func(e *pb.Envelope) { e.GetSnapshot().Header.CompletedAt = timestamppb.New(at.Add(3 * time.Minute)) },
		func(e *pb.Envelope) { e.CreatedAt = timestamppb.New(at.Add(8 * 24 * time.Hour)) },
		func(e *pb.Envelope) {
			e.GetSnapshot().GetSingle().Groups[0].ObservedAt = timestamppb.New(at.Add(-time.Hour))
		},
	} {
		e := proto.Clone(poll(90, 1)).(*pb.Envelope)
		bad(e)
		w.deliver(t, i, e)
		check("")
	}
	old := poll(1, -1)
	old.CreatedAt = timestamppb.New(at.Add(5 * time.Minute))
	w.deliver(t, i, old)
	w.want(t, "obsolete AUTH must not advance", "SELECT high_sequence FROM single_approvals", "0")
	incomplete := poll(2, 55)
	incomplete.GetSnapshot().Header.Complete = false
	incomplete.GetSnapshot().Header.Errors = []*pb.SnapshotError{{Code: pb.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT}}
	incomplete.GetSnapshot().GetSingle().Groups[0].Complete = false
	incomplete.GetSnapshot().Header.SnmpEngine.Id = []byte("unsigned")
	w.deliver(t, i, incomplete)
	w.want(t, "unsigned discovery", "SELECT engine_id IS NULL FROM single_approvals", "true")
	target = approve()
	at = time.Now().UTC()
	badValue := poll(1, 40)
	badValue.GetSnapshot().GetSingle().Groups[0].Cells[0].Value = &pb.Cell_Text{Text: "40"}
	if d := w.deliver(t, i, badValue)[0]; reasonOf(d.refused) != "single_cell" {
		t.Error("invalid value silently accepted")
	}
	target = approve()
	at = time.Now().UTC()
	w.exec(t, "UPDATE eyes SET config_incomplete_since=NULL WHERE eye_id='east'")
	first := poll(2, 80)
	w.want(t, "nothing measured yet", "SELECT count(*) FROM single_kinds", "0")
	w.deliver(t, i, first, poll(1, -1), poll(2, 99))
	check("80%")
	w.want(t, "what it answers as", "SELECT kind FROM single_kinds WHERE device_id = '"+device+"'", "2")
	w.want(t, "pin reaches finisher", "SELECT config_incomplete_since IS NOT NULL FROM eyes WHERE eye_id='east'", "true")
	partial := poll(3, 60)
	partial.GetSnapshot().GetSingle().GetGroups()[0].Complete = false
	w.deliver(t, i, partial)
	check("80%")
	if err := single.Expire(ctx, w.pool, "acme", at.Add(31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	w.deliver(t, i, first)
	check("")
	w.deliver(t, i, poll(4, 70))
	check("70%")
	late, fail := poll(100, 30), poll(101, -1)
	target = approve()
	at = time.Now().UTC()
	// Even a retained, once-valid scope for the earlier generation cannot authorize a new reading.
	raw, err := proto.Marshal(&cfg.EyeConfig{SingleDevices: []*cfg.SingleDevice{{Target: late.GetSnapshot().GetHeader().GetTarget().GetSingle()}}})
	if err != nil {
		t.Fatal(err)
	}
	w.exec(t, `INSERT INTO eye_config_scopes(org_id,eye_id,version,scope) VALUES ('acme','east',2,$1)`, raw)
	late.ConfigVersion = proto.Uint64(2)
	fail.ConfigVersion = proto.Uint64(2)
	for _, e := range []*pb.Envelope{late, fail} {
		e.GetSnapshot().Header.StartedAt = timestamppb.New(at)
		e.GetSnapshot().Header.CompletedAt = timestamppb.New(at.Add(time.Second))
		for _, g := range e.GetSnapshot().GetSingle().GetGroups() {
			g.ObservedAt = timestamppb.New(at)
		}
	}
	w.deliver(t, i, late, fail, poll(1, 90))
	check("90%")
	w.exec(t, "UPDATE eyes SET config_incomplete_since=NULL WHERE eye_id='east'")
	// A single forged AUTH refusal on a pinned v3 approval must not permanently disable polling.
	w.deliver(t, i, poll(2, -1))
	w.want(t, "single pinned auth refusal does not disable", "SELECT auth_failed, auth_refusal_count FROM single_approvals", "false 1")
	w.want(t, "single pinned auth refusal does not mark incomplete", "SELECT config_incomplete_since IS NULL FROM eyes WHERE eye_id='east'", "true")
	// Sustained AUTH refusals (>=3 spanning >=1h) mark auth_failed and reach finisher.
	authAt := func(seq uint64, when time.Time) *pb.Envelope {
		e := poll(seq, -1)
		e.CreatedAt = timestamppb.New(when)
		e.GetSnapshot().Header.StartedAt = timestamppb.New(when)
		e.GetSnapshot().Header.CompletedAt = timestamppb.New(when)
		return e
	}
	w.deliver(t, w.ingest(t, Config{Now: func() time.Time { return at.Add(30 * time.Minute) }}), authAt(3, at.Add(30*time.Minute)))
	w.want(t, "two refusals under 1h still not auth_failed", "SELECT auth_failed, auth_refusal_count FROM single_approvals", "false 2")
	later := at.Add(61 * time.Minute)
	ingLater := w.ingest(t, Config{Now: func() time.Time { return later }})
	nextOK := poll(5, 100)
	nextOK.CreatedAt = timestamppb.New(later)
	nextOK.GetSnapshot().Header.StartedAt = timestamppb.New(later)
	nextOK.GetSnapshot().Header.CompletedAt = timestamppb.New(later)
	nextOK.GetSnapshot().GetSingle().Groups[0].ObservedAt = timestamppb.New(later)
	w.deliver(t, ingLater, authAt(4, later), nextOK)
	w.want(t, "auth reaches finisher", "SELECT config_incomplete_since IS NOT NULL FROM eyes WHERE eye_id='east'", "true")
	check("90%")
	w.want(t, "auth withheld", "SELECT auth_failed FROM single_approvals", "true")
	target = approve()
	at = time.Now().UTC()
	w.deliver(t, i, poll(1, 60))
	check("60%")
	// An old timeout with a usable group still has to match the engine.
	latePartial := poll(2, 42)
	latePartial.GetSnapshot().Header.Complete = false
	latePartial.GetSnapshot().Header.Errors = []*pb.SnapshotError{{Code: pb.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT}}
	latePartial.GetSnapshot().Header.SnmpEngine.Id = []byte("other")
	latePartial.CreatedAt = timestamppb.New(at.Add(10 * time.Minute))
	w.deliver(t, i, latePartial)
	check("60%")
	// The final chunk arrives after a restart. Its failure is now obsolete.
	authParts := []*pb.Envelope{poll(3, -1), poll(3, -1)}
	for j, e := range authParts {
		e.GetSnapshot().ChunkCount = 2
		e.GetSnapshot().ChunkIndex = uint32(j)
		e.GetSnapshot().Header.SnapshotId = authParts[0].GetSnapshot().Header.SnapshotId
	}
	w.deliver(t, i, authParts[0])
	after := at.Add(10 * time.Minute)
	authParts[1].CreatedAt = timestamppb.New(after)
	restarted := w.ingest(t, Config{Now: func() time.Time { return after }})
	w.deliver(t, restarted, authParts[1])
	w.want(t, "old failure", "SELECT auth_failed,high_sequence FROM single_approvals", "false 1")
	w.deliver(t, i, poll(4, 61))
	check("61%")
	conflict := poll(5, 45)
	conflict.GetSnapshot().Header.SnmpEngine.Id = []byte("other")
	w.deliver(t, i, conflict)
	check("")
	w.want(t, "why it ended", "SELECT why FROM single_endings", "other_device")
	w.want(t, "it's still one", "SELECT kind FROM single_kinds", "2")
	target = approve()
	at = time.Now().UTC()
	w.deliver(t, i, poll(1, 70))
	w.exec(t, "UPDATE bindings SET contested=true WHERE ip='192.0.2.19'")
	w.deliver(t, i, poll(2, 71))
	check("71%")
	w.exec(t, "UPDATE bindings SET contested=false WHERE ip='192.0.2.19'")
	// What was read before a short exclusion arrives during it. That costs this reading, and not the approval.
	w.exec(t, "INSERT INTO exclusions(org_id,exclusion_id,cidr) VALUES('acme','short','192.0.2.19/32')")
	if d := w.deliver(t, i, poll(3, 72))[0]; reasonOf(d.refused) != "single_not_now" {
		t.Errorf("read before the exclusion: %v", d.refused)
	}
	check("71%")
	w.exec(t, "DELETE FROM exclusions WHERE exclusion_id='short'")
	w.deliver(t, i, poll(4, 73))
	check("73%")
	// 0 minutes left on mains, from an older eye, is no time at all. Otherwise, it would wake somebody.
	idle := poll(5, 73)
	for object, n := range map[string]int64{"upsEstimatedMinutesRemaining": 0, "upsOutputSource": 3} {
		idle.GetSnapshot().GetSingle().Groups = append(idle.GetSnapshot().GetSingle().Groups, &pb.Group{
			MibObject: object, Complete: true, Sequence: 5, ObservedAt: timestamppb.New(at), Cells: []*pb.Cell{{Column: object, Value: &pb.Cell_Number{Number: n}}}})
	}
	w.deliver(t, i, idle)
	w.want(t, "nothing to alert about", "SELECT projection->'runtime' IS NULL FROM single_approvals", "true")
	target = approve()
	at = time.Now().UTC()
	w.deliver(t, i, poll(1, 60))
	// A mere parted_devices sighting does not end the approval; moving a MAC off the device does.
	w.exec(t, "INSERT INTO parted_devices(org_id,device_id,other_device_id) VALUES('acme',$1,'part')", device)
	check("60%")
	w.exec(t, `INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen) VALUES('acme','part',1,'mac','active',now(),false,now(),now(),now())`)
	w.exec(t, "UPDATE device_macs SET device_id='part' WHERE org_id='acme' AND device_id=$1", device)
	check("")
	w.exec(t, "UPDATE device_macs SET device_id=$1 WHERE org_id='acme' AND device_id='part'", device)
	target = approve()
	at = time.Now().UTC()
	w.deliver(t, i, poll(1, 65))
	check("65%")
	uptime := poll(2, 65)
	uptime.GetSnapshot().GetSingle().Groups = append(uptime.GetSnapshot().GetSingle().Groups, &pb.Group{
		MibObject: "sysUpTime", Complete: true, Sequence: 2, ObservedAt: timestamppb.New(at),
		Cells: []*pb.Cell{{Column: "sysUpTime", Value: &pb.Cell_Number{Number: 360000}}}})
	w.deliver(t, i, uptime)
	lines, err := single.Current(ctx, w.pool, "acme", device, at.Add(time.Hour))
	if err != nil || len(lines) != 2 || lines[0].Label != "SNMP running for" || lines[0].Value != "1 hour" {
		t.Fatalf("last reported uptime: %+v, %v", lines, err)
	}
	// Two quick UPS restarts. Refill the charge between them so each
	// decrease has to discard a real value from the previous boot.
	for j, ticks := range []int64{5000, 1000} {
		seq := uint64(3 + 2*j)
		e := poll(seq, 65)
		e.GetSnapshot().Header.Complete = false
		e.GetSnapshot().GetSingle().Groups = []*pb.Group{{MibObject: "sysUpTime", Complete: true, Sequence: seq, ObservedAt: timestamppb.New(at), Cells: []*pb.Cell{{Column: "sysUpTime", Value: &pb.Cell_Number{Number: ticks}}}}}
		w.deliver(t, i, e)
		check([]string{"50 seconds", "10 seconds"}[j])
		w.deliver(t, i, poll(seq+1, 65))
	}
	late, fail = poll(7, 30), poll(8, -1)
	chunks := []*pb.Envelope{poll(9, 99), poll(9, 99)}
	for j, e := range chunks {
		e.GetSnapshot().ChunkCount = 2
		e.GetSnapshot().ChunkIndex = uint32(j)
		e.GetSnapshot().Header.SnapshotId = chunks[0].GetSnapshot().Header.SnapshotId
	}
	w.deliver(t, i, chunks[0])
	deletiontest.Allow(t, w.pool, "acme")
	deletiontest.Delete(t, w.pool, "acme", device)
	w.deliver(t, i, late, fail, chunks[1])
	w.want(t, "no partial readings", "SELECT count(*) FROM snapshot_chunks", "0")
	check("")
	w.want(t, "no approval", "SELECT count(*) FROM single_approvals", "0")
	w.want(t, "nor anything else of it", "SELECT (SELECT count(*) FROM single_kinds) + (SELECT count(*) FROM single_endings)", "0")
}

func TestIntegrationSingleChunkMigration(t *testing.T) {
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	sqlDB := stdlib.OpenDBFromPool(d.Owner(t))
	defer func() { _ = sqlDB.Close() }()
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	down := func() {
		if _, err := p.DownTo(t.Context(), 20280321000000); err != nil {
			t.Fatal(err)
		}
	}
	up := func() {
		if _, err := p.Up(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	down()
	w.exec(t, `INSERT INTO snapshot_chunks(org_id,eye_id,snapshot_id,chunk_index,chunk_count,config_version,received_at,chunk)
 VALUES('acme','east','ordinary',0,2,1,now(),'ordinary')`)
	up()
	w.exec(t, `INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen)
 VALUES('acme','test',1,'mac','active',now(),false,now(),now(),now()),
 ('acme','camera',1,'mac','active',now(),false,now(),now(),now())`)
	const kept = "SELECT device_id FROM devices WHERE org_id='acme' AND device_id IN ('test','camera') AND is_kept(org_id,device_id) ORDER BY device_id"
	w.want(t, "unprotected", kept)
	w.exec(t, `INSERT INTO picture_choices(org_id,device_id,kind,allowed,said_by,said_at)
 VALUES('acme','camera','camera',false,'operator',now())`)
	w.exec(t, `INSERT INTO single_approvals(org_id,device_id,generation,address_space_id,ip,port,eye_id,login_id,kind,v3)
 VALUES('acme','test','gen','lan','192.0.2.55',161,'east','meter',2,true)`)
	w.exec(t, `INSERT INTO snapshot_chunks(org_id,eye_id,snapshot_id,chunk_index,chunk_count,config_version,received_at,chunk,single_generation)
 VALUES('acme','east','single',0,2,1,now(),'single','gen')`)
	w.exec(t, `INSERT INTO organizations(org_id,name) VALUES('neighbor','Neighbor')`)
	w.exec(t, `INSERT INTO address_spaces(org_id,address_space_id,name) VALUES('neighbor','lan','LAN')`)
	w.exec(t, `INSERT INTO sites(org_id,site_id,name,address_space_id) VALUES('neighbor','hq','HQ','lan')`)
	w.exec(t, `INSERT INTO eyes(org_id,eye_id,site_id,name,routed_address_space_id) VALUES('neighbor','east','hq','East','lan')`)
	_, err = w.pool.Exec(t.Context(), `INSERT INTO snapshot_chunks(org_id,eye_id,snapshot_id,chunk_index,chunk_count,config_version,received_at,chunk,single_generation)
 VALUES('neighbor','east','foreign',0,2,1,now(),'foreign','gen')`)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23503" || pgErr.ConstraintName != "chunks_single_approval" {
		t.Fatalf("cross-organization approval reference: %v", err)
	}
	w.want(t, "both protected", kept, "camera", "test")
	w.want(t, "before downgrade", "SELECT count(*) FROM snapshot_chunks", "2")
	down()
	w.want(t, "picture choice survives downgrade", kept, "camera")
	w.want(t, "downgrade", "SELECT snapshot_id FROM snapshot_chunks", "ordinary")
	up()
	w.want(t, "picture choice survives upgrade", kept, "camera")
	w.want(t, "upgrade", "SELECT snapshot_id FROM snapshot_chunks WHERE single_generation IS NULL", "ordinary")
}

func TestIntegrationSingleApprovalInputs(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.arp(w.at(2), macA, "192.0.2.19"))
	device := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
	w.exec(t, `INSERT INTO eye_keys(org_id,eye_id,nkey,curve_key,approved) VALUES('acme','east','U'||repeat('A',55),'X'||repeat('A',55),true)`)
	a := single.Approval{Org: "acme", Eye: "east", Device: device, Space: "lan", IP: netip.MustParseAddr("192.0.2.19"), Port: 161, Kind: cfg.SingleDevice_KIND_UPS, Login: "meter", V3: true}
	for _, bad := range []func(*single.Approval){func(a *single.Approval) { a.Port = 0 }, func(a *single.Approval) { a.Port = 65536 }, func(a *single.Approval) { a.Login = " " }, func(a *single.Approval) { a.Kind = 0 }, func(a *single.Approval) { a.IP = netip.Addr{} }} {
		b := a
		bad(&b)
		err := pgx.BeginFunc(ctx, w.pool, func(tx pgx.Tx) error { _, err := single.Approve(ctx, tx, b); return err })
		if !errors.Is(err, single.ErrIneligible) {
			t.Errorf("bad approval %+v returned %v", b, err)
		}
	}
	a.IP = netip.MustParseAddr("::ffff:192.0.2.19")
	if err := pgx.BeginFunc(ctx, w.pool, func(tx pgx.Tx) error {
		target, err := single.Approve(ctx, tx, a)
		if len(target.GetIp()) != 4 {
			t.Error("mapped IPv4 was not unwrapped")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Hold an open binding until the replacement is waiting for it. The
	// inventory trigger must then be able to remove the original approval.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	inventory, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inventory.Rollback(ctx) }()
	if _, err = inventory.Exec(ctx, "SELECT 1 FROM bindings WHERE ip='192.0.2.19' FOR NO KEY UPDATE"); err != nil {
		t.Fatal(err)
	}
	replacement, err := w.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}

	pid := replacement.Conn().PgConn().PID()
	done := make(chan error, 1)
	go func() {
		defer replacement.Release()
		done <- pgx.BeginFunc(ctx, replacement, func(tx pgx.Tx) error { _, err := single.Approve(ctx, tx, a); return err })
	}()
	for {
		var waiting bool
		if err = inventory.QueryRow(ctx, "SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))", pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err = inventory.Exec(ctx, "UPDATE bindings SET contested=true WHERE ip='192.0.2.19'"); err != nil {
		t.Fatal(err)
	}
	if err = inventory.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	w.deliver(t, i, w.arp(w.at(3), macB, "192.0.2.20"))
	w.exec(t, "UPDATE bindings SET device_id=(SELECT device_id FROM bindings WHERE ip='192.0.2.20') WHERE ip='192.0.2.19'")
	w.want(t, "reassigned address", "SELECT count(*) FROM single_approvals", "0")
}

// Each way in which an approval ends by itself has its reason. The one of a part is there for the whole, too.
func TestIntegrationSingleEndings(t *testing.T) {
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const ip = "192.0.2.19"
	w.deliver(t, i, w.arp(w.at(2), macA, ip))
	device := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
	w.exec(t, `INSERT INTO eye_keys(org_id,eye_id,nkey,curve_key,approved) VALUES('acme','east','U'||repeat('A',55),'X'||repeat('A',55),true)`)
	w.exec(t, `INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen) VALUES('acme','whole',1,'mac','active',now(),false,now(),now(),now())`)
	for _, end := range []struct{ why, sql string }{
		{"contested", "UPDATE bindings SET contested=true WHERE ip='192.0.2.19'"},
		{"other_mac", "UPDATE bindings SET mac='00:00:5e:00:53:fe' WHERE ip='192.0.2.19'"},
		{"changed", "INSERT INTO device_aliases(org_id,old_device_id,new_device_id,merged_at) SELECT 'acme',device_id,'whole',now() FROM bindings WHERE ip='192.0.2.19'"},
		{"switch", "INSERT INTO infrastructure_addresses(org_id,infrastructure_device_id,address_space_id,ip,if_index) VALUES('acme','sw','lan','192.0.2.19',1)"},
		{"eye", "UPDATE eye_keys SET revoked_at=now() WHERE eye_id='east'"},
	} {
		t.Run(end.why, func(t *testing.T) {
			tx, err := w.pool.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
			if _, err := single.Approve(t.Context(), tx, single.Approval{Org: "acme", Eye: "east", Device: device, Space: "lan", IP: netip.MustParseAddr(ip), Port: 161, Kind: cfg.SingleDevice_KIND_UPS, Login: "meter"}); err != nil {
				t.Fatal(err)
			}
			if end.why == "switch" {
				if _, err := tx.Exec(t.Context(), "INSERT INTO infrastructure_devices(org_id,infrastructure_device_id,name,address,site_id,address_space_id) SELECT 'acme','sw','sw','192.0.2.99',site_id,'lan' FROM eyes WHERE eye_id='east'"); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := tx.Exec(t.Context(), end.sql); err != nil {
				t.Fatal(err)
			}
			got, err := single.Ended(t.Context(), tx, "acme", device)
			if err != nil || got == nil || got.Why != end.why || got.IP.String() != ip || got.Kind != cfg.SingleDevice_KIND_UPS {
				t.Fatalf("ended = %+v, %v", got, err)
			}
			if end.why == "changed" {
				if of, err := single.Ended(t.Context(), tx, "acme", "whole"); err != nil || of == nil || of.Why != end.why {
					t.Errorf("the one that it's a part of now: %+v, %v", of, err)
				}
			}
		})
	}
}

// With SNMPv3, the same device can come with another MAC address. With SNMPv2c, that's the only thing to know it by.
func TestIntegrationSingleAnotherMAC(t *testing.T) {
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const (
		ip     = "192.0.2.19"
		other  = "UPDATE bindings SET mac='00:00:5e:00:53:fe' WHERE ip='192.0.2.19'"
		third  = "UPDATE bindings SET mac='00:00:5e:00:53:fd' WHERE ip='192.0.2.19'"
		nobody = "UPDATE bindings SET mac=NULL WHERE ip='192.0.2.19'"
		pinned = `UPDATE single_approvals SET engine_id='\x8000137001'`
		taken  = "UPDATE bindings SET device_id='laptop' WHERE ip='192.0.2.19'"
	)
	w.deliver(t, i, w.arp(w.at(2), macA, ip))
	device := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
	w.exec(t, `INSERT INTO eye_keys(org_id,eye_id,nkey,curve_key,approved) VALUES('acme','east','U'||repeat('A',55),'X'||repeat('A',55),true)`)
	w.exec(t, `INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen) VALUES('acme','laptop',1,'mac','active',now(),false,now(),now(),now())`)
	for _, c := range []struct {
		what   string
		v3     bool
		before string
		then   []string
		why    string // empty if it's still read
	}{
		{"its other network port", true, "", []string{pinned, other, third, other}, ""},
		{"nobody has proved who it is", true, "", []string{other}, "other_mac"},
		{"it becomes known", true, nobody, []string{other}, ""},
		{"it becomes known, and then it's another", true, nobody, []string{other, third}, "other_mac"},
		{"SNMPv2c", false, "", []string{other}, "other_mac"},
		{"another device", true, "", []string{pinned, taken}, "address_taken"},
	} {
		t.Run(c.what, func(t *testing.T) {
			tx, err := w.pool.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
			run := func(sql string) {
				t.Helper()
				if _, err := tx.Exec(t.Context(), sql); err != nil {
					t.Fatalf("%s: %v", sql, err)
				}
			}
			if c.before != "" {
				run(c.before)
			}
			if _, err := single.Approve(t.Context(), tx, single.Approval{Org: "acme", Eye: "east", Device: device, Space: "lan", IP: netip.MustParseAddr(ip), Port: 161, Kind: cfg.SingleDevice_KIND_STORAGE, Login: "boxes", V3: c.v3}); err != nil {
				t.Fatal(err)
			}
			for _, sql := range c.then {
				run(sql)
			}
			got, err := single.Ended(t.Context(), tx, "acme", device)
			if err != nil {
				t.Fatal(err)
			}
			why := ""
			if got != nil {
				why = got.Why
			}
			var is bool
			if err := tx.QueryRow(t.Context(), "SELECT EXISTS (SELECT FROM single_approvals)").Scan(&is); err != nil {
				t.Fatal(err)
			}
			if why != c.why || is != (c.why == "") {
				t.Errorf("it ended because of %q, and is read: %t. Want %q", why, is, c.why)
			}
		})
	}
}

// An eye's config takes the approvals in the order of their devices. A batch has to do the same, in whichever order its
// readings arrived. Otherwise each can wait for the other.
func TestIntegrationSingleLocksInOrder(t *testing.T) {
	w := newWorld(t)
	i := w.ingest(t, Config{})
	scope := &cfg.EyeConfig{}
	targets := map[string]*pb.SingleTarget{}
	w.exec(t, `INSERT INTO eye_keys(org_id,eye_id,nkey,curve_key,approved) VALUES('acme','east','U'||repeat('A',55),'X'||repeat('A',55),true)`)
	for id, ip := range map[string]string{"box-a": "192.0.2.31", "box-b": "192.0.2.32"} {
		w.exec(t, `INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen) VALUES('acme',$1,1,'mac','active',now(),false,now(),now(),now())`, id)
		w.exec(t, `INSERT INTO bindings(org_id,binding_id,address_space_id,ip,mac,device_id,generation,opened_at,last_bound,last_observed,source_interval) VALUES('acme',$1,'lan',$2::text::inet,('00:00:5e:00:53:'||right($2::text,2))::macaddr,$1,1,now(),now(),now(),'5 minutes')`, id, ip)
		if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) (err error) {
			targets[id], err = single.Approve(t.Context(), tx, single.Approval{Org: "acme", Eye: "east", Device: id, Space: "lan", IP: netip.MustParseAddr(ip), Port: 161, Kind: cfg.SingleDevice_KIND_UPS, Login: "meter", V3: true})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		scope.SingleDevices = append(scope.SingleDevices, &cfg.SingleDevice{Target: targets[id]})
	}
	raw, err := proto.Marshal(scope)
	if err != nil {
		t.Fatal(err)
	}
	w.exec(t, "DELETE FROM eye_config_scopes WHERE org_id='acme'")
	w.exec(t, `INSERT INTO eye_config_scopes(org_id,eye_id,version,scope) VALUES('acme','east',1,$1)`, raw)
	at := time.Now().UTC() // after they were approved
	for n, order := range [][]string{{"box-a", "box-b"}, {"box-b", "box-a"}} {
		var list []*delivery
		for _, id := range order {
			env := w.run("east", at, pb.Method_METHOD_SINGLE, &pb.Target{Target: &pb.Target_Single{Single: targets[id]}}, func(c *pb.SnapshotChunk) {
				const name = "upsEstimatedChargeRemaining"
				c.Header.SnmpEngine = &pb.SnmpEngine{Id: []byte("meter")}
				c.Rows = &pb.SnapshotChunk_Single{Single: &pb.SingleRows{Sequence: uint64(n + 1), Groups: []*pb.Group{{
					MibObject: name, Complete: true, ObservedAt: timestamppb.New(at), Sequence: uint64(n + 1), Cells: []*pb.Cell{{Column: name, Value: &pb.Cell_Number{Number: 80}}},
				}}}}
			})
			m, err := open(subjectOf(env), env.GetCreatedAt().AsTime(), encode(t, env))
			if err != nil {
				t.Fatal(err)
			}
			list = append(list, &delivery{message: m})
		}
		func() {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			config, err := w.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = config.Rollback(context.WithoutCancel(ctx)) }()
			if _, err := config.Exec(ctx, "SELECT FROM single_approvals WHERE device_id='box-a' FOR NO KEY UPDATE"); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- i.apply(ctx, "acme", list) }()
			for waiting := false; !waiting; time.Sleep(5 * time.Millisecond) {
				if err := config.QueryRow(ctx, "SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))").Scan(&waiting); err != nil {
					t.Fatal(err)
				}
			}
			// The batch waits for the first one, so it mustn't have the second.
			if _, err := config.Exec(ctx, "SELECT FROM single_approvals WHERE device_id='box-b' FOR NO KEY UPDATE NOWAIT"); err != nil {
				t.Errorf("readings of %v: the config can't go on: %v", order, err)
			}
			if err := config.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			for _, d := range list {
				if d.refused != nil {
					t.Errorf("readings of %v: %v", order, d.refused)
				}
			}
		}()
	}
}

// Nothing about a refusal is signed. So one of them, which anybody can send, switches nothing off, whichever kind of login it is.
func TestIntegrationSingleRefusals(t *testing.T) {
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const ip = "192.0.2.19"
	w.deliver(t, i, w.arp(w.at(2), macA, ip))
	device := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
	w.exec(t, `INSERT INTO eye_keys(org_id,eye_id,nkey,curve_key,approved) VALUES('acme','east','U'||repeat('A',55),'X'||repeat('A',55),true)`)
	const counts = "SELECT concat_ws(' ',auth_failed::text,auth_refusal_count,refused_why) FROM single_approvals"
	for _, v3 := range []bool{false, true} {
		var target *pb.SingleTarget
		if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) (err error) {
			target, err = single.Approve(t.Context(), tx, single.Approval{Org: "acme", Eye: "east", Device: device, Space: "lan", IP: netip.MustParseAddr(ip), Port: 161, Kind: cfg.SingleDevice_KIND_UPS, Login: "meter", V3: v3})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		raw, err := proto.Marshal(&cfg.EyeConfig{SingleDevices: []*cfg.SingleDevice{{Target: target}}})
		if err != nil {
			t.Fatal(err)
		}
		w.exec(t, "DELETE FROM eye_config_scopes WHERE org_id='acme'")
		w.exec(t, `INSERT INTO eye_config_scopes(org_id,eye_id,version,scope) VALUES('acme','east',1,$1)`, raw)
		start := time.Now().UTC()
		refusal := func(seq uint64, after time.Duration, also ...*pb.Group) {
			t.Helper()
			at := start.Add(after)
			env := w.run("east", at, pb.Method_METHOD_SINGLE, &pb.Target{Target: &pb.Target_Single{Single: target}}, func(c *pb.SnapshotChunk) {
				c.Header.Complete = false
				c.Header.CompletedAt = timestamppb.New(at)
				c.Header.Errors = []*pb.SnapshotError{{Code: pb.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, Message: "the device doesn't\x00 know the user"}}
				if len(also) > 0 && v3 {
					c.Header.SnmpEngine = &pb.SnmpEngine{Id: []byte("meter")}
				}
				for _, g := range also {
					g.Sequence, g.ObservedAt = seq, timestamppb.New(at)
				}
				c.Rows = &pb.SnapshotChunk_Single{Single: &pb.SingleRows{Sequence: seq, Groups: also}}
			})
			env.CreatedAt = timestamppb.New(at)
			if d := w.deliver(t, w.ingest(t, Config{Now: func() time.Time { return at }}), env)[0]; d.refused != nil {
				t.Errorf("v3 %t, reading %d: %v", v3, seq, d.refused)
			}
		}
		const why = " the device doesn't know the user"
		refusal(1, 0)
		w.want(t, "one refusal", counts, "false 1"+why)
		refusal(2, 30*time.Minute)
		w.want(t, "two in half an hour", counts, "false 2"+why)
		// Whoever answers one question has let the eye in, whatever it says to another.
		refusal(3, 40*time.Minute, &pb.Group{MibObject: "upsEstimatedChargeRemaining", Complete: true, Cells: []*pb.Cell{{Column: "upsEstimatedChargeRemaining", Value: &pb.Cell_Number{Number: 80}}}})
		w.want(t, "it answers", counts, "false 0 ")
		refusal(4, 50*time.Minute)
		refusal(5, 80*time.Minute)
		refusal(6, 111*time.Minute)
		w.want(t, "three in more than an hour", counts, "true 3"+why)
	}
}

// Another engine at a proven device's address: that's only what somebody there says, so it ends nothing. The page says since when.
func TestIntegrationSingleAnotherEngine(t *testing.T) {
	w := newWorld(t)
	const ip = "192.0.2.19"
	w.deliver(t, w.ingest(t, Config{}), w.arp(w.at(2), macA, ip))
	device := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
	w.exec(t, `INSERT INTO eye_keys(org_id,eye_id,nkey,curve_key,approved) VALUES('acme','east','U'||repeat('A',55),'X'||repeat('A',55),true)`)
	// Signed, and not encrypted.
	w.exec(t, `INSERT INTO single_snmp_logins(org_id,login_id,name,credentials,version,username,auth_protocol,priv_protocol) VALUES('acme','open','Open','x','v3','reader','sha256','none')`)
	var target *pb.SingleTarget
	if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) (err error) {
		target, err = single.Approve(t.Context(), tx, single.Approval{Org: "acme", Eye: "east", Device: device, Space: "lan", IP: netip.MustParseAddr(ip), Port: 161, Kind: cfg.SingleDevice_KIND_UPS, Login: "open", V3: true})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(&cfg.EyeConfig{SingleDevices: []*cfg.SingleDevice{{Target: target}}})
	if err != nil {
		t.Fatal(err)
	}
	w.exec(t, "DELETE FROM eye_config_scopes WHERE org_id='acme'")
	w.exec(t, `INSERT INTO eye_config_scopes(org_id,eye_id,version,scope) VALUES('acme','east',1,$1)`, raw)
	start := time.Now().UTC()
	reading := func(seq uint64, after time.Duration, other bool) Reason {
		t.Helper()
		at := start.Add(after)
		env := w.run("east", at, pb.Method_METHOD_SINGLE, &pb.Target{Target: &pb.Target_Single{Single: target}}, func(c *pb.SnapshotChunk) {
			c.Header.CompletedAt = timestamppb.New(at)
			rows := &pb.SingleRows{Sequence: seq}
			c.Rows = &pb.SnapshotChunk_Single{Single: rows}
			if other {
				c.Header.Complete = false
				c.Header.Errors = []*pb.SnapshotError{{Code: pb.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE}}
				return
			}
			const name = "upsEstimatedChargeRemaining"
			c.Header.SnmpEngine = &pb.SnmpEngine{Id: []byte("meter")}
			rows.Groups = []*pb.Group{{MibObject: name, Complete: true, ObservedAt: timestamppb.New(at), Sequence: seq, Cells: []*pb.Cell{{Column: name, Value: &pb.Cell_Number{Number: 80}}}}}
		})
		env.CreatedAt = timestamppb.New(at)
		return reasonOf(w.deliver(t, w.ingest(t, Config{Now: func() time.Time { return at }}), env)[0].refused)
	}
	if why := reading(1, 0, false); why != "" {
		t.Fatal(why)
	}
	for n := range uint64(4) {
		if why := reading(2+n, time.Duration(n+1)*time.Hour, true); why != "single_other_device" {
			t.Errorf("another engine: %q", why)
		}
	}
	const since = "SELECT extract(epoch FROM other_since - '%s'::timestamptz)::int FROM single_approvals"
	w.want(t, "still approved, and since when", strings.ReplaceAll(since, "%s", start.Format(time.RFC3339Nano)), "3600")
	if why := reading(9, 6*time.Hour, false); why != "" {
		t.Errorf("it's back: %q", why)
	}
	w.want(t, "it's back", "SELECT other_since IS NULL FROM single_approvals", "true")
	// A login that isn't encrypted is kept back while two have the address, however often the device has proved itself.
	w.exec(t, "UPDATE bindings SET contested=true WHERE ip='192.0.2.19'")
	if why := reading(10, 7*time.Hour, false); why != "single_not_now" {
		t.Errorf("not encrypted, at a contested address: %q", why)
	}
}

// Whoever changes a device has its row before the approval. A batch that says something about a device and has a reading of
// it does the same, in whichever order the two came.
func TestIntegrationSingleAfterItsDevice(t *testing.T) {
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const ip = "192.0.2.19"
	w.deliver(t, i, w.arp(w.at(2), macA, ip))
	device := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
	w.exec(t, `INSERT INTO eye_keys(org_id,eye_id,nkey,curve_key,approved) VALUES('acme','east','U'||repeat('A',55),'X'||repeat('A',55),true)`)
	var target *pb.SingleTarget
	if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) (err error) {
		target, err = single.Approve(t.Context(), tx, single.Approval{Org: "acme", Eye: "east", Device: device, Space: "lan", IP: netip.MustParseAddr(ip), Port: 161, Kind: cfg.SingleDevice_KIND_UPS, Login: "meter", V3: true})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	read := w.run("east", at, pb.Method_METHOD_SINGLE, &pb.Target{Target: &pb.Target_Single{Single: target}}, func(c *pb.SnapshotChunk) {
		c.Rows = &pb.SnapshotChunk_Single{Single: &pb.SingleRows{Sequence: 1}}
	})
	var list []*delivery
	for _, env := range []*pb.Envelope{read, w.arp(w.at(3), macA, ip)} {
		m, err := open(subjectOf(env), env.GetCreatedAt().AsTime(), encode(t, env))
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, &delivery{message: m})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	person, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = person.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := person.Exec(ctx, "SELECT FROM devices WHERE device_id=$1 FOR UPDATE", device); err != nil {
		t.Fatal(err)
	}
	if _, err := person.Exec(ctx, "SELECT FROM bindings WHERE ip='192.0.2.19' FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- i.apply(ctx, "acme", list) }()
	for waiting := false; !waiting; time.Sleep(5 * time.Millisecond) {
		if err := person.QueryRow(ctx, "SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))").Scan(&waiting); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := person.Exec(ctx, "SELECT FROM single_approvals WHERE device_id=$1 FOR UPDATE NOWAIT", device); err != nil {
		t.Errorf("whoever has the device can't go on: %v", err)
	}
	if err := person.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// What somebody has right now is for the next time. Waiting for one while having others is how two end up waiting for each other.
func TestIntegrationSingleExpireWaitsForNobody(t *testing.T) {
	w := newWorld(t)
	for _, id := range []string{"box-a", "box-b"} {
		w.exec(t, `INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen) VALUES('acme',$1,1,'mac','active',now(),false,now(),now(),now())`, id)
		w.exec(t, `INSERT INTO single_approvals(org_id,device_id,generation,address_space_id,ip,port,eye_id,login_id,kind,v3,stamps) VALUES('acme',$1,$1,'lan',CASE $1 WHEN 'box-a' THEN '192.0.2.31'::inet ELSE '192.0.2.32' END,161,'east','meter',2,true,'{"sysUpTime":{"At":"2020-01-01T00:00:00Z","Sequence":1}}')`, id)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	tx, err := w.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, "SELECT FROM single_approvals WHERE device_id='box-a' FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	if err := single.Expire(ctx, w.pool, "acme", time.Now()); err != nil {
		t.Fatal(err)
	}
	const left = "SELECT device_id FROM single_approvals WHERE stamps<>'{}' ORDER BY 1"
	w.want(t, "the one that nobody has", left, "box-a")
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := single.Expire(ctx, w.pool, "acme", time.Now()); err != nil {
		t.Fatal(err)
	}
	w.want(t, "and later the other", left)
}

// What a storage box says at its maker's own place isn't a reading that people see. It goes to what the device is.
func TestIntegrationSingleSaysWhatItIs(t *testing.T) {
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.arp(w.at(2), macA, "192.0.2.19"))
	device := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
	target := w.approves(t, map[string]string{device: "192.0.2.19"})[device]
	w.exec(t, "UPDATE single_approvals SET kind = 3, told_maker = 'Synology'")
	text := func(s string) *pb.Cell { return &pb.Cell{Value: &pb.Cell_Text{Text: s}} }
	seq := uint64(0)
	reads := func(own map[string]*pb.Cell) *pb.Envelope {
		seq++
		at := time.Now().UTC()
		return w.run("east", at, pb.Method_METHOD_SINGLE, &pb.Target{Target: &pb.Target_Single{Single: target}}, func(c *pb.SnapshotChunk) {
			group := func(name string, cell *pb.Cell) *pb.Group {
				cell.Column = name
				return &pb.Group{MibObject: name, Complete: true, ObservedAt: timestamppb.New(at), Sequence: seq, Cells: []*pb.Cell{cell}}
			}
			r := &pb.SingleRows{Sequence: seq, Groups: []*pb.Group{group("hrSystemUptime", &pb.Cell{Value: &pb.Cell_Number{Number: 5000 + int64(seq)}})}} //nolint:gosec // small
			for name, cell := range own {
				r.Groups = append(r.Groups, group(name, cell))
			}
			c.Header.CompletedAt = timestamppb.New(at)
			c.Rows = &pb.SnapshotChunk_Single{Single: r}
		})
	}
	const said = "SELECT said_model || ' / ' || said_version FROM single_approvals"
	for _, step := range []struct {
		what string
		own  map[string]*pb.Cell
		want string
		news string // whether it's looked at again
	}{
		{"nothing yet", nil, " / ", "0"},
		{"a version", map[string]*pb.Cell{"ownModel": text("DS999+"), "ownVersion": text("DSM 9.8-98765")}, "DS999+ / DSM 9.8-98765", "1"},
		{"it isn't asked each time", nil, "DS999+ / DSM 9.8-98765", "0"},
		{"the same", map[string]*pb.Cell{"ownModel": text("DS999+"), "ownVersion": text("DSM 9.8-98765")}, "DS999+ / DSM 9.8-98765", "0"},
		{"a newer one", map[string]*pb.Cell{"ownModel": text("DS999+"), "ownVersion": text("DSM 9.9-99123")}, "DS999+ / DSM 9.9-99123", "1"},
	} {
		w.exec(t, "DELETE FROM classify_queue")
		w.deliver(t, i, reads(step.own))
		w.want(t, step.what, said, step.want)
		w.want(t, step.what+", for the rules", "SELECT count(*) FROM classify_queue WHERE device_id = '"+device+"'", step.news)
	}
	lines, err := single.Current(t.Context(), w.pool, "acme", device, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range lines {
		if strings.HasPrefix(l.Object, "own") || strings.Contains(l.Value, "DSM") {
			t.Errorf("it's a reading: %+v", l)
		}
	}
	for what, cell := range map[string]*pb.Cell{"a number": {Value: &pb.Cell_Number{Number: 9}}, "a long text": text(strings.Repeat("9", 201)), "a row of a table": {Index: []uint32{1}, Value: &pb.Cell_Text{Text: "DSM 9.8-98765"}}} {
		if d := w.deliver(t, i, reads(map[string]*pb.Cell{"ownVersion": cell}))[0]; reasonOf(d.refused) != "single_cell" {
			t.Errorf("%s is taken in: %v", what, d.refused)
		}
	}
	w.exec(t, "UPDATE single_approvals SET kind = 2")
	if d := w.deliver(t, i, reads(map[string]*pb.Cell{"ownVersion": text("DSM 9.8-98765")}))[0]; d.refused == nil {
		t.Error("a battery backup says it, too")
	}
	w.want(t, "after all that", said, "DS999+ / DSM 9.9-99123")
}

// approves has an eye read some devices, by its config as well.
func (w *world) approves(t *testing.T, addresses map[string]string) map[string]*pb.SingleTarget {
	t.Helper()
	w.exec(t, `INSERT INTO eye_keys(org_id,eye_id,nkey,curve_key,approved) VALUES('acme','east','U'||repeat('A',55),'X'||repeat('A',55),true) ON CONFLICT DO NOTHING`)
	all, scope := map[string]*pb.SingleTarget{}, &cfg.EyeConfig{}
	for device, ip := range addresses {
		if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) (err error) {
			all[device], err = single.Approve(t.Context(), tx, single.Approval{Org: "acme", Eye: "east", Device: device, Space: "lan", IP: netip.MustParseAddr(ip), Port: 161, Kind: cfg.SingleDevice_KIND_UPS, Login: "meter"})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		scope.SingleDevices = append(scope.SingleDevices, &cfg.SingleDevice{Target: all[device]})
	}
	raw, err := proto.Marshal(scope)
	if err != nil {
		t.Fatal(err)
	}
	w.exec(t, "DELETE FROM eye_config_scopes WHERE org_id='acme'")
	w.exec(t, `INSERT INTO eye_config_scopes(org_id,eye_id,version,scope) VALUES('acme','east',1,$1)`, raw)
	return all
}

// charge is a reading of a battery backup that's full.
func (w *world) charge(target *pb.SingleTarget, seq uint64) *pb.Envelope {
	at := time.Now().UTC()
	return w.run("east", at, pb.Method_METHOD_SINGLE, &pb.Target{Target: &pb.Target_Single{Single: target}}, func(c *pb.SnapshotChunk) {
		const name = "upsEstimatedChargeRemaining"
		c.Header.CompletedAt = timestamppb.New(at)
		c.Rows = &pb.SnapshotChunk_Single{Single: &pb.SingleRows{Sequence: seq, Groups: []*pb.Group{{
			MibObject: name, Complete: true, ObservedAt: timestamppb.New(at), Sequence: seq, Cells: []*pb.Cell{{Column: name, Value: &pb.Cell_Number{Number: 100}}},
		}}}}
	})
}

func deliveries(t *testing.T, envs ...*pb.Envelope) (list []*delivery) {
	t.Helper()
	for _, env := range envs {
		m, err := open(subjectOf(env), env.GetCreatedAt().AsTime(), encode(t, env))
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, &delivery{message: m})
	}
	return list
}

// Somebody else gets the address of one device, and that ends its approval and marks the eye. In the same batch is a reading of
// another one of that eye. Whoever writes the eye's config has the second one already, and wants the first one and the eye.
func TestIntegrationSingleAfterTheInventory(t *testing.T) {
	for what, first := range map[string]int{"the inventory first": 0, "the reading first": 1} {
		t.Run(what, func(t *testing.T) {
			w := newWorld(t)
			i := w.ingest(t, Config{})
			const box = "00-box" // before any ID that ingest makes
			w.deliver(t, i, w.arp(w.at(2), macA, "192.0.2.19"))
			moved := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
			w.exec(t, `INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen) VALUES('acme',$1,1,'mac','active',now(),false,now(),now(),now())`, box)
			w.exec(t, `INSERT INTO bindings(org_id,binding_id,address_space_id,ip,mac,device_id,generation,opened_at,last_bound,last_observed,source_interval) VALUES('acme',$1,'lan','192.0.2.31','00:00:5e:00:53:31',$1,1,now(),now(),now(),'5 minutes')`, box)
			targets := w.approves(t, map[string]string{moved: "192.0.2.19", box: "192.0.2.31"})
			envs := []*pb.Envelope{w.arp(w.at(4), macB, "192.0.2.19"), w.charge(targets[box], 1)}
			list := deliveries(t, envs[first], envs[1-first])

			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			config, err := w.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = config.Rollback(context.WithoutCancel(ctx)) }()
			if _, err := config.Exec(ctx, "SELECT FROM single_approvals WHERE device_id=$1 FOR UPDATE", box); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- i.apply(ctx, "acme", list) }()
			for waiting := false; !waiting; time.Sleep(5 * time.Millisecond) {
				if err := config.QueryRow(ctx, "SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))").Scan(&waiting); err != nil {
					t.Fatal(err)
				}
			}
			for _, wants := range []string{"SELECT FROM single_approvals WHERE device_id<>'00-box' FOR UPDATE NOWAIT", "SELECT FROM eyes WHERE eye_id='east' FOR NO KEY UPDATE NOWAIT"} {
				if _, err := config.Exec(ctx, wants); err != nil {
					t.Fatalf("the config can't go on: %s: %v", wants, err)
				}
			}
			if err := config.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			for _, d := range list {
				if d.refused != nil {
					t.Error(d.refused)
				}
			}
			w.want(t, "only the other one is read", "SELECT device_id FROM single_approvals", box)
			w.want(t, "and its reading is there", "SELECT device_id FROM single_values", box)
		})
	}
}

// If a reading can't be stored, what was said about the inventory stays, and nothing of it is there twice once both come again.
func TestIntegrationSingleFailsAlone(t *testing.T) {
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	owner := func(sql string) {
		t.Helper()
		if _, err := d.Owner(t).Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.arp(w.at(2), macA, "192.0.2.19"))
	device := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
	target := w.approves(t, map[string]string{device: "192.0.2.19"})[device]
	list := deliveries(t, w.charge(target, 1), w.arp(w.at(3), macB, "192.0.2.20"))
	owner(`CREATE FUNCTION breaks() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'it breaks' USING ERRCODE='22000'; END $$`)
	owner("CREATE TRIGGER breaks BEFORE INSERT ON single_values FOR EACH ROW EXECUTE FUNCTION breaks()")
	if err := i.apply(t.Context(), "acme", list); err == nil {
		t.Fatal("the reading was stored")
	}
	const inventory = "SELECT (SELECT count(*) FROM devices),(SELECT count(*) FROM bindings),(SELECT count(*) FROM events)"
	before := w.query(t, inventory)
	w.want(t, "the other device is there", "SELECT count(*) FROM bindings WHERE ip='192.0.2.20'", "1")
	w.want(t, "the reading counts as never seen", "SELECT high_sequence FROM single_approvals", "0")
	owner("DROP TRIGGER breaks ON single_values")
	for range 2 {
		if err := i.apply(t.Context(), "acme", list); err != nil {
			t.Fatal(err)
		}
		w.want(t, "nothing is there twice", inventory, before...)
		w.want(t, "one reading", "SELECT (SELECT count(*) FROM single_values),(SELECT high_sequence FROM single_approvals)", "1 1")
	}
}

// A device can get another address that network gear has. It isn't read any more then, and its page has to say so.
func TestIntegrationSingleBecomesGear(t *testing.T) {
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.arp(w.at(2), macA, "192.0.2.19"))
	device := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
	target := w.approves(t, map[string]string{device: "192.0.2.19"})[device]
	w.exec(t, "INSERT INTO infrastructure_devices(org_id,infrastructure_device_id,name,address,site_id,address_space_id) SELECT 'acme','sw','sw','192.0.2.99',site_id,'lan' FROM eyes WHERE eye_id='east'")
	w.exec(t, `INSERT INTO bindings(org_id,binding_id,address_space_id,ip,mac,device_id,generation,opened_at,last_bound,last_observed,source_interval) VALUES('acme','second','lan','192.0.2.99','00:00:5e:00:53:99',$1,1,now(),now(),now(),'5 minutes')`, device)
	w.want(t, "at its own address, nothing has changed", "SELECT count(*) FROM single_approvals", "1")
	if d := w.deliver(t, i, w.charge(target, 1))[0]; reasonOf(d.refused) != "single_approval_ended" {
		t.Errorf("its next reading: %v", d.refused)
	}
	w.want(t, "why it isn't read any more", "SELECT why FROM single_endings", "switch")
}

// What the eye has left out is said on the page for as long as the reading is there.
func TestIntegrationSingleSaysWhatIsLeftOut(t *testing.T) {
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.arp(w.at(2), macA, "192.0.2.19"))
	device := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
	target := w.approves(t, map[string]string{device: "192.0.2.19"})[device]
	w.exec(t, "UPDATE single_approvals SET kind=3")
	at := time.Now().UTC()
	env := w.run("east", at, pb.Method_METHOD_SINGLE, &pb.Target{Target: &pb.Target_Single{Single: target}}, func(c *pb.SnapshotChunk) {
		g := &pb.Group{MibObject: "hrStorageTable", Complete: true, ObservedAt: timestamppb.New(at), Sequence: 1, LeftOut: 148}
		text := func(column, s string) *pb.Cell {
			return &pb.Cell{Index: []uint32{1}, Column: column, Value: &pb.Cell_Text{Text: s}}
		}
		number := func(column string, n int64) *pb.Cell {
			return &pb.Cell{Index: []uint32{1}, Column: column, Value: &pb.Cell_Number{Number: n}}
		}
		g.Cells = []*pb.Cell{
			{Index: []uint32{1}, Column: "hrStorageType", Value: &pb.Cell_Oid{Oid: "1.3.6.1.2.1.25.2.1.4"}}, text("hrStorageDescr", "/mnt/tank"),
			number("hrStorageAllocationUnits", 4096), number("hrStorageSize", 1<<30), number("hrStorageUsed", 1<<29),
		}
		c.Header.CompletedAt = timestamppb.New(at)
		c.Rows = &pb.SnapshotChunk_Single{Single: &pb.SingleRows{Sequence: 1, Groups: []*pb.Group{g}}}
	})
	if d := w.deliver(t, i, env)[0]; d.refused != nil {
		t.Fatal(d.refused)
	}
	got, err := single.Current(t.Context(), w.pool, "acme", device, at)
	if err != nil || len(got) != 2 || !strings.HasPrefix(got[1].Value, "148 more disks aren’t shown") {
		t.Errorf("the page has %+v, %v", got, err)
	}
}

// After a restore, an eye can still have a config from before, and read whoever has the address now.
func TestIntegrationSingleAfterRestoring(t *testing.T) {
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.arp(w.at(2), macA, "192.0.2.19"))
	device := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
	target := w.approves(t, map[string]string{device: "192.0.2.19"})[device]
	w.exec(t, "UPDATE single_approvals SET restored_at=now()")
	if d := w.deliver(t, i, w.charge(target, 1))[0]; reasonOf(d.refused) != "single_approval" {
		t.Errorf("a reading while it waits: %v", d.refused)
	}
	if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
		return single.Accept(t.Context(), tx, "acme", "east", w.charge(target, 2).GetSnapshot(), time.Now(), time.Now())
	}); !errors.Is(err, single.Refusal("generation")) {
		t.Errorf("past the first look: %v", err)
	}
	w.want(t, "nothing of it is stored", "SELECT (SELECT count(*) FROM single_values)+(SELECT count(*) FROM single_kinds)+(SELECT high_sequence FROM single_approvals)", "0")
}

// Ingest writes what it has heard of again and again. Whoever reads no single device mustn't pay for that.
func TestIntegrationSingleCostsNothingUnused(t *testing.T) {
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.arp(w.at(2), macA, "192.0.2.19"))
	calls := func(sql string) (n int) {
		t.Helper()
		tx, err := d.Owner(t).Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
		// In its place, one that only counts.
		if _, err := tx.Exec(t.Context(), `CREATE SEQUENCE calls; CREATE OR REPLACE FUNCTION single_end() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM nextval('public.calls'); RETURN NULL; END $$`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		if err := tx.QueryRow(t.Context(), "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM calls").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for sql, want := range map[string]int{
		"UPDATE bindings SET device_id=device_id,mac=mac,contested=contested,closed_at=closed_at,last_observed=now()": 0,
		"UPDATE addresses SET contest_until=contest_until":                                                            0,
		"UPDATE bindings SET mac='00:00:5e:00:53:fe',last_observed=now()":                                             1,
		"UPDATE bindings SET contested=true":                                                                          1,
	} {
		if n := calls(sql); n != want {
			t.Errorf("%s calls it %d times, want %d", sql, n, want)
		}
	}
}

// A mere parted_devices sighting (e.g. a printer seen at a switch's IP) leaves its single-device
// approval intact, whereas moving or deleting a MAC on device_macs ends the approval with 'changed'
// (and deleting the device leaves no spurious single_endings row).
func TestIntegrationSinglePartedDevicesVsMacSplit(t *testing.T) {
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const ip = "192.0.2.19"
	w.deliver(t, i, w.arp(w.at(2), macA, ip))
	device := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
	w.exec(t, `INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen) VALUES('acme','other',1,'mac','active',now(),false,now(),now(),now())`)

	// 1. Sighting in parted_devices leaves the approval intact.
	w.approves(t, map[string]string{device: ip})
	w.exec(t, `INSERT INTO parted_devices(org_id,device_id,other_device_id) VALUES('acme',$1,'other')`, device)
	w.want(t, "parted_devices sighting keeps approval", "SELECT count(*) FROM single_approvals WHERE device_id='"+device+"'", "1")
	w.want(t, "parted_devices sighting writes no ending", "SELECT count(*) FROM single_endings WHERE device_id='"+device+"'", "0")

	// 2. Real split via UPDATE device_macs ends the approval with 'changed'.
	w.exec(t, `UPDATE device_macs SET device_id='other' WHERE org_id='acme' AND device_id=$1`, device)
	w.want(t, "mac move ends approval", "SELECT count(*) FROM single_approvals WHERE device_id='"+device+"'", "0")
	w.want(t, "mac move records changed", "SELECT why FROM single_endings WHERE device_id='"+device+"'", "changed")
	w.exec(t, `UPDATE device_macs SET device_id=$1 WHERE org_id='acme' AND device_id='other'`, device)
	w.exec(t, `DELETE FROM single_endings`)

	// 3. Real split via DELETE FROM device_macs ends the approval with 'changed'.
	w.approves(t, map[string]string{device: ip})
	w.exec(t, `DELETE FROM device_macs WHERE org_id='acme' AND device_id=$1`, device)
	w.want(t, "mac delete ends approval", "SELECT count(*) FROM single_approvals WHERE device_id='"+device+"'", "0")
	w.want(t, "mac delete records changed", "SELECT why FROM single_endings WHERE device_id='"+device+"'", "changed")

	// 4. Device deletion deletes device_macs after recording deleted_devices and leaves no ending.
	w.exec(t, `INSERT INTO device_macs(org_id,mac,device_id,vendor) VALUES('acme',$1::text::macaddr,$2,'')`, macA, device)
	w.exec(t, `DELETE FROM single_endings`)
	w.approves(t, map[string]string{device: ip})
	deletiontest.Allow(t, w.pool, "acme")
	deletiontest.Delete(t, w.pool, "acme", device)
	w.want(t, "deletion leaves no approval or ending", "SELECT (SELECT count(*) FROM single_approvals)+(SELECT count(*) FROM single_endings)", "0")
}

// Displaced switches (displaced_at IS NOT NULL) do not count as network gear for is_network_gear()
// and do not end single-device approvals via infrastructure_devices or infrastructure_addresses.
func TestIntegrationSingleDisplacedSwitchDoesNotEnd(t *testing.T) {
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const ip = "192.0.2.19"
	w.deliver(t, i, w.arp(w.at(2), macA, ip))
	device := w.query(t, "SELECT device_id FROM bindings WHERE ip='192.0.2.19'")[0]
	w.exec(t, `INSERT INTO infrastructure_devices(org_id,infrastructure_device_id,name,address,site_id,address_space_id,displaced_at)
		SELECT 'acme','sw-disp','Displaced','192.0.2.19',site_id,'lan',now() FROM eyes WHERE eye_id='east'`)
	w.exec(t, `INSERT INTO infrastructure_addresses(org_id,infrastructure_device_id,address_space_id,ip,if_index)
		VALUES('acme','sw-disp','lan','192.0.2.19',1)`)

	var gear bool
	if err := w.pool.QueryRow(t.Context(), `SELECT is_network_gear('acme',$1,'lan','192.0.2.19')`, device).Scan(&gear); err != nil || gear {
		t.Fatalf("is_network_gear for displaced switch = (%t, %v), want (false, nil)", gear, err)
	}
	w.approves(t, map[string]string{device: ip})
	// Updating a displaced switch or adding another of its addresses must not end the single approval.
	w.exec(t, `UPDATE infrastructure_devices SET address='192.0.2.19' WHERE org_id='acme' AND infrastructure_device_id='sw-disp'`)
	w.exec(t, `INSERT INTO infrastructure_addresses(org_id,infrastructure_device_id,address_space_id,ip,if_index) VALUES('acme','sw-disp','lan','192.0.2.19',2) ON CONFLICT DO NOTHING`)
	w.want(t, "displaced switch keeps approval", "SELECT count(*) FROM single_approvals", "1")

	// Once displaced_at is cleared, the switch is active again and ends the approval as 'switch'.
	w.exec(t, `UPDATE infrastructure_devices SET displaced_at=NULL WHERE org_id='acme' AND infrastructure_device_id='sw-disp'`)
	w.want(t, "active switch ends approval", "SELECT count(*) FROM single_approvals", "0")
	w.want(t, "active switch records switch", "SELECT why FROM single_endings", "switch")
}
