//go:build integration

package ingest

import (
	"context"
	"errors"
	"net/netip"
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
	w.deliver(t, i, first, poll(1, -1), poll(2, 99))
	check("80 %")
	w.want(t, "pin reaches finisher", "SELECT config_incomplete_since IS NOT NULL FROM eyes WHERE eye_id='east'", "true")
	partial := poll(3, 60)
	partial.GetSnapshot().GetSingle().GetGroups()[0].Complete = false
	w.deliver(t, i, partial)
	check("80 %")
	if err := single.Expire(ctx, w.pool, "acme", at.Add(31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	w.deliver(t, i, first)
	check("")
	w.deliver(t, i, poll(4, 70))
	check("70 %")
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
	check("90 %")
	w.exec(t, "UPDATE eyes SET config_incomplete_since=NULL WHERE eye_id='east'")
	w.deliver(t, i, poll(2, -1), poll(3, 100))
	w.want(t, "auth reaches finisher", "SELECT config_incomplete_since IS NOT NULL FROM eyes WHERE eye_id='east'", "true")
	check("90 %")
	w.want(t, "auth withheld", "SELECT auth_failed FROM single_approvals", "true")
	target = approve()
	at = time.Now().UTC()
	w.deliver(t, i, poll(1, 60))
	check("60 %")
	// An old timeout with a usable group still has to match the engine.
	latePartial := poll(2, 42)
	latePartial.GetSnapshot().Header.Complete = false
	latePartial.GetSnapshot().Header.Errors = []*pb.SnapshotError{{Code: pb.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT}}
	latePartial.GetSnapshot().Header.SnmpEngine.Id = []byte("other")
	latePartial.CreatedAt = timestamppb.New(at.Add(10 * time.Minute))
	w.deliver(t, i, latePartial)
	check("60 %")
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
	check("61 %")
	conflict := poll(5, 45)
	conflict.GetSnapshot().Header.SnmpEngine.Id = []byte("other")
	w.deliver(t, i, conflict)
	check("")
	target = approve()
	at = time.Now().UTC()
	w.deliver(t, i, poll(1, 70))
	w.exec(t, "UPDATE bindings SET contested=true WHERE ip='192.0.2.19'")
	w.deliver(t, i, poll(2, 71))
	check("71 %")
	w.exec(t, "UPDATE bindings SET contested=false WHERE ip='192.0.2.19'")
	target = approve()
	at = time.Now().UTC()
	w.deliver(t, i, poll(1, 60))
	w.exec(t, "INSERT INTO parted_devices(org_id,device_id,other_device_id) VALUES('acme',$1,'part')", device)
	check("")
	target = approve()
	at = time.Now().UTC()
	w.deliver(t, i, poll(1, 65))
	check("65 %")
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
