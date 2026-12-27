//go:build integration

package ingest

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/single"
)

// Synthetic examples of ten ways a device can report. No vendor MIBs or captures.
func TestIntegrationSingleFleet(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	w.exec(t, `INSERT INTO eye_keys(org_id,eye_id,nkey,curve_key,approved) VALUES('acme','east','U'||repeat('A',55),'X'||repeat('A',55),true)`)
	at := time.Now().UTC()
	group := func(name string, index []uint32, fields map[string]any) *pb.Group {
		g := &pb.Group{MibObject: name, Complete: true, Sequence: 1, ObservedAt: timestamppb.New(at)}
		for column, value := range fields {
			c := &pb.Cell{Column: column, Index: index}
			switch v := value.(type) {
			case int:
				c.Value = &pb.Cell_Number{Number: int64(v)}
			case string:
				if column == "hrStorageType" {
					c.Value = &pb.Cell_Oid{Oid: v}
				} else {
					c.Value = &pb.Cell_Text{Text: v}
				}
			}
			g.Cells = append(g.Cells, c)
		}
		return g
	}
	scalar := func(name string, n int) *pb.Group { return group(name, nil, map[string]any{name: n}) }
	supply := func(kind, level int, description string) *pb.Group {
		return group("prtMarkerSuppliesTable", []uint32{1, 1}, map[string]any{"prtMarkerSuppliesClass": 3, "prtMarkerSuppliesType": kind, "prtMarkerSuppliesSupplyUnit": 19, "prtMarkerSuppliesLevel": level, "prtMarkerSuppliesDescription": description, "prtMarkerSuppliesColorantIndex": 1, "prtMarkerSuppliesMarkerIndex": 0})
	}
	disk := func(desc string, kind, size, used int) *pb.Group {
		return group("hrStorageTable", []uint32{1}, map[string]any{"hrStorageType": fmt.Sprintf("1.3.6.1.2.1.25.2.1.%d", kind), "hrStorageSize": size, "hrStorageUsed": used, "hrStorageAllocationUnits": 4096, "hrStorageDescr": desc})
	}
	uptime := scalar("sysUpTime", 104760000)
	missing := group("hrSystemUptime", nil, nil)
	for j, tt := range []struct {
		name   string
		kind   int
		groups []*pb.Group
		want   []string
	}{
		{"laser", 1, []*pb.Group{supply(3, 12, "Toner"), group("prtMarkerColorantTable", []uint32{1, 1}, map[string]any{"prtMarkerColorantMarkerIndex": 1, "prtMarkerColorantValue": "black"}), group("prtMarkerTable", []uint32{1, 1}, map[string]any{"prtMarkerCounterUnit": 7, "prtMarkerLifeCount": 48210})}, []string{"Black toner 12%", "Impressions 48,210"}},
		{"inkjet", 1, []*pb.Group{supply(5, -3, "Cyan ink")}, []string{"Cyan ink Some left"}},
		{"thermal label", 1, []*pb.Group{group("prtGeneralTable", []uint32{1}, map[string]any{"prtGeneralSerialNumber": "LABEL-42"})}, []string{"Serial number LABEL-42"}},
		{"print server", 1, []*pb.Group{missing, uptime}, []string{"SNMP running for 12 days, 3 hours"}},
		{"UPS on mains", 2, []*pb.Group{scalar("upsOutputSource", 3), scalar("upsSecondsOnBattery", 0), scalar("upsEstimatedChargeRemaining", 100)}, []string{"Power On mains", "Charge 100%"}},
		{"UPS without standard readings", 2, []*pb.Group{uptime, group("upsOutputSource", nil, nil)}, []string{"SNMP running for 12 days, 3 hours", "UPS This device reports no standard UPS readings."}},
		{"DSM", 3, []*pb.Group{disk("/volume1", 4, 1000000, 910000)}, []string{"/volume1 91% full"}},
		{"QTS", 3, []*pb.Group{disk("/share/CACHEDEV1_DATA", 4, 2147483647, 910000)}, []string{"/share/CACHEDEV1_DATA Too large for this device to report"}},
		{"TrueNAS", 3, []*pb.Group{disk("/mnt/tank", 4, 1000000, 430000)}, []string{"/mnt/tank 43% full"}},
		{"Linux", 3, []*pb.Group{disk("Physical memory", 2, 1000000, 630000), scalar("hrSystemUptime", 104760000)}, []string{"Memory 63% used, with cache", "Running for 12 days, 3 hours"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			id := fmt.Sprintf("dev%d", j)
			ip := fmt.Sprintf("192.0.2.%d", j+10)
			w.exec(t, `INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen) VALUES('acme',$1,1,'mac','active',now(),false,now(),now(),now())`, id)
			w.exec(t, `INSERT INTO single_approvals(org_id,device_id,generation,address_space_id,ip,port,eye_id,login_id,kind,v3,issued_at)
 VALUES('acme',$1,$1,'lan',$2,161,'east','meter',$3,true,$4)`, id, ip, tt.kind, at.Add(-time.Minute))
			target := &pb.SingleTarget{DeviceId: id, ApprovalGeneration: id, AddressSpaceId: "lan", Ip: addr(ip), Port: 161}
			env := w.run("east", at, pb.Method_METHOD_SINGLE, &pb.Target{Target: &pb.Target_Single{Single: target}}, func(c *pb.SnapshotChunk) {
				c.Header.SnmpEngine = &pb.SnmpEngine{Id: []byte("meter")}
				if tt.name == "UPS without standard readings" {
					c.Header.Errors = []*pb.SnapshotError{{Code: pb.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED}}
				}
				c.Rows = &pb.SnapshotChunk_Single{Single: &pb.SingleRows{Sequence: 1, Groups: tt.groups}}
			})
			if err := pgx.BeginFunc(ctx, w.pool, func(tx pgx.Tx) error {
				return single.Accept(ctx, tx, "acme", "east", env.GetSnapshot(), at.Add(time.Minute), at.Add(time.Minute))
			}); err != nil {
				t.Fatal(err)
			}
			if tt.kind == 3 {
				var identified bool
				if err := w.pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM single_kinds WHERE org_id='acme' AND device_id=$1 AND kind=3)`, id).Scan(&identified); err != nil {
					t.Fatal(err)
				}
				if want := tt.name != "Linux"; identified != want {
					t.Errorf("identified as storage = %t, want %t", identified, want)
				}
			}
			lines, err := single.Current(ctx, w.pool, "acme", id, at.Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, line := range lines {
				got = append(got, line.Label+" "+line.Value)
			}
			slices.Sort(got)
			slices.Sort(tt.want)
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}
