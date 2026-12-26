//go:build integration

package ingest

import (
	"fmt"
	"slices"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/snmp"
	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// What a stack is made of, from its answers over SNMP to the database: a member that doesn't answer in the middle, or that's down for a
// moment, stays one, and so do all if the switch doesn't list them. The eye's own poller reads the stack, and has just started each time.
func TestIntegrationAStackKeepsItsMembers(t *testing.T) {
	t.Parallel()
	const (
		community = "made-up-community"
		parts     = "1.3.6.1.2.1.47.1.1.1.1"
		members   = "1.3.6.1.4.1.1916.1.33.2.1"
	)
	c := newClocked(t)
	// stack is one of three members, with some that are down.
	stack := func(down ...int) *snmptest.View {
		v := snmptest.NewView().Set("1.3.6.1.2.1.1.1.0", snmptest.Str("ExtremeXOS (Stack) version 22.5.1.99 22.5.1.99 by release-manager")).
			Set("1.3.6.1.2.1.1.2.0", snmptest.OID("1.3.6.1.4.1.1916.2.999")).Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1)).
			Row("1.3.6.1.2.1.2.2.1", "1001", snmptest.Columns{2: snmptest.Str("made up"), 3: snmptest.Int(6)})
		for slot := 1; slot <= 3; slot++ {
			if slices.Contains(down, slot) {
				v.Row(members, fmt.Sprint(slot), snmptest.Columns{5: snmptest.Int(0)})
				continue
			}
			first := slot*100 - 99 // the first member is where a single switch would be
			v.Row(members, fmt.Sprint(slot), snmptest.Columns{5: snmptest.Int(int64(first))})
			v.Row(parts, fmt.Sprint(first), snmptest.Columns{5: snmptest.Int(3), 11: snmptest.Str(fmt.Sprintf("EXAMPLE%d", slot)), 13: snmptest.Str("800999-00-01")})
		}
		return v
	}
	reads := func(minute float64, v *snmptest.View, fault snmptest.Fault) {
		t.Helper()
		agent := snmptest.New(t, snmptest.Options{Community: community, Contexts: map[string]*snmptest.View{"": v}})
		if fault != nil {
			agent.SetFaults(fault)
		}
		results := make(chan snmp.Result, 16)
		p, err := snmp.NewPoller(snmp.Options{Together: true, Guard: func() error { return nil }, Report: func(r snmp.Result) { results <- r }})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Stop()
		if err := p.Apply(snmp.Config{Version: 1, Devices: []snmp.Device{{
			ID: "access-1", Address: agent.Serve(t), Profile: snmp.ProfileExtremeEXOS, Timeout: 100 * time.Millisecond,
			Credentials: snmp.Credentials{Community: snmp.NewSecret(community)},
			Off: []envelopev1.Method{
				envelopev1.Method_METHOD_SNMP_ADDRESSES, envelopev1.Method_METHOD_SNMP_LLDP, envelopev1.Method_METHOD_SNMP_EDP,
				envelopev1.Method_METHOD_SNMP_FDB, envelopev1.Method_METHOD_SNMP_NEIGHBORS,
			},
		}}}); err != nil {
			t.Fatal(err)
		}
		next := func(want envelopev1.Method) *envelopev1.SnapshotChunk {
			t.Helper()
			select {
			case r := <-results:
				if m := r.Snapshot.GetHeader().GetMethod(); m != want || !r.Snapshot.GetHeader().GetComplete() {
					t.Fatalf("it read %v, want %v", r.Snapshot.GetHeader(), want)
				}
				return r.Snapshot
			case <-time.After(30 * time.Second):
				t.Fatalf("it never read %v", want)
			}
			return nil
		}
		next(envelopev1.Method_METHOD_SNMP_SYSTEM)
		next(envelopev1.Method_METHOD_SNMP_INTERFACES) // only then is it asked what it's made of
		if _, _, err := p.PollNow("access-1", envelopev1.Method_METHOD_SNMP_SYSTEM); err != nil {
			t.Fatal(err)
		}
		rows := next(envelopev1.Method_METHOD_SNMP_SYSTEM).Rows
		target := &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "access-1"}}}
		c.w.one(t, c.i, c.w.run("east", c.w.at(minute), envelopev1.Method_METHOD_SNMP_SYSTEM, target, func(x *envelopev1.SnapshotChunk) { x.Rows = rows }))
	}
	want := func(what string, serials ...string) {
		t.Helper()
		c.w.want(t, what, `SELECT serial_number AS a FROM infrastructure_units ORDER BY unit`, serials...)
	}
	all := []string{"EXAMPLE1", "EXAMPLE2", "EXAMPLE3"}
	reads(0, stack(), nil)
	want("the members", all...)

	second := oid.MustParse(parts + ".11.101")
	reads(60, stack(), func(req snmptest.Request, r *snmptest.Reply) {
		r.Silent = slices.ContainsFunc(req.OIDs, func(o oid.OID) bool { return slices.Equal(o, second) })
	})
	want("the members after one that didn't answer", all...)
	reads(120, stack().Delete(members), nil)
	want("the members after a reading that doesn't list them", all...)
	reads(180, stack(2), nil)
	want("the members while one is down", all...)
	reads(240, stack(), nil)
	want("the members once it's back", all...)
}
