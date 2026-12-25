//go:build integration

package ingest

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Somebody is hidden from an eye if a router reaches them before and after a sweep that they don't answer. Only the router's
// own word for it counts, and only if it's the same host in between.
func TestIntegrationWhoIsHiddenFromAnEye(t *testing.T) {
	t.Parallel()
	const hidden = `SELECT host(ip) AS a, eye_id AS b, mac AS c, (now() AT TIME ZONE 'UTC')::date - hidden_on AS d FROM hidden_hosts ORDER BY ip`
	const reachable, stale = envelopev1.RouterNeighborState_ROUTER_NEIGHBOR_STATE_REACHABLE, envelopev1.RouterNeighborState_ROUTER_NEIGHBOR_STATE_STALE
	for name, c := range map[string]struct {
		// readings are when the router is read, in minutes, with the MAC and the state of its entry for 192.0.2.50.
		readings []struct {
			at    float64
			mac   string
			state envelopev1.RouterNeighborState
		}
		sweeps  []float64
		answers bool
		all     bool // the router calls every entry reachable
		late    bool // the sweeps arrive after the readings that come after them
		want    []string
	}{
		"before and after":                            {readings: rs(0, macB, reachable, 10, macB, reachable), sweeps: []float64{4}, want: []string{"192.0.2.50 east " + macB + " 3"}},
		"with a stale one in between":                 {readings: rs(0, macB, reachable, 6, macB, stale, 12, macB, reachable), sweeps: []float64{4}, want: []string{"192.0.2.50 east " + macB + " 3"}},
		"the sweep arrives late":                      {readings: rs(0, macB, reachable, 10, macB, reachable, 20, macB, reachable), sweeps: []float64{4}, late: true, want: []string{"192.0.2.50 east " + macB + " 3"}},
		"the sweep arrives late, no reading after it": {readings: rs(0, macB, reachable, 10, macB, reachable), sweeps: []float64{4}, late: true, want: []string{"192.0.2.50 east " + macB + " 3"}},
		"it answers":                                  {readings: rs(0, macB, reachable, 10, macB, reachable), sweeps: []float64{4}, answers: true},
		"only before":                                 {readings: rs(0, macB, reachable, 10, macB, stale), sweeps: []float64{4}},
		"only after, a visitor between two sweeps":    {readings: rs(0, macB, stale, 10, macB, reachable, 20, macB, reachable), sweeps: []float64{4, 25}},
		"somebody else after it":                      {readings: rs(0, macB, reachable, 10, macC, reachable), sweeps: []float64{4}},
		"too far apart":                               {readings: rs(0, macB, reachable, 80, macB, reachable), sweeps: []float64{4}},
		"remembered all the time":                     {readings: rs(0, macB, stale, 10, macB, stale), sweeps: []float64{4}},
		// Extreme's EXOS does that, for as long as it has an entry. So whoever had left was hidden from the eye that didn't find them.
		"it calls everybody reachable": {readings: rs(0, macB, reachable, 10, macB, reachable), sweeps: []float64{4}, all: true},
		"the router doesn't say":       {readings: rs(0, macB, 0, 10, macB, 0), sweeps: []float64{4}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n, i := behindARouter(t, Config{})
			w.start = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3).Add(8 * time.Hour)
			sweep := func(at float64) *envelopev1.Envelope {
				if c.answers {
					return w.sweep(w.at(at), macA+" 192.0.2.10", macB+" 192.0.2.50")
				}
				return w.sweep(w.at(at), macA+" 192.0.2.10")
			}
			r := n.boxes["router-1"]
			next := 0
			for k, x := range c.readings {
				for !c.late && next < len(c.sweeps) && c.sweeps[next] < x.at {
					w.one(t, i, sweep(c.sweeps[next]))
					next++
				}
				r.cache["192.0.2.50"], r.cache["192.0.2.60"] = x.mac, desk
				envs := only(n.read(t, w, w.at(x.at), "router-1"), cache)
				if k == 0 {
					envs = n.read(t, w, w.at(x.at), "router-1")
				}
				for _, env := range envs {
					for _, row := range env.GetSnapshot().GetSnmpNeighbors().GetEntries() {
						switch row.State = nil; {
						case x.state == 0:
						case ipOf(row.GetIp()).String() == "192.0.2.50":
							row.State = x.state.Enum()
						case c.all:
							row.State = reachable.Enum()
						default: // somebody it hasn't reached lately
							row.State = stale.Enum()
						}
					}
				}
				w.one(t, i, envs...)
				if c.late && k == 1 {
					w.one(t, i, sweep(c.sweeps[0]))
				}
			}
			w.want(t, "who's hidden", hidden, c.want...)
			told := "false"
			if slices.ContainsFunc(c.readings, func(x struct {
				at    float64
				mac   string
				state envelopev1.RouterNeighborState
			}) bool {
				return x.state == reachable
			}) && !c.all {
				told = "true"
			}
			w.want(t, "whether the router says it", `SELECT bool_or(told <> 0) AS a FROM router_days`, told)
		})
	}
}

// IPv6 REACHABLE, STATIC/LOCAL REACHABLE, and STALE-only IPv4 entries must not set router_days.told.
func TestIntegrationRouterToldOnlyForDynamicIPv4Reachable(t *testing.T) {
	t.Parallel()
	const (
		reachable = envelopev1.RouterNeighborState_ROUTER_NEIGHBOR_STATE_REACHABLE
		stale     = envelopev1.RouterNeighborState_ROUTER_NEIGHBOR_STATE_STALE
		dynamic   = envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_DYNAMIC
		staticT   = envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_STATIC
		localT    = envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_LOCAL
	)
	for name, tc := range map[string]struct {
		ip    string
		kind  envelopev1.RouterNeighborType
		state envelopev1.RouterNeighborState
		want  string
	}{
		"ipv6 reachable":  {ip: "2001:db8::50", kind: dynamic, state: reachable, want: "false"},
		"ipv4 static":     {ip: "192.0.2.50", kind: staticT, state: reachable, want: "false"},
		"ipv4 local":      {ip: "192.0.2.50", kind: localT, state: reachable, want: "false"},
		"ipv4 stale only": {ip: "192.0.2.50", kind: dynamic, state: stale, want: "false"},
		"ipv4 dynamic ok": {ip: "192.0.2.50", kind: dynamic, state: reachable, want: "true"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n, i := behindARouter(t, Config{})
			w.start = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -2).Add(8 * time.Hour)
			envs := n.read(t, w, w.at(0), "router-1")
			for _, env := range envs {
				if rows := env.GetSnapshot().GetSnmpNeighbors(); rows != nil {
					rows.Entries = []*envelopev1.RouterNeighborRow{{
						Ip:    netip.MustParseAddr(tc.ip).AsSlice(),
						Mac:   hw(macB),
						Type:  tc.kind.Enum(),
						State: tc.state.Enum(),
					}, {Ip: netip.MustParseAddr("192.0.2.60").AsSlice(), Mac: hw(desk), Type: dynamic.Enum(), State: stale.Enum()}}
				}
			}
			w.one(t, i, envs...)
			w.want(t, "told bit", `SELECT coalesce(bool_or(told <> 0), false) AS a FROM router_days`, tc.want)
		})
	}
}

// rs makes readings of three values each.
func rs(list ...any) (out []struct {
	at    float64
	mac   string
	state envelopev1.RouterNeighborState
}) {
	for k := 0; k < len(list); k += 3 {
		at, _ := list[k].(int)
		mac, _ := list[k+1].(string)
		state, ok := list[k+2].(envelopev1.RouterNeighborState)
		if !ok {
			state = 0
		}
		out = append(out, struct {
			at    float64
			mac   string
			state envelopev1.RouterNeighborState
		}{float64(at), mac, state})
	}
	return out
}
