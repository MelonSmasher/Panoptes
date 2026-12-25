//go:build integration

package ingest

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

// told are the conflicts that were announced, in short: the address, the others that the same two share, and
// whether it's news.
func (f *fight) told(t *testing.T) []string {
	t.Helper()
	rows, _ := f.world.seen.Query(t.Context(), `SELECT event FROM events WHERE type = 'device.ip_conflict'`)
	list, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, b := range list {
		ev := &eventsv1.Event{}
		if err := proto.Unmarshal(b, ev); err != nil {
			t.Fatal(err)
		}
		ip, _ := netip.AddrFromSlice(ev.GetDeviceIpConflict().GetIp())
		var also []string
		for _, b := range ev.GetDeviceIpConflict().GetAlsoIps() {
			other, _ := netip.AddrFromSlice(b)
			also = append(also, other.String())
		}
		out = append(out, fmt.Sprintf("%s, also %s, news: %t", ip, cmp.Or(strings.Join(also, " "), "nowhere"), !ev.GetBaseline()))
	}
	slices.Sort(out)
	return out
}

// sweeps has sweeps find these, every half hour.
func (f *fight) sweeps(t *testing.T, from, to float64, pairs ...string) {
	t.Helper()
	for m := from; m <= to; m += 30 {
		f.clock = f.at(m + 2)
		f.one(t, f.i, f.sweep(f.at(m), pairs...))
	}
}

// A machine with two network cards in one network answers with both of them for each of its addresses. That's
// told apart from two machines with the same address, and from somebody who answers for others.
func TestIntegrationTwoCardsInOneNetwork(t *testing.T) {
	t.Parallel()
	const one, two, three = "192.0.2.21", "192.0.2.22", "192.0.2.23"
	bothAtBoth := []string{macA + " " + one, macB + " " + one, macB + " " + two, macA + " " + two}
	for name, tt := range map[string]struct {
		do   func(t *testing.T, f *fight)
		want []string
	}{
		"from the start": {func(t *testing.T, f *fight) {
			t.Helper()
			f.sweeps(t, 0, 120, bothAtBoth...)
		}, []string{one + ", also " + two + ", news: false", two + ", also " + one + ", news: false"}},
		"since some time later": {func(t *testing.T, f *fight) {
			t.Helper()
			f.sweeps(t, 0, 300, macA+" "+one, macB+" "+two)
			f.sweeps(t, 330, 480, bothAtBoth...)
		}, []string{one + ", also " + two + ", news: true", two + ", also " + one + ", news: true"}},
		"two machines with one address, from the start": {func(t *testing.T, f *fight) {
			t.Helper()
			f.sweeps(t, 0, 120, macA+" "+one, macB+" "+one, macB+" "+two)
		}, []string{one + ", also nowhere, news: true"}},
		"somebody between two others": {func(t *testing.T, f *fight) {
			t.Helper()
			f.sweeps(t, 0, 30, macA+" "+one, macB+" "+two, macC+" "+three)
			f.sweeps(t, 60, 180, macA+" "+one, macC+" "+one, macB+" "+two, macC+" "+two, macC+" "+three)
		}, []string{one + ", also nowhere, news: true", two + ", also nowhere, news: true"}},
		"one that had the other's address before": {func(t *testing.T, f *fight) {
			t.Helper()
			f.sweeps(t, 0, 60, macA+" "+two, macB+" "+three)
			f.sweeps(t, 90, 120, macA+" "+one, macB+" "+two)
			f.sweeps(t, 150, 300, macA+" "+one, macB+" "+one, macB+" "+two)
		}, []string{one + ", also nowhere, news: true"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFight(t, one)
			tt.do(t, f)
			if got := f.told(t); !slices.Equal(got, tt.want) {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tt.want, "\n"))
			}
		})
	}
}

// The pairs can be read, for as long as it goes on.
func TestIntegrationSharedAddresses(t *testing.T) {
	t.Parallel()
	const one, two = "192.0.2.21", "192.0.2.22"
	f := newFight(t, one)
	f.sweeps(t, 0, 120, macA+" "+one, macB+" "+one, macB+" "+two, macA+" "+two)
	const pairs = `SELECT host(s.ip) AS a, array_to_string(ARRAY(SELECT m.mac::text FROM device_macs m WHERE m.device_id IN (s.holder_device_id, s.other_device_id) ORDER BY 1), ' and ') AS b FROM shared_addresses s ORDER BY s.ip`
	f.want(t, "while both answer", pairs, one+" "+macA+" and "+macB, two+" "+macA+" and "+macB)
	f.sweeps(t, 150, 300, macA+" "+one, macB+" "+two)
	f.want(t, "after it's over", pairs)
}
