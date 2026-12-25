package results

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/profile"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// triedKept is how long it's kept what was tried on a device at an address that it doesn't have any more.
const triedKept = 90 * 24 * time.Hour

// tried are the ports that have been tried on a device at one address.
type tried struct{ tcp, udp *contract.PortSet }

func (t tried) of(transport string) *contract.PortSet {
	if transport == "udp" {
		return t.udp
	}
	return t.tcp
}

func (t tried) add(o tried) {
	for _, p := range o.tcp.List() {
		t.tcp.Add(p)
	}
	for _, p := range o.udp.List() {
		t.udp.Add(p)
	}
}

// usual are the ports that every device is asked for. It's shared, so nobody may add to it.
var usual = sync.OnceValue(func() tried {
	p := profile.Default()
	tcp, err := contract.PortsIn(p.GetTcpPorts())
	if err != nil {
		panic(err) // the tests of the profile would have noticed
	}
	udp := &contract.PortSet{}
	for _, probe := range p.GetUdpProbes() {
		udp.Add(contract.UDPPort(probe))
	}
	return tried{tcp, udp}
})

// usualIn returns the usual ports that a job has.
func usualIn(j *enrichv1.Job) (tried, error) {
	has, err := contract.PortsIn(j.GetProfile().GetTcpPorts())
	if err != nil {
		return tried{}, err
	}
	out := tried{&contract.PortSet{}, &contract.PortSet{}}
	for _, p := range usual().tcp.List() {
		if has.Has(p) {
			out.tcp.Add(p)
		}
	}
	for _, probe := range j.GetProfile().GetUdpProbes() {
		out.udp.Add(contract.UDPPort(probe))
	}
	return out, nil
}

type portRanges = pgtype.Multirange[pgtype.Range[pgtype.Int4]]

func rangesOf(s *contract.PortSet) portRanges {
	out := portRanges{}
	for _, r := range s.Ranges() {
		n := func(p uint32) pgtype.Int4 { return pgtype.Int4{Int32: int32(p), Valid: true} } //nolint:gosec // it's a port
		out = append(out, pgtype.Range[pgtype.Int4]{Lower: n(r.GetFirst()), Upper: n(r.GetLast() + 1), LowerType: pgtype.Inclusive, UpperType: pgtype.Exclusive, Valid: true})
	}
	return out
}

func portsOf(list portRanges) *contract.PortSet {
	s := &contract.PortSet{}
	for _, r := range list { // Postgres returns all of them with the lower end and without the upper one
		for p := r.Lower.Int32; p < r.Upper.Int32; p++ {
			s.Add(uint16(p)) //nolint:gosec // only ports are in there
		}
	}
	return s
}

// triedBefore returns the ports that have been tried on a device at an address before this look. If it was looked
// at before anybody wrote that down, those are the usual ones.
func (a *applier) triedBefore(ctx context.Context, ip netip.Addr, device identity.DeviceID, seen earlier) (tried, error) {
	out := tried{&contract.PortSet{}, &contract.PortSet{}}
	rows, _ := a.Query(ctx, `SELECT tcp, udp FROM tried_ports WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND address_space_id = $3 AND ip = $4`,
		a.org, device, a.space, ip)
	var tcp, udp portRanges
	done, err := pgx.ForEachRow(rows, []any{&tcp, &udp}, func() error {
		out.add(tried{portsOf(tcp), portsOf(udp)})
		return nil
	})
	if err != nil {
		return tried{}, fmt.Errorf("results: reading which ports have been tried: %w", err)
	}
	if done.RowsAffected() == 0 && !seen.first.IsZero() {
		out.add(usual())
	}
	return out, nil
}

// noteTried adds what a look has tried to what was tried before.
func (a *applier) noteTried(ctx context.Context, ip netip.Addr, device identity.DeviceID, before tried, t *enrichv1.TargetResult, at time.Time) error {
	if t.GetResponded() {
		tcp, err := contract.PortsIn(t.GetTcp().GetAttempted())
		if err != nil {
			return err // it has been checked
		}
		udp, err := contract.PortsIn(t.GetUdp().GetAttempted())
		if err != nil {
			return err // likewise
		}
		before.add(tried{tcp, udp})
	}
	if _, err := a.Exec(ctx, `INSERT INTO tried_ports AS p (org_id, address_space_id, ip, device_id, tcp, udp, tried_at) VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (org_id, address_space_id, ip, device_id) DO UPDATE SET tcp = EXCLUDED.tcp, udp = EXCLUDED.udp, tried_at = greatest(p.tried_at, EXCLUDED.tried_at)`,
		a.org, a.space, ip, device, rangesOf(before.tcp), rangesOf(before.udp), at); err != nil {
		return fmt.Errorf("results: noting which ports have been tried: %w", err)
	}
	return nil
}
