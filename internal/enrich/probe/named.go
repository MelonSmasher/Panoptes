package probe

import (
	"context"
	"errors"
	"net/netip"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

// Named implements scan.Prober.
func (p *Prober) Named(ctx context.Context, to netip.AddrPort, name string, secure bool) (*enrichv1.Service, error) {
	if dial.ReadOnly(to.Port()) {
		return nil, errors.New("nothing is sent to this port")
	}
	conn, err := p.dialer.TCP(ctx, to) // its time only begins once there's one, as in further
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, portLimit)
	defer cancel()
	s := &session{Prober: p, to: to, conn: guarded(ctx, conn), as: name}
	defer s.hangUp()
	ask := askHTTP
	if secure {
		ask = askTLS
	}
	service := ask(ctx, s)
	if service != nil {
		service.Unfinished = ctx.Err() != nil
	}
	return service, nil
}
