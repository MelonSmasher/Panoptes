package scan

import (
	"bytes"
	"context"
	"net/netip"
	"slices"
	"sync"

	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

// maxNamed is how many ports of a device are asked by name in one scan.
const maxNamed = 4

// wantsName reports whether a port has nothing for whoever only knows the address, and the job has names for it.
func (s *scanner) wantsName(service *enrichv1.Service) bool {
	return len(s.on.GetNames()) > 0 && service.GetTransport() == enrichv1.Transport_TRANSPORT_TCP && s.job.GetProfile().GetIdentify() &&
		contract.WantsName(service) && !dial.ReadOnly(placeOf(service).port)
}

func (s *scanner) hasNameless(found *enrichv1.TargetResult) bool {
	return slices.ContainsFunc(found.GetServices(), s.wantsName)
}

// unnamed marks the ports that nobody has asked by name after all. What a name got there before stays.
func (s *scanner) unnamed(found *enrichv1.TargetResult) {
	for _, service := range found.GetServices() {
		if s.wantsName(service) {
			service.Unfinished = true
		}
	}
}

// askByName asks the ports of a device that want a name by those that the job has for their addresses. As with askSilent, it
// comes after every port of every address was tried, and only if none is a machine's.
func askByName(ctx context.Context, found map[*scanner]*enrichv1.TargetResult) {
	type at struct {
		*scanner
		service *enrichv1.Service
	}
	var ports []at
	for s, target := range found {
		for _, service := range target.GetServices() {
			if s.wantsName(service) {
				ports = append(ports, at{s, service})
			}
		}
	}
	slices.SortFunc(ports, func(a, b at) int {
		if a.service.GetPort() != b.service.GetPort() {
			return int(a.service.GetPort()) - int(b.service.GetPort())
		}
		return bytes.Compare(a.on.GetIp(), b.on.GetIp())
	})
	var wg sync.WaitGroup
	for _, p := range ports[min(len(ports), maxNamed):] {
		p.service.Unfinished = true // so that what a name got there before stays
	}
	for _, p := range ports[:min(len(ports), maxNamed)] {
		wg.Go(func() {
			p.guard("asking by name", func() { p.askNamed(ctx, found[p.scanner], p.service) })
		})
	}
	wg.Wait()
}

// askNamed asks a port by one name after the other, until one gets an answer. That takes the place of what the port said to
// nobody in particular: the two are never mixed, because they can be from different programs.
func (s *scanner) askNamed(ctx context.Context, found *enrichv1.TargetResult, service *enrichv1.Service) {
	ip, _ := contract.Addr(s.on.GetIp())
	to, secure, unasked := netip.AddrPortFrom(ip, placeOf(service).port), service.GetSsl() != nil || service.GetHangsUp(), false
	for _, name := range s.on.GetNames() {
		answer, err := s.askAs(ctx, s.prober, to, name, secure)
		if ctx.Err() != nil || s.dialer.Check(ip) != nil {
			service.Unfinished = true // it may have been excluded meanwhile
			return
		}
		if err != nil {
			unasked = true
			continue
		}
		if answer.GetSsl().GetCert() == nil && answer.GetHttp() == nil || contract.WantsName(answer) {
			continue
		}
		key := question{space: s.job.GetAddressSpaceId(), place: placeOf(service), identify: true, name: name}
		switch s.itsOwn(ctx, to, key, answer, func(ctx context.Context, to netip.AddrPort) *enrichv1.Service {
			other, _ := s.askAs(ctx, s.controls.Prober, to, name, secure)
			return other
		}) {
		case nobodyKnows:
			service.Unfinished = true
		case somebodyElses:
			s.standsIn(found, service, answer)
		case targets:
			answer.Port, answer.Transport, answer.ObservedAt, answer.Compared = service.GetPort(), service.GetTransport(), service.GetObservedAt(), service.GetCompared()
			answer.AskedAs, answer.Settled = name, service.GetSettled()
			proto.Reset(service)
			proto.Merge(service, answer)
		}
		return
	}
	service.Unfinished = unasked // so that what's known from before stays
}

func (s *scanner) askAs(ctx context.Context, p Prober, to netip.AddrPort, name string, secure bool) (*enrichv1.Service, error) {
	s.busy <- struct{}{}
	defer func() { <-s.busy }()
	return p.Named(ctx, to, name, secure)
}
