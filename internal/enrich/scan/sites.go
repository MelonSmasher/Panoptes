package scan

import (
	"context"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

// sitesGiveUp is after how many connections in a row that didn't come about the others aren't tried.
const sitesGiveUp = 3

// sitesAt returns the web server of an address that's asked for the job's sites, or nil. That's the one on port 443, or else the first with TLS, or else
// the first. Beside one of those, port 80 mostly only leads there.
func (s *scanner) sitesAt(found *enrichv1.TargetResult) *enrichv1.Service {
	if len(s.on.GetSites()) == 0 || !s.job.GetProfile().GetIdentify() {
		return nil
	}
	rank := func(one *enrichv1.Service) int {
		switch {
		case one.GetPort() == 443:
			return 0
		case one.GetSsl() != nil:
			return 1
		}
		return 2
	}
	var best *enrichv1.Service
	for _, one := range found.GetServices() {
		if one.GetTransport() != enrichv1.Transport_TRANSPORT_TCP || one.GetHttp() == nil && !contract.WantsName(one) || dial.ReadOnly(placeOf(one).port) {
			continue
		}
		if best == nil || rank(one) < rank(best) || rank(one) == rank(best) && one.GetPort() < best.GetPort() {
			best = one
		}
	}
	return best
}

// askSites asks a web server for each of its sites, one after the other. It comes last, after everything else at the device.
func (s *scanner) askSites(ctx context.Context, found *enrichv1.TargetResult) {
	server := s.sitesAt(found)
	if server == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, contract.SitesTime)
	defer cancel()
	ip, _ := contract.Addr(s.on.GetIp())
	to, secure, failed := netip.AddrPortFrom(ip, placeOf(server).port), server.GetSsl() != nil || server.GetHangsUp(), 0
	for _, name := range s.on.GetSites() {
		site, err := s.askSite(ctx, to, name, secure)
		if ctx.Err() != nil || s.dialer.Check(ip) != nil {
			return // it may have been excluded meanwhile
		}
		if err != nil {
			if failed++; failed == sitesGiveUp {
				return
			}
			continue
		}
		failed = 0
		site.LikeAddress = site.GetAnswered() && likeAddress(server, site, ip)
		found.Sites = append(found.Sites, site)
	}
}

func (s *scanner) askSite(ctx context.Context, to netip.AddrPort, name string, secure bool) (*enrichv1.Site, error) {
	s.busy <- struct{}{}
	defer func() { <-s.busy }()
	return s.prober.Site(ctx, to, name, secure)
}

// likeAddress reports whether a site is just what everybody gets who only knows the address: the same page or redirect, with a
// certificate for the same time.
func likeAddress(server *enrichv1.Service, site *enrichv1.Site, ip netip.Addr) bool {
	h := server.GetHttp()
	if h == nil || server.GetAskedAs() != "" || !server.GetSsl().GetCert().GetNotAfter().AsTime().Equal(site.GetCertNotAfter().AsTime()) {
		return false
	}
	status, title, leadsTo := h.GetStatus(), h.GetTitle(), h.GetLocation()
	if went := h.GetRedirects(); len(went) > 0 { // what's known of the page is from the end of that
		first := strings.Fields(server.GetData())
		if len(first) < 2 {
			return false
		}
		n, _ := strconv.ParseUint(first[1], 10, 32)
		status, title, leadsTo = uint32(n), site.GetTitle(), went[0]
	}
	return status == site.GetStatus() && title == site.GetTitle() && without(leadsTo, ip.String()) == without(site.GetLeadsTo(), site.GetName())
}

// without returns where a redirect leads, without the host if that's the one that was asked.
func without(location, host string) string {
	u, err := url.Parse(location)
	if err != nil || !strings.EqualFold(u.Hostname(), host) {
		return location
	}
	u.Scheme, u.Host = "", ""
	return u.String()
}
