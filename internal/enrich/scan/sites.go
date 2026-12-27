package scan

import (
	"context"
	"crypto/rand"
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

// asked is what a web server has for a name, and page is the same for pages that only differ in the name.
type asked struct {
	*enrichv1.Site
	page string
}

// askSites asks a web server for each of its sites, one after the other. It comes last, after everything else at the device. A name
// that nobody has is among them: what it gets, any name gets that leads to the server.
func (s *scanner) askSites(ctx context.Context, found *enrichv1.TargetResult) {
	server := s.sitesAt(found)
	if server == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, contract.SitesTime)
	defer cancel()
	ip, _ := contract.Addr(s.on.GetIp())
	to, secure, failed := netip.AddrPortFrom(ip, placeOf(server).port), server.GetSsl() != nil || server.GetHangsUp(), 0
	// ask returns nil if there's nothing to say, and false if nobody may ask any more, or it makes no sense.
	ask := func(name string) (*asked, bool) {
		s.busy <- struct{}{}
		defer func() { <-s.busy }()
		site, page, err := s.prober.Site(ctx, to, name, secure)
		if ctx.Err() != nil || s.dialer.Check(ip) != nil { // it may have been excluded meanwhile
			return nil, false
		}
		if err != nil {
			failed++
			return nil, failed < sitesGiveUp
		}
		failed = 0
		return &asked{site, page}, true
	}
	names := s.on.GetSites()
	names = names[:min(len(names), contract.MaxSites-1)]
	unknown := nobodysName(names)
	var nobody *asked
	var got []*asked
	defer func() {
		found.AskedNobody = nobody != nil && !nobody.GetUnclear()
		for _, one := range got {
			found.Sites = append(found.Sites, judged(server, nobody, one, ip, unknown != "" && !found.GetAskedNobody()))
		}
	}()
	if unknown != "" {
		var goesOn bool
		if nobody, goesOn = ask(unknown); !goesOn {
			return
		}
	}
	for _, name := range names {
		one, goesOn := ask(name)
		if one != nil {
			got = append(got, one)
		}
		if !goesOn {
			return
		}
	}
	if unknown != "" && (nobody == nil || nobody.GetUnclear()) {
		nobody, _ = ask(unknown) // once more, or nobody can tell what an error means
	}
}

// judged says of a site whether it's only what everybody gets. If it's unclear what a name gets that nobody has, so is any other error or
// redirect. A page isn't, see likeNobodys, nor is that a name gets nothing: some proxies never get done with a name that they don't know,
// and their sites come and go as others do.
func judged(server *enrichv1.Service, nobody, one *asked, ip netip.Addr, unclear bool) *enrichv1.Site {
	switch {
	case !one.GetAnswered():
	case likeAddress(server, one.Site, ip):
		one.LikeAddress = true
	case unclear && one.GetStatus() > 299:
		return &enrichv1.Site{Port: one.GetPort(), Name: one.GetName(), ObservedAt: one.GetObservedAt(), Secure: one.GetSecure(), Unclear: true}
	default:
		one.LikeUnknown = nobody != nil && likeNobodys(nobody, one)
	}
	return one.Site
}

// nobodysName makes up a name in the domain that most of the others are in. It's never looked up, and only the web server hears it. It's
// empty if there's none that's short enough.
func nobodysName(names []string) string {
	in, most := map[string]int{}, ""
	for _, name := range names {
		domain := domainOf(name)
		if in[domain]++; in[domain] > in[most] {
			most = domain
		}
	}
	name := strings.ToLower(rand.Text()+rand.Text()) + "." + most
	if !contract.SiteName(name) {
		return ""
	}
	return name
}

// domainOf returns the domain that a name is in, or the name itself if that has only two parts.
func domainOf(name string) string {
	if _, domain, _ := strings.Cut(name, "."); strings.Contains(domain, ".") {
		return domain
	}
	return name
}

// likeNobodys reports whether a site is just what a name gets that nobody has. A page isn't: many servers have one of their sites for
// whoever they don't know. In the same domain, a certificate of its own says that the server knows the name. In another domain, there
// can be another one for all names.
func likeNobodys(nobody, one *asked) bool {
	if !nobody.GetAnswered() || nobody.GetStatus() < 300 {
		return false
	}
	own := !nobody.GetCertNotAfter().AsTime().Equal(one.GetCertNotAfter().AsTime()) || nobody.GetCertForAnother() && !one.GetCertForAnother()
	if own && domainOf(one.GetName()) == domainOf(nobody.GetName()) {
		return false
	}
	title := func(a *asked) string { return strings.ReplaceAll(strings.ToLower(a.GetTitle()), a.GetName(), "") }
	return nobody.GetStatus() == one.GetStatus() && nobody.page == one.page && title(nobody) == title(one) &&
		without(nobody.GetLeadsTo(), nobody.GetName()) == without(one.GetLeadsTo(), one.GetName())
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

// without returns where a redirect leads, without the host if that's the one that was asked. Whoever sends people to a login first has that
// in the rest of the address as well.
func without(location, host string) string {
	if u, err := url.Parse(location); err == nil && strings.EqualFold(u.Hostname(), host) {
		u.Scheme, u.Host = "", ""
		location = u.String()
	}
	return strings.ReplaceAll(strings.ToLower(location), host, "")
}
