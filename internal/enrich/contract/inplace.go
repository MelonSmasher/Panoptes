package contract

import (
	"bytes"
	"crypto/sha256"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// Some routers and firewalls answer in place of the devices behind them, such as one that redirects all DNS to
// itself. A worker finds that out by asking addresses that nobody has. This is what has to be the same for that,
// and what jobs and results may say about it.

const (
	// MaxControls is how many addresses that nobody has a target is compared with.
	MaxControls = 2
	// maxInPlace and maxAnswers are how much a job remembers for a target.
	maxInPlace = 64
	maxAnswers = 8
	// answerSize is how long a Likeness is.
	answerSize = sha256.Size
)

// Usual are the ports that something in between often answers. They're always compared.
func Usual(t enrichv1.Transport) []uint16 {
	if t == enrichv1.Transport_TRANSPORT_UDP {
		return []uint16{53, 123}
	}
	return []uint16{25, 53, 80, 443, 853}
}

// Network returns the addresses that a target is compared with: as many as the smallest networks that there
// usually are have. Something in between can answer for one network, and not for the next.
func Network(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap().WithZone("")
	bits := 64
	if ip.Is4() {
		bits = 24
	}
	p, _ := ip.Prefix(bits) // the length fits
	return p
}

// Wordless reports whether a port took the connection, and there was nothing to find out about it.
func Wordless(s *enrichv1.Service) bool {
	return s.GetProtocol() == "" && s.GetData() == "" && s.GetSsl() == nil
}

var (
	number = regexp.MustCompile(`[0-9]+`)
	// token is anything that's most likely made up for each answer.
	token = regexp.MustCompile(`[A-Za-z0-9+/_=-]{20,}`)
	// changing are headers whose values depend on the page, or on who asks for it.
	changing = regexp.MustCompile(`(?i)^(content-length|etag|last-modified|location|refresh|set-cookie|content-security-policy):`)
)

// Likeness returns what has to be the same if the same machine has answered at two addresses. asked is the one that
// the service was found at. It leaves out what's different for each address, or each time.
func Likeness(s *enrichv1.Service, asked netip.Addr) []byte {
	asked = asked.Unmap()
	same := func(text string) string {
		text = strings.ReplaceAll(text, asked.String(), "ADDRESS")
		return number.ReplaceAllString(token.ReplaceAllString(text, "TOKEN"), "0")
	}
	parts := []string{s.GetProtocol(), s.GetProduct(), s.GetVersion(), s.GetSsh().GetType(), s.GetSsh().GetFingerprint()}
	if c := s.GetSsl().GetCert(); c != nil {
		// Something that reads what's inside TLS makes a certificate for each address, and signs all of them.
		parts = append(parts, "certificate", same(c.GetSubject()), same(c.GetIssuer()))
	}
	if u := s.GetUpnp(); u != nil {
		parts = append(parts, u.GetDeviceType(), u.GetManufacturer(), u.GetModelName(), u.GetFriendlyName())
	}
	h := s.GetHttp()
	if h == nil {
		return likeness(append(parts, same(s.GetData())))
	}
	if h.GetStatus() >= 500 {
		// A proxy says why it can't get there, such as with 502 or 504. For an address that nobody has, that's another
		// reason. What's left are its name, and the names of the headers.
		return likeness(append(parts, "http error", h.GetServer(), strconv.Itoa(int(h.GetHeadersHash()))))
	}
	parts = append(parts, "http", strconv.Itoa(int(h.GetStatus())), same(h.GetTitle()), h.GetServer())
	for _, line := range strings.Split(s.GetData(), "\n") {
		if name, _, _ := strings.Cut(line, ":"); changing.MatchString(line) {
			line = name
		}
		parts = append(parts, same(line))
	}
	where, _, _ := strings.Cut(h.GetLocation(), "?")
	return likeness(append(parts, same(where), same(h.GetHtml())))
}

func likeness(parts []string) []byte {
	sum := sha256.New()
	for _, p := range parts {
		_, _ = sum.Write([]byte(strconv.Itoa(len(p)) + ":" + p))
	}
	return sum.Sum(nil)
}

// Silent is the Likeness of a port that says nothing.
func Silent() []byte { return Likeness(&enrichv1.Service{}, netip.Addr{}) }

// checkControls makes sure that what a target is compared with makes sense. targets are all of the job's.
func checkControls(t *enrichv1.Target, targets map[netip.Addr]bool) error {
	ip, _ := Addr(t.GetIp())
	if len(t.GetControls()) > MaxControls || len(t.GetInPlace()) > maxInPlace {
		return malformed("a target has %d controls, and %d ports to compare", len(t.GetControls()), len(t.GetInPlace()))
	}
	seen := map[netip.Addr]bool{}
	for _, c := range t.GetControls() {
		control, ok := Addr(c.GetIp())
		switch {
		case !ok || seen[control] || targets[control] || control.Is4() != ip.Is4():
			return malformed("a control is malformed, there twice, or a target as well")
		case c.GetNobodyCanHave() && !control.Is4():
			return malformed("a router has the first address of an IPv6 network")
		case !c.GetNobodyCanHave() && !Network(ip).Contains(control):
			return malformed("the control %s isn't in the network of its target", control)
		}
		seen[control] = true
	}
	for _, p := range t.GetInPlace() {
		if err := checkInPlace(p.GetTransport(), p.GetPort(), p.GetAnswers()); err != nil {
			return err
		}
		if len(p.GetAnswers()) > maxAnswers || (p.GetWorkerId() == "") != (len(p.GetAnswers()) == 0) {
			return malformed("it's not clear who answered on port %d before", p.GetPort())
		}
	}
	for _, own := range [][]*enrichv1.PortRange{t.GetOwnTcp(), t.GetOwnUdp()} {
		if _, err := PortsIn(own); err != nil {
			return err
		}
	}
	return nil
}

func checkInPlace(t enrichv1.Transport, port uint32, answers [][]byte) error {
	switch {
	case t != enrichv1.Transport_TRANSPORT_TCP && t != enrichv1.Transport_TRANSPORT_UDP, port > maxPort,
		port == 0 && t != enrichv1.Transport_TRANSPORT_TCP:
		return malformed("%v %d isn't a port", t, port)
	case slices.ContainsFunc(answers, func(a []byte) bool { return len(a) != answerSize }):
		return malformed("the answer on port %d is malformed", port)
	}
	return nil
}

// checkStandIns makes sure that a port is either the target's or not.
func checkStandIns(t *enrichv1.TargetResult, attempted map[enrichv1.Transport]*PortSet) error {
	type place struct {
		t    enrichv1.Transport
		port uint32
	}
	seen := map[place]bool{}
	for _, s := range t.GetStandIns() {
		if err := checkInPlace(s.GetTransport(), s.GetPort(), [][]byte{s.GetAnswer()}); err != nil {
			return err
		}
		p := place{s.GetTransport(), s.GetPort()}
		switch {
		case seen[p]:
			return malformed("port %d was answered in place of the target twice", p.port)
		case p.port > 0 && attempted[p.t].Has(uint16(p.port)): //nolint:gosec // it has been checked
			return malformed("port %d is the target's, and yet it isn't", p.port)
		case p.port == 0 && !bytes.Equal(s.GetAnswer(), Silent()):
			return malformed("ports that say nothing have said something")
		case s.GetObservedAt().CheckValid() != nil:
			return malformed("port %d has no time", p.port)
		case Text(s.GetProtocol(), MaxText) != s.GetProtocol():
			return malformed("a protocol is too long, or has control characters")
		}
		if _, err := PortsIn(s.GetExcept()); err != nil {
			return err
		}
		if len(s.GetExcept()) > 0 && p.port > 0 {
			return malformed("port %d can't have exceptions", p.port)
		}
		seen[p] = true
	}
	return nil
}

// checkCompared makes sure that a result only says that something else answered if the job had it look for that.
func checkCompared(asked *enrichv1.Target, t *enrichv1.TargetResult, tcp, udp *PortSet) error {
	if len(t.GetStandIns()) > 0 && len(asked.GetControls())+len(asked.GetInPlace()) == 0 {
		return malformed("it was compared, and the job didn't say with what")
	}
	for _, s := range t.GetStandIns() {
		want := map[enrichv1.Transport]*PortSet{enrichv1.Transport_TRANSPORT_TCP: tcp, enrichv1.Transport_TRANSPORT_UDP: udp}[s.GetTransport()]
		if s.GetPort() > 0 && !want.Has(uint16(s.GetPort())) { //nolint:gosec // it has been checked
			return malformed("it's about a port that the job didn't ask for")
		}
		if !s.GetRemembered() {
			continue
		}
		if !slices.ContainsFunc(asked.GetInPlace(), func(p *enrichv1.InPlace) bool {
			return p.GetTransport() == s.GetTransport() && p.GetPort() == s.GetPort() &&
				slices.ContainsFunc(p.GetAnswers(), func(a []byte) bool { return bytes.Equal(a, s.GetAnswer()) })
		}) {
			return malformed("it remembers an answer that the job doesn't")
		}
	}
	for _, s := range t.GetServices() {
		if s.GetCompared() && len(asked.GetControls()) == 0 {
			return malformed("it was compared, and the job didn't say with what")
		}
	}
	return nil
}
