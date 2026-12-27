package contract

import (
	"net/netip"
	"regexp"
	"slices"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/about"
	"github.com/melonsmasher/panoptes/internal/natsauth"
)

// The most that a job may ask for, whatever its profile says. A worker refuses a job that goes
// beyond these.
const (
	MaxTargets        = 256
	MaxExclusions     = 10000
	MaxRate           = 5000
	MaxConcurrency    = 1000
	MaxConnectTimeout = 30 * time.Second
	MaxTimeLimit      = 6 * time.Hour
	// SitesTime is how long all sites of an address may take. What's left comes first the next time.
	SitesTime      = time.Minute
	MaxUploads     = 8
	MaxScreens     = 4
	MaxUploadBytes = 1 << 20
	MaxKnownPorts  = 512
	MaxHeard       = 100
	MaxQuestions   = about.MaxQuestions
	MaxNames       = 100 // for each target
	MaxSites       = 32  // for each target
	maxProtocol    = 64
)

// Addr reads an address from a message. It's valid only if it has the one form that addresses
// have there.
func Addr(b []byte) (netip.Addr, bool) {
	ip, ok := netip.AddrFromSlice(b)
	if !ok || ip.Is4In6() {
		return netip.Addr{}, false
	}
	return ip, true
}

// AddrBytes puts an address into the form that it has in messages.
func AddrBytes(ip netip.Addr) []byte { return ip.Unmap().WithZone("").AsSlice() }

// Prefix returns a prefix as it is in messages.
func Prefix(p netip.Prefix) *enrichv1.Prefix {
	p = p.Masked()
	return &enrichv1.Prefix{Ip: p.Addr().AsSlice(), Bits: uint32(p.Bits())} //nolint:gosec // 0 to 128
}

// Exclusions returns the prefixes of a job's exclusions. One bad entry spoils all of them,
// because there's no telling what it was meant to protect.
func Exclusions(list []*enrichv1.Prefix) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(list))
	for _, e := range list {
		ip, ok := Addr(e.GetIp())
		if !ok || e.GetBits() > uint32(ip.BitLen()) { //nolint:gosec // 32 or 128
			return nil, malformed("an exclusion isn't a range of addresses")
		}
		p := netip.PrefixFrom(ip, int(e.GetBits()))
		if p != p.Masked() {
			return nil, malformed("the exclusion %s has bits set after its prefix", p)
		}
		out = append(out, p)
	}
	return out, nil
}

// Targets returns all of a job's targets, those that are only near ones last.
func Targets(j *enrichv1.Job) []*enrichv1.Target {
	return slices.Concat(j.GetTargets(), j.GetNearTargets())
}

// CheckJob makes sure that a job makes sense and stays within the limits. It says nothing about
// where its targets are: that's up to the dialer.
func CheckJob(j *enrichv1.Job) error {
	for _, id := range []string{j.GetJobId(), j.GetOrgId(), j.GetAddressSpaceId(), j.GetDeviceId()} {
		if !natsauth.ValidID(id) {
			return malformed("a job has the bad ID %q", id)
		}
	}
	switch {
	case j.GetIssuedAt().CheckValid() != nil || j.GetStartBefore().CheckValid() != nil:
		return malformed("the job has no times")
	case len(Targets(j)) == 0 || len(Targets(j)) > MaxTargets:
		return malformed("the job has %d targets", len(Targets(j)))
	case len(j.GetExclusions()) > MaxExclusions:
		return malformed("the job has %d exclusions", len(j.GetExclusions()))
	}
	seen := map[netip.Addr]bool{}
	for _, t := range Targets(j) {
		ip, ok := Addr(t.GetIp())
		if !ok || seen[ip] || t.GetGeneration() <= 0 {
			return malformed("a target is malformed, or is there twice")
		}
		seen[ip] = true
	}
	for _, t := range Targets(j) {
		if err := checkControls(t, seen); err != nil {
			return err
		}
		if err := checkNames(t); err != nil {
			return err
		}
	}
	for _, t := range j.GetNearTargets() {
		if len(t.GetControls()) > 0 {
			return malformed("a near target has controls, which could be anywhere")
		}
		if ip, _ := Addr(t.GetIp()); !ip.Is6() {
			return malformed("a near target has the IPv4 address %s", ip)
		}
	}
	if _, err := Exclusions(j.GetExclusions()); err != nil {
		return err
	}
	if len(j.GetUploads()) > MaxUploads {
		return malformed("the job has %d uploads", len(j.GetUploads()))
	}
	if len(j.GetScreens()) > MaxScreens {
		return malformed("the job has %d screens", len(j.GetScreens()))
	}
	if len(j.GetCameras()) > MaxScreens {
		return malformed("the job has %d cameras", len(j.GetCameras()))
	}
	uploads, ports := map[string]bool{}, map[uint32]bool{}
	for _, u := range pictures(j) {
		if !natsauth.ValidID(u.GetUploadId()) || uploads[u.GetUploadId()] || u.GetMaxBytes() == 0 || u.GetMaxBytes() > MaxUploadBytes {
			return malformed("an upload is malformed, or is there twice")
		}
		uploads[u.GetUploadId()] = true
	}
	for _, s := range j.GetScreens() {
		if s.GetPort() < 1 || s.GetPort() > maxPort || ports[s.GetPort()] {
			return malformed("a screen has the port %d, or is there twice", s.GetPort())
		}
		ports[s.GetPort()] = true
	}
	clear(ports) // Different addresses can serve different protocols on the same port.
	for _, c := range j.GetCameras() {
		if c.GetPort() < 1 || c.GetPort() > maxPort || ports[c.GetPort()] {
			return malformed("a camera has the port %d, or is there twice", c.GetPort())
		}
		if !StreamPath.MatchString(c.GetPath()) {
			return malformed("the camera on port %d has a stream at an address that can't be one", c.GetPort())
		}
		ports[c.GetPort()] = true
	}
	if err := checkKnown(j); err != nil {
		return err
	}
	if len(j.GetQuestions()) > MaxQuestions {
		return malformed("the job has %d questions", len(j.GetQuestions()))
	}
	for i, q := range j.GetQuestions() {
		if len(q) > maxProtocol || Text(q, maxProtocol) != q || q == "" || slices.Contains(j.GetQuestions()[:i], q) {
			return malformed("the question %q", q)
		}
	}
	if len(j.GetSkippedPorts()) > MaxQuestions {
		return malformed("the job has skipped ports for %d questions", len(j.GetSkippedPorts()))
	}
	seenSkip := map[string]bool{}
	for _, sp := range j.GetSkippedPorts() {
		q := sp.GetQuestion()
		if len(q) > maxProtocol || Text(q, maxProtocol) != q || q == "" || seenSkip[q] {
			return malformed("skipped ports for the question %q", q)
		}
		seenSkip[q] = true
		if _, err := PortsIn(sp.GetPorts()); err != nil {
			return err
		}
	}
	if err := checkBlock(j.GetBlock()); err != nil {
		return err
	}
	return checkProfile(j.GetProfile(), j.GetBlock().GetOnly())
}

// MaxBlockNumber is the highest valid whole-block index (0..6, seven blocks).
const MaxBlockNumber = 6

func checkBlock(b *enrichv1.Block) error {
	if b == nil {
		return nil
	}
	if b.GetNumber() > MaxBlockNumber {
		return malformed("a block number of %d", b.GetNumber())
	}
	if b.GetStartPort() == 0 || b.GetStartPort() > maxPort || b.GetEndPort() < b.GetStartPort() || b.GetEndPort() > maxPort {
		return malformed("block ports %d..%d", b.GetStartPort(), b.GetEndPort())
	}
	if b.GetRate() > MaxRate {
		return malformed("a block rate of %d", b.GetRate())
	}
	if b.GetConcurrency() > MaxConcurrency {
		return malformed("a block concurrency of %d", b.GetConcurrency())
	}
	if tl := b.GetTimeLimit(); tl != nil {
		if tl.CheckValid() != nil || tl.AsDuration() <= 0 || tl.AsDuration() > MaxTimeLimit {
			return malformed("a block time limit of %v", tl.AsDuration())
		}
	}
	if _, err := PortsIn(b.GetSkipPorts()); err != nil {
		return err
	}
	return nil
}

// pictures returns all of a job's uploads.
func pictures(j *enrichv1.Job) []*enrichv1.Upload {
	list := slices.Clone(j.GetUploads())
	for _, s := range j.GetScreens() {
		list = append(list, s.GetUpload())
	}
	for _, c := range j.GetCameras() {
		list = append(list, c.GetUpload())
	}
	return list
}

// StreamPath is what comes after the host in the address of a camera's stream, or nothing.
var StreamPath = regexp.MustCompile(`^(/[!-~]{0,500})?$`)

// ServiceType is a kind of service over mDNS, as a job has it.
var ServiceType = regexp.MustCompile(`^_[a-z0-9-]{1,62}\._(tcp|udp)$`)

// checkKnown makes sure that what a job knows of its device is in order. A question that this version doesn't know is
// fine: it's from a newer server.
func checkKnown(j *enrichv1.Job) error {
	if len(j.GetKnownPorts()) > MaxKnownPorts || len(j.GetHeard()) > MaxHeard {
		return malformed("the job knows %d ports, and %d kinds of service", len(j.GetKnownPorts()), len(j.GetHeard()))
	}
	last := uint32(0)
	for _, k := range j.GetKnownPorts() {
		at := uint32(k.GetTransport())<<16 | k.GetPort() //nolint:gosec // it's checked right here
		if t := k.GetTransport(); t != enrichv1.Transport_TRANSPORT_TCP && t != enrichv1.Transport_TRANSPORT_UDP || k.GetPort() == 0 || k.GetPort() > maxPort || at <= last {
			return malformed("a known port is malformed, or out of order")
		}
		last = at
		if p := k.GetProtocol(); len(p) > maxProtocol || Text(p, maxProtocol) != p {
			return malformed("a known port has the protocol %q", p)
		}
		asked := map[enrichv1.Question]bool{}
		for _, q := range k.GetQuestions() {
			if q == enrichv1.Question_QUESTION_UNSPECIFIED || asked[q] {
				return malformed("a known port has a question that's none, or is there twice")
			}
			asked[q] = true
		}
		if len(k.GetAt()) > MaxTargets || slices.ContainsFunc(k.GetAt(), func(ip []byte) bool { _, ok := Addr(ip); return !ok }) {
			return malformed("a known port is at an address that isn't one")
		}
	}
	for i, h := range j.GetHeard() {
		if !ServiceType.MatchString(h) || i > 0 && h <= j.GetHeard()[i-1] {
			return malformed("a kind of service that was heard is malformed, or out of order")
		}
	}
	return nil
}

func checkProfile(p *enrichv1.Profile, blockOnly bool) error {
	tcp, err := PortsIn(p.GetTcpPorts())
	if err != nil {
		return err
	}
	first, err := PortsIn(p.GetFirstTcpPorts())
	if err != nil {
		return err
	}
	if !first.Within(tcp) {
		return malformed("the profile has ports to try first that it doesn't have otherwise")
	}
	probes := map[enrichv1.UdpProbe]bool{}
	for _, u := range p.GetUdpProbes() {
		if u == enrichv1.UdpProbe_UDP_PROBE_UNSPECIFIED || probes[u] {
			return malformed("the profile has a bad list of UDP probes")
		}
		probes[u] = true
	}
	connect, limit := p.GetConnectTimeout(), p.GetTimeLimit()
	switch {
	case !blockOnly && len(p.GetTcpPorts()) == 0 && len(p.GetUdpProbes()) == 0:
		return malformed("the profile has nothing to try")
	case p.GetRate() == 0 || p.GetRate() > MaxRate:
		return malformed("a rate of %d", p.GetRate())
	case p.GetConcurrency() == 0 || p.GetConcurrency() > MaxConcurrency:
		return malformed("a concurrency of %d", p.GetConcurrency())
	case connect.CheckValid() != nil || connect.AsDuration() <= 0 || connect.AsDuration() > MaxConnectTimeout:
		return malformed("a connect timeout of %v", connect.AsDuration())
	case limit.CheckValid() != nil || limit.AsDuration() <= 0 || limit.AsDuration() > MaxTimeLimit:
		return malformed("a time limit of %v", limit.AsDuration())
	}
	return nil
}

// QuestionFor returns the question that a service with this protocol answers, if it's one that isn't asked everywhere.
func QuestionFor(protocol string) enrichv1.Question {
	switch protocol {
	case "rtsp":
		return enrichv1.Question_QUESTION_RTSP
	case "smb":
		return enrichv1.Question_QUESTION_SMB
	case "postgresql":
		return enrichv1.Question_QUESTION_POSTGRESQL
	case "redis":
		return enrichv1.Question_QUESTION_REDIS
	case "rdp":
		return enrichv1.Question_QUESTION_RDP
	}
	return enrichv1.Question_QUESTION_UNSPECIFIED
}

// More is what became of further questions to a port.
type More struct {
	// Service is nil if there was no answer, or none that says what it is. By is the question that got one.
	Service *enrichv1.Service
	By      enrichv1.Question
	// Settled are the questions that needn't be asked again soon.
	Settled []enrichv1.Question
}
