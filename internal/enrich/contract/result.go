package contract

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/about"
	"github.com/melonsmasher/panoptes/internal/natsauth"
)

// How long the texts of a service can be, in bytes, and how many values its lists can have. A
// worker cuts off what's over, with Tidy. A result that has more isn't from one of ours.
const (
	MaxData  = 16 << 10
	MaxHTML  = 64 << 10
	MaxOCR   = 16 << 10
	MaxText  = 1 << 10 // every other text
	MaxItems = 100     // every list
)

// MaxParts is far more results than one run of a job can have.
const MaxParts = 1 << 16

// MaxDelivery is far more often than the bus gives out one job.
const MaxDelivery = 1 << 16

// maxText returns the limit for a text field.
func maxText(f protoreflect.FieldDescriptor) int {
	switch f.FullName() {
	case "panoptes.enrich.v1.Service.data":
		return MaxData
	case "panoptes.enrich.v1.Http.html":
		return MaxHTML
	case "panoptes.enrich.v1.Screenshot.ocr_text":
		return MaxOCR
	}
	return MaxText
}

// Text makes a text from the network fit to go into a message: valid UTF-8, without control
// characters except for newlines and tabs, and at most limit bytes long.
func Text(s string, limit int) string {
	if len(s) > limit {
		// Cutting first keeps this cheap. Whatever character that splits is dropped, instead of
		// turning into a replacement character.
		s = s[:limit]
		for i := 0; i < utf8.UTFMax-1 && len(s) > 0; i++ {
			if r, n := utf8.DecodeLastRuneInString(s); r != utf8.RuneError || n != 1 {
				break
			}
			s = s[:len(s)-1]
		}
		// As a part of the long one, it would keep all of that in memory.
		s = strings.Clone(s)
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "\uFFFD"))
	// Replacement characters are longer than what they replace.
	for len(s) > limit {
		_, n := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-n]
	}
	return s
}

// Tidy brings every text and list in a service within the limits, and makes the texts fit to
// be sent. Each is a copy: a short text can be a part of a long answer, like the title of a page, and
// would keep all of that in memory.
func Tidy(s *enrichv1.Service) {
	_ = walk(s.ProtoReflect(), func(m protoreflect.Message, f protoreflect.FieldDescriptor, v protoreflect.Value) error {
		text := f.Kind() == protoreflect.StringKind
		switch {
		case f.IsList():
			l := v.List()
			l.Truncate(min(l.Len(), MaxItems))
			for i := 0; text && i < l.Len(); i++ {
				l.Set(i, protoreflect.ValueOfString(strings.Clone(Text(l.Get(i).String(), maxText(f)))))
			}
		case text:
			m.Set(f, protoreflect.ValueOfString(strings.Clone(Text(v.String(), maxText(f)))))
		}
		return nil
	})
}

// checkTexts makes sure that Tidy would change nothing.
func checkTexts(s *enrichv1.Service) error {
	return walk(s.ProtoReflect(), func(_ protoreflect.Message, f protoreflect.FieldDescriptor, v protoreflect.Value) error {
		ok := func(s string) bool { return Text(s, maxText(f)) == s }
		text := f.Kind() == protoreflect.StringKind
		if f.IsList() {
			if v.List().Len() > MaxItems {
				return malformed("%s has %d values", f.FullName(), v.List().Len())
			}
			for i := 0; text && i < v.List().Len(); i++ {
				if !ok(v.List().Get(i).String()) {
					return malformed("a value of %s is too long, or has control characters", f.FullName())
				}
			}
			return nil
		}
		if text && !ok(v.String()) {
			return malformed("%s is too long, or has control characters", f.FullName())
		}
		return nil
	})
}

// walk calls fn for every field that's set, in the message and in the ones inside.
func walk(m protoreflect.Message, fn func(protoreflect.Message, protoreflect.FieldDescriptor, protoreflect.Value) error) (err error) {
	m.Range(func(f protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if err = fn(m, f, v); err != nil || f.Kind() != protoreflect.MessageKind {
			return err == nil
		}
		if !f.IsList() {
			err = walk(v.Message(), fn)
			return err == nil
		}
		for i := 0; i < v.List().Len() && err == nil; i++ {
			err = walk(v.List().Get(i).Message(), fn)
		}
		return err == nil
	})
	return err
}

// CheckResult makes sure that a result makes sense by itself: that what it says about ports is
// about ones that were attempted, and that its texts are fit to be stored.
func CheckResult(r *enrichv1.Result) error {
	if !natsauth.ValidID(r.GetJobId()) || !natsauth.ValidID(r.GetDeviceId()) {
		return malformed("a result for the job %q and the device %q", r.GetJobId(), r.GetDeviceId())
	}
	if r.GetRunId() != "" && !natsauth.ValidID(r.GetRunId()) || r.GetPart() > MaxParts {
		return malformed("a result with the number %d of the run %q", r.GetPart(), r.GetRunId())
	}
	if r.GetDelivery() > MaxDelivery {
		return malformed("a job that was given out %d times", r.GetDelivery())
	}
	if r.GetBlock() {
		if r.GetBlockNumber() > MaxBlockNumber {
			return malformed("a block result for block %d", r.GetBlockNumber())
		}
		if r.GetBlockCoveredTo() > maxPort {
			return malformed("a block result covered to port %d", r.GetBlockCoveredTo())
		}
		if r.GetBlockTriedTo() > maxPort || r.GetBlockTriedTo() != 0 && r.GetBlockCoveredTo() != 0 {
			return malformed("a block result covered to port %d, and tried to port %d without a sign of life", r.GetBlockCoveredTo(), r.GetBlockTriedTo())
		}
		if r.GetBlockEndedByPort() > maxPort {
			return malformed("a block result that port %d ended", r.GetBlockEndedByPort())
		}
		if _, ok := Addr(r.GetBlockIp()); !ok && len(r.GetBlockIp()) > 0 {
			return malformed("a block result for a malformed address")
		}
		if r.GetBlockTakesEverything() {
			for _, t := range r.GetTargets() {
				if len(t.GetServices()) > 0 {
					return malformed("a block that takes everything must not store services")
				}
			}
		}
	}
	if l := r.GetLooks(); l != nil {
		if r.GetBlock() || r.GetOutcome() == enrichv1.JobOutcome_JOB_OUTCOME_UNSPECIFIED {
			return malformed("only the last result of a run says which looks have begun")
		}
		if len(l.GetScreens()) > MaxScreens || len(l.GetCameras()) > MaxScreens {
			return malformed("a result with looks at %d screens and %d cameras", len(l.GetScreens()), len(l.GetCameras()))
		}
		for _, p := range slices.Concat(l.GetScreens(), l.GetCameras()) {
			if p < 1 || p > maxPort {
				return malformed("a look at the port %d", p)
			}
		}
	}
	if len(r.GetTargets()) > MaxTargets {
		return malformed("a result with %d targets", len(r.GetTargets()))
	}
	seen, pictures := map[netip.Addr]bool{}, map[string]bool{}
	for _, t := range r.GetTargets() {
		for _, s := range t.GetServices() {
			p := s.GetScreenshot()
			if p == nil {
				continue
			}
			if pictures[p.GetUploadId()] {
				return malformed("a screenshot is there twice")
			}
			pictures[p.GetUploadId()] = true
		}
		ip, ok := Addr(t.GetIp())
		if !ok || seen[ip] || t.GetGeneration() <= 0 {
			return malformed("a target is malformed, or is there twice")
		}
		seen[ip] = true
		if err := checkTarget(t); err != nil {
			return fmt.Errorf("%s: %w", ip, err)
		}
	}
	return nil
}

func checkTarget(t *enrichv1.TargetResult) error {
	if t.GetRefusal() != enrichv1.TargetRefusal_TARGET_REFUSAL_UNSPECIFIED {
		only := &enrichv1.TargetResult{Ip: t.GetIp(), Generation: t.GetGeneration(), Refusal: t.GetRefusal()}
		if !proto.Equal(t, only) {
			return malformed("it was refused, and yet there's something about it")
		}
		return nil
	}
	if t.GetStartedAt().CheckValid() != nil || t.GetFinishedAt().CheckValid() != nil ||
		t.GetFinishedAt().AsTime().Before(t.GetStartedAt().AsTime()) {
		return malformed("it has no times, or they're the wrong way around")
	}
	type transport struct{ attempted, closed, open *PortSet }
	ports := map[enrichv1.Transport]*transport{}
	for name, a := range map[enrichv1.Transport]*enrichv1.Attempts{
		enrichv1.Transport_TRANSPORT_TCP: t.GetTcp(), enrichv1.Transport_TRANSPORT_UDP: t.GetUdp(),
	} {
		attempted, err := PortsIn(a.GetAttempted())
		if err != nil {
			return err
		}
		closed, err := PortsIn(a.GetClosed())
		if err != nil {
			return err
		}
		if !closed.Within(attempted) {
			return malformed("ports are closed that weren't attempted")
		}
		if !t.GetResponded() && len(a.GetClosed()) > 0 {
			return malformed("it refused connections, and yet it didn't respond")
		}
		ports[name] = &transport{attempted, closed, &PortSet{}}
	}
	for _, s := range t.GetServices() {
		tr, port := ports[s.GetTransport()], uint16(s.GetPort()&maxPort) //nolint:gosec // it's masked
		switch {
		case tr == nil || uint32(port) != s.GetPort() || !tr.attempted.Has(port):
			return malformed("a service on port %d, which wasn't attempted", s.GetPort())
		case tr.closed.Has(port) || tr.open.Has(port):
			return malformed("port %d is there twice", port)
		case !t.GetResponded():
			return malformed("it has a service, and yet it didn't respond")
		}
		tr.open.Add(port)
		if err := CheckService(s); err != nil {
			return fmt.Errorf("port %d: %w", port, err)
		}
	}
	if err := checkScreens(t); err != nil {
		return err
	}
	if err := checkCameras(t); err != nil {
		return err
	}
	if err := checkSites(t); err != nil {
		return err
	}
	return checkStandIns(t, map[enrichv1.Transport]*PortSet{
		enrichv1.Transport_TRANSPORT_TCP: ports[enrichv1.Transport_TRANSPORT_TCP].attempted, enrichv1.Transport_TRANSPORT_UDP: ports[enrichv1.Transport_TRANSPORT_UDP].attempted,
	})
}

// MinEngineID and MaxEngineID are the standard's limits for the ID of an SNMP engine (RFC 3411, section 5).
const MinEngineID, MaxEngineID = 5, 32

// CheckService makes sure that what a result says about one service is fit to be stored. A worker
// checks each one before it sends a result, because one bad service spoils all of that.
func CheckService(s *enrichv1.Service) error {
	if s.GetHttp() != nil && s.GetProtocol() != "http" {
		return malformed("an HTTP response on another protocol")
	}
	if s.GetUnfinished() && (s.GetProtocol() == "vnc" || s.GetProtocol() == "rtsp") && s.GetScreenshot() != nil {
		return malformed("a picture of an unfinished service")
	}
	if s.GetObservedAt().CheckValid() != nil {
		return malformed("the service has no time")
	}
	if c := s.GetSsl().GetCert(); c != nil {
		for _, at := range []*timestamppb.Timestamp{c.GetNotBefore(), c.GetNotAfter()} {
			if at != nil && at.CheckValid() != nil {
				return malformed("the certificate has a date that isn't one")
			}
		}
		if len(c.GetSha1()) != 20 || len(c.GetSha256()) != 32 {
			return malformed("the certificate has no fingerprints")
		}
	}
	if e := s.GetSnmpEngine(); e != nil {
		if n := len(e.GetId()); n < MinEngineID || n > MaxEngineID {
			return malformed("an SNMP engine ID of %d bytes", n)
		}
		if at := e.GetStartedAt(); at != nil && at.CheckValid() != nil {
			return malformed("the SNMP engine has started at a time that isn't one")
		}
	}
	if p := s.GetScreenshot(); p != nil && (!natsauth.ValidID(p.GetUploadId()) || p.GetTakenAt().CheckValid() != nil) {
		return malformed("the screenshot is malformed")
	}
	if s.GetHangsUp() && (!HangsUp(s.GetPort()) || !Wordless(s) || s.GetAskedAs() != "") {
		return malformed("it hangs up, and yet there's something about it")
	}
	if name := s.GetAskedAs(); name != "" && (!SiteName(name) || s.GetSsl() == nil && s.GetHttp() == nil) {
		return malformed("it was asked by the name %q", name)
	}
	for _, a := range s.GetAbout() {
		if err := about.Check(a); err != nil {
			return malformed("what it tells of something: %v", err)
		}
	}
	asked := map[string]bool{}
	for _, a := range s.GetAsked() {
		if err := about.CheckAsked(a); err != nil || asked[a.GetRule()] {
			return malformed("what became of a question: %v", err)
		}
		asked[a.GetRule()] = true
	}
	for i, q := range s.GetSettled() {
		if q == enrichv1.Question_QUESTION_UNSPECIFIED || slices.Contains(s.GetSettled()[:i], q) {
			return malformed("a question that's settled is none, or is there twice")
		}
	}
	return checkTexts(s)
}

// checkAsked makes sure that a service only has what became of the job's questions, and only the answers that came.
func checkAsked(j *enrichv1.Job, s *enrichv1.Service) error {
	answered := map[string]bool{}
	for _, a := range s.GetAsked() {
		if !slices.Contains(j.GetQuestions(), a.GetRule()) {
			return malformed("it says what became of a question that the job didn't have")
		}
		answered[a.GetRule()] = a.GetOutcome() == enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED
	}
	for _, a := range s.GetAbout() {
		if about.Default().Asks(a.GetRule()) && !answered[a.GetRule()] {
			return malformed("it has the answer to a question that nobody asked")
		}
	}
	if len(s.GetSettled()) > 0 {
		at := slices.IndexFunc(j.GetKnownPorts(), func(k *enrichv1.KnownPort) bool {
			return k.GetTransport() == s.GetTransport() && k.GetPort() == s.GetPort()
		})
		if at < 0 || slices.ContainsFunc(s.GetSettled(), func(q enrichv1.Question) bool { return !slices.Contains(j.GetKnownPorts()[at].GetQuestions(), q) }) {
			return malformed("it has settled a question that the job didn't have for the port")
		}
	}
	return nil
}

// CheckAnswers makes sure that a result is about what its job asked for: the job's device and
// targets, and nothing that its profile doesn't list.
func CheckAnswers(j *enrichv1.Job, r *enrichv1.Result) error {
	if j.GetJobId() != r.GetJobId() || j.GetDeviceId() != r.GetDeviceId() {
		return malformed("it's for another job")
	}
	var tcp *PortSet
	udp := &PortSet{}
	if r.GetBlock() {
		b := j.GetBlock()
		if b == nil {
			return malformed("a block result for a job without a block")
		}
		if r.GetBlockNumber() != b.GetNumber() {
			return malformed("a block result for block %d, job asked for %d", r.GetBlockNumber(), b.GetNumber())
		}
		for _, c := range []uint32{r.GetBlockCoveredTo(), r.GetBlockTriedTo(), r.GetBlockEndedByPort()} {
			if c != 0 && (c < b.GetStartPort() || c > b.GetEndPort()) {
				return malformed("the block's port %d is outside %d..%d", c, b.GetStartPort(), b.GetEndPort())
			}
		}
		if len(r.GetBlockIp()) > 0 && !slices.ContainsFunc(Targets(j), func(t *enrichv1.Target) bool { return bytes.Equal(t.GetIp(), r.GetBlockIp()) }) {
			return malformed("a block result for an address that the job doesn't have")
		}
		var err error
		tcp, err = PortsIn([]*enrichv1.PortRange{{First: b.GetStartPort(), Last: b.GetEndPort()}})
		if err != nil {
			return err
		}
	} else {
		var err error
		tcp, err = PortsIn(j.GetProfile().GetTcpPorts())
		if err != nil {
			return err
		}
		for _, p := range j.GetProfile().GetUdpProbes() {
			udp.Add(UDPPort(p))
		}
	}
	targets := map[string]*enrichv1.Target{}
	for _, t := range Targets(j) {
		targets[string(t.GetIp())] = t
	}
	type permit struct {
		protocol string
		port     uint32
	}
	uploads, screens := map[string]permit{}, map[uint32]bool{}
	for _, u := range j.GetUploads() {
		uploads[u.GetUploadId()] = permit{"http", 0}
	}
	for _, s := range j.GetScreens() {
		uploads[s.GetUpload().GetUploadId()], screens[s.GetPort()] = permit{"vnc", s.GetPort()}, true
	}
	cameras := map[uint32]bool{}
	for _, c := range j.GetCameras() {
		uploads[c.GetUpload().GetUploadId()], cameras[c.GetPort()] = permit{"rtsp", c.GetPort()}, true
	}
	if slices.ContainsFunc(r.GetLooks().GetScreens(), func(p uint32) bool { return !screens[p] }) ||
		slices.ContainsFunc(r.GetLooks().GetCameras(), func(p uint32) bool { return !cameras[p] }) {
		return malformed("it has begun a look that the job didn't ask for")
	}
	for _, t := range r.GetTargets() {
		for _, s := range t.GetServices() {
			if err := checkAsked(j, s); err != nil {
				return err
			}
			if name := s.GetAskedAs(); name != "" && !slices.Contains(targets[string(t.GetIp())].GetNames(), name) {
				return malformed("it was asked by a name that the job doesn't have for the address")
			}
			if p := s.GetScreenshot(); p != nil {
				grant, ok := uploads[p.GetUploadId()]
				if !ok || s.GetProtocol() != grant.protocol || s.GetTransport() != enrichv1.Transport_TRANSPORT_TCP ||
					grant.port != 0 && grant.port != s.GetPort() || !pictureFound(t, s) {
					return malformed("it has a screenshot that the job didn't ask for")
				}
			}
		}
		for _, s := range t.GetScreens() {
			if !screens[s.GetPort()] {
				return malformed("it's about a screen that nobody has allowed")
			}
		}
		for _, c := range t.GetCameras() {
			if !cameras[c.GetPort()] {
				return malformed("it's about a camera that nobody has allowed")
			}
		}
		asked := targets[string(t.GetIp())]
		if asked == nil || asked.GetGeneration() != t.GetGeneration() {
			return malformed("it's about a target that the job doesn't have")
		}
		if err := checkCompared(asked, t, tcp, udp); err != nil {
			return err
		}
		if slices.ContainsFunc(t.GetSites(), func(s *enrichv1.Site) bool { return !slices.Contains(asked.GetSites(), s.GetName()) }) {
			return malformed("it has a site that the job didn't ask for")
		}
		for _, a := range []struct {
			got  *enrichv1.Attempts
			want *PortSet
		}{{t.GetTcp(), tcp}, {t.GetUdp(), udp}} {
			got, err := PortsIn(a.got.GetAttempted())
			if err != nil {
				return err
			}
			if !got.Within(a.want) {
				return malformed("it's about ports that the job didn't ask for")
			}
		}
	}
	return nil
}

// A dedicated upload needs a successful look in this target, including in split results.
func pictureFound(t *enrichv1.TargetResult, s *enrichv1.Service) bool {
	switch s.GetProtocol() {
	case "http":
		return s.GetHttp() != nil
	case "vnc":
		for _, l := range t.GetScreens() {
			if l.GetPort() == s.GetPort() {
				return l.GetOutcome() == enrichv1.ScreenOutcome_SCREEN_OUTCOME_SEEN
			}
		}
	case "rtsp":
		for _, l := range t.GetCameras() {
			if l.GetPort() == s.GetPort() {
				return l.GetOutcome() == enrichv1.CameraOutcome_CAMERA_OUTCOME_SEEN && s.GetScreenshot().GetOcrText() == ""
			}
		}
	}
	return false
}
