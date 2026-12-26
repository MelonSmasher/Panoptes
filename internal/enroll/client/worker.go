package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1/enrollv1connect"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
	"github.com/melonsmasher/panoptes/internal/natsauth"
)

// ErrWorkerNotEnrolled means the directory has no identity in it.
var ErrWorkerNotEnrolled = errors.New("this worker hasn't enrolled yet")

// WorkerRequest is what it takes for a worker to join. See EnrollRequest.
type WorkerRequest struct {
	Dir     string
	Server  string
	Token   string
	Replace bool
}

// EnrollWorker joins an installation as a worker, and stores the identity it gets. If it fails,
// it can be tried again with the same token.
func EnrollWorker(ctx context.Context, r WorkerRequest) (Identity, error) {
	return join(ctx, r.Dir, r.Server, r.Token, r.Replace, func(
		client enrollv1connect.EnrollmentServiceClient, secret []byte, user nkeys.KeyPair, nkey, _ string,
	) (Identity, error) {
		signature, err := user.Sign(enroll.WorkerProof(secret, nkey))
		if err != nil {
			return Identity{}, err
		}
		resp, err := client.EnrollWorker(ctx, connect.NewRequest(&enrollv1.EnrollWorkerRequest{TokenSecret: secret, Nkey: nkey, Signature: signature}))
		if err != nil {
			return Identity{}, err
		}
		if resp.Msg.GetWorkerId() == "" {
			return Identity{}, errors.New("the server's answer makes no sense: it has no worker")
		}
		return Identity{
			OrgID: resp.Msg.GetOrgId(), WorkerID: resp.Msg.GetWorkerId(), AddressSpaceIDs: resp.Msg.GetAddressSpaceIds(), SiteIDs: resp.Msg.GetSiteIds(),
			NATSURLs: resp.Msg.GetAccess().GetNatsUrls(), JWT: resp.Msg.GetAccess().GetJwt(),
		}, nil
	})
}

// Worker is a worker that has enrolled. Its methods are safe to use at the same time.
type Worker struct {
	e *Eye

	mu     sync.Mutex
	limits Limits
	routed map[string]int
	// cancelled are the jobs that somebody has cancelled.
	cancelled []string
	// blockStops are what holds for whole blocks only, by address space.
	blockStops map[string]BlockStops
	digest     []byte
	// sites are the ones that it's only for.
	sites []string
}

// BlockStops says what holds for whole-block scans in one address space.
type BlockStops struct {
	Off        bool
	Exclusions []netip.Prefix
}

// Limits say what a worker must leave alone: for each address space that it's assigned to, the
// exclusions. In any other address space, that's everything.
type Limits map[string][]netip.Prefix

// maxLimits is far more than the exclusions that a job can carry.
const maxLimits = 8 << 20

// OpenWorker loads the identity of a worker that has enrolled. It talks to nobody.
func OpenWorker(dir string, log *slog.Logger) (*Worker, error) {
	id, err := loadIdentity(dir)
	if errors.Is(err, ErrNotEnrolled) {
		return nil, ErrWorkerNotEnrolled
	}
	if err != nil {
		return nil, err
	}
	if id.WorkerID == "" {
		return nil, fmt.Errorf("%s has the identity of an eye, not of a worker", dir)
	}
	e, err := open(dir, id, log)
	if err != nil {
		return nil, err
	}
	return &Worker{e: e}, nil
}

// Report is what a worker says about itself, for people to see.
type Report struct {
	// Version is the program's, Jobs how many it's doing, and Places how many it does at a time at most.
	Version      string
	Jobs, Places int
	// GuardProblem is why the host's firewall guard doesn't limit which networks the worker reaches,
	// although there is one. It's empty if the guard does, or if there's none.
	GuardProblem string
	// WaitsForGuard is why it scans nothing until the guard does, if it was told to wait for that.
	WaitsForGuard string
	// Host is the host's name, and Reach which networks the guard lets the worker into. Reach is nil if that isn't
	// known, or if nothing limits it.
	Host  string
	Reach *status.Reach
	// GuardAllows is whether that guard has the command allow.
	GuardAllows bool
	// WholeBlocks is true if this worker supports whole-block port scanning.
	WholeBlocks bool
}

// reach is what the report says about that, as it's sent.
func (r Report) reach() *enrollv1.GuardReach {
	if r.Reach == nil || len(r.Reach.Open)+len(r.Reach.Closed) > enroll.MaxGuardNetworks {
		return nil
	}
	list := func(from []status.Network) (to []*enrollv1.GuardNetwork) {
		for _, n := range from {
			to = append(to, &enrollv1.GuardNetwork{
				Network: &envelopev1.IpPrefix{NetworkIp: n.Network.Addr().AsSlice(), Length: uint32(n.Network.Bits())}, Interface: n.Interface, //nolint:gosec // at most 128
			})
		}
		return to
	}
	return &enrollv1.GuardReach{Host: r.Host, Only: r.Reach.Only, Open: list(r.Reach.Open), Closed: list(r.Reach.Closed), CanAllow: r.GuardAllows}
}

// Check asks what the worker must leave alone as of now. The answer is at least as new as the
// moment that Check was called. It says how the worker is doing. If the worker has other address
// spaces than its JWT says, Run renews that right away. If the worker has been revoked, the error is
// ErrRevoked.
func (w *Worker) Check(ctx context.Context, now Report) (Limits, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	client, done := newClientFor(w.e.Identity().Server, w.e.tls.Clone(), maxLimits)
	defer done()
	start, err := client.StartRenewal(ctx, connect.NewRequest(&enrollv1.StartRenewalRequest{Nkey: w.e.nkey}))
	if err != nil {
		return nil, err
	}
	signature, err := w.e.user.Sign(enroll.WorkerCheckProof(start.Msg.GetNonce()))
	if err != nil {
		return nil, err
	}
	goesBy := map[string]uint32{}
	for space, n := range w.routed {
		goesBy[space] = uint32(n) //nolint:gosec // it came as one
	}
	resp, err := client.CheckWorker(ctx, connect.NewRequest(&enrollv1.CheckWorkerRequest{
		Nkey: w.e.nkey, Nonce: start.Msg.GetNonce(), Signature: signature,
		KnownDigest: w.digest, Version: now.Version, Jobs: uint32(max(now.Jobs, 0)), GuardProblem: now.GuardProblem, //nolint:gosec // a handful
		BusNames: natsauth.Names, GuardReach: now.reach(), Places: uint32(max(now.Places, 0)), RoutedPerMinute: goesBy, WholeBlocks: now.WholeBlocks, Sites: true, WaitsForGuard: now.WaitsForGuard, //nolint:gosec // likewise
	}))
	if connect.CodeOf(err) == connect.CodePermissionDenied {
		return nil, ErrRevoked
	}
	if err != nil {
		return nil, err
	}
	if resp.Msg.GetUnchanged() {
		if w.limits == nil {
			return nil, errors.New("the server's answer makes no sense: nothing is unchanged")
		}
		return maps.Clone(w.limits), nil
	}
	limits, routed, blockStops := Limits{}, map[string]int{}, map[string]BlockStops{}
	var cancelled []string
	for _, l := range resp.Msg.GetAddressSpaces() {
		list := []netip.Prefix{}
		for _, x := range l.GetExclusions() {
			ip, ok := netip.AddrFromSlice(x.GetNetworkIp())
			p := netip.PrefixFrom(ip, int(min(x.GetLength(), 1000)))
			if !ok || !p.IsValid() {
				// There's no telling what it was meant to protect.
				return nil, errors.New("the server's answer makes no sense: an exclusion isn't a range of addresses")
			}
			list = append(list, p.Masked())
		}
		var bExcl []netip.Prefix
		for _, x := range l.GetBlockExclusions() {
			ip, ok := netip.AddrFromSlice(x.GetNetworkIp())
			p := netip.PrefixFrom(ip, int(min(x.GetLength(), 1000)))
			if !ok || !p.IsValid() {
				return nil, errors.New("the server's answer makes no sense: a block exclusion isn't a range of addresses")
			}
			bExcl = append(bExcl, p.Masked())
		}
		limits[l.GetAddressSpaceId()] = list
		cancelled = append(cancelled, l.GetCancelledJobIds()...)
		routed[l.GetAddressSpaceId()] = int(min(l.GetRoutedPerMinute(), 1_000_000))
		blockStops[l.GetAddressSpaceId()] = BlockStops{Off: l.GetBlocksOff(), Exclusions: bExcl}
	}
	w.limits, w.routed, w.cancelled, w.blockStops, w.digest = limits, routed, cancelled, blockStops, resp.Msg.GetDigest()
	w.sites = slices.Sorted(slices.Values(resp.Msg.GetSiteIds()))
	if spaces := slices.Sorted(maps.Keys(limits)); !slices.Equal(spaces, slices.Sorted(slices.Values(w.e.Identity().AddressSpaceIDs))) || !slices.Equal(w.sites, slices.Sorted(slices.Values(w.e.Identity().SiteIDs))) {
		w.e.renewSoon() // the JWT still says what was so when it was issued
	}
	return maps.Clone(limits), nil
}

// Sites returns the sites that the worker is only for, going by the last answer to Check. Without any, it's for all that isn't a site's own.
func (w *Worker) Sites() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.sites)
}

// Routed returns how many connections a minute the worker may start through routers, for each of its address spaces, going
// by the last answer to Check. Zero means that the server doesn't say.
func (w *Worker) Routed() map[string]int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return maps.Clone(w.routed)
}

// Cancelled returns the jobs that somebody has cancelled and that haven't ended yet, going by the last answer to Check.
func (w *Worker) Cancelled() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.cancelled)
}

// BlockStops returns what holds for whole-block scans in each address space, going by the last answer to Check.
func (w *Worker) BlockStops() map[string]BlockStops {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make(map[string]BlockStops, len(w.blockStops))
	for k, v := range w.blockStops {
		out[k] = BlockStops{Off: v.Off, Exclusions: slices.Clone(v.Exclusions)}
	}
	return out
}

// ErrUploadRefused means that trying again won't help.
var ErrUploadRefused = errors.New("the server doesn't take the upload")

// Upload stores a JPEG with the secret that a job has for it. The secret doesn't show up in the
// error.
func (w *Worker) Upload(ctx context.Context, secret string, file []byte) error {
	conns := transport(w.e.tls.Clone())
	defer conns.CloseIdleConnections()
	c := &http.Client{
		Transport: conns, Timeout: requestTimeout + enroll.TimeFor(len(file)),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, strings.TrimRight(w.e.Identity().Server, "/")+enroll.UploadPath, bytes.NewReader(file))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Content-Type", "image/jpeg")
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("uploading a file: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	why, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
	switch {
	case resp.StatusCode == http.StatusNoContent:
		return nil
	case resp.StatusCode >= 500:
		return fmt.Errorf("uploading a file: %s: %q", resp.Status, why)
	}
	return fmt.Errorf("%w: %s: %q", ErrUploadRefused, resp.Status, why)
}

// Identity returns who the worker is. Its address spaces can change when the JWT is renewed.
func (w *Worker) Identity() Identity { return w.e.Identity() }

// Run keeps the worker's JWT fresh, as Eye.Run does. If the worker has been revoked, it returns
// ErrRevoked.
func (w *Worker) Run(ctx context.Context) error { return w.e.Run(ctx) }

// Connect connects to the message bus, as Eye.Connect does.
func (w *Worker) Connect(opts ...nats.Option) (*nats.Conn, error) { return w.e.Connect(opts...) }
