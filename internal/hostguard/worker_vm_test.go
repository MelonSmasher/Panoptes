//go:build vm

package hostguard

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"
	natsgo "github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1/enrollv1connect"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/worker"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/netnstest"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/relay"
	"github.com/melonsmasher/panoptes/internal/vmtest"
)

// workerProgram is what the copy of the test binary is called that stands in for the worker's
// program: there's no compiler in the VM.
const workerProgram = "panoptes-worker"

func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == workerProgram {
		os.Exit(beWorker(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func beWorker(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	const state = "/var/lib/panoptes"
	var err error
	if args[0] == "enroll" {
		_, err = client.EnrollWorker(ctx, client.WorkerRequest{Dir: state, Server: args[1], Token: args[2]})
	} else {
		err = worker.Run(ctx, worker.Options{StateDir: state, Version: "test", Log: slog.New(slog.NewTextHandler(os.Stderr, nil))})
	}
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// The ports that the central services are published on. The lab's own servers have the usual ones.
const (
	publishedNATS     = 4223
	publishedEndpoint = 8445
)

// headquarters is an endpoint that knows one worker, and anyone who comes with a token is that.
// The real one needs a database, which the VM doesn't have.
type headquarters struct {
	enrollv1connect.UnimplementedEnrollmentServiceHandler
	issuer *natsauth.Issuer

	mu         sync.Mutex
	exclusions []*envelopev1.IpPrefix
	told       int // how many times the worker has heard of the newest ones
}

func (h *headquarters) access(nkey string) (*enrollv1.Access, error) {
	grant, err := permissions.Worker("acme", "w1", nkey, []string{"home"})
	if err != nil {
		return nil, err
	}
	token, err := h.issuer.Issue("w1", nkey, grant)
	return &enrollv1.Access{Jwt: token, NatsUrls: []string{fmt.Sprintf("nats://%s:%d", hostMgmt.v4, publishedNATS)}}, err
}

func (h *headquarters) EnrollWorker(_ context.Context, r *connect.Request[enrollv1.EnrollWorkerRequest]) (*connect.Response[enrollv1.EnrollWorkerResponse], error) {
	access, err := h.access(r.Msg.GetNkey())
	return connect.NewResponse(&enrollv1.EnrollWorkerResponse{OrgId: "acme", WorkerId: "w1", AddressSpaceIds: []string{"home"}, Access: access}), err
}

func (h *headquarters) StartRenewal(context.Context, *connect.Request[enrollv1.StartRenewalRequest]) (*connect.Response[enrollv1.StartRenewalResponse], error) {
	return connect.NewResponse(&enrollv1.StartRenewalResponse{Nonce: bytes.Repeat([]byte("n"), 32)}), nil
}

func (h *headquarters) RenewWorker(_ context.Context, r *connect.Request[enrollv1.RenewWorkerRequest]) (*connect.Response[enrollv1.RenewWorkerResponse], error) {
	access, err := h.access(r.Msg.GetNkey())
	return connect.NewResponse(&enrollv1.RenewWorkerResponse{AddressSpaceIds: []string{"home"}, Access: access}), err
}

func (h *headquarters) CheckWorker(context.Context, *connect.Request[enrollv1.CheckWorkerRequest]) (*connect.Response[enrollv1.CheckWorkerResponse], error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.told++
	return connect.NewResponse(&enrollv1.CheckWorkerResponse{AddressSpaces: []*enrollv1.AddressSpaceLimits{{AddressSpaceId: "home", Exclusions: h.exclusions}}}), nil
}

// exclude leaves an address alone, and returns once the worker has been told.
func (h *headquarters) exclude(t *testing.T, ip string) {
	t.Helper()
	a := netip.MustParseAddr(ip)
	h.mu.Lock()
	h.exclusions, h.told = []*envelopev1.IpPrefix{{NetworkIp: a.AsSlice(), Length: uint32(a.BitLen())}}, 0 //nolint:gosec // 32 or 128
	h.mu.Unlock()
	// The answer is on its way when it's counted. By the second time, the first has arrived.
	within(t, 90*time.Second, "the worker to ask what's excluded", func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.told > 1
	})
}

// central is the message bus and the endpoint, in a container of their own as in the Compose files,
// and what the central services do on the bus.
type central struct {
	*headquarters
	token   string
	bus     jetstream.JetStream
	results jetstream.Consumer
}

func newCentral(t *testing.T, l *lab) *central {
	t.Helper()
	const inNATS, inEndpoint = 14222, 18444
	// The ports are published in Docker's way, and the servers are in this process, with sockets
	// that were opened in the container.
	l.other = l.container(t, "lab-other", place{"198.51.100.128/26", "2001:db8:30::/64"}, atOther,
		"--publish", fmt.Sprintf("%s:%d:%d", hostMgmt.v4, publishedNATS, inNATS), "--publish", fmt.Sprintf("%s:%d:%d", hostMgmt.v4, publishedEndpoint, inEndpoint))
	listen := func(port int) (ln net.Listener) {
		l.other.Do(t, func() {
			var err error
			if ln, err = new(net.ListenConfig).Listen(t.Context(), "tcp", fmt.Sprintf("%s:%d", atOther.v4, port)); err != nil {
				t.Fatal(err)
			}
		})
		t.Cleanup(func() { _ = ln.Close() })
		return ln
	}

	nats := natstest.Start(t)
	go forward(listen(inNATS), strings.TrimPrefix(nats.URL(), "nats://"))

	ca := enrolltest.NewCA(t)
	c := &central{headquarters: &headquarters{issuer: nats.Issuer(t, natsauth.Workers)}, token: enroll.NewToken(ca.Cert).Text()}
	certPEM, keyPEM := ca.Issue(t, time.Now().Add(time.Hour), hostMgmt.v4)
	cert, _, err := server.Certificate(certPEM, keyPEM, ca.PEM)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(enrollv1connect.NewEnrollmentServiceHandler(c.headquarters))
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}}
	t.Cleanup(func() { _ = srv.Close() })
	endpoint := listen(inEndpoint)
	go func() { _ = srv.ServeTLS(endpoint, "", "") }()

	if c.bus, err = jetstream.New(nats.Service(t, permissions.Relay)); err != nil {
		t.Fatal(err)
	}
	// The real streams reserve more space than there is here.
	for name, consumer := range map[string]jetstream.ConsumerConfig{
		relay.StreamEnrich:  relay.JobConsumer("acme", "home"),
		relay.StreamResults: {Durable: relay.ConsumerResults, AckPolicy: jetstream.AckExplicitPolicy},
	} {
		if _, err := c.bus.CreateOrUpdateStream(t.Context(), jetstream.StreamConfig{
			Name: name, Subjects: []string{strings.ToLower(name) + ".>"}, Retention: jetstream.WorkQueuePolicy, Storage: jetstream.MemoryStorage,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.bus.CreateOrUpdateConsumer(t.Context(), name, consumer); err != nil {
			t.Fatal(err)
		}
	}
	js, err := jetstream.New(nats.Service(t, permissions.Results))
	if err != nil {
		t.Fatal(err)
	}
	if c.results, err = js.Consumer(t.Context(), relay.StreamResults, relay.ConsumerResults); err != nil {
		t.Fatal(err)
	}
	return c
}

// forward passes connections on to an address, until the listener is closed.
func forward(ln net.Listener, to string) {
	for {
		in, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = in.Close() }()
			out, err := net.Dial("tcp", to) //nolint:noctx // it's in this process
			if err != nil {
				return
			}
			defer func() { _ = out.Close() }()
			go func() {
				_, _ = io.Copy(out, in)
				_ = out.Close()
			}()
			_, _ = io.Copy(in, out)
		}()
	}
}

// scan has the worker look at some addresses, and returns what it says about each.
func (c *central) scan(t *testing.T, id string, targets ...string) (map[string]*enrichv1.TargetResult, enrichv1.JobOutcome) {
	t.Helper()
	job := &enrichv1.Job{
		JobId: id, OrgId: "acme", AddressSpaceId: "home", DeviceId: "d1", Reason: enrichv1.JobReason_JOB_REASON_REQUESTED,
		IssuedAt: timestamppb.Now(), StartBefore: timestamppb.New(time.Now().Add(time.Hour)),
		Profile: &enrichv1.Profile{
			TcpPorts: []*enrichv1.PortRange{{First: 20, Last: 29}}, UdpProbes: []enrichv1.UdpProbe{enrichv1.UdpProbe_UDP_PROBE_NTP}, Identify: true,
			Rate: 100, Concurrency: 20, ConnectTimeout: durationpb.New(2 * time.Second), TimeLimit: durationpb.New(2 * time.Minute),
		},
	}
	for _, ip := range targets {
		job.Targets = append(job.Targets, &enrichv1.Target{Ip: netip.MustParseAddr(ip).AsSlice(), Generation: 1})
	}
	data, err := proto.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.bus.PublishMsg(t.Context(), &natsgo.Msg{
		Subject: wire.EnrichSubject("acme", "home", "d1"), Data: data,
		Header: natsgo.Header{wire.TypeHeader: {string(job.ProtoReflect().Descriptor().FullName())}},
	}); err != nil {
		t.Fatal(err)
	}
	found := map[string]*enrichv1.TargetResult{}
	for deadline := time.Now().Add(2 * time.Minute); ; {
		msg, err := c.results.Next(jetstream.FetchMaxWait(10 * time.Second))
		if time.Now().After(deadline) {
			t.Fatalf("no result came in two minutes, only %v: %v", found, err)
		}
		if err != nil {
			continue
		}
		if err := msg.Ack(); err != nil {
			t.Fatal(err)
		}
		r, err := contract.OpenResult(msg.Subject(), msg.Data())
		if err != nil {
			t.Fatal(err)
		}
		if err := contract.CheckAnswers(job, r.Result); err != nil {
			t.Fatal(err)
		}
		for _, target := range r.GetTargets() {
			ip, _ := contract.Addr(target.GetIp())
			found[ip.String()] = target
		}
		if r.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_UNSPECIFIED {
			return found, r.GetOutcome()
		}
	}
}

// startWorker enrolls the worker and starts it, in containers like the one of
// deploy/compose/enrichment.yaml. It returns the directory with its state.
func startWorker(t *testing.T, token string) (state string) {
	t.Helper()
	// Docker can't use the VM's own overlays, so what it mounts is on tmpfs.
	dir, err := os.MkdirTemp("/run", "worker-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	netnstest.Run(t, "install", "-D", "-m", "755", self, dir+"/program/"+workerProgram)
	state = dir + "/state"
	netnstest.Run(t, "install", "-d", "-m", "700", "-o", "65532", "-g", "65532", state)
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // the worker's user has to get to its program
		t.Fatal(err)
	}

	docker(t, "network", "create", "--ipv6", "--opt", "com.docker.network.bridge.name=panoptes-worker", "worker")
	cleanUp(t, "docker", "network", "rm", "worker")
	command := func(args ...string) []string {
		return append([]string{
			"--network", "worker", "--user", "65532:65532", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
			"--volume", dir + "/program:/program:ro", "--volume", state + ":/var/lib/panoptes", "lab", "/program/" + workerProgram,
		}, args...)
	}
	docker(t, append([]string{"run", "--rm"}, command("enroll", fmt.Sprintf("https://%s:%d", hostMgmt.v4, publishedEndpoint), token)...)...)
	docker(t, append([]string{"run", "--detach", "--name", "worker"}, command("run")...)...)
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.CommandContext(context.Background(), "docker", "logs", "worker").CombinedOutput()
			t.Logf("the worker's log:\n%s", out)
		}
		_ = exec.CommandContext(context.Background(), "docker", "rm", "--force", "worker").Run()
	})
	within(t, time.Minute, "the worker to be healthy", func() bool {
		h, err := worker.ReadHealth(state)
		return err == nil && h.OK
	})
	return state
}

// TestVMWorker has a real worker do its work from its own bridge, with the guard in place from
// before the worker's first packet: it enrolls and gets its jobs over ports that Docker publishes on
// the same host, and finds out about the devices that it may reach.
//
// Of those that it may not reach, it must only say that they're silent. If what the guard does looked
// like an answer of theirs, services would be closed that nobody has looked at.
func TestVMWorker(t *testing.T) {
	vmtest.RequireGuest(t)
	l := newWiredLab(t)
	startDocker(t)
	l.forwarding(t, true)
	h := theLabsHost()
	mgmt := netip.MustParseAddr(hostMgmt.v4)
	h.Worker.NATS = []netip.AddrPort{netip.AddrPortFrom(mgmt, publishedNATS)}
	h.Worker.Agent = []netip.AddrPort{netip.AddrPortFrom(mgmt, publishedEndpoint)}
	startGuard(t, &Guard{Table: tableFor(t, h), VLANs: h.VLANs})
	c := newCentral(t, l)
	startWorker(t, c.token)

	// Nothing on the host knows the way to this one.
	const nowhere = "2001:db8:77::1"
	open := []string{atDev10.v4, atDev10.v6, atRemote.v4, atRemote.v6}
	silent := []string{atDev20.v4, atDev20.v6, atLAN.v4, atDatabase.v4, atDatabase.v6, hostVLAN10.v4, nowhere}
	found, outcome := c.scan(t, "1", append(append([]string{hostMgmt.v4}, open...), silent...)...)
	if outcome != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
		t.Errorf("the outcome is %v", outcome)
	}
	if r := found[hostMgmt.v4]; r.GetRefusal() != enrichv1.TargetRefusal_TARGET_REFUSAL_FORBIDDEN {
		t.Errorf("the host that Panoptes is on: %v, want it refused", r)
	}
	for _, ip := range open {
		looked(t, ip, found[ip], []uint16{ssh}, []uint16{20, 21, 23, 24, 25, 26, 27, 28, 29}, []uint16{123})
	}
	for _, ip := range silent {
		looked(t, ip, found[ip], nil, nil, nil)
	}
	if t.Failed() {
		t.Logf("the results are for %v", slices.Sorted(maps.Keys(found)))
	}

	c.exclude(t, atDev10.v4)
	found, outcome = c.scan(t, "2", atDev10.v4, atRemote.v4)
	if r := found[atDev10.v4]; r.GetRefusal() != enrichv1.TargetRefusal_TARGET_REFUSAL_EXCLUDED || outcome != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
		t.Errorf("a device that was just excluded: %v, and the outcome is %v", r, outcome)
	}
	looked(t, "the other one", found[atRemote.v4], []uint16{ssh}, []uint16{20, 21, 23, 24, 25, 26, 27, 28, 29}, []uint16{123})
}

// looked checks what a result says about one address. Every port has to have been tried.
func looked(t *testing.T, ip string, r *enrichv1.TargetResult, open, closedTCP, closedUDP []uint16) {
	t.Helper()
	ports := func(list []*enrichv1.PortRange) []uint16 {
		set, err := contract.PortsIn(list)
		return errorless(t, set.List(), err)
	}
	var services []uint16
	for _, s := range r.GetServices() {
		services = append(services, uint16(s.GetPort())) //nolint:gosec // it has been checked
	}
	slices.Sort(services)
	got := fmt.Sprintf("refused %v, responded %t, tried %d and %d ports, open %v, closed %v and %v", r.GetRefusal() != 0, r.GetResponded(),
		len(ports(r.GetTcp().GetAttempted())), len(ports(r.GetUdp().GetAttempted())), services, ports(r.GetTcp().GetClosed()), ports(r.GetUdp().GetClosed()))
	want := fmt.Sprintf("refused %v, responded %t, tried %d and %d ports, open %v, closed %v and %v", false, open != nil, 10, 1, open, closedTCP, closedUDP)
	if got != want {
		t.Errorf("%s:\ngot  %s\nwant %s", ip, got, want)
	}
}

func errorless[T any](t *testing.T, v T, err error) T {
	t.Helper()
	if err != nil {
		t.Fatal(errors.Join(errors.New("a result that makes no sense"), err))
	}
	return v
}
