// Package api is the backend of the web UI, and the lookup API for programs.
//
// The UI speaks the Connect protocol to the services in proto/panoptes/api. A session cookie
// says who's asking. Everything a call returns is from that user's organization: every query
// here takes the organization's ID from the session, and none from the request.
//
// Programs ask the lookup API at /api/v1/lookup, with a key of their own.
package api

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"

	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/api/ownresolver"
	"github.com/melonsmasher/panoptes/internal/api/signon"
	"github.com/melonsmasher/panoptes/internal/blob"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
	"github.com/melonsmasher/panoptes/internal/vulns"
)

const (
	// maxRequest is far more than any request needs.
	maxRequest = 1 << 20
	// maxTime is how long a call may take.
	maxTime = 30 * time.Second
	// callsEach is how many calls of one user are worked on at the same time. That's as many as a page
	// makes. The next ones wait, up to callsWaiting of them.
	callsEach, callsWaiting = 8, 100
)

// Config is what the API is set up with.
type Config struct {
	Pool *pgxpool.Pool
	// Deletions is a directory outside of the database, for the IDs of devices that people have deleted. Ingest has the same one.
	Deletions string
	// Search is the search index. Nil means that there's none, and searches say so.
	Search *opensearch.Client
	// Index is the name to search under. Default indexer.Alias.
	Index string
	// ExportLimit is how many devices an export has at most. Default 50,000.
	ExportLimit int
	// TrendsKeptDays is how long the role trends keeps its numbers. Default two years.
	TrendsKeptDays int
	// WindowDays limits searches to devices that were seen in the last so many days, unless
	// they ask for others. Default 30.
	WindowDays int
	// WaitingAfter is how long an address behind a router has to wait before it's listed as waiting.
	// Default 15 minutes.
	WaitingAfter time.Duration
	// VNCPictures says that people can allow pictures of VNC screens.
	VNCPictures bool
	// CameraPictures says the same for cameras.
	CameraPictures bool
	// Blobs is where screenshots are kept. Nil means that there are none.
	Blobs blob.Store
	// Logos are what somebody put into the folder for them. Nil means that there are none.
	Logos *logos
	// Web has the files of the web UI. Nil means that there's only the API.
	Web fs.FS
	// SetupCode is what it takes to set up a new installation. Empty means that a new one is
	// made up, which is only good for a single process.
	SetupCode string
	// Proxies are the networks of the reverse proxies whose word counts for where a request comes from. Without any, that's
	// whoever has connected.
	Proxies proxies
	Log     *slog.Logger

	// NATS is for commands to eyes. Nil means that there's no way to reach them.
	NATS *nats.Conn
	// Configs writes the eyes' configs. Without it, nothing that enrolled eyes need to know
	// about can be changed.
	Configs *server.Configs
	// Consumers looks after how eyes read their configs. It can be nil.
	Consumers *server.Consumers
	// Certificate is what the web UI shows to browsers that reach it without a proxy. Nil means that it has none.
	Certificate *x509.Certificate
	// CA is the certificate of the authority that eyes are to trust. Without it, there are no
	// enrollment tokens.
	CA *x509.Certificate
	// Secrets encrypt what notification channels need to sign in, and the SNMP credentials of
	// switches. Without them, there are no channels with secrets, and no switches.
	Secrets *secrets.Keyring
	// EnrollURL is where eyes enroll, for the instructions that an administrator gets. It can be
	// empty.
	EnrollURL string
	// EyeNATSURLs is where eyes and workers find the message bus, for the same. It can be empty.
	EyeNATSURLs []string

	// SignOn is the provider of single sign-on whose settings are in files on the host. Nil means that there's
	// none. SignOnName is what people know it by, or empty for the name of its host.
	SignOn     *signon.Provider
	SignOnName string
	// ReturnURL is where the provider from files sends people back to. Those on the page have their ID behind it. Without it,
	// there can't be any.
	ReturnURL string
	// signOns are other ones. Only tests set them.
	signOns []signOn
	// Outbound is what connections to a directory go through, and to a provider from the page. Without it, there are none.
	Outbound *outbound.Guard

	// ReadsGear lets administrators have gear in a management network read, and from then on by itself. While it's off, nobody can
	// press, nothing is tried, and gear is only listed.
	ReadsGear bool
	// FirstLooks is how many devices at once are sent a community string that a network sends by itself, before they've answered. Default 4.
	FirstLooks int

	// Version is what this version of Panoptes is called, and Revision its commit, if that's known.
	Version, Revision string

	// wrongAfter is how long it takes until somebody hears that a directory doesn't know them. Tests don't wait.
	wrongAfter time.Duration
	// noEveryPort is for tests: as if nobody could have every port tried here.
	noEveryPort bool
	// Tests have their own clock, and hashes that take less work.
	now    func() time.Time
	argon2 argonParams
	// trusted is inventory.Trusted, and trustedAtFirst inventory.TrustedAtFirst, unless a test says that its own clock can be trusted.
	trusted, trustedAtFirst func(context.Context, db.Querier, time.Time) (time.Time, error)
	// lookUp asks this server's own DNS server for the names of an address.
	lookUp func(ctx context.Context, ip netip.Addr) ([]string, error)
	// addressesOf asks it for the addresses of a name.
	addressesOf func(ctx context.Context, name string) ([]netip.Addr, error)
	// placesPause is how long it waits between two of those.
	placesPause time.Duration
}

// Server answers the UI and programs.
type Server struct {
	cfg       Config
	pool      *pgxpool.Pool
	log       *slog.Logger
	now       func() time.Time
	passwords *passwords
	setupCode string
	made      madeProviders
	started   time.Time
	site      http.Handler // nil without a web UI
	calls     map[string]rule

	channels *channel.Store
	// access opens and seals the credentials of switches and routers.
	access server.DeviceSecrets
	// singleAccess opens and seals the credentials of single-device SNMP logins (separate key purpose).
	singleAccess server.SingleSecrets
	// inventory and engine change which device is which.
	inventory *inventory.Store
	engine    *identity.Engine

	// whose gets a word when whose devices are is to be worked out right away.
	whose chan struct{}
	// repairsKnown remembers which versions repair some software.
	repairsKnown *vulns.Repairs
	// keepAway writes down what a restore has to bring back.
	keepAway *noter
	// wifi does the same for the names of Wi-Fi: see learnWifi.
	wifi chan struct{}

	searches chan struct{} // one for each that's running
	exports  chan struct{}
	// Of these, how many are for scripts.
	scriptSearches, scriptReads, scriptExports chan struct{}
	// The keys for scripts that have worked lately.
	goodKeys recently
	// What each user can do at the same time: calls, and exports.
	ownCalls, ownExports *shares
	// exportWait is how long an export waits for its turn. Tests don't take that long.
	exportWait time.Duration

	// Wrong passwords and codes, by client, and by client and username.
	clientTries, userTries *limiter
	// trips are those to the provider of single sign-on and back, by client.
	trips *limiter
	// readers are the turns of service accounts.
	readers readers
	// changed counts the rows in the log of changes, by user.
	changed *limiter
	// failed are the sign-ins that didn't work, for the log of changes.
	failed *failedSignIns
	// How often somebody signs in and exports something.
	signIns, exportsMade *limiter
	// untouched is how often there's a word about sessions that can't be written.
	untouched *limiter
	// unfinished is what goes on after its request was answered.
	unfinished sync.WaitGroup
	// Addresses looked up, and what scripts have asked, by key.
	lookups, scripts *limiter
	// scriptTries are keys for scripts that don't work, by client.
	scriptTries *limiter
	// netAsked is when it was last looked whether what's out of service has a way back, by organization.
	netAsked sync.Map
	// programs are the calls for people's own programs, and openAPI is the file about them.
	programs []programCall
	openAPI  []byte
	// computerWake wakes the directory-computers watcher right away when a read is requested.
	computerWake chan struct{}
}

// New returns the API.
func New(cfg Config) (*Server, error) {
	if cfg.now == nil {
		cfg.now = time.Now
	}
	if cfg.wrongAfter == 0 {
		cfg.wrongAfter = wrongAfter
	}
	if cfg.addressesOf == nil {
		cfg.placesPause = placesPause
		cfg.addressesOf = ownresolver.Resolver{File: ownresolver.File}.Addresses
	}
	if cfg.lookUp == nil {
		cfg.lookUp = ownresolver.Resolver{File: ownresolver.File}.Names
	}
	if cfg.argon2 == (argonParams{}) {
		cfg.argon2 = strong
	}
	if cfg.trusted == nil {
		cfg.trusted = inventory.Trusted
	}
	if cfg.trustedAtFirst == nil {
		cfg.trustedAtFirst = inventory.TrustedAtFirst
	}
	if cfg.Index == "" {
		cfg.Index = indexer.Alias
	}
	if cfg.TrendsKeptDays <= 0 || cfg.TrendsKeptDays > math.MaxInt32 {
		cfg.TrendsKeptDays = defaultTrendsKept
	}
	if cfg.WindowDays <= 0 {
		cfg.WindowDays = 30
	}
	if cfg.FirstLooks <= 0 {
		cfg.FirstLooks = defaultFirstLooks
	}
	if cfg.WaitingAfter <= 0 {
		cfg.WaitingAfter = defaultWaitingAfter
	}
	if cfg.ExportLimit <= 0 || cfg.ExportLimit > math.MaxInt32 {
		cfg.ExportLimit = defaultExportLimit
	}
	if cfg.Configs != nil {
		// The eyes' configs have the SNMP credentials in them, which were encrypted with these.
		configs := *cfg.Configs
		configs.Secrets, configs.ReadsGear = cfg.Secrets, cfg.ReadsGear
		cfg.Configs = &configs
	}
	s := &Server{
		whose: make(chan struct{}, 1),
		wifi:  make(chan struct{}, 1),
		cfg:   cfg, pool: cfg.Pool, channels: channel.NewStore(cfg.Pool, cfg.Secrets, cfg.now),
		access: server.NewDeviceSecrets(cfg.Secrets), singleAccess: server.NewSingleSecrets(cfg.Secrets), keepAway: newNoter(cfg),
		searches: make(chan struct{}, searching), exports: make(chan struct{}, exporting),
		scriptSearches: make(chan struct{}, scriptsSearching), scriptReads: make(chan struct{}, scriptsReading),
		scriptExports: make(chan struct{}, scriptsExporting), log: cfg.Log, now: cfg.now, started: cfg.now(),
		calls:       calls,
		ownCalls:    newShares(callsEach, callsWaiting),
		ownExports:  newShares(exportsEach, exportsWaiting),
		exportWait:  exportWait,
		passwords:   newPasswords(cfg.argon2),
		clientTries: newLimiter(30, 10*time.Second, cfg.now),
		userTries:   newLimiter(5, time.Minute, cfg.now),
		lookups:     newLimiter(maxPerMinute, time.Minute/maxPerMinute, cfg.now),
		scripts:     newLimiter(scriptsPerMinute, time.Minute/scriptsPerMinute, cfg.now),
		scriptTries: newLimiter(30, 10*time.Second, cfg.now),
		failed:      newFailedSignIns(cfg.now),
		signIns:     newLimiter(60, time.Minute, cfg.now),
		exportsMade: newLimiter(30, 2*time.Minute, cfg.now),
		untouched:   newLimiter(1, time.Minute, cfg.now),
		trips:       newLimiter(20, 10*time.Second, cfg.now),
		changed:     newLimiter(maxChanges, time.Second, cfg.now),

		repairsKnown: vulns.NewRepairs(),
	}
	s.computerWake = make(chan struct{}, 1)
	var err error
	if s.inventory, s.engine, err = newInventory(cfg.Pool); err != nil {
		return nil, err
	}
	if s.setupCode, err = setupCode(cfg.SetupCode); err != nil {
		return nil, err
	}
	if cfg.Web != nil {
		if s.site, err = newSite(cfg.Web); err != nil {
			return nil, err
		}
	}
	s.programs = programCalls()
	if s.openAPI, err = describeCalls(s.programs); err != nil {
		return nil, err
	}
	if err := checkCalls(s.calls, procedures(), slices.Collect(maps.Keys(s.routes()))); err != nil {
		return nil, err
	}
	return s, nil
}

// Handler serves everything.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	opts := s.options()
	mux.Handle(apiv1connect.NewSessionServiceHandler(sessionService{s}, opts...))
	mux.Handle(apiv1connect.NewUserServiceHandler(userService{s}, opts...))
	mux.Handle(apiv1connect.NewWorkerServiceHandler(workerService{s}, opts...))
	mux.Handle(apiv1connect.NewScanServiceHandler(scanService{s}, opts...))
	mux.Handle(apiv1connect.NewSearchServiceHandler(searchService{s}, opts...))
	mux.Handle(apiv1connect.NewSavedSearchServiceHandler(savedSearchService{s}, opts...))
	mux.Handle(apiv1connect.NewDeviceServiceHandler(deviceService{s}, opts...))
	mux.Handle(apiv1connect.NewLookupKeyServiceHandler(lookupKeyService{s}, opts...))
	mux.Handle(apiv1connect.NewScriptKeyServiceHandler(scriptKeyService{s}, opts...))
	mux.Handle(apiv1connect.NewProgramServiceHandler(programService{s}, opts...))
	mux.Handle(apiv1connect.NewNetworkSignInServiceHandler(networkSignInService{s}, opts...))
	mux.Handle(apiv1connect.NewConnectionServiceHandler(connectionService{s}, opts...))
	mux.Handle(apiv1connect.NewDhcpLeaseServiceHandler(dhcpLeaseService{s}, opts...))
	mux.Handle(apiv1connect.NewWhoseServiceHandler(whoseService{s}, opts...))
	mux.Handle(apiv1connect.NewSettingsServiceHandler(settingsService{s}, opts...))
	mux.Handle(apiv1connect.NewEyeServiceHandler(eyeService{s}, opts...))
	mux.Handle(apiv1connect.NewInfrastructureServiceHandler(infrastructureService{s}, opts...))
	mux.Handle(apiv1connect.NewEventServiceHandler(eventService{s}, opts...))
	mux.Handle(apiv1connect.NewAuditServiceHandler(auditService{s}, opts...))
	mux.Handle(apiv1connect.NewSignInSettingsServiceHandler(signInSettingsService{s}, opts...))
	mux.Handle(apiv1connect.NewDirectoryComputersServiceHandler(directoryComputersService{s}, opts...))
	mux.Handle(apiv1connect.NewNotificationServiceHandler(notificationService{s}, opts...))
	mux.Handle(apiv1connect.NewVulnerabilityServiceHandler(vulnerabilityService{s}, opts...))
	mux.Handle(apiv1connect.NewAlertRuleServiceHandler(alertRuleService{s}, opts...))
	mux.Handle(apiv1connect.NewTagRuleServiceHandler(tagRuleService{s}, opts...))
	mux.Handle(apiv1connect.NewTrendServiceHandler(trendService{s}, opts...))
	mux.Handle(apiv1connect.NewTopologyServiceHandler(topologyService{s}, opts...))
	mux.Handle(apiv1connect.NewOccupancyServiceHandler(occupancyService{s}, opts...))
	mux.Handle(apiv1connect.NewAddressServiceHandler(addressService{s}, opts...))
	mux.Handle(apiv1connect.NewPortServiceHandler(portService{s}, opts...))
	mux.Handle(apiv1connect.NewSameDeviceServiceHandler(sameDeviceService{s}, opts...))
	for pattern, handler := range s.routes() {
		mux.Handle(pattern, s.guarded(pattern, handler))
	}

	// The cookie is SameSite=Strict, so this is the second line of defense, and the header above
	// the third.
	var origin http.CrossOriginProtection
	return s.cfg.Proxies.before(s.survive(headers(origin.Handler(mux))))
}

// options are for the UI's services.
func (s *Server) options() []connect.HandlerOption {
	return []connect.HandlerOption{
		// This comes first, so that it's around everything else.
		connect.WithRecover(func(ctx context.Context, spec connect.Spec, _ http.Header, p any) error {
			s.panicked(ctx, spec.Procedure, p)
			return connect.NewError(connect.CodeInternal, errInternal)
		}),
		connect.WithInterceptors(guard{s}),
		connect.WithReadMaxBytes(maxRequest),
		// A page on another origin can't send this header without asking first, and nothing
		// here answers when it asks.
		connect.WithRequireConnectProtocolHeader(),
	}
}

// survive keeps a panic to the request that it's in, and logs it. The calls of the UI don't get
// this far: they have an option of their own, and answer with an error like any other.
func (s *Server) survive(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out := &begunWriter{ResponseWriter: w}
		defer func() {
			p := recover()
			if p == nil {
				return
			}
			if p == http.ErrAbortHandler { //nolint:errorlint // that's what it's compared to everywhere
				panic(p)
			}
			s.panicked(r.Context(), r.Method+" "+r.URL.Path, p)
			if out.begun {
				// Cutting it off is the only way to say that it isn't all there.
				panic(http.ErrAbortHandler)
			}
			http.Error(w, errInternal.Error(), http.StatusInternalServerError)
		}()
		next.ServeHTTP(out, r)
	})
}

// begunWriter remembers whether anything has been sent.
type begunWriter struct {
	http.ResponseWriter
	begun bool
}

func (b *begunWriter) WriteHeader(code int) {
	b.begun = true
	b.ResponseWriter.WriteHeader(code)
}

func (b *begunWriter) Write(data []byte) (int, error) {
	b.begun = true
	return b.ResponseWriter.Write(data)
}

// Unwrap is for http.ResponseController.
func (b *begunWriter) Unwrap() http.ResponseWriter { return b.ResponseWriter }

// panicked logs a panic, and where it was.
func (s *Server) panicked(ctx context.Context, doing string, p any) {
	s.log.ErrorContext(ctx, "a call panicked", "call", doing, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
}

// headers adds what the browser needs to know about every response.
func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "frame-ancestors 'none'")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// caller returns who's making a call. Calls that don't need anybody signed in mustn't ask.
func caller(ctx context.Context) user {
	return ctx.Value(progressKey{}).(*inProgress).who
}

// refuse is an error whose message the user gets to see.
func refuse(code connect.Code, format string, args ...any) error {
	return connect.NewError(code, fmt.Errorf(format, args...))
}

// problem turns an error into what the user gets to see. What nobody expected is logged, and
// kept from the user.
func (s *Server) problem(ctx context.Context, doing string, err error) error {
	var refused *connect.Error
	switch {
	case errors.As(err, &refused):
		return refused
	case errors.Is(err, context.Canceled):
		return connect.NewError(connect.CodeCanceled, errors.New("the request was cancelled"))
	case errors.Is(err, context.DeadlineExceeded):
		s.log.WarnContext(ctx, "a call took too long", "call", doing, "error", err)
		return connect.NewError(connect.CodeDeadlineExceeded, errors.New("this took too long"))
	}
	s.log.ErrorContext(ctx, "a call failed", "call", doing, "error", err)
	switch {
	case isFull(err):
		return refuse(connect.CodeFailedPrecondition, "the server's disk is full, so nothing can be stored; somebody has to make room on the server")
	case errors.Is(err, errNoLog):
		return refuse(connect.CodeFailedPrecondition, "this can't be written into the log of changes, so it wasn't done; the doctor on the server says what's wrong")
	}
	return connect.NewError(connect.CodeInternal, errInternal)
}

var errInternal = errors.New("something went wrong; the server's log says what")

// isFull reports whether the database has no room left.
func isFull(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "53100"
}

func isDuplicate(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// refersToNothing reports whether a row wasn't stored because something that it refers to isn't there.
func refersToNothing(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23503"
}

// Serve answers requests on a listener until ctx is cancelled. Then it finishes the ones it
// has.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      maxTime + 10*time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	stopped := make(chan struct{})
	defer context.AfterFunc(ctx, func() {
		defer close(stopped)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if srv.Shutdown(ctx) != nil {
			_ = srv.Close()
		}
	})()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("api: %w", err)
	}
	<-stopped
	return nil
}
