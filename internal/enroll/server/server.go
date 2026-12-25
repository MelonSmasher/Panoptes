package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1/enrollv1connect"
	"github.com/melonsmasher/panoptes/internal/blob"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
)

// Config is what the endpoint is set up with. Strangers can talk to it, so it gets no more than it
// needs: nothing here writes a config, or opens a secret.
type Config struct {
	// Pool needs a login that belongs to db.EnrollmentRole. The functions in the database that it
	// may call check everything again.
	Pool *pgxpool.Pool
	// Issuer signs the JWTs of eyes.
	Issuer *natsauth.Issuer
	// APICurveKey is the public half of the key that the api seals configs with. Eyes take configs
	// from nobody else.
	APICurveKey string
	// NonceSecret is what only the instances of this service know, and all of them.
	NonceSecret []byte
	// WorkerIssuer signs the JWTs of workers. Its TTL should be WorkerTTL. Without it, no worker
	// can enroll.
	WorkerIssuer *natsauth.Issuer
	// NATSURLs are where eyes and workers find the message bus. See CheckNATSURLs.
	NATSURLs []string
	// Inbox is where the files go that workers upload, until another process has checked them and
	// taken them away. This one has no way to those that were taken. Nil means that workers can't
	// upload any.
	Inbox blob.Store
	// Routed is how many connections in a second all workers of an address space start together that go through
	// routers. Default 30.
	Routed int
	Log    *slog.Logger
}

// Server answers eyes.
type Server struct {
	cfg      Config
	nonceKey []byte
	uploads  chan struct{} // has a place for each that's going on
}

const (
	// nonceTTL is how long an eye has to sign a nonce, and to get it back over a slow line.
	nonceTTL = 2 * time.Minute
	// maxRequest is far more than any request here needs.
	maxRequest = 16 << 10
	maxName    = 100
)

// New returns the endpoint.
func New(cfg Config) (*Server, error) {
	if len(cfg.NATSURLs) == 0 {
		return nil, errors.New("enroll: eyes have to be told where NATS is")
	}
	if !enroll.ValidCurveKey(cfg.APICurveKey) {
		return nil, errors.New("enroll: the api's key isn't a public curve key")
	}
	if len(cfg.NonceSecret) < 16 {
		return nil, errors.New("enroll: nonces need a secret")
	}
	mac := hmac.New(sha256.New, cfg.NonceSecret)
	mac.Write([]byte("panoptes renewal nonce v2"))
	return &Server{cfg: cfg, nonceKey: mac.Sum(nil), uploads: make(chan struct{}, maxUploads)}, nil
}

// CheckNATSURLs makes sure that eyes will use TLS, because they do as the URL says. Only tests
// leave this out.
func CheckNATSURLs(urls []string) error {
	if len(urls) == 0 {
		return errors.New("eyes have to be told where NATS is, such as tls://192.0.2.10:4222")
	}
	for _, text := range urls {
		if u, err := url.Parse(text); err != nil || u.Scheme != "tls" || u.Hostname() == "" || u.User != nil {
			return errors.New("every URL has to be like tls://192.0.2.10:4222")
		}
	}
	return nil
}

// Handler serves the EnrollmentService.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle(enrollv1connect.NewEnrollmentServiceHandler(s, connect.WithReadMaxBytes(maxRequest)))
	if s.cfg.Inbox != nil {
		mux.HandleFunc("PUT "+enroll.UploadPath, s.upload)
	}
	return mux
}

// identity is an eye with an active key.
type identity struct {
	orgID, siteID, eyeID, nkey string
}

// access issues a JWT for an eye.
func (s *Server) access(id identity) (*enrollv1.Access, error) {
	grant, err := permissions.Eye(id.orgID, id.siteID, id.eyeID, id.nkey)
	if err != nil {
		return nil, err
	}
	token, err := s.cfg.Issuer.Issue(id.eyeID, id.nkey, grant)
	if err != nil {
		return nil, err
	}
	return &enrollv1.Access{Jwt: token, NatsUrls: s.cfg.NATSURLs}, nil
}

// Enroll implements the service.
func (s *Server) Enroll(ctx context.Context, req *connect.Request[enrollv1.EnrollRequest]) (*connect.Response[enrollv1.EnrollResponse], error) {
	r := req.Msg
	name := strings.TrimSpace(r.GetName())
	if !validName(name) {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("the name can't have control characters, or more than %d letters", maxName))
	}
	if !enroll.ValidCurveKey(r.GetCurveKey()) {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("that isn't a public curve key"))
	}
	if r.GetConfigVersion() > math.MaxInt64/2 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("no config has a version that high"))
	}
	proof := enroll.EnrollProof(r.GetTokenSecret(), r.GetNkey(), r.GetCurveKey())
	if err := enroll.CheckProof(r.GetNkey(), proof, r.GetSignature()); err != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, err)
	}

	var id identity
	var access *enrollv1.Access
	err := pgx.BeginFunc(ctx, s.cfg.Pool, func(tx pgx.Tx) (err error) {
		if id, err = enrollEye(ctx, tx, r, name); err != nil {
			return err
		}
		// Before the commit, so that a token isn't used up for nothing.
		access, err = s.access(id)
		return err
	})
	if err != nil {
		return nil, s.fail(ctx, "enrolling an eye", err)
	}
	s.cfg.Log.InfoContext(ctx, "an eye enrolled", "eye", id.eyeID, "site", id.siteID, "nkey", id.nkey, "from", req.Peer().Addr)
	return connect.NewResponse(&enrollv1.EnrollResponse{
		OrgId: id.orgID, SiteId: id.siteID, EyeId: id.eyeID, Access: access, ApiCurveKey: s.cfg.APICurveKey,
	}), nil
}

// refusal is an error that the eye gets to see.
func refusal(code connect.Code, format string, args ...any) error {
	return connect.NewError(code, fmt.Errorf(format, args...))
}

// enrollEye has the database trade a token for an identity. The eye gets no config with it: the
// api writes that, and hears of the eye when this commits.
func enrollEye(ctx context.Context, tx pgx.Tx, r *enrollv1.EnrollRequest, name string) (identity, error) {
	id := identity{nkey: r.GetNkey()}
	var outcome string
	var org, site, eye *string
	err := tx.QueryRow(ctx, `SELECT outcome, o_org_id, o_site_id, o_eye_id FROM enroll_eye($1, $2, $3, $4, $5, $6)`,
		enroll.SecretHash(r.GetTokenSecret()), r.GetNkey(), r.GetCurveKey(), name,
		int64(r.GetConfigVersion()), db.NewID()). //nolint:gosec // checked in Enroll
		Scan(&outcome, &org, &site, &eye)
	switch duplicateIn(err) {
	case "eyes":
		return id, refusal(connect.CodeAlreadyExists,
			"there's already an eye called %q. Pick another name, or use a token that was made for that eye", name)
	case "eye_keys":
		return id, refusal(connect.CodeAlreadyExists, "these keys have been enrolled before; every enrollment needs new ones")
	}
	if err != nil {
		return id, err
	}
	if outcome == "nameless" {
		return id, refusal(connect.CodeInvalidArgument, "a new eye needs a name")
	}
	if err := refusedToken(outcome); err != nil {
		return id, err
	}
	if org == nil || site == nil || eye == nil {
		return id, errors.New("the database doesn't say which eye that is")
	}
	id.orgID, id.siteID, id.eyeID = *org, *site, *eye
	return id, nil
}

// refusedToken says what's wrong with a token, going by what the database made of it.
func refusedToken(outcome string) error {
	switch outcome {
	case "enrolled", "again": // the eye never got its first answer
		return nil
	case "unknown":
		return refusal(connect.CodeUnauthenticated, "this installation doesn't know the token, or it's for something else")
	case "used":
		return refusal(connect.CodeUnauthenticated, "the token has been used")
	case "revoked":
		return refusal(connect.CodeUnauthenticated, "the token has been revoked")
	case "expired":
		return refusal(connect.CodeUnauthenticated, "the token has expired")
	}
	return fmt.Errorf("the database says %q about a token, which this program doesn't know", outcome)
}

// activeEye finds the eye with this nkey. If the key was revoked, there's none.
func activeEye(ctx context.Context, q db.Querier, nkey string) (identity, error) {
	id := identity{nkey: nkey}
	err := q.QueryRow(ctx, `SELECT org_id, site_id, eye_id FROM enrolled_eye($1)`, nkey).Scan(&id.orgID, &id.siteID, &id.eyeID)
	return id, err
}

// suspended is an error if whoever has this nkey has flooded the bus and is shut out for a while. It can
// try again, and gets a JWT once the time is up.
func (s *Server) suspended(ctx context.Context, nkey string) error {
	var until *time.Time
	if err := s.cfg.Pool.QueryRow(ctx, `SELECT suspended_until($1)`, nkey).Scan(&until); err != nil {
		return s.fail(ctx, "looking up a suspension", err)
	}
	if until == nil {
		return nil
	}
	return refusal(connect.CodeUnavailable, "suspended until %s, because it sent far more messages than it ever should", until.UTC().Format(time.RFC3339))
}

// StartRenewal implements the service. It doesn't look the key up, so it tells a stranger
// nothing.
func (s *Server) StartRenewal(_ context.Context, req *connect.Request[enrollv1.StartRenewalRequest]) (*connect.Response[enrollv1.StartRenewalResponse], error) {
	if !enroll.ValidNkey(req.Msg.GetNkey()) {
		return nil, refusal(connect.CodeInvalidArgument, "that isn't a user's public nkey")
	}
	return connect.NewResponse(&enrollv1.StartRenewalResponse{Nonce: s.nonce(req.Msg.GetNkey(), time.Now().Add(nonceTTL))}), nil
}

// Renew implements the service.
//
// A nonce could be used twice within its minute, but there's nothing to gain: the answer is
// a JWT, which is worthless without the nkey.
func (s *Server) Renew(ctx context.Context, req *connect.Request[enrollv1.RenewRequest]) (*connect.Response[enrollv1.RenewResponse], error) {
	r := req.Msg
	if !s.checkNonce(r.GetNkey(), r.GetNonce(), time.Now()) {
		return nil, refusal(connect.CodeUnauthenticated, "the nonce isn't one of ours, or took too long to come back")
	}
	if err := enroll.CheckProof(r.GetNkey(), enroll.RenewalProof(r.GetNonce()), r.GetSignature()); err != nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, err)
	}
	id, err := activeEye(ctx, s.cfg.Pool, r.GetNkey())
	if errors.Is(err, pgx.ErrNoRows) {
		s.cfg.Log.WarnContext(ctx, "refused to renew a JWT, because the key was revoked or never enrolled",
			"nkey", r.GetNkey(), "from", req.Peer().Addr)
		return nil, refusal(connect.CodePermissionDenied, "this key isn't enrolled, or has been revoked")
	}
	if err != nil {
		return nil, s.fail(ctx, "renewing a JWT", err)
	}
	if err := s.suspended(ctx, r.GetNkey()); err != nil {
		return nil, err
	}
	access, err := s.access(id)
	if err != nil {
		return nil, s.fail(ctx, "renewing a JWT", err)
	}
	return connect.NewResponse(&enrollv1.RenewResponse{SiteId: id.siteID, Access: access}), nil
}

// fail logs what went wrong, unless it's the eye's own fault, and keeps the details from it.
func (s *Server) fail(ctx context.Context, doing string, err error) error {
	var refused *connect.Error
	if errors.As(err, &refused) {
		s.cfg.Log.WarnContext(ctx, "refused: "+doing, "reason", refused.Message())
		return refused
	}
	s.cfg.Log.ErrorContext(ctx, doing+" failed", "error", err)
	return connect.NewError(connect.CodeUnavailable, errors.New("something went wrong at this end; try again"))
}

// A nonce is random bytes, when it expires, and a MAC over both and the nkey it's for. So the
// server needn't remember the ones it has handed out.
const nonceRandom = 16

func (s *Server) nonce(nkey string, expires time.Time) []byte {
	b := make([]byte, nonceRandom, nonceRandom+8+sha256.Size)
	_, _ = rand.Read(b)                                               // never fails
	b = binary.BigEndian.AppendUint64(b, uint64(expires.UnixMilli())) //nolint:gosec // after 1970
	return s.nonceMAC(b, nkey)
}

// nonceMAC appends the MAC.
func (s *Server) nonceMAC(b []byte, nkey string) []byte {
	mac := hmac.New(sha256.New, s.nonceKey)
	mac.Write(b)
	mac.Write([]byte(nkey))
	return mac.Sum(b)
}

func (s *Server) checkNonce(nkey string, nonce []byte, now time.Time) bool {
	if len(nonce) != nonceRandom+8+sha256.Size {
		return false
	}
	body := nonce[:nonceRandom+8]
	if !hmac.Equal(s.nonceMAC(append([]byte(nil), body...), nkey), nonce) {
		return false
	}
	expires := binary.BigEndian.Uint64(body[nonceRandom:])
	return uint64(now.UnixMilli()) < expires //nolint:gosec // after 1970
}

func validName(name string) bool {
	return utf8.ValidString(name) && utf8.RuneCountInString(name) <= maxName && !strings.ContainsFunc(name, func(r rune) bool {
		return !unicode.IsPrint(r)
	})
}

func isDuplicate(err error) bool { return duplicateIn(err) != "" }

// duplicateIn returns the table that has something already which has to be unique, or "" if that
// isn't what the error is about.
func duplicateIn(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return pgErr.TableName
	}
	return ""
}
