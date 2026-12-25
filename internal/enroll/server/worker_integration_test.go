//go:build integration

package server_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/nats-io/jwt/v2"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1/enrollv1connect"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
)

func enrollWorker(t *testing.T, c enrollv1connect.EnrollmentServiceClient, k keys, token enroll.Token) (*enrollv1.EnrollWorkerResponse, error) {
	t.Helper()
	signature, err := k.user.Sign(enroll.WorkerProof(token.Secret[:], k.nkey))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.EnrollWorker(t.Context(), connect.NewRequest(&enrollv1.EnrollWorkerRequest{TokenSecret: token.Secret[:], Nkey: k.nkey, Signature: signature}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func renewWorker(t *testing.T, c enrollv1connect.EnrollmentServiceClient, k keys) (*enrollv1.RenewWorkerResponse, error) {
	t.Helper()
	start, err := c.StartRenewal(t.Context(), connect.NewRequest(&enrollv1.StartRenewalRequest{Nkey: k.nkey}))
	if err != nil {
		t.Fatal(err)
	}
	signature, err := k.user.Sign(enroll.RenewalProof(start.Msg.GetNonce()))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.RenewWorker(t.Context(), connect.NewRequest(&enrollv1.RenewWorkerRequest{Nkey: k.nkey, Nonce: start.Msg.GetNonce(), Signature: signature}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func TestIntegrationAWorkerEnrolls(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	workerID, token := i.Worker(t, "Scanner", "home", "home") // twice makes no difference
	k := newKeys(t)
	resp, err := enrollWorker(t, c, k, token)
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetOrgId() != "acme" || resp.GetWorkerId() != workerID || !slices.Equal(resp.GetAddressSpaceIds(), []string{"home"}) || len(resp.GetAccess().GetNatsUrls()) == 0 {
		t.Errorf("enrolled as %v", resp)
	}
	claims, err := jwt.DecodeUserClaims(resp.GetAccess().GetJwt())
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(time.Unix(claims.Expires, 0)); claims.Subject != k.nkey || left > server.WorkerTTL || left < server.WorkerTTL-time.Minute {
		t.Errorf("the JWT is for %s, and good for %v", claims.Subject, left)
	}
	results := []string{natsauth.WorkerSubject("results.acme.home." + workerID), natsauth.WorkerSubject("results.acme.dmz." + workerID)}
	if got := mayPublish(t, i, k, resp.GetAccess().GetJwt(), results...); !slices.Equal(got, results[:1]) {
		t.Errorf("it may publish on %v, want %v", got, results[:1])
	}

	// The answer got lost, and the worker asks again.
	if again, err := enrollWorker(t, c, k, token); err != nil || again.GetWorkerId() != workerID {
		t.Errorf("asking again: %v, %v", again, err)
	}
	_, err = enrollWorker(t, c, newKeys(t), token)
	wantCode(t, "a used token with another key", err, connect.CodeUnauthenticated)

	// Its address spaces change, and the next JWT goes by that.
	i.Tx(t, func(tx pgx.Tx) error {
		return server.SetWorkerAddressSpaces(t.Context(), tx, "acme", workerID, []string{"dmz"})
	})
	renewed, err := renewWorker(t, c, k)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(renewed.GetAddressSpaceIds(), []string{"dmz"}) {
		t.Errorf("after the change it has %v", renewed.GetAddressSpaceIds())
	}
	if got := mayPublish(t, i, k, renewed.GetAccess().GetJwt(), results...); !slices.Equal(got, results[1:]) {
		t.Errorf("after the change it may publish on %v, want %v", got, results[1:])
	}
	i.Tx(t, func(tx pgx.Tx) error { return server.SetWorkerAddressSpaces(t.Context(), tx, "acme", workerID, nil) })
	if renewed, err = renewWorker(t, c, k); err != nil || len(renewed.GetAddressSpaceIds()) != 0 {
		t.Errorf("without any address space: %v, %v", renewed, err)
	}

	// New keys replace the old ones.
	replacement := newKeys(t)
	if _, err := enrollWorker(t, c, replacement, i.WorkerToken(t, workerID)); err != nil {
		t.Fatal(err)
	}
	_, err = renewWorker(t, c, k)
	wantCode(t, "the old key", err, connect.CodePermissionDenied)
	if _, err := renewWorker(t, c, replacement); err != nil {
		t.Errorf("the new key: %v", err)
	}

	open := i.WorkerToken(t, workerID)
	i.Tx(t, func(tx pgx.Tx) error { return server.RevokeWorker(t.Context(), tx, "acme", workerID) })
	_, err = renewWorker(t, c, replacement)
	wantCode(t, "a revoked worker", err, connect.CodePermissionDenied)
	_, err = enrollWorker(t, c, newKeys(t), open)
	wantCode(t, "a token from before the worker was revoked", err, connect.CodeUnauthenticated)
	_, err = enrollWorker(t, c, replacement, i.WorkerToken(t, workerID))
	wantCode(t, "a key that was revoked", err, connect.CodeAlreadyExists)
	if _, err := enrollWorker(t, c, newKeys(t), i.WorkerToken(t, workerID)); err != nil {
		t.Errorf("letting it back in: %v", err)
	}
}

// Eyes and workers can't take each other's place.
func TestIntegrationEyesAndWorkersStayApart(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	_, workerToken := i.Worker(t, "Scanner", "home")
	eyeToken := i.Token(t, server.TokenRequest{SiteID: "hq"})
	eye, worker := newKeys(t), newKeys(t)

	_, err := enrollWorker(t, c, worker, eyeToken)
	wantCode(t, "a worker with an eye's token", err, connect.CodeUnauthenticated)
	_, err = enrollWith(t, c, eye.request(t, workerToken, "East"))
	wantCode(t, "an eye with a worker's token", err, connect.CodeUnauthenticated)

	if _, err := enrollWith(t, c, eye.request(t, eyeToken, "East")); err != nil {
		t.Fatal(err)
	}
	if _, err := enrollWorker(t, c, worker, workerToken); err != nil {
		t.Fatal(err)
	}
	_, err = renewWorker(t, c, eye)
	wantCode(t, "an eye that renews as a worker", err, connect.CodePermissionDenied)
	_, err = renew(t, c, worker)
	wantCode(t, "a worker that renews as an eye", err, connect.CodePermissionDenied)
}

func TestIntegrationEnrollWorkerRefuses(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	workerID, token := i.Worker(t, "Scanner", "home")
	k, other := newKeys(t), newKeys(t)
	signature, err := other.user.Sign(enroll.WorkerProof(token.Secret[:], k.nkey))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.EnrollWorker(t.Context(), connect.NewRequest(&enrollv1.EnrollWorkerRequest{TokenSecret: token.Secret[:], Nkey: k.nkey, Signature: signature}))
	wantCode(t, "a signature by another key", err, connect.CodeUnauthenticated)
	_, err = enrollWorker(t, c, k, enroll.NewToken(i.CA.Cert))
	wantCode(t, "a token that nobody made", err, connect.CodeUnauthenticated)
	var brief server.NewToken
	i.Tx(t, func(tx pgx.Tx) (err error) {
		brief, err = server.CreateWorkerToken(t.Context(), tx, i.CA.Cert, "acme", workerID, time.Millisecond)
		return err
	})
	time.Sleep(50 * time.Millisecond)
	_, err = enrollWorker(t, c, k, brief.Token)
	wantCode(t, "a token that has expired", err, connect.CodeUnauthenticated)

	without := enrolltest.Start(t, enrolltest.Options{NoWorkers: true})
	_, token = without.Worker(t, "Scanner", "home")
	_, err = enrollWorker(t, dial(t, without), k, token)
	wantCode(t, "an endpoint without the key for workers", err, connect.CodeFailedPrecondition)
	_, err = renewWorker(t, dial(t, without), k)
	wantCode(t, "renewing there", err, connect.CodeFailedPrecondition)
}

func TestIntegrationManagingWorkers(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	try := func(f func(pgx.Tx) error) error { return pgx.BeginFunc(t.Context(), i.DB.App, f) }
	create := func(name string, spaces ...string) error {
		return try(func(tx pgx.Tx) error {
			_, err := server.CreateWorker(t.Context(), tx, "acme", name, spaces)
			return err
		})
	}
	if err := create(" Scanner ", "home", "dmz"); err != nil {
		t.Fatal(err)
	}
	many := []string{"home"}
	for n := range permissions.MaxSpaces {
		many = append(many, fmt.Sprintf("space%d", n))
	}
	for _, tt := range []struct {
		what string
		err  error
		want error
	}{
		{"the same name", create("Scanner"), server.ErrWorkerExists},
		{"no name", create("  "), server.ErrBadWorkerName},
		{"a name with an escape", create("a\x1b[31m"), server.ErrBadWorkerName},
		{"an address space that isn't there", create("Other", "home", "nowhere"), server.ErrNoAddressSpace},
		{"more address spaces than a worker can have", create("Other", many...), server.ErrTooManyAddressSpaces},
		{"assigning nobody", try(func(tx pgx.Tx) error {
			return server.SetWorkerAddressSpaces(t.Context(), tx, "acme", "nobody", []string{"home"})
		}), server.ErrNoWorker},
		{"a token for nobody", try(func(tx pgx.Tx) error {
			_, err := server.CreateWorkerToken(t.Context(), tx, i.CA.Cert, "acme", "nobody", 0)
			return err
		}), server.ErrNoWorker},
		{"revoking nobody", try(func(tx pgx.Tx) error { return server.RevokeWorker(t.Context(), tx, "acme", "nobody") }), server.ErrWorkerNotEnrolled},
	} {
		if !errors.Is(tt.err, tt.want) {
			t.Errorf("%s: %v, want %v", tt.what, tt.err, tt.want)
		}
	}
	var workers, spaces int
	if err := i.DB.App.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM workers WHERE name = 'Scanner'), (SELECT count(*) FROM worker_address_spaces)`).
		Scan(&workers, &spaces); err != nil {
		t.Fatal(err)
	}
	if workers != 1 || spaces != 2 {
		t.Errorf("there are %d workers for %d address spaces, want 1 for 2", workers, spaces)
	}
}

// A worker from when there was no limit can have more address spaces than it may have now. It gets no new JWT,
// and is told why in plain words. Once somebody has taken some away, it's let in again.
func TestIntegrationAWorkerWithTooManySpaces(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c, k := dial(t, i), newKeys(t)
	workerID, token := i.Worker(t, "Scanner", "home")
	if _, err := enrollWorker(t, c, k, token); err != nil {
		t.Fatal(err)
	}
	for n := range permissions.MaxSpaces {
		id := fmt.Sprintf("space%d", n)
		for _, stmt := range []string{
			`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', $1, $1 || $2)`,
			`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', $2, $1)`,
		} {
			if _, err := i.DB.App.Exec(t.Context(), stmt, id, workerID); err != nil {
				t.Fatal(err)
			}
		}
	}
	_, err := renewWorker(t, c, k)
	wantCode(t, "a worker with one too many", err, connect.CodeFailedPrecondition)
	if says := "worker " + workerID + " is for 21 address spaces, and can only have 20; take some away from it under Settings, Workers"; err == nil || !strings.Contains(err.Error(), says) {
		t.Errorf("it's told %v, want %q", err, says)
	}
	i.Tx(t, func(tx pgx.Tx) error {
		return server.SetWorkerAddressSpaces(t.Context(), tx, "acme", workerID, []string{"home"})
	})
	if _, err := renewWorker(t, c, k); err != nil {
		t.Errorf("with fewer, it still gets no JWT: %v", err)
	}
}
