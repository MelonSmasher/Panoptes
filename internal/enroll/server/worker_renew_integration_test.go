//go:build integration

package server_test

import (
	"testing"

	"connectrpc.com/connect"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
)

// A worker gets a new JWT only with a nonce of ours, signed with its own key, as an eye does.
func TestIntegrationAWorkerProvesItsKey(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	_, token := i.Worker(t, "Scanner", "home")
	k, stranger := newKeys(t), newKeys(t)
	if _, err := enrollWorker(t, c, k, token); err != nil {
		t.Fatal(err)
	}
	if _, err := renewWorker(t, c, k); err != nil {
		t.Fatal(err)
	}
	start, err := c.StartRenewal(t.Context(), connect.NewRequest(&enrollv1.StartRenewalRequest{Nkey: k.nkey}))
	if err != nil {
		t.Fatal(err)
	}
	nonce := start.Msg.GetNonce()
	sign := func(by keys, message []byte) []byte {
		t.Helper()
		signature, err := by.user.Sign(message)
		if err != nil {
			t.Fatal(err)
		}
		return signature
	}
	mine := []byte("mine")
	_, err = c.CheckWorker(t.Context(), connect.NewRequest(&enrollv1.CheckWorkerRequest{
		Nkey: k.nkey, Nonce: mine, Signature: sign(k, enroll.WorkerCheckProof(mine)),
	}))
	wantCode(t, "checking in with a nonce of its own", err, connect.CodeUnauthenticated)
	for name, r := range map[string]*enrollv1.RenewWorkerRequest{
		"signed by another key": {Nkey: k.nkey, Nonce: nonce, Signature: sign(stranger, enroll.RenewalProof(nonce))},
		"a nonce of its own":    {Nkey: k.nkey, Nonce: []byte("mine"), Signature: sign(k, enroll.RenewalProof([]byte("mine")))},
		"a bare signature":      {Nkey: k.nkey, Nonce: nonce, Signature: sign(k, nonce)},
		"nothing":               {Nkey: k.nkey},
	} {
		_, err := c.RenewWorker(t.Context(), connect.NewRequest(r))
		wantCode(t, name, err, connect.CodeUnauthenticated)
	}
}
