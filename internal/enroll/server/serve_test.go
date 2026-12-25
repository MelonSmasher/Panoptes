package server_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/nats-io/nkeys"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1/enrollv1connect"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
)

func TestCertificate(t *testing.T) {
	t.Parallel()
	ca, other := enrolltest.NewCA(t), enrolltest.NewCA(t)
	certPEM, keyPEM := ca.Issue(t, time.Now().Add(time.Hour), "panoptes.example")
	_, otherKey := ca.Issue(t, time.Now().Add(time.Hour), "panoptes.example")
	expired, expiredKey := ca.Issue(t, time.Now().Add(-time.Hour), "panoptes.example")

	for name, pem := range map[string]string{"alone": certPEM, "with the authority's already": certPEM + ca.PEM} {
		cert, authority, err := server.Certificate(pem, keyPEM, ca.PEM)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !authority.Equal(ca.Cert) {
			t.Errorf("%s: got another authority", name)
		}
		if len(cert.Certificate) != 2 {
			t.Errorf("%s: the endpoint sends %d certificates, want its own and the authority's", name, len(cert.Certificate))
			continue
		}
		if last, err := x509.ParseCertificate(cert.Certificate[1]); err != nil || !last.Equal(ca.Cert) {
			t.Errorf("%s: the last certificate isn't the authority's: %v", name, err)
		}
	}
	for name, pems := range map[string][3]string{
		"another authority":          {certPEM, keyPEM, other.PEM},
		"another key":                {certPEM, otherKey, ca.PEM},
		"no authority":               {certPEM, keyPEM, ""},
		"a key for the authority":    {certPEM, keyPEM, keyPEM},
		"not an authority":           {certPEM, keyPEM, certPEM},
		"a certificate that expired": {expired, expiredKey, ca.PEM},
		"nothing":                    {"", "", ca.PEM},
	} {
		if _, _, err := server.Certificate(pems[0], pems[1], pems[2]); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

// The endpoint answers over TLS, and stops when it's told to.
func TestServe(t *testing.T) {
	t.Parallel()
	ca := enrolltest.NewCA(t)
	certPEM, keyPEM := ca.Issue(t, time.Now().Add(time.Hour), "127.0.0.1")
	cert, _, err := server.Certificate(certPEM, keyPEM, ca.PEM)
	if err != nil {
		t.Fatal(err)
	}
	curve, err := nkeys.CreateCurveKeys()
	if err != nil {
		t.Fatal(err)
	}
	curveKey, err := curve.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := server.New(server.Config{
		APICurveKey: curveKey, NonceSecret: []byte("what the instances share"), NATSURLs: []string{"tls://nats.example"}, Log: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	done := make(chan error, 1)
	go func() { done <- endpoint.Serve(ctx, ln, cert) }()

	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}
	defer transport.CloseIdleConnections()
	client := enrollv1connect.NewEnrollmentServiceClient(&http.Client{Transport: transport, Timeout: 20 * time.Second}, "https://"+ln.Addr().String())
	_, nkey := natstest.NewUser(t)
	resp, err := client.StartRenewal(t.Context(), connect.NewRequest(&enrollv1.StartRenewalRequest{Nkey: nkey}))
	if err != nil || len(resp.Msg.GetNonce()) == 0 {
		t.Errorf("the endpoint says %v, with the error %v", resp, err)
	}
	stop()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("it stopped with %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("it didn't stop")
	}
}
