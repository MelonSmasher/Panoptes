package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"time"
)

// Certificate reads the endpoint's own certificate and key, and that of the authority that
// signed it, all in PEM. It returns the authority's too, for making tokens.
//
// The endpoint sends the authority's certificate along with its own. An eye that has only a
// token gets it from there, and recognizes it by the hash in the token.
func Certificate(certPEM, keyPEM, caPEM string) (tls.Certificate, *x509.Certificate, error) {
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("enroll: the endpoint's certificate: %w", err)
	}
	block, _ := pem.Decode([]byte(caPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return tls.Certificate{}, nil, errors.New("enroll: there's no certificate of an authority in the PEM")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("enroll: the authority's certificate: %w", err)
	}
	if !ca.IsCA {
		return tls.Certificate{}, nil, errors.New("enroll: the authority's certificate isn't one that may sign others")
	}
	// Better to find out now than from every eye.
	roots, between := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(ca)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("enroll: the endpoint's certificate: %w", err)
	}
	for _, der := range cert.Certificate[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			between.AddCert(c)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: between}); err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("enroll: the endpoint's certificate isn't from that authority: %w", err)
	}
	if !slices.ContainsFunc(cert.Certificate, func(der []byte) bool { return slices.Equal(der, ca.Raw) }) {
		cert.Certificate = append(cert.Certificate, ca.Raw)
	}
	return cert, ca, nil
}

// Serve answers eyes on a listener until ctx is cancelled. Then it finishes what it's doing.
func (s *Server) Serve(ctx context.Context, ln net.Listener, cert tls.Certificate) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
		BaseContext:       func(net.Listener) context.Context { return context.WithoutCancel(ctx) },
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
	if err := srv.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("enroll: the endpoint: %w", err)
	}
	<-stopped
	return nil
}
