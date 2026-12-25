package outbound

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
)

// Failure is why an alert wasn't delivered.
type Failure struct {
	// Reason is for people, and always in our own words. What a server said never gets here,
	// because then a test message could be used to read what's on it.
	Reason string
	// Code is the status that the server answered with, for HTTP or SMTP. 0 means none.
	Code int
	// Permanent means that trying again won't help until somebody changes something.
	Permanent bool
	// Down means that the server can't be reached at all, so that anything else that's meant for
	// it would fail as well.
	Down bool
	// RetryAfter is how long the server asked to be left alone. 0 means it didn't.
	RetryAfter time.Duration
	// Err is the cause, for the log.
	Err error
}

func (f *Failure) Error() string {
	if f.Err != nil {
		return f.Reason + ": " + f.Err.Error()
	}
	return f.Reason
}

func (f *Failure) Unwrap() error { return f.Err }

// Failed makes a Failure of any error. One that is a Failure already stays as it is.
func Failed(err error) *Failure {
	if err == nil {
		return nil
	}
	var f *Failure
	if errors.As(err, &f) {
		return f
	}
	f = &Failure{Err: err, Down: true}
	var blocked *BlockedError
	var dns *net.DNSError
	var name x509.HostnameError
	var authority x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var verify *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var alert tls.AlertError
	var timeout net.Error
	switch {
	case errors.As(err, &blocked):
		// The address says where the name leads, which isn't a secret from an administrator.
		f.Reason, f.Permanent = blocked.Error(), true
	case errors.Is(err, ErrPlainHTTP):
		f.Reason, f.Permanent = "the address has to start with https://", true
	case errors.As(err, &name):
		f.Reason = "the server's certificate is for another name"
	case errors.As(err, &authority):
		f.Reason = "the server's certificate isn't from an authority that's trusted here"
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		f.Reason = "the server's certificate has expired, or isn't valid yet"
	case errors.As(err, &invalid), errors.As(err, &verify):
		f.Reason = "the server's certificate isn't valid"
	case errors.As(err, &record), errors.As(err, &alert):
		f.Reason = "the server doesn't speak TLS the way it should"
	case errors.As(err, &dns) && dns.IsNotFound:
		f.Reason = "there's no server with that name"
	case errors.As(err, &dns):
		f.Reason = "the server's name couldn't be looked up"
	case errors.Is(err, syscall.ECONNREFUSED):
		f.Reason = "the server refused the connection"
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		f.Reason = "there's no way to reach the server"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		f.Reason = "the server didn't answer in time"
	default:
		f.Reason = "the connection failed"
	}
	return f
}

// Answered is the Failure for a status that isn't a success.
func Answered(code int, permanent bool) *Failure {
	return &Failure{Reason: fmt.Sprintf("the server answered with status %d", code), Code: code, Permanent: permanent}
}
