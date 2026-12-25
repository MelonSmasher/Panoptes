package client

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync/atomic"
	"time"
)

// tlsFirst connects to NATS with TLS from the first byte on. By itself, a NATS server speaks first, in the clear, and only then does
// TLS begin. Something in between that sorts connections by the name they ask for, such as an ingress that has one port for
// everything, never gets to see a name then.
//
// A server that isn't set up for that says so by speaking first. Then it's connected to as before, so nobody has to know what
// kind of server there is, and an eye can be newer than the center. Either way there's no connection without TLS, and the server
// has to have a certificate of the installation's authority.
type tlsFirst struct {
	config  *tls.Config
	timeout time.Duration
	// done says whether the last connection has TLS already. The NATS client asks right after it has dialed.
	done atomic.Bool
}

// Dial implements nats.CustomDialer.
func (d *tlsFirst) Dial(network, address string) (net.Conn, error) {
	d.done.Store(false)
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	conn, err := d.dial(network, address)
	if err != nil {
		return nil, err
	}
	config := d.config.Clone()
	config.ServerName = host
	secure := tls.Client(conn, config)
	ctx, cancel := context.WithTimeout(context.Background(), d.timeout)
	defer cancel()
	if err := secure.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		if spokeFirst(err) {
			return d.dial(network, address)
		}
		return nil, err
	}
	d.done.Store(true)
	return secure, nil
}

func (d *tlsFirst) dial(network, address string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: d.timeout}
	return dialer.DialContext(context.Background(), network, address)
}

// SkipTLSHandshake tells the NATS client that there's nothing left to do.
func (d *tlsFirst) SkipTLSHandshake() bool { return d.done.Load() }

// spokeFirst reports whether a handshake failed because the other side is a NATS server that has already said what it is.
func spokeFirst(err error) bool {
	var header tls.RecordHeaderError
	return errors.As(err, &header) && string(header.RecordHeader[:]) == "INFO "
}
