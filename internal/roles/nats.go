package roles

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
)

// connectNATS returns a connection that keeps trying for as long as the process runs,
// whatever goes wrong. creds is nil for a server without authentication.
func connectNATS(url string, creds func() (string, error), ca string, log *slog.Logger) (*nats.Conn, error) {
	opts := []nats.Option{
		nats.Name("panoptes"),
		nats.RetryOnFailedConnect(true),
		nats.MaxReconnects(-1),
		// By default the client gives up for good when it's refused twice, which is what an
		// expired JWT looks like until its file has been renewed.
		nats.IgnoreAuthErrorAbort(),
		// A message sent while disconnected must fail now, not go out some time later.
		nats.ReconnectBufSize(-1),
	}
	opts = append(opts, logConnection(log)...)
	if creds != nil {
		auth, err := credentials(creds)
		if err != nil {
			return nil, err
		}
		opts = append(opts, auth...)
	}
	if ca != "" {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(ca)) {
			return nil, errors.New(EnvPrefix + "NATS_CA has no PEM certificate in it")
		}
		opts = append(opts, nats.Secure(&tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}))
	}
	nc, err := nats.Connect(url, opts...)
	if err != nil {
		return nil, fmt.Errorf("connecting to NATS: %w", err)
	}
	return nc, nil
}

// credentials logs in with a JWT and its nkey. They're read again for every connection, so
// that a renewed JWT is picked up without a restart. The nkey itself has to stay the same,
// because it's in the inbox prefix.
func credentials(creds func() (string, error)) ([]nats.Option, error) {
	const setting = EnvPrefix + "NATS_CREDS"
	raw, err := creds()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", setting, err)
	}
	key, err := jwt.ParseDecoratedUserNKey([]byte(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", setting, err)
	}
	defer key.Wipe()
	id, err := key.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", setting, err)
	}
	return []nats.Option{
		// Nobody may subscribe to the shared _INBOX.>. Every identity has its own.
		nats.CustomInboxPrefix("_INBOX." + id),
		nats.UserJWT(
			func() (string, error) {
				raw, err := creds()
				if err != nil {
					return "", err
				}
				return jwt.ParseDecoratedJWT([]byte(raw))
			},
			func(nonce []byte) ([]byte, error) {
				raw, err := creds()
				if err != nil {
					return nil, err
				}
				key, err := jwt.ParseDecoratedUserNKey([]byte(raw))
				if err != nil {
					return nil, err
				}
				defer key.Wipe()
				return key.Sign(nonce)
			}),
	}, nil
}

// logConnection logs when the connection comes and goes. While it's gone, it logs why each
// attempt to reconnect failed, but not the same reason twice in a row.
func logConnection(log *slog.Logger) []nats.Option {
	var mu sync.Mutex
	var last string
	repeated := func(msg string) bool {
		mu.Lock()
		defer mu.Unlock()
		same := msg == last
		last = msg
		return same
	}
	connected := func(nc *nats.Conn) {
		repeated("")
		log.Info("connected to NATS", "server", nc.ConnectedServerName())
	}
	return []nats.Option{
		nats.ReconnectWait(time.Second),
		nats.ConnectHandler(connected),
		nats.ReconnectHandler(connected),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			if err != nil { // nil when we closed it
				log.Warn("disconnected from NATS", "error", err)
			}
		}),
		nats.ReconnectErrHandler(func(_ *nats.Conn, err error) {
			if err != nil && !repeated(err.Error()) {
				log.Warn("can't connect to NATS; still trying", "error", err)
			}
		}),
		nats.ErrorHandler(func(_ *nats.Conn, sub *nats.Subscription, err error) {
			subject := ""
			if sub != nil {
				subject = sub.Subject
			}
			log.Error("NATS reported an error", "error", err, "subject", subject)
		}),
	}
}
