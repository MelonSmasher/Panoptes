package matrix

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

// The homeserver gets the bot's access token with every request, so it's reached through the guard, like
// everything else that alerts go to.
func TestGuarded(t *testing.T) {
	t.Parallel()
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		_, _ = io.WriteString(w, `{"user_id": "@panoptes:example.com", "device_id": "BOT"}`)
	}))
	t.Cleanup(srv.Close)
	sign := func(allow ...string) error {
		var cfg outbound.Config
		for _, a := range allow {
			d, err := outbound.ParseDestination(a)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Allow = append(cfg.Allow, d)
		}
		g, err := outbound.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		_, err = newClient(t.Context(), Config{Guard: g, Log: slog.New(slog.DiscardHandler), Homeserver: srv.URL, Token: func() (string, error) { return "a token", nil }})
		return err
	}
	if err := sign(srv.Listener.Addr().String()); err != nil || asked.Load() != 1 {
		t.Fatalf("a homeserver that's allowed: %v, and it was asked %d times", err, asked.Load()) // then the rest says nothing
	}
	var blocked *outbound.BlockedError
	if err := sign(); !errors.As(err, &blocked) || asked.Load() != 1 {
		t.Errorf("one on loopback: %v, want it blocked; it was asked %d times", err, asked.Load()-1)
	}
}
