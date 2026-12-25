package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

const (
	healthFile = "health.json"
	// healthEvery is how often the file is written, and healthGood how long it counts.
	healthEvery = 10 * time.Second
	healthGood  = 45 * time.Second
)

// Health is what a running worker says to `panoptes-worker healthcheck`, through a file, so that
// it needs no port.
type Health struct {
	OK bool `json:"ok"`
	// Message says what it's doing, or what's wrong.
	Message string `json:"message"`
	// Written is when. It can't be moved by a change of the clock.
	Written status.Moment `json:"written"`
}

// reportHealth writes the file until ctx is cancelled.
func (r *runner) reportHealth(ctx context.Context, dir string) error {
	for {
		ok, message := r.status()
		if err := writeHealth(dir, ok, message); err != nil {
			return fmt.Errorf("writing %s: %w", healthFile, err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(healthEvery):
		}
	}
}

func writeHealth(dir string, ok bool, message string) error {
	now, err := status.Now()
	if err != nil {
		return err
	}
	b, err := json.Marshal(Health{OK: ok, Message: message, Written: now})
	if err != nil {
		return err
	}
	temporary := filepath.Join(dir, "."+healthFile) // only this process writes it
	if err := os.WriteFile(temporary, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(temporary, filepath.Join(dir, healthFile))
}

// ReadHealth returns what the worker that has its state in dir said last. It's an error if that
// was too long ago, or never.
func ReadHealth(dir string) (Health, error) {
	var h Health
	b, err := os.ReadFile(filepath.Join(dir, healthFile)) //nolint:gosec // the worker's own directory
	if errors.Is(err, fs.ErrNotExist) {
		return h, errors.New("the worker isn't running")
	}
	if err != nil {
		return h, err
	}
	if err := json.Unmarshal(b, &h); err != nil {
		return h, fmt.Errorf("%s: %w", healthFile, err)
	}
	now, err := status.Now()
	if err != nil {
		return h, err
	}
	if age := now.Uptime - h.Written.Uptime; now.Boot != h.Written.Boot || age < 0 || age > healthGood {
		return h, errors.New("the worker isn't running, or it hangs")
	}
	return h, nil
}
