package eye

import (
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
	// healthEvery is how often the file is written when nothing changes, and healthGood how
	// long it counts.
	healthEvery = 10 * time.Second
	healthGood  = 45 * time.Second
)

// Health is what a running eye says to `panoptes-eye healthcheck`, through a file. The eye
// shares the host's network, so it has no port for this.
type Health struct {
	// OK is whether the eye does its work. An eye that can't reach the central services is
	// fine, because it goes on without them. One that nobody has given anything to do is too.
	OK bool `json:"ok"`
	// Message says what it's doing, or what's wrong.
	Message string `json:"message"`
	// Written is when. It can't be moved by a change of the clock.
	Written status.Moment `json:"written"`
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
	f, err := os.CreateTemp(dir, "."+healthFile+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }() // fails once it's been renamed
	_, err = f.Write(append(b, '\n'))
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, healthFile))
}

// ReadHealth returns what the eye that has its state in dir said last. It's an error if that
// was too long ago, or never.
func ReadHealth(dir string) (Health, error) {
	var h Health
	b, err := os.ReadFile(filepath.Join(dir, healthFile)) //nolint:gosec // the eye's own directory
	if errors.Is(err, fs.ErrNotExist) {
		return h, errors.New("the eye isn't running")
	} else if err != nil {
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
		return h, errors.New("the eye isn't running, or it hangs")
	}
	return h, nil
}
