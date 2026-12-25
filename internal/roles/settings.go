package roles

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// EnvPrefix starts the name of every environment variable Panoptes reads.
const EnvPrefix = "PANOPTES_"

// Settings reads the configuration. The setting DB_URL comes from the environment variable
// PANOPTES_DB_URL, or from the file that PANOPTES_DB_URL_FILE names, which is how Docker
// passes secrets. An empty variable counts as unset.
//
// A setting that's missing or malformed is remembered, and Err returns all of them
// together, so that a new installation doesn't find its mistakes one restart at a time.
// Until then, the reading methods return the default. None of it ever quotes a value,
// because any of them might be a secret.
type Settings struct {
	lookup func(string) (string, bool)

	mu       sync.Mutex
	problems []error
}

// NewSettings returns settings that find variables with lookup, normally os.LookupEnv.
func NewSettings(lookup func(string) (string, bool)) *Settings {
	return &Settings{lookup: lookup}
}

// Err returns everything that was wrong with the settings read since the last call.
func (s *Settings) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := errors.Join(s.problems...)
	s.problems = nil
	return err
}

func (s *Settings) problem(name, format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.problems = append(s.problems, fmt.Errorf(EnvPrefix+name+" "+format, args...))
}

// Source returns a function that reads a setting anew each time, for values that change
// while the process runs, such as credentials that get renewed. It returns nil if the
// setting isn't there.
func (s *Settings) Source(name string) func() (string, error) {
	value, _ := s.lookup(EnvPrefix + name)
	path, _ := s.lookup(EnvPrefix + name + "_FILE")
	switch {
	case value != "" && path != "":
		s.problem(name, "and %s%s_FILE are both set; use one of them", EnvPrefix, name)
		return nil
	case path != "":
		return func() (string, error) {
			b, err := os.ReadFile(path) //nolint:gosec // the administrator chose the path
			if err != nil {
				return "", err
			}
			return strings.TrimRight(string(b), "\r\n"), nil
		}
	case value != "":
		return func() (string, error) { return value, nil }
	}
	return nil
}

// String returns a setting, or def if it's not there.
func (s *Settings) String(name, def string) string {
	read := s.Source(name)
	if read == nil {
		return def
	}
	value, err := read()
	if err != nil {
		s.problem(name, "can't be read: %w", err)
		return def
	}
	if value == "" { // an empty file
		return def
	}
	return value
}

// Required returns a setting that has no default.
func (s *Settings) Required(name string) string {
	before := s.problemCount()
	value := s.String(name, "")
	if value == "" && s.problemCount() == before {
		s.problem(name, "is required")
	}
	return value
}

func (s *Settings) problemCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.problems)
}

// Int returns a whole number that's at least 1.
func (s *Settings) Int(name string, def int) int {
	value := s.String(name, "")
	if value == "" {
		return def
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 {
		s.problem(name, "must be a whole number, at least 1")
		return def
	}
	return n
}

// On returns whether something that's off by default is switched on: 1 is on, and 0 is off.
func (s *Settings) On(name string) bool {
	switch s.String(name, "0") {
	case "0":
		return false
	case "1":
		return true
	}
	s.problem(name, "must be 0 or 1")
	return false
}

// Duration returns a length of time, such as 30s or 5m. It's always more than zero.
func (s *Settings) Duration(name string, def time.Duration) time.Duration {
	value := s.String(name, "")
	if value == "" {
		return def
	}
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 {
		s.problem(name, "must be a length of time, such as 30s or 5m")
		return def
	}
	return d
}

// List returns the items of a comma-separated setting.
func (s *Settings) List(name string) []string { return SplitList(s.String(name, "")) }

// SplitList splits a comma-separated list, ignoring spaces and empty items.
func SplitList(value string) []string {
	var items []string
	for item := range strings.SplitSeq(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	return items
}
