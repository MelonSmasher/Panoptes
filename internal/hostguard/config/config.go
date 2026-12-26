// Package config reads the host firewall guard's configuration file. There's a commented
// example in deploy/install/hostguard.example.toml.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
)

// DefaultPath is where a normal installation has the file.
const DefaultPath = "/etc/panoptes/hostguard.toml"

// Config is what the file says.
type Config struct {
	rules.Host
	// LeaveLimits says that hostguard mustn't raise the kernel's limits for neighbors, which hold for the whole host.
	LeaveLimits bool
	// SHA256 is that of the file, in hexadecimal, and Text is what it says.
	SHA256, Text string
}

type file struct {
	Management  []string `toml:"management_interfaces"`
	VLANs       []string `toml:"vlan_interfaces"`
	RaiseLimits *bool    `toml:"raise_neighbor_limits"`
	Worker      *worker  `toml:"worker"`
}

type worker struct {
	Bridge    string           `toml:"bridge"`
	NATS      []netip.AddrPort `toml:"nats"`
	Agent     []netip.AddrPort `toml:"agent_endpoint"`
	Resolvers []netip.Addr     `toml:"resolvers"`
	Central   []netip.Addr     `toml:"central_addresses"`
	VLANs     []string         `toml:"vlan_interfaces"`
	Routed    []routed         `toml:"routed"`
}

type routed struct {
	CIDR      netip.Prefix `toml:"cidr"`
	Interface string       `toml:"interface"`
}

// Load reads and validates the file at path.
func Load(path string) (Config, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the administrator chose the path
	if err != nil {
		return Config{}, err
	}
	c, err := Parse(string(b))
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Parse reads a configuration and validates it. A key it doesn't know is an error, because
// a misspelled one would leave something unguarded without a word.
func Parse(text string) (Config, error) {
	var f file
	meta, err := toml.Decode(text, &f)
	if err != nil {
		var parse toml.ParseError
		if errors.As(err, &parse) {
			return Config{}, errors.New(strings.TrimSpace(parse.ErrorWithPosition()))
		}
		return Config{}, err
	}
	var errs []error
	for _, key := range meta.Undecoded() {
		errs = append(errs, fmt.Errorf("unknown setting %s", key))
	}
	// An empty list is a choice. A missing one is more likely a mistake.
	if !meta.IsDefined("vlan_interfaces") {
		errs = append(errs, errors.New("vlan_interfaces is missing; write [] if this host has none"))
	}
	h := rules.Host{Management: f.Management, VLANs: f.VLANs}
	if w := f.Worker; w != nil {
		h.Worker = &rules.Worker{
			Bridge: w.Bridge, NATS: w.NATS, Agent: w.Agent, Resolvers: w.Resolvers,
			Central: w.Central, VLANs: w.VLANs,
		}
		for _, r := range w.Routed {
			h.Worker.Routed = append(h.Worker.Routed, rules.Route{To: r.CIDR, Interface: r.Interface})
		}
	}
	if err := errors.Join(append(errs, h.Validate())...); err != nil {
		return Config{}, err
	}
	sum := sha256.Sum256([]byte(text))
	return Config{Host: h, LeaveLimits: f.RaiseLimits != nil && !*f.RaiseLimits, SHA256: hex.EncodeToString(sum[:]), Text: text}, nil
}
