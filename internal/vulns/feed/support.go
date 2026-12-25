package feed

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

//go:embed endoflife.LICENSE
var SupportLicense string

// Support contains only release facts. Descriptions and artwork have separate licences.
type Support struct {
	Version   string
	Generated time.Time
	License   string
	Cycles    []Cycle
}

type Cycle struct {
	Product, Name         string
	EOL, Extended         *string
	IsEOL, IsExtendedOver *bool
}

func (c *Client) Support(ctx context.Context) (*Support, error) {
	var s *Support
	err := c.get(ctx, c.support, 16<<20, func(r io.Reader) (err error) { s, err = readSupport(r); return err })
	return s, err
}

func readSupport(r io.Reader) (*Support, error) {
	var dump struct {
		Schema    string    `json:"schema_version"`
		Generated time.Time `json:"generated_at"`
		Total     int
		Result    []struct {
			Name, Category string
			Releases       []struct {
				Name     string
				IsEol    *bool
				IsEoes   json.RawMessage
				EolFrom  json.RawMessage
				EoesFrom json.RawMessage
			}
		}
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(b, &dump); err != nil {
		return nil, err
	}
	if dump.Total != len(dump.Result) {
		return nil, fmt.Errorf("incomplete support data")
	}
	s := &Support{Version: dump.Schema, Generated: dump.Generated, License: SupportLicense}
	seen := map[string]bool{}
	for _, p := range dump.Result {
		if p.Name == "" || seen[p.Name] || p.Category == "" || p.Releases == nil {
			return nil, fmt.Errorf("invalid support product %q", p.Name)
		}
		seen[p.Name] = true
		if p.Category != "os" {
			continue
		}
		for _, v := range p.Releases {
			var end *string
			if err := json.Unmarshal(v.EolFrom, &end); err != nil {
				return nil, fmt.Errorf("invalid eolFrom for %s %s: %w", p.Name, v.Name, err)
			}
			var extended *string
			var over *bool
			if v.IsEoes != nil || v.EoesFrom != nil {
				if json.Unmarshal(v.IsEoes, &over) != nil || json.Unmarshal(v.EoesFrom, &extended) != nil {
					return nil, fmt.Errorf("invalid extended support for %s %s", p.Name, v.Name)
				}
			}
			s.Cycles = append(s.Cycles, Cycle{p.Name, v.Name, end, extended, v.IsEol, over})
		}
	}
	return s, s.Check()
}

func (s *Support) Check() error {
	if !strings.HasPrefix(s.Version, "1.") || s.Generated.IsZero() || s.License != SupportLicense || len(s.Cycles) == 0 {
		return fmt.Errorf("invalid support snapshot")
	}
	hasExtension := false
	seen := map[[2]string]bool{}
	for _, v := range s.Cycles {
		k := [2]string{v.Product, v.Name}
		if v.Product == "" || v.Name == "" || seen[k] {
			return fmt.Errorf("invalid support cycle %q", k)
		}
		seen[k] = true
		hasExtension = hasExtension || v.Extended != nil
		for _, d := range []*string{v.EOL, v.Extended} {
			if d != nil {
				at, err := time.Parse(time.DateOnly, *d)
				if err != nil {
					return err
				}
				if at.Year() < 1970 { // the database has no year 0, and then it couldn't read the devices with this system
					return fmt.Errorf("support for %q ends on %s", k, *d)
				}
			}
		}
		if v.EOL != nil && v.Extended != nil && *v.Extended < *v.EOL {
			return fmt.Errorf("extended support ends before standard support for %q", k)
		}
	}
	if !hasExtension {
		return fmt.Errorf("no extended support dates in snapshot")
	}
	return nil
}
