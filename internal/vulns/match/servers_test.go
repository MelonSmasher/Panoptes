package match_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	gocmp "github.com/google/go-cmp/cmp"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/probe"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// server is what one said that ran in a container. They're from the makers' own images, and from
// packages of Debian, Ubuntu, AlmaLinux and Alpine Linux. Those of a distribution were on one host, and
// their names start with it. Text stands for bytes here, one for each character.
type server struct {
	Name string `json:"name"`
	// Port is the usual one for it. That's how the scanner knows what to ask.
	Port uint16 `json:"port"`
	// DNS says that it's asked over UDP. The others are on TCP.
	DNS bool `json:"udp"`
	// Greets is what it says by itself.
	Greets  string `json:"greets"`
	Answers []struct {
		Asked string `json:"asked"` // something in the question. Empty: anything
		Heard string `json:"heard"`
	} `json:"answers"`
}

func read(t *testing.T, name string, into any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// TCP, UDP and DialContext make it what the scanner connects through.
func (s *server) TCP(context.Context, netip.AddrPort) (net.Conn, error) { return s.connect(), nil }
func (s *server) UDP(context.Context, netip.AddrPort) (net.Conn, error) { return s.connect(), nil }
func (s *server) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("there's nothing else to connect to")
}

func (s *server) connect() net.Conn {
	here, there := net.Pipe()
	bytes := func(text string) []byte {
		var b []byte
		for _, r := range text {
			b = append(b, byte(r))
		}
		return b
	}
	go func() {
		defer func() { _ = there.Close() }()
		if s.Greets != "" {
			_, _ = there.Write(bytes(s.Greets))
			_, _ = io.Copy(io.Discard, there) // it has nothing to say to what comes after
			return
		}
		buf := make([]byte, 64<<10)
		n, err := there.Read(buf)
		if err != nil {
			return
		}
		for _, a := range s.Answers {
			if !strings.Contains(string(buf[:n]), a.Asked) {
				continue
			}
			answer := bytes(a.Heard)
			if s.DNS {
				copy(answer, buf[:2]) // the ID of the question
			}
			_, _ = there.Write(answer)
			if len(answer) == 1 {
				_, _ = io.Copy(io.Discard, there) // PostgreSQL's one letter, and then it waits
			}
			return
		}
	}()
	return here
}

// ask has the scanner find out what this is.
func (s *server) ask(t *testing.T) *enrichv1.Service {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	at := netip.MustParseAddr("192.0.2.1")
	if s.DNS {
		service, err := probe.New(s).UDP(ctx, at, enrichv1.UdpProbe_UDP_PROBE_DNS)
		if err != nil {
			t.Errorf("%s: %v", s.Name, err)
		}
		return service
	}
	return probe.New(s).TCP(ctx, s.connect(), netip.AddrPortFrom(at, s.Port))
}

// record is what the NVD has about a vulnerability, with what the vendor says.
type record struct {
	Configurations []match.Configuration `json:"configurations"`
	Affected       []struct {
		Data []vendor.Statement `json:"affectedData"`
	} `json:"affected"`
}

func (r record) weigh(software match.Software) (match.Match, bool) {
	var said []vendor.Statement
	for _, a := range r.Affected {
		said = append(said, a.Data...)
	}
	return software.Weigh(r.Configurations, vendor.Read(said))
}

func realRecords(t *testing.T) map[string]record {
	t.Helper()
	var records map[string]record
	read(t, "records.json", &records)
	var older map[string][]match.Configuration
	read(t, "nvd.json", &older)
	for id, c := range older {
		if _, ok := records[id]; !ok {
			records[id] = record{Configurations: c}
		}
	}
	return records
}

// systems are those with several servers on one host.
var systems = []string{"alma", "alpine", "debian", "ubuntu"}

// The NVD writes the bounds for BIND's Supported Preview Edition without the "-S1", and has others for the
// ordinary one. The makers have it in the version.
func TestPreviewOfBIND(t *testing.T) {
	t.Parallel()
	r := realRecords(t)["CVE-2026-10723"]
	for version, want := range map[string]string{
		"9.18.50":    "likely both",
		"9.18.51":    "",
		"9.18.50-s1": "likely both",
		"9.18.51-s1": "",
		"9.16.50-s1": "likely both", // the preview since 9.11.3
		"9.16.50":    "",            // the ordinary one since 9.18.0
		"9.20.24-s1": "likely both",
		"9.20.25-s1": "",
		"9.20.8-s1":  "", // the preview since 9.20.9
		"9.20.8":     "likely both",
	} {
		m, ok := r.weigh(match.New(match.Service{CPEs: []string{"cpe:2.3:a:isc:bind:" + version + ":*:*:*:*:*:*:*"}}))
		got := ""
		if ok {
			got = fmt.Sprintf("%s %s", m.Confidence, m.Source)
		}
		if got != want {
			t.Errorf("BIND %s: %q %v, want %q", version, got, m.Caveats, want)
		}
	}
}

// What real servers say goes through the scanner, and what that makes of it is compared with real
// records of the NVD, which have what the vendors say in them. So nothing in here is made up.
func TestGoldenRealServers(t *testing.T) {
	t.Parallel()
	var servers []*server
	read(t, "servers.json", &servers)
	records := realRecords(t)
	var ids []string
	for id := range records {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	found := make([]match.Service, len(servers))
	heads := make([]string, len(servers))
	var wait sync.WaitGroup
	for i, s := range servers {
		wait.Go(func() {
			service := s.ask(t)
			found[i] = match.Service{CPEs: service.GetCpes(), OS: service.GetOs(), Banner: service.GetData()}
			heads[i] = fmt.Sprintf("%s: %q %q on %q %q", s.Name, service.GetProduct(), service.GetVersion(), service.GetOs(), service.GetCpes())
		})
	}
	wait.Wait()

	var got strings.Builder
	for i, s := range servers {
		var others []match.Service
		if host, _, ok := strings.Cut(s.Name, "-"); ok && slices.Contains(systems, host) {
			for k, o := range servers {
				if k != i && strings.HasPrefix(o.Name, host+"-") {
					others = append(others, found[k])
				}
			}
		}
		fmt.Fprintln(&got, heads[i])
		software := match.New(found[i], others...)
		for _, id := range ids {
			m, ok := records[id].weigh(software)
			if !ok {
				continue
			}
			fmt.Fprintf(&got, "  %s %s, says %s", id, m.Confidence, m.Source)
			if len(m.Caveats) > 0 {
				fmt.Fprintf(&got, ", but %v", m.Caveats)
			}
			if m.Platform != match.AnyPlatform {
				fmt.Fprintf(&got, ", platform %s", m.Platform)
			}
			fmt.Fprintln(&got)
		}
		named := slices.IndexFunc(found[i].CPEs, func(name string) bool { return strings.Split(name, ":")[5] != "*" })
		if others != nil || named < 0 {
			continue
		}

		// Those that were alone are next to SSH on most hosts, and that says which system it is. This is what
		// a vulnerability in exactly this version would be there.
		exactly := []match.Configuration{{Nodes: []match.Node{{Criteria: []match.Criterion{{Vulnerable: true, Criteria: found[i].CPEs[named]}}}}}}
		sep := "  next to SSH from "
		for k, o := range servers {
			if host, ok := strings.CutSuffix(o.Name, "-ssh"); ok && slices.Contains(systems, host) {
				m, _ := match.New(found[i], found[k]).Evaluate(exactly)
				fmt.Fprint(&got, sep, host, ": ", m.Confidence)
				sep = ", "
			}
		}
		fmt.Fprintln(&got)
	}
	match.SameRules(t, "servers", got.String())
	path := filepath.Join("testdata", "servers.txt")
	if match.Updating() {
		if err := os.WriteFile(path, []byte(got.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if diff := gocmp.Diff(string(want), got.String()); diff != "" {
		t.Errorf("what comes of real servers has changed (-want +got):\n%s", diff)
	}
}
