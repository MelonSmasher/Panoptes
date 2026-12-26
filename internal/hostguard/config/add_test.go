package config_test

import (
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/hostguard/config"
	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
)

const plain = `# written by install.sh
management_interfaces = ["eno1"] # vlan_interfaces = ["x"]
vlan_interfaces = ["vlan10"]
`

const withWorker = plain + `
[worker] # only this one
bridge = "panoptes-worker"
nats = ["192.0.2.10:4222"]
agent_endpoint = ["192.0.2.10:8444"]
vlan_interfaces = [ # the cameras
  "vlan10", # "vlan11",
]

[[worker.routed]]
cidr = "192.0.2.0/24"
interface = "eno1"
`

func route(to, through string) rules.Route {
	return rules.Route{To: netip.MustParsePrefix(to), Interface: through}
}

func TestWith(t *testing.T) {
	t.Parallel()
	const routed = "\n[[worker.routed]]\ncidr = \"203.0.113.0/25\"\ninterface = \"eno1\"\n"
	begins := &rules.Worker{
		Bridge: "panoptes-worker", NATS: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:4222")}, Agent: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:8444")},
		Resolvers: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, Routed: []rules.Route{route("10.0.0.0/8", "eno1")},
	}
	for name, tt := range map[string]struct {
		text string
		add  config.Addition
		want string
	}{
		"a VLAN":                            {plain, config.Addition{VLANs: []string{"vlan20"}}, strings.Replace(plain, `["vlan10"]`, `["vlan10", "vlan20"]`, 1)},
		"a card without one":                {plain, config.Addition{Management: []string{"eno2"}}, strings.Replace(plain, `["eno1"]`, `["eno1", "eno2"]`, 1)},
		"an empty list":                     {"management_interfaces=['eno1']\nvlan_interfaces=[ ]", config.Addition{VLANs: []string{"vlan20"}}, "management_interfaces=['eno1']\nvlan_interfaces=[\"vlan20\" ]"},
		"a list over several lines":         {"management_interfaces = [\n  \"eno1\", # here\n]\nvlan_interfaces = []\n", config.Addition{Management: []string{"eno2"}}, "management_interfaces = [\n  \"eno1\", \"eno2\", # here\n]\nvlan_interfaces = []\n"},
		"what's there already":              {plain, config.Addition{VLANs: []string{"vlan10"}, Management: []string{"eno1"}}, plain},
		"what's in the other list":          {plain, config.Addition{VLANs: []string{"eno1"}, Management: []string{"vlan10"}}, plain},
		"twice in a row":                    {plain, config.Addition{VLANs: []string{"vlan20", "vlan20"}}, strings.Replace(plain, `["vlan10"]`, `["vlan10", "vlan20"]`, 1)},
		"a route for the worker":            {withWorker, config.Addition{Routed: []rules.Route{route("203.0.113.0/25", "eno1")}}, withWorker + routed},
		"a route that's there":              {withWorker, config.Addition{Routed: []rules.Route{route("192.0.2.0/24", "eno1"), route("192.0.2.128/25", "eno1")}}, withWorker},
		"a VLAN that the worker has":        {withWorker, config.Addition{WorkerVLANs: []string{"vlan10"}}, withWorker},
		"a VLAN for the worker":             {withWorker, config.Addition{VLANs: []string{"vlan20"}, WorkerVLANs: []string{"vlan20"}}, strings.Replace(strings.Replace(withWorker, `["vlan10"]`, `["vlan10", "vlan20"]`, 1), `"vlan10", # "vlan11",`, `"vlan10", "vlan20", # "vlan11",`, 1)},
		"the first VLAN for the worker":     {plain + "[worker]\nbridge = 'b'\nnats = ['192.0.2.10:1']\nagent_endpoint = ['192.0.2.10:2']\n", config.Addition{WorkerVLANs: []string{"vlan10"}}, plain + "[worker]\nvlan_interfaces = [\"vlan10\"]\nbridge = 'b'\nnats = ['192.0.2.10:1']\nagent_endpoint = ['192.0.2.10:2']\n"},
		"the worker is new":                 {plain, config.Addition{WorkerVLANs: []string{"vlan10"}, Worker: begins}, plain + "\n[worker]\nbridge = \"panoptes-worker\"\nnats = [\"192.0.2.10:4222\"]\nagent_endpoint = [\"192.0.2.10:8444\"]\nresolvers = [\"192.0.2.1\"]\nvlan_interfaces = [\"vlan10\"]\n\n[[worker.routed]]\ncidr = \"10.0.0.0/8\"\ninterface = \"eno1\"\n"},
		"the worker gets into nothing else": {withWorker, config.Addition{Routed: []rules.Route{route("203.0.113.0/25", "eno1")}, Only: true}, plain + "\n[worker]\nbridge = \"panoptes-worker\"\nnats = [\"192.0.2.10:4222\"]\nagent_endpoint = [\"192.0.2.10:8444\"]\n" + routed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := config.With(tt.text, tt.add)
			if err != nil || got != tt.want {
				t.Fatalf("%v, got\n%s\nwant\n%s", err, got, tt.want)
			}
			if again, err := config.With(got, tt.add); err != nil || again != got {
				t.Errorf("a second time: %v\n%s", err, again)
			}
		})
	}
}

func TestWithRefuses(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		text string
		add  config.Addition
		says string
	}{
		"nothing about a worker":       {plain, config.Addition{WorkerVLANs: []string{"vlan10"}}, "no section [worker]"},
		"a VLAN that isn't one":        {withWorker, config.Addition{WorkerVLANs: []string{"vlan99"}}, "isn't one of the VLAN interfaces"},
		"a name that's more than that": {plain, config.Addition{VLANs: []string{`x", "y`}}, "isn't an interface name"},
		"a route through a VLAN":       {withWorker, config.Addition{Routed: []rules.Route{route("203.0.113.0/25", "vlan10")}}, "goes through the VLAN interface"},
		"a list written another way":   {"\"management_interfaces\" = ['eno1']\nvlan_interfaces = []\n", config.Addition{Management: []string{"eno2"}}, "no such list"},
		"a file that's wrong as it is": {"vlan_interfaces = []", config.Addition{VLANs: []string{"vlan10"}}, "list at least one"},
		"a worker's table in one line": {plain + "worker = {bridge = 'b', nats = ['192.0.2.10:1'], agent_endpoint = ['192.0.2.10:2']}\n", config.Addition{WorkerVLANs: []string{"vlan10"}}, "no such list"},
	} {
		if got, err := config.With(tt.text, tt.add); err == nil || got != "" || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: %v, want %q\n%s", name, err, tt.says, got)
		}
	}
	if _, err := config.With(plain, config.Addition{WorkerVLANs: []string{"vlan10"}}); !errors.Is(err, config.ErrNoWorker) {
		t.Errorf("without a section: %v", err)
	}
}

// However a file is laid out, what's added is in the right list, and nothing else has changed. With proves that itself, so this is
// that it can do it at all.
func TestWithAnyLayout(t *testing.T) {
	t.Parallel()
	for seed := range uint64(500) {
		r := rand.New(rand.NewPCG(seed, 1)) //nolint:gosec // a test
		pick := func(all ...string) string { return all[r.IntN(len(all))] }
		list := func(names ...string) string {
			out := "[" + pick("", " ", "\n", " # ] \"\n")
			for i, n := range names {
				out += pick(`"`+n+`"`, "'"+n+"'") + pick("", " ", "\n\t")
				if i < len(names)-1 || r.IntN(2) == 0 {
					out += "," + pick("", " ", " # [, 'x'\n", "\n")
				}
			}
			return out + "]" + pick("\n", " # ]\n", "\n\n# [worker]\n", "\r\n")
		}
		text := pick("", "# vlan_interfaces = []\n", "\n") + "management_interfaces" + pick("=", " = ") + list(slices.Clip([]string{"eno1", "eno3"})[:1+r.IntN(2)]...) +
			"vlan_interfaces" + pick("=", " =\t") + list([]string{"vlan10", "vlan11"}[:1+r.IntN(2)]...)
		text += "[worker]" + pick("\n", " # here\n") + "bridge = 'b'\nnats = ['192.0.2.10:1']\nagent_endpoint = ['192.0.2.10:2']\n" + pick("", "vlan_interfaces = "+list("vlan10")) + pick("", "[[worker.routed]]\ncidr = '192.0.2.0/24'\ninterface = 'eno1'\n")
		add := config.Addition{Management: []string{"eno7"}, VLANs: []string{"vlan77"}, WorkerVLANs: []string{"vlan77"}, Routed: []rules.Route{route("203.0.113.0/25", "eno1")}, Only: r.IntN(3) == 0}
		got, err := config.With(text, add)
		if err != nil {
			t.Fatalf("seed %d: %v\n%s", seed, err, text)
		}
		c, err := config.Parse(got)
		if err != nil || !slices.Contains(c.Management, "eno7") || !slices.Contains(c.VLANs, "vlan77") || !slices.Contains(c.Worker.VLANs, "vlan77") || !slices.Contains(c.Worker.Routed, add.Routed[0]) {
			t.Fatalf("seed %d: %v, %+v\n%s", seed, err, c.Host, got)
		}
	}
}
