package main

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const module = "github.com/melonsmasher/panoptes/"

// Only eyes and workers send anything into the network that Panoptes watches. The central services never do,
// so what sends there has no place in their program.
var onlyForEyesAndWorkers = map[string]string{
	module + "internal/collect":         "sweeps and probes",
	module + "internal/snmp":            "reads switches",
	module + "internal/enrich/scan":     "looks at ports",
	module + "internal/enrich/worker":   "is the worker",
	module + "internal/screenshot":      "opens web pages",
	module + "internal/hostguard":       "changes a host's firewall",
	"golang.org/x/net/icmp":             "pings",
	"github.com/mdlayher/packet":        "sends raw frames",
	"github.com/mdlayher/arp":           "sends ARP",
	"github.com/mdlayher/ndp":           "sends neighbor discovery",
	"github.com/gosnmp/gosnmp":          "speaks SNMP",
	"github.com/google/gopacket/pcap":   "captures and sends",
	"github.com/gopacket/gopacket/pcap": "captures and sends",
}

// mayConnect are the packages of the central program that can open connections, and to whom. Adding one is
// a decision: it must never lead to a device because of something that was found out about it.
var mayConnect = map[string]string{
	"internal/db":                 "the database",
	"internal/indexer/opensearch": "OpenSearch",
	"internal/vulns/feed":         "where the data about vulnerabilities is published, if somebody turned that on",
	"internal/oui":                "the IEEE's lists of vendors",
	"internal/notifier/outbound":  "where alerts go, through its guard against addresses inside",
	"internal/notifier/chat":      "the same, with a client of internal/notifier/outbound",
	"internal/notifier/webhook":   "the same",
	"internal/notifier/email":     "the same, for a mail server",
	"internal/api/signon":         "the provider that people sign in through, which an administrator names, through the same guard",
	"internal/api/directory":      "the directory that people sign in with, the same way",
	"internal/api/ownresolver":    "only the DNS server that this server itself is set up with, never the device: when a person asks for one address, and for the names of computers in a directory that an administrator has it read",
	"internal/roles/doctor":       "the central services themselves",
	"cmd/panoptes":                "itself, for its health check",
	"internal/enrich/dial":        "nobody: it comes along with internal/enrich/probe",
	"internal/enrich/probe":       "nobody: only its hash is used",
}

// guarded are functions that take a client from whoever calls them, and connect to an address that somebody
// has typed in. The client has to be one of internal/notifier/outbound, or that could be any address inside.
var guarded = map[string]string{module + "internal/api/signon": "New", module + "internal/api/directory": "New"}

// opens are what it takes to open a connection or to send a packet, by package.
var opens = map[string][]string{
	"net":                                   {"Dial", "DialTimeout", "DialUDP", "DialTCP", "DialIP", "DialUnix", "Dialer", "ListenPacket", "ListenUDP", "ListenIP", "ListenMulticastUDP", "DefaultResolver", "Resolver"},
	"net/http":                              {"Client", "Transport", "DefaultClient", "DefaultTransport", "Get", "Head", "Post", "PostForm"},
	"net/smtp":                              {"Dial", "NewClient", "SendMail"},
	"net/rpc":                               {"Dial", "DialHTTP"},
	"crypto/tls":                            {"Dial", "DialWithDialer", "Dialer", "Client"},
	"syscall":                               {"Socket", "Connect", "Sendto"},
	"golang.org/x/sys/unix":                 {"Socket", "Connect", "Sendto", "Sendmsg"},
	"golang.org/x/net/proxy":                {"SOCKS5", "FromURL", "Dial", "Direct"},
	"github.com/miekg/dns":                  {"Client", "Exchange", "ExchangeContext", "Dial", "DialTimeout"},
	"github.com/jackc/pgx/v5/pgxpool":       {"New", "NewWithConfig"},
	"github.com/jackc/pgx/v5":               {"Connect", "ConnectConfig"},
	module + "internal/enrich/dial":         {"NewGate", "Gate", "Dialer"},
	"github.com/gopacket/gopacket/pcap":     {"OpenLive"},
	"github.com/gopacket/gopacket/afpacket": {"NewTPacket"},
}

// connects returns what a package uses to open connections.
func connects(t *testing.T, dir string, files []string) []string {
	t.Helper()
	found := map[string]bool{}
	for _, name := range files {
		file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, name), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		imports := map[string]string{}
		for _, i := range file.Imports {
			from := strings.Trim(i.Path.Value, `"`)
			as := strings.TrimPrefix(path.Base(from), "go-")
			if len(as) > 1 && as[0] == 'v' && as[1] >= '0' && as[1] <= '9' {
				as = path.Base(path.Dir(from))
			}
			if i.Name != nil {
				as = i.Name.Name
			}
			if as == "." && opens[from] != nil {
				t.Errorf("%s imports %s with a dot, so nobody can tell what it uses", name, from)
			}
			imports[as] = from
		}
		for from, call := range guarded {
			if with := slices.Collect(maps.Values(imports)); uses(file, imports, from, call) && !slices.Contains(with, module+"internal/notifier/outbound") {
				t.Errorf("%s calls %s.%s without the outbound guard", name, path.Base(from), call)
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok {
				if x, ok := s.X.(*ast.Ident); ok && slices.Contains(opens[imports[x.Name]], s.Sel.Name) {
					found[x.Name+"."+s.Sel.Name] = true
				}
			}
			return true
		})
	}
	return slices.Sorted(maps.Keys(found))
}

// uses is whether a file uses something from a package.
func uses(file *ast.File, imports map[string]string, from, what string) (found bool) {
	ast.Inspect(file, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok {
			x, ok := s.X.(*ast.Ident)
			found = found || ok && imports[x.Name] == from && s.Sel.Name == what
		}
		return !found
	})
	return found
}

// This reads the source of everything that the program is built from.
func TestTheCentralServicesSendNothingIntoTheNetwork(t *testing.T) {
	t.Parallel()
	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", "-f", `{{if not .Standard}}{{.ImportPath}}|{{.Dir}}|{{join .GoFiles " "}}{{end}}`, ".").Output()
	if err != nil {
		var ended *exec.ExitError
		if errors.As(err, &ended) {
			t.Fatalf("listing what the program is built from: %v: %s", err, ended.Stderr)
		}
		t.Fatalf("listing what the program is built from: %v", err)
	}
	ours, able := 0, map[string]bool{}
	for line := range strings.Lines(string(out)) {
		f := strings.Split(strings.TrimSpace(line), "|")
		if len(f) != 3 {
			continue
		}
		for forbidden, why := range onlyForEyesAndWorkers {
			if f[0] == forbidden || strings.HasPrefix(f[0], forbidden+"/") && f[0] != module+"internal/snmp/rules" {
				t.Errorf("%s is in the program of the central services, and it %s", f[0], why)
			}
		}
		name, isOurs := strings.CutPrefix(f[0], module)
		if !isOurs {
			continue
		}
		ours++
		if with := connects(t, f[1], strings.Fields(f[2])); len(with) > 0 {
			able[name] = true
			if mayConnect[name] == "" {
				t.Errorf("%s can open connections, with %s. The central services never send anything to devices: if this doesn't either, say in mayConnect whom it talks to", name, strings.Join(with, ", "))
			}
		}
	}
	if ours < 50 {
		t.Fatalf("it's only built from %d packages of ours, which can't be right", ours)
	}
	for name := range mayConnect {
		if !able[name] {
			t.Errorf("%s doesn't open connections any more, so take it out of mayConnect", name)
		}
	}
}
