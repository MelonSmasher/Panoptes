// Package compose has no code of its own. Its tests hold the Compose files, the NATS server's
// configuration and setup.sh to the rules this directory follows. They don't need Docker;
// check.sh, which does, brings the real thing up.
package compose

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"go.yaml.in/yaml/v3"

	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

type composeFile struct {
	Include  []string
	Services map[string]service
	Networks map[string]*network
	Volumes  map[string]*struct{ Name string }
	Secrets  map[string]struct{ File string }
}

type service struct {
	Image            string
	PullPolicy       string `yaml:"pull_policy"`
	ContainerName    string `yaml:"container_name"`
	Hostname         string
	Restart          string
	Labels           map[string]string
	Privileged       bool
	User             string
	ReadOnly         bool     `yaml:"read_only"`
	CapAdd           []string `yaml:"cap_add"`
	CapDrop          []string `yaml:"cap_drop"`
	SecurityOpt      []string `yaml:"security_opt"`
	NetworkMode      string   `yaml:"network_mode"`
	Ports            []yaml.Node
	Networks         []string
	Secrets          []string
	Volumes          []yaml.Node
	Tmpfs            []string
	Logging          struct{ Driver string }
	Profiles         []string
	Environment      map[string]string
	Command          []string
	Entrypoint       []string
	Healthcheck      struct{ Test []string }
	Devices, Extends yaml.Node
	Pid, Ipc         string
	MemLimit         string `yaml:"mem_limit"`
	MemswapLimit     string `yaml:"memswap_limit"`
	PidsLimit        int    `yaml:"pids_limit"`
	Init             *bool
}

type network struct {
	Name       string
	Internal   bool
	EnableIPv6 bool              `yaml:"enable_ipv6"`
	DriverOpts map[string]string `yaml:"driver_opts"`
}

// load reads every Compose file here, by name. Any area can add one.
func load(t *testing.T) map[string]composeFile {
	t.Helper()
	paths, err := filepath.Glob("*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]composeFile{}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var f composeFile
		if err := yaml.Unmarshal(raw, &f); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		files[path] = f
	}
	return files
}

// services returns every service of every file. A name can only be used once.
func services(t *testing.T) map[string]service {
	t.Helper()
	all := map[string]service{}
	for path, f := range load(t) {
		for name, s := range f.Services {
			if _, ok := all[name]; ok {
				t.Errorf("%s: another file has a service %q too", path, name)
			}
			all[name] = s
		}
	}
	if len(all) == 0 {
		t.Fatal("there are no services")
	}
	return all
}

func TestComposeIncludesItsAreas(t *testing.T) {
	t.Parallel()
	files := load(t)
	for _, path := range files["compose.yaml"].Include {
		if _, ok := files[path]; !ok {
			t.Errorf("compose.yaml includes %s, which isn't here", path)
		}
	}
	for _, path := range []string{"postgres.yaml", "nats.yaml", "nats-auth.yaml", "panoptes.yaml", "enrollment.yaml", "opensearch.yaml", "eye.yaml", "enrichment.yaml", "vulndata.yaml", "backup.yaml"} {
		if !slices.Contains(files["compose.yaml"].Include, path) {
			t.Errorf("compose.yaml doesn't include %s", path)
		}
	}
}

// What a service may have beyond the common rules. Everything here needs a reason.
var (
	// The eye captures and sends raw packets. A new volume belongs to root, so something has
	// to hand it over.
	mayAdd    = map[string][]string{"eye": {"NET_RAW"}, "nats-volume": {"CHOWN"}}
	mayBeRoot = []string{"nats-volume"}
	// The nightly backup is made by whoever has installed Panoptes, because nobody else may read the settings and secrets.
	mayHaveUser = map[string]string{"backup": "${PANOPTES_BACKUP_USER:-65532:65532}"}
	// The host's interfaces are what the eye scans from, and the others have no network.
	mayHaveNetworkMode = map[string]string{
		"eye": "host", "nats-volume": "none", "nats-disk": "none", "postgres-disk": "none", "browser": "none", "ocr": "none", "decoder": "none",
		"backup-program": "none", "backup-keys": "none",
	}
	// Chromium needs namespaces for its sandbox, which Docker's own filter doesn't allow. Both of
	// these are narrower than that otherwise.
	mayHaveSecurityOpt = map[string][]string{
		"browser": {"no-new-privileges:true", "seccomp=seccomp/browser.json", "apparmor=${PANOPTES_BROWSER_APPARMOR:-docker-default}"},
		"ocr":     {"no-new-privileges:true", "seccomp=seccomp/ocr.json"},
		"decoder": {"no-new-privileges:true", "seccomp=seccomp/decoder.json"},
	}
)

var (
	pinned   = regexp.MustCompile(`^[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$`)
	ownImage = regexp.MustCompile(`^\$\{PANOPTES_REGISTRY:-ghcr\.io/melonsmasher\}/panoptes[a-z-]*:\$\{PANOPTES_VERSION:-dev\}$`)
	numeric  = regexp.MustCompile(`^([1-9][0-9]*):([1-9][0-9]*)$`)
)

func TestServicesAreLockedDown(t *testing.T) {
	t.Parallel()
	for name, s := range services(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// People build the decoder themselves, so nobody may look for it anywhere else.
			if name == "decoder" {
				if s.Image != "panoptes-decoder" || s.PullPolicy != "never" {
					t.Errorf("image %q with the pull policy %q could be a stranger's", s.Image, s.PullPolicy)
				}
			} else if !pinned.MatchString(s.Image) && !ownImage.MatchString(s.Image) {
				t.Errorf("image %q is neither ours nor pinned by tag and digest", s.Image)
			}
			if s.Privileged || !s.Devices.IsZero() || s.Pid != "" || s.Ipc != "" {
				t.Error("it's privileged, has devices, or shares a PID or IPC namespace")
			}
			if !s.Extends.IsZero() {
				t.Error("it uses extends, which these tests don't follow")
			}
			if !slices.Equal(s.CapDrop, []string{"ALL"}) {
				t.Errorf("cap_drop is %q, want [ALL]", s.CapDrop)
			}
			if diff := cmp.Diff(mayAdd[name], s.CapAdd); diff != "" {
				t.Errorf("cap_add (-want +got):\n%s", diff)
			}
			opts := mayHaveSecurityOpt[name]
			if opts == nil {
				opts = []string{"no-new-privileges:true"}
			}
			if !slices.Equal(s.SecurityOpt, opts) {
				t.Errorf("security_opt is %q, want %q", s.SecurityOpt, opts)
			}
			if !numeric.MatchString(s.User) && !slices.Contains(mayBeRoot, name) && (s.User == "" || s.User != mayHaveUser[name]) {
				t.Errorf("user is %q, want a numeric user and group that aren't root", s.User)
			}
			if !s.ReadOnly {
				t.Error("its root file system is writable")
			}
			if s.NetworkMode != mayHaveNetworkMode[name] {
				t.Errorf("network_mode is %q, want %q", s.NetworkMode, mayHaveNetworkMode[name])
			}
			// The default driver never deletes anything.
			if s.Logging.Driver != "local" {
				t.Errorf("the logging driver is %q, want local", s.Logging.Driver)
			}
			// A fixed name would clash with another project's on the same host.
			if s.ContainerName != "" {
				t.Errorf("it has the fixed name %q", s.ContainerName)
			}
		})
	}
	for path, f := range load(t) {
		for name, n := range f.Networks {
			if n != nil && n.Name != "" {
				t.Errorf("%s: network %s has a fixed name", path, name)
			}
		}
		for name, v := range f.Volumes {
			if v != nil && v.Name != "" {
				t.Errorf("%s: volume %s has a fixed name", path, name)
			}
		}
	}
}

// Without a limit, one container can take the whole host down. In our own programs, Go has to know
// of it, or it collects its garbage too late.
func TestServicesHaveAMemoryLimit(t *testing.T) {
	t.Parallel()
	setting := regexp.MustCompile(`^\$\{[A-Z_]+:-(.+)\}$`)
	size := func(s string) int64 {
		if m := setting.FindStringSubmatch(s); m != nil {
			s = m[1]
		}
		m := regexp.MustCompile(`^([0-9]+)(m|g|MiB)$`).FindStringSubmatch(s)
		if m == nil {
			return 0
		}
		n, err := strconv.ParseInt(m[1], 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		if m[2] == "g" {
			n <<= 10
		}
		return n
	}
	for name, s := range services(t) {
		limit := size(s.MemLimit)
		if name == "nats" && limit < 1536 {
			t.Errorf("nats: mem_limit is %q, and a client that sends as fast as it can takes it down at 512m", s.MemLimit)
		}
		if limit == 0 || s.MemswapLimit != s.MemLimit {
			t.Errorf("%s: mem_limit is %q and memswap_limit %q, want a limit, and no swap on top of it", name, s.MemLimit, s.MemswapLimit)
		}
		// Nor may one that somebody has got into take all the processes that the host can have.
		if most := map[string]int{"opensearch": 4096}[name]; s.PidsLimit <= 0 || s.PidsLimit > max(most, 512) {
			t.Errorf("%s: pids_limit is %d, want one of 512 at most, or 4096 for Java", name, s.PidsLimit)
		}
		if !ownImage.MatchString(s.Image) {
			continue
		}
		if soft := size(s.Environment["GOMEMLIMIT"]); soft == 0 || soft > limit*9/10 {
			t.Errorf("%s: GOMEMLIMIT is %q, want at most nine tenths of %s", name, s.Environment["GOMEMLIMIT"], s.MemLimit)
		}
	}
}

func TestPortsAreOnTheManagementAddress(t *testing.T) {
	t.Parallel()
	published := 0
	for name, s := range services(t) {
		for _, node := range s.Ports {
			published++
			var port struct {
				HostIP string `yaml:"host_ip"`
			}
			// The short form, "4222:4222", is on every interface unless it has an address, so
			// only the long one will do.
			if err := node.Decode(&port); err != nil {
				t.Errorf("%s: port %q isn't in the long form", name, node.Value)
				continue
			}
			// With :? there's no default, and an empty address is an error too.
			if !strings.HasPrefix(port.HostIP, "${PANOPTES_MGMT_ADDR:?") {
				t.Errorf("%s publishes a port on %q, want ${PANOPTES_MGMT_ADDR:?...}", name, port.HostIP)
			}
		}
	}
	if published != 3 {
		t.Errorf("%d ports are published, want those of the web UI, NATS and enrollment", published)
	}
}

// The profile search only runs OpenSearch. The central services find it by its address, which
// has to be optional, because without it they do without search.
func TestSearchIsOptional(t *testing.T) {
	t.Parallel()
	all := services(t)
	if !slices.Equal(all["opensearch"].Profiles, []string{"search"}) {
		t.Errorf("opensearch has the profiles %q, want only search", all["opensearch"].Profiles)
	}
	if got := all["panoptes"].Environment["PANOPTES_OPENSEARCH_URL"]; got != "${PANOPTES_OPENSEARCH_URL:-}" {
		t.Errorf("panoptes gets the address %q, want one that's empty by default", got)
	}
}

// Panoptes uses no plugin of OpenSearch, and what's known against its image is mostly in those.
func TestOpenSearchHasNoPlugins(t *testing.T) {
	t.Parallel()
	if !slices.ContainsFunc(services(t)["opensearch"].Tmpfs, func(s string) bool { return strings.HasPrefix(s, "/usr/share/opensearch/plugins:") }) {
		t.Error("the plugins of the image are there")
	}
}

func TestDatabasesHaveNetworksOfTheirOwn(t *testing.T) {
	t.Parallel()
	all := services(t)
	for name, own := range map[string]string{"postgres": "data", "opensearch": "search"} {
		s, ok := all[name]
		if !ok {
			t.Fatalf("there's no service %s", name)
		}
		if !slices.Equal(s.Networks, []string{own}) || len(s.Ports) > 0 {
			t.Errorf("%s is on %q with %d published ports, want only the network %s and none", name, s.Networks, len(s.Ports), own)
		}
	}
	for network, may := range map[string][]string{
		"data": {"postgres", "migrate", "panoptes", "nats-auth", "enrollment", "vulndata", "backup"},
		// OpenSearch asks nobody for a password, and has the whole inventory.
		"search": {"opensearch", "panoptes"},
		"bus":    {"nats", "nats-auth", "panoptes"},
	} {
		for name, s := range all {
			if slices.Contains(s.Networks, network) && !slices.Contains(may, name) {
				t.Errorf("%s is on the network %s, which is for %q", name, network, may)
			}
		}
		n := load(t)["compose.yaml"].Networks[network]
		if n == nil || !n.Internal {
			t.Fatalf("the network %s isn't internal", network)
		}
		want := map[string]string{
			"com.docker.network.bridge.gateway_mode_ipv4": "isolated",
			"com.docker.network.bridge.gateway_mode_ipv6": "isolated",
		}
		if diff := cmp.Diff(want, n.DriverOpts); diff != "" {
			t.Errorf("the options of the network %s (-want +got):\n%s", network, diff)
		}
	}
}

// Without that, a service can't be found any more once Compose has made one of its networks anew.
func TestServicesKeepTheirNames(t *testing.T) {
	t.Parallel()
	shared, found := load(t)["compose.yaml"].Networks, 0
	for name, s := range services(t) {
		// All of the central services are on one of these networks.
		central := slices.ContainsFunc(s.Networks, func(n string) bool { return shared[n] != nil })
		if s.Restart == "" || !central {
			continue // it does one thing and ends, or it's on its own
		}
		found++
		if s.Hostname != name {
			t.Errorf("%s has the hostname %q, want its name", name, s.Hostname)
		}
	}
	if found < 5 {
		t.Errorf("there are only %d services on the networks of the central ones", found)
	}
}

// Containers only get to see another version of a file from here if Compose makes them anew, and it does that
// when the label changes.
func TestNewFilesReachTheirContainers(t *testing.T) {
	t.Parallel()
	found := 0
	for name, s := range services(t) {
		sum, files := sha256.New(), 0
		for _, v := range s.Volumes {
			from, _, _ := strings.Cut(v.Value, ":")
			if v.Kind == yaml.MappingNode {
				var mount struct{ Source string }
				if err := v.Decode(&mount); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				from = mount.Source
			}
			if !strings.HasPrefix(from, ".") {
				continue // a volume, or something of the host's
			}
			sum.Write([]byte(read(t, from)))
			files++
		}
		if files == 0 {
			continue
		}
		found++
		if want := hex.EncodeToString(sum.Sum(nil)); s.Labels["panoptes.files"] != want {
			t.Errorf("a file that %s mounts has changed. For its container to be made anew, it needs this label:\n  panoptes.files: %s", name, want)
		}
	}
	if found == 0 {
		t.Error("no service mounts a file from here")
	}
}

// The process with the keys of the message bus can't reach anything but Postgres and NATS, whoever is in it.
func TestTheKeysHaveNoWayOut(t *testing.T) {
	t.Parallel()
	networks := load(t)["compose.yaml"].Networks
	for _, name := range services(t)["nats-auth"].Networks {
		if n := networks[name]; n == nil || !n.Internal {
			t.Errorf("nats-auth is on the network %s, which leads out", name)
		}
	}
}

// Whoever gets into NATS or enrollment, which anybody on the management network may talk to, can't talk to the internet from there.
func TestStrangersGetNoFurther(t *testing.T) {
	t.Parallel()
	networks, all := load(t)["compose.yaml"].Networks, services(t)
	for _, name := range []string{"nats", "enrollment"} {
		if len(all[name].Ports) == 0 {
			t.Errorf("%s publishes nothing, so this is about the wrong service", name)
		}
		for _, on := range all[name].Networks {
			if n := networks[on]; n == nil || !n.Internal && n.DriverOpts["com.docker.network.bridge.enable_ip_masquerade"] != "false" {
				t.Errorf("%s is on the network %s, which leads out", name, on)
			}
		}
	}
}

// Whoever gives the networks fixed addresses goes by the list in the guide, and has to add those that are new.
func TestTheGuideNamesEveryNetwork(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../docs/operations.md")
	if err != nil {
		t.Fatal(err)
	}
	_, list, found := strings.Cut(string(raw), "The central services have ")
	list, _, _ = strings.Cut(list, ";")
	if !found {
		t.Fatal("the guide has no list of the networks")
	}
	all := map[string]bool{}
	for _, file := range load(t)["compose.yaml"].Include {
		if file == "eye.yaml" || file == "enrichment.yaml" {
			continue // they can run by themselves, and have their own
		}
		for name := range load(t)[file].Networks {
			all[name] = true
		}
	}
	for name := range load(t)["compose.yaml"].Networks {
		all[name] = true
	}
	for name := range all {
		if !strings.Contains(list, "`"+name+"`") {
			t.Errorf("the guide doesn't name the network %s in %q", name, list)
		}
	}
}

// Each secret goes only to the services that can't work without it.
func TestSecretsGoWhereTheyreNeeded(t *testing.T) {
	t.Parallel()
	want := map[string][]string{
		"postgres_owner_password": {"postgres"},
		"db_owner_url":            {"migrate"},
		"db_url":                  {"migrate", "panoptes"},
		"enrollment_db_url":       {"enrollment", "migrate"},
		"nats_auth_db_url":        {"migrate", "nats-auth"},
		"vulndata_db_url":         {"migrate", "vulndata"},
		"nvd_key":                 {"vulndata"},
		"ca_cert":                 {"enrollment", "nats-auth", "panoptes"},
		"enrollment_cert":         {"enrollment"},
		"enrollment_key":          {"enrollment"},
		"panoptes_cert":           {"panoptes"},
		"panoptes_key":            {"panoptes"},
		"secrets_key":             {"panoptes"},
		"matrix_access_token":     {"panoptes"},
		"oidc_client_secret":      {"panoptes"},
		"extra_ca":                {"panoptes"},
	}
	got := map[string][]string{}
	for name, s := range services(t) {
		for _, secret := range s.Secrets {
			if _, ok := want[secret]; ok { // another area's secrets are its own business
				got[secret] = append(got[secret], name)
			}
		}
	}
	for _, users := range got {
		slices.Sort(users)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("which services get each secret (-want +got):\n%s", diff)
	}
	for path, f := range load(t) {
		for name, secret := range f.Secrets {
			if !strings.HasPrefix(secret.File, "${PANOPTES_SECRETS_DIR:?") {
				t.Errorf("%s: secret %s comes from %q, want a file in ${PANOPTES_SECRETS_DIR:?...}", path, name, secret.File)
			}
		}
	}
}

// The volume nats-auth has the operator's key in it. Only the service of that name gets all
// of it, and what hands it to the nightly backup. The others get one directory each, which they can't write to.
func TestBusKeysGoWhereTheyreNeeded(t *testing.T) {
	t.Parallel()
	want := map[string][]string{
		"backup-keys": {"everything"},
		"nats-auth":   {"everything"},
		"nats":        {"server"},
		"panoptes":    {"api", "services"},
		"enrollment":  {"issuer"},
	}
	if diff := cmp.Diff(want, whoMounts(t, "nats-auth")); diff != "" {
		t.Errorf("who mounts what of the volume nats-auth (-want +got):\n%s", diff)
	}
}

// Which devices people have deleted, and what they've excluded, is for Panoptes itself. What hands the latter to the backup can't change it.
func TestWhoSeesWhatPeopleHaveDeleted(t *testing.T) {
	t.Parallel()
	got := slices.Sorted(maps.Keys(whoMounts(t, "deletions")))
	if want := []string{"backup-keys", "migrate", "panoptes"}; !slices.Equal(got, want) {
		t.Errorf("the volume deletions is for %q, want %q", got, want)
	}
	if !slices.ContainsFunc(services(t)["backup-keys"].Volumes, func(node yaml.Node) bool { return node.Value == "deletions:/deletions:ro" }) {
		t.Error("the service backup-keys can change what people have excluded")
	}
}

// whoMounts returns what each service mounts of a volume: directories in it, or "everything". Whoever
// gets a directory can't write to it.
func whoMounts(t *testing.T, volume string) map[string][]string {
	t.Helper()
	got := map[string][]string{}
	for name, s := range services(t) {
		for _, node := range s.Volumes {
			var mount struct {
				Source   string
				ReadOnly bool `yaml:"read_only"`
				Volume   struct{ Subpath string }
			}
			if node.Decode(&mount) != nil { // the short form, which has no subpath
				if strings.HasPrefix(node.Value, volume+":") {
					got[name] = append(got[name], "everything")
				}
				continue
			}
			if mount.Source != volume {
				continue
			}
			if mount.Volume.Subpath == "" || !mount.ReadOnly {
				t.Errorf("%s mounts %q of the volume %s with read_only %t", name, mount.Volume.Subpath, volume, mount.ReadOnly)
			}
			got[name] = append(got[name], mount.Volume.Subpath)
		}
	}
	for _, paths := range got {
		slices.Sort(paths)
	}
	return got
}

// The service panoptes has to know how full the disks of the database and of NATS are, and has no
// business with their files. So it gets an empty directory of each.
func TestDisksAreMeasuredFromOutside(t *testing.T) {
	t.Parallel()
	const empty = ".panoptes-disk"
	for volume, want := range map[string]map[string][]string{
		"postgres": {"postgres": {"everything"}, "postgres-disk": {"everything"}, "panoptes": {empty}},
		"nats":     {"nats": {"everything"}, "nats-volume": {"everything"}, "nats-disk": {"everything"}, "panoptes": {empty}},
	} {
		if diff := cmp.Diff(want, whoMounts(t, volume)); diff != "" {
			t.Errorf("who mounts what of the volume %s (-want +got):\n%s", volume, diff)
		}
	}
	all := services(t)
	for name, dir := range map[string]string{"postgres-disk": "/var/lib/postgresql/" + empty, "nats-disk": "/data/" + empty} {
		if want := []string{"mkdir", "-p", dir}; !slices.Equal(all[name].Command, want) {
			t.Errorf("%s runs %q, want %q", name, all[name].Command, want)
		}
	}
	const want = "database=/run/panoptes/disks/database,messages=/run/panoptes/disks/messages"
	if got := all["panoptes"].Environment["PANOPTES_DISKS"]; got != want {
		t.Errorf("PANOPTES_DISKS is %q, want %q", got, want)
	}
}

// Strangers can talk to enrollment, so it gets neither the seed that seals configs, nor the login of
// the application, nor credentials for the message bus.
func TestEnrollmentGetsLittle(t *testing.T) {
	t.Parallel()
	env := services(t)["enrollment"].Environment
	for name, want := range map[string]string{
		"PANOPTES_CURVE_KEY_FILE": "/run/panoptes/issuer/curve.pub", "PANOPTES_DB_URL_FILE": "/run/secrets/enrollment_db_url",
		"PANOPTES_NATS_CREDS_FILE": "", "PANOPTES_SECRETS_KEY_FILE": "", "PANOPTES_OPENSEARCH_URL": "",
	} {
		if env[name] != want {
			t.Errorf("%s is %q, want %q", name, env[name], want)
		}
	}
	if got := services(t)["nats-auth"].Environment["PANOPTES_DB_URL_FILE"]; got != "/run/secrets/nats_auth_db_url" {
		t.Errorf("nats-auth has the login in %s", got)
	}
}

// It connects to the internet, so it can't reach anything but the database, nothing else is on its
// network, and it only fetches when somebody has turned that on. No test does.
func TestVulndataKeepsToItself(t *testing.T) {
	t.Parallel()
	all := services(t)
	v := all["vulndata"]
	if !slices.Equal(v.Networks, []string{"data", "internet"}) || len(v.Ports) > 0 || len(v.Volumes) > 0 {
		t.Errorf("vulndata is on %q, with %d ports and %d volumes", v.Networks, len(v.Ports), len(v.Volumes))
	}
	for name, s := range all {
		if name != "vulndata" && slices.Contains(s.Networks, "internet") {
			t.Errorf("%s is on vulndata's network", name)
		}
	}
	if !slices.Equal(v.Command, []string{"serve", "--roles", "vulndata"}) {
		t.Errorf("it runs %q", v.Command)
	}
	if got := v.Environment["PANOPTES_VULNDATA_FETCH"]; got != "${PANOPTES_VULNDATA_FETCH:-off}" {
		t.Errorf("whether it fetches is %q, want off unless somebody turns it on", got)
	}
	if got := v.Environment["PANOPTES_DB_URL_FILE"]; got != "/run/secrets/vulndata_db_url" {
		t.Errorf("it has the login in %s", got)
	}
}

// The api tells administrators where eyes enroll, so that has to be where the endpoint is.
func TestEyesAreSentToTheEndpoint(t *testing.T) {
	t.Parallel()
	all := services(t)
	url, ok := strings.CutPrefix(all["panoptes"].Environment["PANOPTES_ENROLL_URL"], "${PANOPTES_ENROLL_URL:-https://${PANOPTES_MGMT_HOST:?run setup.sh first}:")
	url = strings.TrimSuffix(url, "}")
	if !ok {
		t.Fatalf("eyes are sent to %s", all["panoptes"].Environment["PANOPTES_ENROLL_URL"])
	}
	for _, node := range all["enrollment"].Ports {
		var port struct{ Published, Target string }
		if err := node.Decode(&port); err != nil {
			t.Fatal(err)
		}
		if port.Published != url {
			t.Errorf("eyes are sent to port %s, and the endpoint is on %s", url, port.Published)
		}
		if got := all["panoptes"].Environment["PANOPTES_ENROLL_SERVICE"]; got != "enrollment:"+port.Target {
			t.Errorf("the doctor looks for the endpoint at %s, and it listens on %s", got, port.Target)
		}
	}
	const authority = "PANOPTES_ENROLL_CA_FILE"
	if a, b := all["panoptes"].Environment[authority], all["enrollment"].Environment[authority]; a != b {
		t.Errorf("the api's %s is %s, and the endpoint's is %s", authority, a, b)
	}
}

func TestEyeOutboxAge(t *testing.T) {
	t.Parallel()
	if got := services(t)["eye"].Environment["PANOPTES_OUTBOX_MAX_AGE"]; got != "${PANOPTES_OUTBOX_MAX_AGE:-}" {
		t.Errorf("PANOPTES_OUTBOX_MAX_AGE is %q in the eye, want the host setting or empty for the default", got)
	}
}

// The eye's own command line does nothing without a command, and a healthy eye is one that
// collects.
func TestEyeRuns(t *testing.T) {
	t.Parallel()
	eye := services(t)["eye"]
	if !slices.Equal(eye.Command, []string{"run"}) || !slices.Equal(eye.Healthcheck.Test, []string{"CMD", "/app", "healthcheck"}) {
		t.Errorf("the eye runs %q, and is healthy if %q works", eye.Command, eye.Healthcheck.Test)
	}
}

// The host's firewall tells the worker by its bridge, so the worker has to be the only one there, and
// nowhere else. hostguard's example has the bridge's name.
func TestWorkerHasABridgeOfItsOwn(t *testing.T) {
	t.Parallel()
	all := services(t)
	worker := all["worker"]
	if !slices.Equal(worker.Networks, []string{"worker"}) {
		t.Errorf("the worker is on the networks %q, want only its own", worker.Networks)
	}
	for name, s := range all {
		if name != "worker" && slices.Contains(s.Networks, "worker") {
			t.Errorf("%s is on the worker's network, and may reach what the worker may", name)
		}
	}
	n := load(t)["enrichment.yaml"].Networks["worker"]
	if n == nil {
		t.Fatal("the worker's network isn't in its file")
	}
	bridge := n.DriverOpts["com.docker.network.bridge.name"]
	example, err := os.ReadFile("../install/hostguard.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	if bridge == "" || !strings.Contains(string(example), "\nbridge = \""+bridge+"\"\n") {
		t.Errorf("the worker's bridge is %q, which isn't the one in hostguard's example", bridge)
	}
	if !n.EnableIPv6 {
		t.Error("the worker can't reach IPv6 addresses")
	}
	if !slices.Equal(worker.Command, []string{"run"}) || !slices.Equal(worker.Healthcheck.Test, []string{"CMD", "/app", "healthcheck"}) || !slices.Equal(worker.Profiles, []string{"worker"}) {
		t.Errorf("the worker runs %q in the profiles %q, and is healthy if %q works", worker.Command, worker.Profiles, worker.Healthcheck.Test)
	}
}

// A setting in .env that doesn't reach the container is silently ignored.
func TestTheWorkersSettingsReachIt(t *testing.T) {
	t.Parallel()
	worker := services(t)["worker"]
	for _, name := range []string{"PANOPTES_WORKER_NEVER", "PANOPTES_WORKER_JOBS", "PANOPTES_WORKER_RATE"} {
		if got, want := worker.Environment[name], "${"+name+":-}"; got != want {
			t.Errorf("%s is %q in the worker, want %q", name, got, want)
		}
	}
}

// Hostile pages run in the browser, and what they draw goes to the text recognizer.
func TestScreenshotsAreCutOff(t *testing.T) {
	t.Parallel()
	all := services(t)
	volumes := func(name string) (list []string) {
		for _, v := range all[name].Volumes {
			list = append(list, v.Value)
		}
		return list
	}
	for name, want := range map[string]string{"browser": "browser:/run/panoptes-browser:ro", "ocr": "ocr:/run/panoptes-ocr", "decoder": "decoder:/run/panoptes-decoder"} {
		s := all[name]
		if got := volumes(name); !slices.Equal(got, []string{want}) || len(s.Secrets)+len(s.Networks)+len(s.Ports) > 0 {
			t.Errorf("%s has the volumes %q, and %d secrets, networks and ports; want only %s", name, got, len(s.Secrets)+len(s.Networks)+len(s.Ports), want)
		}
		profile := "screenshots"
		if name == "decoder" {
			profile = name // it takes an image that people build themselves
		}
		if !slices.Equal(s.Profiles, []string{profile}) {
			t.Errorf("%s has the profiles %q", name, s.Profiles)
		}
		if s.Init == nil || *s.Init {
			t.Errorf("%s may get an init process, and then its own program isn't the first", name)
		}
		for setting := range s.Environment {
			if setting != "PANOPTES_LOG_LEVEL" && setting != "GOMEMLIMIT" {
				t.Errorf("%s gets the setting %s", name, setting)
			}
		}
	}
	// These are the ones that deploy/images/*/test.sh tries out with the real programs.
	for path, tested := range map[string]string{"seccomp/browser.json": "../images/chromium/seccomp.json", "seccomp/ocr.json": "../images/ocr/seccomp.json", "seccomp/decoder.json": "../images/decoder/seccomp.json"} {
		a, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(tested)
		if err != nil {
			t.Fatal(err)
		}
		if string(a) != string(b) {
			t.Errorf("%s isn't the same as %s", path, tested)
		}
	}
	// The process that strangers talk to must not get at the pictures that are kept.
	for name, s := range all {
		for _, v := range s.Volumes {
			if strings.HasPrefix(v.Value, "blobs:") && name != "panoptes" {
				t.Errorf("%s has the screenshots", name)
			}
		}
		if _, ok := s.Environment["PANOPTES_BLOB_DIR"]; ok && name != "panoptes" {
			t.Errorf("%s is told where the screenshots are", name)
		}
	}
}

func TestWorkersLeavePanoptesAlone(t *testing.T) {
	t.Parallel()
	if never := services(t)["panoptes"].Environment["PANOPTES_ENRICH_NEVER"]; !strings.HasPrefix(never, "${PANOPTES_MGMT_ADDR:?") {
		t.Errorf("workers leave %q alone, want the management address and what the settings add", never)
	}
}

// Whoever sets one of these for a worker would never hear that it isn't passed on. The worker just goes on without it.
func TestWorkersHearOfTheirSettings(t *testing.T) {
	t.Parallel()
	got := services(t)["worker"].Environment
	for _, name := range []string{"PANOPTES_WORKER_NEEDS_GUARD", "PANOPTES_WORKER_NEVER"} {
		if want := "${" + name + ":-}"; got[name] != want {
			t.Errorf("%s is %q, want %q", name, got[name], want)
		}
	}
}

// Alerts can't go to a service of Panoptes. The notifier knows those whose address it has, so
// the others have to be in its list.
func TestAlertsDontGoToOurselves(t *testing.T) {
	t.Parallel()
	all := services(t)
	env := all["panoptes"].Environment
	denied := strings.Split(env["PANOPTES_NOTIFIER_DENY"], ",")
	for name, s := range all {
		if name == "panoptes" || !slices.ContainsFunc(s.Networks, func(n string) bool { return n == "bus" || n == "central" || n == "doors" }) {
			continue // it can't be reached, or is the notifier itself
		}
		known := slices.Contains(denied, name)
		for _, setting := range []string{"PANOPTES_NATS_URL", "PANOPTES_OPENSEARCH_URL"} {
			known = known || strings.Contains(env[setting], "//"+name+":")
		}
		if !known {
			t.Errorf("alerts can be sent to %s", name)
		}
	}
	if !slices.ContainsFunc(denied, func(s string) bool { return strings.HasPrefix(s, "${PANOPTES_MGMT_ADDR:?") }) {
		t.Errorf("alerts can be sent to what's published on the management address: %q", denied)
	}
	if url, want := env["PANOPTES_PUBLIC_URL"], all["panoptes"].Ports; len(want) != 1 || !strings.Contains(url, "${PANOPTES_UI_PORT:-8443}") {
		t.Errorf("links in alerts lead to %s, want the web UI's port", url)
	}
}

func TestEyesAndWorkersSeeHostguardsStatus(t *testing.T) {
	t.Parallel()
	// An eye needs hostguard. A worker doesn't, and it has to start without it.
	for name, mayBeMissing := range map[string]bool{"eye": false, "worker": true} {
		seesHostguard(t, name, mayBeMissing)
	}
}

func seesHostguard(t *testing.T, name string, mayBeMissing bool) {
	t.Helper()
	for _, node := range services(t)[name].Volumes {
		var mount struct {
			Type, Source, Target string
			ReadOnly             bool `yaml:"read_only"`
			Bind                 struct {
				CreateHostPath *bool `yaml:"create_host_path"`
			}
		}
		if node.Decode(&mount) != nil || mount.Type != "bind" {
			continue
		}
		if !mount.ReadOnly || !strings.HasPrefix(mount.Source, "${PANOPTES_HOSTGUARD_DIR:-/") {
			t.Errorf("the %s mounts %q with read_only %t, want hostguard's directory, read-only", name, mount.Source, mount.ReadOnly)
		}
		if mount.Target != status.DefaultDir {
			t.Errorf("the %s has it at %s, and looks at %s", name, mount.Target, status.DefaultDir)
		}
		// Docker makes an empty directory if it may, and otherwise the container doesn't start.
		if mount.Bind.CreateHostPath == nil || *mount.Bind.CreateHostPath != mayBeMissing {
			t.Errorf("the %s's mount has create_host_path %v, want %t", name, mount.Bind.CreateHostPath, mayBeMissing)
		}
		return
	}
	t.Errorf("the %s doesn't mount hostguard's status directory", name)
}

// Whoever runs out of disk space has to be able to keep less.
func TestHowLongThingsAreKeptIsASetting(t *testing.T) {
	t.Parallel()
	env := services(t)["panoptes"].Environment
	for _, name := range []string{"PANOPTES_HISTORY_KEPT", "PANOPTES_ALERTS_KEPT_DAYS", "PANOPTES_TRENDS_KEPT_DAYS", "PANOPTES_TRENDS_EVERY"} {
		if want := "${" + name + ":-}"; env[name] != want {
			t.Errorf("%s is %q in the service, want %q", name, env[name], want)
		}
	}
}

// docs/scripts.md says that a server can be set up with other numbers than these.
func TestLimitsOfSearchesAndExportsAreSettings(t *testing.T) {
	t.Parallel()
	env := services(t)["panoptes"].Environment
	for _, name := range []string{"PANOPTES_SEARCH_WINDOW_DAYS", "PANOPTES_EXPORT_DEVICES"} {
		if want := "${" + name + ":-}"; env[name] != want {
			t.Errorf("%s is %q in the service, want %q", name, env[name], want)
		}
	}
}

// Behind a reverse proxy, everybody would share one limit for wrong passwords without this.
func TestProxiesAreASetting(t *testing.T) {
	t.Parallel()
	if got := services(t)["panoptes"].Environment["PANOPTES_API_PROXIES"]; got != "${PANOPTES_API_PROXIES:-}" {
		t.Errorf("PANOPTES_API_PROXIES is %q in the service", got)
	}
}

// The decoder's seccomp filter leaves out syscalls that ffmpeg doesn't need.
func TestDecoderSeccomp(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("seccomp/decoder.json")
	if err != nil {
		t.Fatal(err)
	}
	var profile struct {
		Syscalls []struct {
			Names  []string
			Action string
			Args   []struct{}
		}
	}
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]int{}
	for _, rule := range profile.Syscalls {
		if rule.Action != "SCMP_ACT_ALLOW" {
			continue
		}
		for _, name := range rule.Names {
			allowed[name] = len(rule.Args)
		}
	}
	for _, unneeded := range []string{
		"ioctl", "fork", "vfork", "ftruncate", "fsync", "fdatasync", "getxattr", "fgetxattr", "listxattr",
		"timer_create", "eventfd", "execveat", "capget", "sched_setaffinity", "mlock", "setpriority", "socket",
	} {
		if _, ok := allowed[unneeded]; ok {
			t.Errorf("decoder seccomp still allows %s", unneeded)
		}
	}
	// Without the first, Docker can't start the container, and without the second, Go's runtime ends when it does.
	for _, needed := range []string{"fstatfs", "eventfd2"} {
		if _, ok := allowed[needed]; !ok {
			t.Errorf("decoder seccomp doesn't allow %s, and the decoder can't start", needed)
		}
	}
	for _, guarded := range []string{"prlimit64", "mmap", "clone"} {
		if args, ok := allowed[guarded]; !ok || args == 0 {
			t.Errorf("decoder seccomp doesn't guard %s", guarded)
		}
	}
}

// The switches of an installation reach panoptes, and stay off by default.
func TestSwitchesArePassedThrough(t *testing.T) {
	t.Parallel()
	env := services(t)["panoptes"].Environment
	for _, name := range []string{"PANOPTES_VNC_PICTURES", "PANOPTES_CAMERA_PICTURES", "PANOPTES_GEAR_READS_ITSELF"} {
		if want := "${" + name + ":-0}"; env[name] != want {
			t.Errorf("%s is %q in panoptes, want %q", name, env[name], want)
		}
	}
}

// The guide sends people to the list at the top of compose.yaml for all settings.
func TestSettingsAreListed(t *testing.T) {
	t.Parallel()
	// These are setup.sh's and restore.sh's to write, and COMPOSE_PROFILES is Docker's.
	used := map[string]bool{"PANOPTES_MGMT_ADDR": true, "PANOPTES_MGMT_HOST": true, "PANOPTES_SECRETS_DIR": true, "PANOPTES_SEARCH_REBUILD": true, "PANOPTES_RESTORE_PENDING": true, "COMPOSE_PROFILES": true}
	listed := maps.Clone(used)
	for path := range load(t) {
		for _, m := range regexp.MustCompile(`\$\{([A-Z_]+)`).FindAllStringSubmatch(read(t, path), -1) {
			used[m[1]] = true
		}
	}
	// An entry can be about several, as in "A, B and C  what they do".
	for _, m := range regexp.MustCompile(`(?m)^#   ([A-Z_]{4,}(?:(?:, | and )[A-Z_]{4,})*) `).FindAllStringSubmatch(read(t, "compose.yaml"), -1) {
		for _, name := range regexp.MustCompile(`[A-Z_]{4,}`).FindAllString(m[1], -1) {
			listed[name] = true
		}
	}
	if diff := cmp.Diff(listed, used); diff != "" {
		t.Errorf("the list at the top of compose.yaml has others than the files use (-listed +used):\n%s", diff)
	}
}

// An alert that says to raise a setting is no help if the setting never gets to the program.
func TestSettingsInAlertsArePassedThrough(t *testing.T) {
	t.Parallel()
	env := services(t)["panoptes"].Environment
	names := regexp.MustCompile(`PANOPTES_[A-Z_]+`).FindAllString(read(t, "../../internal/notifier/trouble.go"), -1)
	if len(names) == 0 {
		t.Error("no alert names a setting any more, so this test can go")
	}
	for _, name := range names {
		if want := "${" + name + ":-}"; env[name] != want {
			t.Errorf("%s is %q in panoptes, want %q", name, env[name], want)
		}
	}
}

// People open their firewall by these, and trust that there are no others.
func TestWhereVulndataConnectsIsSaid(t *testing.T) {
	t.Parallel()
	hosts := regexp.MustCompile(`URL += "https://([^/"]+)`).FindAllStringSubmatch(read(t, "../../internal/vulns/feed/client.go"), -1)
	if len(hosts) == 0 {
		t.Error("client.go names no hosts")
	}
	for _, path := range []string{"vulndata.yaml", "../../docs/install.md"} {
		for _, h := range hosts {
			if !strings.Contains(read(t, path), h[1]) {
				t.Errorf("%s doesn't say that vulndata connects to %s", path, h[1])
			}
		}
	}
}

// Docker hands whatever a container says to the log driver of the host, unless the container has one of its own. That can be a log server,
// and what the scripts run by themselves says keys, and whole backups.
func TestScriptsKeepKeysOutOfTheHostsLog(t *testing.T) {
	t.Parallel()
	runs := 0
	for _, name := range []string{"backup.sh", "common.sh", "restore.sh", "setup.sh", "upgrade.sh"} {
		script, err := os.ReadFile(name) //nolint:gosec // our own files
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(string(script)) {
			if !strings.Contains(line, "docker run ") || strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			runs++
			if !strings.Contains(line, "--log-driver none") {
				t.Errorf("%s has a container whose output goes to the host's log: %s", name, strings.TrimSpace(line))
			}
		}
	}
	if runs == 0 {
		t.Error("no script starts a container by itself any more, so this test looks at nothing")
	}
}
