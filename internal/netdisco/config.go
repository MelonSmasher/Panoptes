package netdisco

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

const (
	maxCredentials = 1000
	// maxNodes is how many values are looked at in all. An alias counts each time that it's used, so
	// a small file can't stand for a huge one.
	maxNodes = 200_000
)

// config is what matters here of NetDisco's configuration.
type config struct {
	credentials []*credential
	groups      map[string]acl
	// settings are the lists that say which devices NetDisco leaves alone, or reads in one way only.
	settings map[string]acl
	ports    []portRule
	secrets  map[string]bool // every community string and passphrase
	steps    int             // how many rules are looked at for all devices together
	own      int             // and for a device whose credential the list says
}

type portRule struct {
	port uint32
	acl  acl
}

// credential is one way to read devices. config.name is what people see of it.
type credential struct {
	number int // its place among all, from 1
	same   int // the number of the first one that says the same
	// tag is what NetDisco calls it. If it's a community string and nothing else, that's its tag.
	tag      string
	access   *apiv1.SnmpAccess
	only, no acl
	// what describes it, unless it's a user.
	what string
	// problem says why it can't be taken over.
	problem string
	// reads is whether NetDisco reads devices with it over SNMP.
	reads bool
}

// lists are the settings that are access control lists, and matter here.
var lists = []string{"devices_only", "devices_no", "discover_only", "discover_no", "snmpforce_v1", "snmpforce_v2", "snmpforce_v3"}

var lineNumber = regexp.MustCompile(`\bline (\d+)\b`)

// parseConfig reads a deployment.yml. An error never has a value from the file in it, because that
// could be a password.
func parseConfig(data []byte) (*config, error) {
	var doc, more yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	err := decoder.Decode(&doc)
	if err != nil && !errors.Is(err, io.EOF) {
		where := ""
		if m := lineNumber.FindStringSubmatch(err.Error()); m != nil {
			where = " around line " + m[1]
		}
		return nil, fmt.Errorf("the configuration isn't readable as YAML%s", where)
	}
	if err := decoder.Decode(&more); !errors.Is(err, io.EOF) {
		return nil, errors.New("the configuration has more than one YAML document in it")
	}
	r := &reader{left: maxNodes}
	c := &config{groups: map[string]acl{}, steps: maxSteps, own: maxOwnSteps, settings: map[string]acl{}, secrets: map[string]bool{}}
	root := &doc
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		root = doc.Content[0]
	}
	top := r.mapping(root)
	if top == nil {
		return nil, errors.New("the configuration has no settings in it; is it NetDisco's deployment.yml?")
	}
	for name, n := range r.mapping(top["host_groups"]) {
		c.groups[name] = r.acl(n)
	}
	for _, name := range lists {
		c.settings[name] = r.acl(top[name])
	}
	for port, n := range r.mapping(top["snmp_remoteport"]) {
		var p uint32
		if _, err := fmt.Sscanf(port, "%d", &p); err == nil && p > 0 && p < 1<<16 {
			c.ports = append(c.ports, portRule{p, r.acl(n)})
		}
	}
	slices.SortFunc(c.ports, func(a, b portRule) int { return int(a.port) - int(b.port) })
	if err := c.readCredentials(r, top); err != nil {
		return nil, err
	}
	if r.left <= 0 {
		return nil, errors.New("the configuration is too large, or its aliases make it so")
	}
	return c, nil
}

// readCredentials puts them in the order that NetDisco tries them in.
func (c *config) readCredentials(r *reader, top map[string]*yaml.Node) error {
	auth, older := r.list(top["device_auth"]), r.list(top["snmp_auth"])
	if len(auth) > 0 && len(older) > 0 {
		return errors.New("the configuration has both device_auth and snmp_auth, and NetDisco doesn't start with that; remove the one that isn't used")
	}
	for _, n := range append(auth, older...) {
		c.addStanza(r, n)
	}
	for range r.list(top["sshcollector"]) {
		c.add(&credential{what: "a login for SSH", problem: notSNMP})
	}
	for _, n := range r.list(top["community"]) {
		tag, _ := r.text(n) // as for one in device_auth that's nothing else
		c.addCommunity(r, &credential{reads: true, tag: tag}, n)
	}
	for _, n := range r.list(top["community_rw"]) {
		c.addCommunity(r, &credential{problem: onlyWrites}, n)
	}
	if len(c.credentials) > maxCredentials {
		return fmt.Errorf("the configuration has more than %d credentials", maxCredentials)
	}
	first := map[string]int{}
	for _, cr := range c.credentials {
		says, err := proto.MarshalOptions{Deterministic: true}.Marshal(cr.access)
		if err != nil {
			return errors.New("a credential in the configuration isn't UTF-8") // which can't be, in YAML
		}
		if first[string(says)] == 0 {
			first[string(says)] = cr.number
		}
		cr.same = first[string(says)]
	}
	return nil
}

const (
	notSNMP    = "it isn't for SNMP, and Panoptes reads switches over nothing else"
	onlyWrites = "it's for writing, and Panoptes only reads"
	odd        = "it isn't written in a way that this understands"
)

func (c *config) add(cr *credential) {
	cr.number = len(c.credentials) + 1
	c.credentials = append(c.credentials, cr)
}

func (c *config) addCommunity(r *reader, cr *credential, n *yaml.Node) {
	community, ok := r.text(n)
	cr.what = "SNMPv2c, a community string"
	if !ok || community == "" {
		cr.problem = odd
	}
	c.secret(community)
	cr.access = &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_Community_{Community: &apiv1.SnmpAccess_Community{Community: community}}}
	c.add(cr)
}

func (c *config) secret(s string) {
	if s != "" {
		c.secrets[s] = true
	}
}

func (c *config) addStanza(r *reader, n *yaml.Node) {
	stanza, tag := r.mapping(n), ""
	if stanza == nil {
		c.add(&credential{what: "an entry", problem: odd})
		return
	}
	if len(stanza) == 1 { // the old way: - tag: {the rest}
		for key, inner := range stanza {
			if key == "community" { // it's a community string and nothing else, and that's its tag
				tag, _ = r.text(inner)
			} else if m := r.mapping(inner); m != nil {
				stanza, tag = m, key
			}
		}
	}
	if own, _ := r.text(stanza["tag"]); own != "" {
		tag = own
	}
	cr := &credential{tag: tag, only: r.acl(stanza["only"]), no: r.acl(stanza["no"]), reads: true}
	if read, ok := stanza["read"]; ok && !r.truth(read) {
		cr.reads, cr.problem = false, onlyWrites
	}
	driver, _ := r.text(stanza["driver"])
	switch _, isUser := stanza["user"]; {
	case driver != "" && driver != "snmp", stanza["community"] == nil && !isUser:
		for _, name := range []string{"password", "pass", "enable_password"} {
			password, _ := r.text(stanza[name])
			c.secret(password)
		}
		cr.what, cr.problem, cr.reads = "a login", notSNMP, false
		c.add(cr)
	case stanza["community"] != nil:
		c.addCommunity(r, cr, stanza["community"])
	default:
		c.addUser(r, cr, stanza)
	}
}

// What NetDisco, or rather Net-SNMP, calls the protocols of SNMPv3, without hyphens.
var (
	authNames = map[string]string{"MD5": "md5", "SHA": "sha1", "SHA1": "sha1", "SHA224": "sha224", "SHA256": "sha256", "SHA384": "sha384", "SHA512": "sha512"}
	privNames = map[string]string{
		"DES": "des", "AES": "aes128", "AES128": "aes128", "AES192": "aes192", "AES256": "aes256", "AES192C": "aes192-cisco", "AES256C": "aes256-cisco",
	}
)

func (c *config) addUser(r *reader, cr *credential, stanza map[string]*yaml.Node) {
	name, ok := r.text(stanza["user"])
	auth, priv := r.mapping(stanza["auth"]), r.mapping(stanza["priv"])
	protocol := func(m map[string]*yaml.Node, usual string) string {
		p, good := r.text(m["proto"])
		if ok = ok && good; p == "" {
			p = usual
		}
		return strings.ReplaceAll(strings.ToUpper(p), "-", "")
	}
	passphrase := func(m map[string]*yaml.Node) string {
		p, good := r.text(m["pass"])
		ok = ok && good
		c.secret(p)
		return p
	}
	user := &apiv1.SnmpAccess_User{Name: name, AuthPassphrase: passphrase(auth), PrivPassphrase: passphrase(priv), PrivProtocol: "none"}
	user.AuthProtocol = authNames[protocol(auth, "MD5")]
	if user.GetPrivPassphrase() != "" {
		user.PrivProtocol = privNames[protocol(priv, "DES")]
	}
	switch {
	case cr.problem != "":
	case !ok || name == "":
		cr.problem = odd
	case user.GetAuthPassphrase() == "":
		cr.problem = "it has no authentication, so anybody could answer in place of the switch"
	case user.GetAuthProtocol() == "":
		cr.problem = "Panoptes doesn't know its protocol for authentication"
	case user.GetPrivProtocol() == "":
		cr.problem = "Panoptes doesn't know its protocol for encryption"
	}
	cr.access = &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_User_{User: user}}
	c.add(cr)
}

// name is what the credential is called in what people see. The name of its user and NetDisco's tag
// are part of that, unless there's a secret in them.
func (c *config) name(cr *credential) string {
	name := cr.what
	if user := cr.access.GetUser(); user != nil {
		name = "SNMPv3, a user"
		if c.shown(user.GetName()) {
			name = "SNMPv3, user " + clean(user.GetName(), 32)
		}
		if auth, priv := user.GetAuthProtocol(), user.GetPrivProtocol(); cr.problem == "" && priv == "none" {
			name += ", " + auth + " without encryption"
		} else if cr.problem == "" {
			name += ", " + auth + " and " + priv
		}
	}
	if c.shown(cr.tag) {
		name += " (" + clean(cr.tag, 40) + ")"
	}
	return name
}

// shown is whether people may see a text from the configuration.
func (c *config) shown(s string) bool {
	for secret := range c.secrets {
		if strings.Contains(s, secret) {
			return false
		}
	}
	return clean(s, 1) != ""
}

// reader reads values from YAML. It follows aliases, and gives up once it has looked at too many
// values: then it finds nothing more, and left is 0.
type reader struct{ left int }

func (r *reader) value(n *yaml.Node) *yaml.Node {
	for n != nil {
		if r.left <= 0 {
			return nil
		}
		r.left--
		if n.Kind != yaml.AliasNode {
			return n
		}
		n = n.Alias
	}
	return nil
}

// mapping returns nil if it isn't one. If a key is there twice, the last one counts, as in NetDisco.
func (r *reader) mapping(n *yaml.Node) map[string]*yaml.Node {
	if n = r.value(n); n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	out := map[string]*yaml.Node{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, ok := r.text(n.Content[i])
		if value := r.value(n.Content[i+1]); ok && value != nil {
			out[key] = value
		}
	}
	return out
}

// list returns what's in a list. A single value is a list of one, and nothing is an empty one.
func (r *reader) list(n *yaml.Node) []*yaml.Node {
	n = r.value(n)
	switch {
	case n == nil || n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null":
		return nil
	case n.Kind != yaml.SequenceNode:
		return []*yaml.Node{n}
	}
	var out []*yaml.Node
	for _, item := range n.Content {
		if item = r.value(item); item != nil {
			out = append(out, item)
		}
	}
	return out
}

// text returns a value as it's written, such as "0123" for 0123. Nothing at all is "". It's not ok
// for anything but text, numbers and the like: Perl's tags stand for things that only Perl knows.
func (r *reader) text(n *yaml.Node) (s string, ok bool) {
	if n = r.value(n); n == nil {
		return "", true
	}
	if n.Kind != yaml.ScalarNode {
		return "", false
	}
	switch n.ShortTag() {
	case "!!null":
		return "", true
	case "!!str", "!!int", "!!float", "!!bool", "!!timestamp":
		return n.Value, true
	}
	return "", false
}

func (r *reader) truth(n *yaml.Node) bool {
	s, ok := r.text(n)
	return ok && !slices.Contains([]string{"", "0", "false", "no", "off"}, strings.ToLower(s))
}
