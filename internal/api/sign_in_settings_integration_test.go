//go:build integration

package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

func (b *browser) signInSettings() apiv1connect.SignInSettingsServiceClient {
	return apiv1connect.NewSignInSettingsServiceClient(b, b.f.web.URL)
}

func ldapSettings(name string, servers ...string) *apiv1.SignInDraftSettings {
	return &apiv1.SignInDraftSettings{Name: name, Kind: &apiv1.SignInDraftSettings_Ldap{Ldap: &apiv1.LdapSettings{
		Directory: apiv1.LdapSettings_KIND_OPENLDAP, Servers: servers, ServiceAccount: "cn=reader,dc=example,dc=com", Base: "dc=example,dc=com",
	}}}
}

const readersPassword = "a password for reading"

// aDirectory is an LDAP server that does what a test wants, over TLS. The hostile ones are in package directory, and
// the real ones in testdata.
type aDirectory struct {
	server, ca string
	mu         sync.Mutex
	binds      int
	// proofs are how often somebody else than the service account has signed in, or tried to.
	proofs int
	during func() // before it answers a search
	// reader is the service account's password, and root the directory's own ID.
	reader, root string
	people       map[string]*entry // by ID
	// down means that it takes no connections, and blind that the service account sees nobody.
	down, blind bool
	slow        time.Duration // before it answers a password
	drops       bool          // it hangs up instead
	// groups are by ID. hidden means that the service account doesn't get to see who's in them.
	groups map[string]*aGroup
	hidden bool
}

type aGroup struct {
	name    string
	members []string // distinguished names
	hidden  bool     // nobody may read who's in it
}

// entry is somebody in it.
type entry struct {
	uid, password string
	disabled      bool
	changed       time.Time
}

// set changes something about it.
func (d *aDirectory) set(change func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	change()
}

const (
	samsID   = "11111111-1111-1111-1111-111111111111"
	robinsID = "22222222-2222-2222-2222-222222222222"
	rootsID  = "00112233-4455-6677-8899-aabbccddeeff"

	samsPassword = "Sam's own password"
)

func newDirectory(t *testing.T) *aDirectory {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, DNSNames: []string{"localhost"}, NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	raw, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{raw}, PrivateKey: key}}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	d := &aDirectory{reader: readersPassword, root: rootsID, people: map[string]*entry{samsID: {uid: "sam", password: samsPassword}, robinsID: {uid: "robin", password: "Robin's"}}, server: "localhost:" + port, ca: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			d.mu.Lock()
			down := d.down
			d.mu.Unlock()
			if down {
				_ = c.Close()
				continue
			}
			go d.talk(c)
		}
	}()
	return d
}

func (d *aDirectory) talk(c net.Conn) {
	defer func() { _ = c.Close() }()
	text := func(s string) *ber.Packet {
		return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, s, "")
	}
	for {
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		send := func(op *ber.Packet) {
			m := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
			m.AppendChild(p.Children[0])
			m.AppendChild(op)
			_, _ = c.Write(m.Bytes())
		}
		result := func(tag ber.Tag, code int64) {
			r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
			r.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
			r.AppendChild(text(""))
			r.AppendChild(text("what the server says"))
			send(r)
		}
		switch op := p.Children[1]; op.Tag {
		case ldap.ApplicationBindRequest:
			dn, password := string(op.Children[1].ByteValue), op.Children[2].Data.String()
			d.mu.Lock()
			right := false
			if strings.EqualFold(strings.ReplaceAll(dn, " ", ""), "cn=reader,dc=example,dc=com") {
				d.binds++
				right = password == d.reader
			} else {
				d.proofs++
				for _, p := range d.people {
					right = right || dn == "uid="+p.uid+",dc=example,dc=com" && password == p.password && !p.disabled
				}
			}
			slow, drops := d.slow, d.drops
			d.mu.Unlock()
			time.Sleep(slow)
			if drops {
				return
			}
			if !right {
				result(ldap.ApplicationBindResponse, ldap.LDAPResultInvalidCredentials)
				continue
			}
			result(ldap.ApplicationBindResponse, 0)
		case ldap.ApplicationSearchRequest:
			d.mu.Lock()
			during := d.during
			d.mu.Unlock()
			if during != nil {
				during()
			}
			entry := func(dn string, has map[string]string) {
				e := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
				e.AppendChild(text(dn))
				list := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
				for name, value := range has {
					one := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
					one.AppendChild(text(name))
					set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
					set.AppendChild(text(value))
					one.AppendChild(set)
					list.AppendChild(one)
				}
				e.AppendChild(list)
				send(e)
			}
			filter, _ := ldap.DecompileFilter(op.Children[6])
			d.mu.Lock()
			if scope, _ := op.Children[1].Value.(int64); scope == ldap.ScopeBaseObject {
				entry("dc=example,dc=com", map[string]string{"namingContexts": "dc=example,dc=com", "entryUUID": d.root})
			} else if strings.Contains(filter, "groupOfNames") {
				for id, g := range d.groups {
					who := g.members
					if d.hidden || g.hidden {
						who = nil
					}
					switch {
					case strings.Contains(filter, "(entryUUID="):
						if !strings.Contains(filter, "(entryUUID="+id+")") || strings.Contains(filter, "(member=*)") && len(who) == 0 {
							continue
						}
					case strings.Contains(filter, "(cn="):
						if !strings.Contains(strings.ToLower(filter), "(cn="+strings.ToLower(g.name)+")") {
							continue
						}
					case !slices.ContainsFunc(who, func(m string) bool { return strings.Contains(filter, "(member="+m+")") }):
						continue
					}
					has := map[string]string{"entryUUID": id, "cn": g.name}
					if len(who) > 0 {
						has["member"] = who[0]
					}
					entry("cn="+g.name+",dc=example,dc=com", has)
				}
			} else if strings.Contains(filter, "posixGroup") {
				if strings.Contains(filter, "(cn=unix)") {
					entry("cn=unix,dc=example,dc=com", map[string]string{"cn": "unix", "objectClass": "posixGroup"})
				}
			} else if !d.blind {
				for id, p := range d.people {
					if strings.Contains(filter, "(uid=") && !strings.Contains(strings.ToLower(filter), "(uid="+p.uid+")") || strings.Contains(filter, "(entryUUID=") && !strings.Contains(filter, "(entryUUID="+id+")") {
						continue
					}
					has := map[string]string{"entryUUID": id, "uid": p.uid, "cn": "Name of " + p.uid, "mail": p.uid + "@example.com"}
					if p.disabled {
						has["pwdAccountLockedTime"] = "000001010000Z"
					}
					if !p.changed.IsZero() {
						has["pwdChangedTime"] = p.changed.UTC().Format("20060102150405Z")
					}
					entry("uid="+p.uid+",dc=example,dc=com", has)
				}
			}
			d.mu.Unlock()
			result(ldap.ApplicationSearchResultDone, 0)
		default:
			return
		}
	}
}

func (d *aDirectory) bound() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.binds
}

func (d *aDirectory) proved() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.proofs
}

// reachesItself lets the server connect to this very host, as only a setting on it can.
func reachesItself(t *testing.T) func(*Config) {
	return func(c *Config) {
		one, err := outbound.ParseDestination("127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		if c.Outbound, err = outbound.New(outbound.Config{Allow: []outbound.Destination{one}}); err != nil {
			t.Fatal(err)
		}
	}
}

func steps(r *apiv1.TestSignInDraftResponse) string {
	var all []string
	for _, s := range r.GetSteps() {
		all = append(all, strings.ToLower(strings.TrimPrefix(s.GetOutcome().String(), "OUTCOME_"))+": "+s.GetName()+": "+s.GetText())
	}
	return strings.Join(all, "\n")
}

func TestIntegrationSignInDrafts(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	f := newFixture(t, keepsSecrets(t), reachesItself(t))
	f.organizations()
	admin := f.as("acme-admin").signInSettings()
	settings := func(edit ...func(*apiv1.LdapSettings)) *apiv1.SignInDraftSettings {
		s := ldapSettings("Directory", d.server)
		s.GetLdap().Ca = d.ca
		for _, e := range edit {
			e(s.GetLdap())
		}
		return s
	}
	refused(t, "a member", f.as("acme-member").signInSettings().GetSignInSettings, &apiv1.GetSignInSettingsRequest{}, connect.CodePermissionDenied, "")
	refused(t, "no password", admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: settings()}, connect.CodeInvalidArgument, "needs its password")
	refused(t, "no name", admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: ldapSettings("", d.server), Secret: "x"}, connect.CodeInvalidArgument, "name")
	refused(t, "no kind", admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: &apiv1.SignInDraftSettings{Name: "x"}, Secret: "x"}, connect.CodeInvalidArgument, "kind")
	refused(t, "a wrong base", admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: settings(func(s *apiv1.LdapSettings) { s.Base = "x" }), Secret: "x"}, connect.CodeInvalidArgument, "distinguished name")
	one := call(t, admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: settings(), Secret: readersPassword}).GetDraft()
	refused(t, "a name twice", admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: ldapSettings("directory", d.server), Secret: "x"}, connect.CodeAlreadyExists, "name")
	if stored := f.text(`SELECT encode(secret, 'escape') || config::text FROM sign_on_drafts`); strings.Contains(stored, readersPassword) {
		t.Error("the password is in the database")
	}
	other := f.as("other-admin").signInSettings()
	refused(t, "another organization's", other.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: one.GetDraftId(), Revision: 1}, connect.CodeNotFound, "")
	if n := len(call(t, other.GetSignInSettings, &apiv1.GetSignInSettingsRequest{}).GetDrafts()); n != 0 {
		t.Errorf("another organization sees %d", n)
	}

	r := call(t, admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: one.GetDraftId(), Revision: 1})
	if !r.GetDraft().GetPassed() || r.GetDraft().GetTestedAt() == nil || len(r.GetSteps()) != 7 || strings.Contains(steps(r), "failed") {
		t.Fatalf("a good directory:\n%s\n%v", steps(r), r.GetDraft())
	}
	if got := f.text(`SELECT directory FROM sign_on_drafts`); got != "00112233-4455-6677-8899-aabbccddeeff" {
		t.Errorf("the directory is %q", got)
	}

	update := func(revision int64, s *apiv1.SignInDraftSettings, secret *string) *apiv1.UpdateSignInDraftRequest {
		return &apiv1.UpdateSignInDraftRequest{DraftId: one.GetDraftId(), Revision: revision, Settings: s, Secret: secret}
	}
	// The password can't be sent anywhere else without typing it again, nor less safely.
	for what, edit := range map[string]func(*apiv1.LdapSettings){
		"another server":    func(s *apiv1.LdapSettings) { s.Servers = append(s.Servers, "evil.example.com") },
		"another authority": func(s *apiv1.LdapSettings) { s.Ca = "" },
		"another start":     func(s *apiv1.LdapSettings) { s.StartTls = true },
		"another account":   func(s *apiv1.LdapSettings) { s.ServiceAccount = "cn=other,dc=example,dc=com" },
	} {
		refused(t, what, admin.UpdateSignInDraft, update(1, settings(edit), nil), connect.CodeInvalidArgument, "password again")
	}
	if u := call(t, admin.UpdateSignInDraft, update(1, settings(), nil)).GetDraft(); u.GetRevision() != 1 || !u.GetPassed() {
		t.Errorf("without a change, it's %v", u)
	}
	// Any change voids the test. Whoever still looks at the old one can't undo it.
	if u := call(t, admin.UpdateSignInDraft, update(1, settings(func(s *apiv1.LdapSettings) { s.Base = "ou=people,dc=example,dc=com" }), nil)).GetDraft(); u.GetRevision() != 2 || u.GetPassed() || u.GetTestedAt() != nil {
		t.Errorf("after a change, it's %v", u)
	}
	refused(t, "an old revision", admin.UpdateSignInDraft, update(1, ldapSettings("Other", d.server), new(string)), connect.CodeAborted, "meantime")
	refused(t, "testing an old revision", admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: one.GetDraftId(), Revision: 1}, connect.CodeAborted, "meantime")

	// Somebody changes it during a test, which doesn't count then.
	d.mu.Lock()
	d.during = sync.OnceFunc(func() { f.exec(`UPDATE sign_on_drafts SET revision = 3`) })
	d.mu.Unlock()
	refused(t, "a change during the test", admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: one.GetDraftId(), Revision: 2}, connect.CodeAborted, "meantime")
	if got := f.text(`SELECT concat(passed, tested_at IS NULL) FROM sign_on_drafts`); got != "ft" {
		t.Errorf("after that, it's %s", got)
	}

	// Whoever looks at an old one doesn't delete what somebody else has made of it.
	refused(t, "deleting an old revision", admin.DeleteSignInDraft, &apiv1.DeleteSignInDraftRequest{DraftId: one.GetDraftId(), Revision: 2}, connect.CodeAborted, "meantime")
	if n := len(call(t, admin.GetSignInSettings, &apiv1.GetSignInSettingsRequest{}).GetDrafts()); n != 1 {
		t.Errorf("after that, there are %d", n)
	}
	call(t, admin.DeleteSignInDraft, &apiv1.DeleteSignInDraftRequest{DraftId: one.GetDraftId(), Revision: 3})
	refused(t, "deleting it twice", admin.DeleteSignInDraft, &apiv1.DeleteSignInDraftRequest{DraftId: one.GetDraftId(), Revision: 3}, connect.CodeNotFound, "")
	if strings.Contains(f.log.String(), readersPassword) || strings.Contains(f.log.String(), "what the server says") {
		t.Error("the log has something that it mustn't")
	}
}

// A mistyped password mustn't lock the service account, however often and in however many drafts somebody tries.
func TestIntegrationTriesOfAServiceAccount(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	base := dbtest.New(t)
	f := newFixtureOn(t, base.App, keepsSecrets(t), reachesItself(t))
	f.organizations()
	// The server itself can't change when a try was.
	owner := base.Owner(t)
	later := func(by, which string) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), `UPDATE sign_on_tries SET tried_at = tried_at - $1::interval WHERE `+which, by); err != nil {
			t.Fatal(err)
		}
	}
	admin := f.as("acme-admin").signInSettings()
	var ids []string
	for i, account := range []string{"cn=reader,dc=example,dc=com", "CN=Reader, DC=example, DC=com"} { // the same one
		s := ldapSettings([]string{"one", "two"}[i], d.server)
		s.GetLdap().Ca, s.GetLdap().ServiceAccount = d.ca, account
		ids = append(ids, call(t, admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: s, Secret: "a wrong one"}).GetDraft().GetDraftId())
	}
	// Eight at once, at two servers of ours.
	second := newFixtureOn(t, base.App, keepsSecrets(t), reachesItself(t))
	both := []apiv1connect.SignInSettingsServiceClient{admin, second.as("acme-admin").signInSettings()}
	var all sync.WaitGroup
	for i := range 8 {
		all.Go(func() {
			r, err := both[i/2%2].TestSignInDraft(t.Context(), connect.NewRequest(&apiv1.TestSignInDraftRequest{DraftId: ids[i%2], Revision: 1}))
			if err != nil {
				t.Error(err)
				return
			}
			if r.Msg.GetDraft().GetPassed() || strings.Contains(steps(r.Msg), "what the server says") {
				t.Errorf("a wrong password:\n%s", steps(r.Msg))
			}
		})
	}
	all.Wait()
	if n := d.bound(); n != mostTries {
		t.Fatalf("the directory got %d wrong passwords", n)
	}
	// One of them starts anew, and knows no more than what's in the database.
	f = newFixtureOn(t, base.App, keepsSecrets(t), reachesItself(t))
	admin = f.as("acme-admin").signInSettings()
	// How many tests there can be is another matter.
	anew := func() { later("10 minutes", "account = sha256('tests')") }
	anew()
	// The right one has to wait as well: we can't know that it's right.
	right := readersPassword
	s := ldapSettings("one", d.server)
	s.GetLdap().Ca = d.ca
	draft := call(t, admin.UpdateSignInDraft, &apiv1.UpdateSignInDraftRequest{DraftId: ids[0], Revision: 1, Settings: s, Secret: &right}).GetDraft()
	test := func() *apiv1.TestSignInDraftResponse {
		t.Helper()
		anew()
		return call(t, f.as("acme-admin").signInSettings().TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: draft.GetRevision()})
	}
	if r := test(); r.GetDraft().GetPassed() || !strings.Contains(steps(r), "Too many wrong passwords") || d.bound() != mostTries {
		t.Errorf("after three wrong ones:\n%s", steps(r))
	}
	// It has to be quiet for the whole time since the last one. That they're old by themselves isn't enough.
	later("30 minutes", "account <> sha256('tests')")
	if r := test(); d.bound() != mostTries {
		t.Errorf("after 30 minutes:\n%s", steps(r))
	}
	later("20 minutes", "account <> sha256('tests') AND try_id <> (SELECT max(try_id) FROM sign_on_tries WHERE account <> sha256('tests'))")
	if r := test(); d.bound() != mostTries {
		t.Errorf("with one that isn't old yet:\n%s", steps(r))
	}
	later("1 minute", "try_id = (SELECT max(try_id) FROM sign_on_tries WHERE account <> sha256('tests'))")
	if r := test(); !r.GetDraft().GetPassed() || d.bound() != mostTries+1 {
		t.Errorf("after 31 minutes:\n%s", steps(r))
	}
	// One that was right doesn't count. The refusals are still written down, but don't count any more either.
	if n := f.text(`SELECT string_agg(state, ' ') FROM sign_on_tries WHERE account <> sha256('tests')`); n != "refused refused refused" {
		t.Errorf("there are still %q", n)
	}
	for range 3 {
		test()
	}
	if n := d.bound(); n != mostTries+4 {
		t.Errorf("with the right password, it was asked %d times", n)
	}
	// And not as often as anybody likes: the page mustn't be a way to look around in the network.
	// The two servers count together.
	anew()
	both = []apiv1connect.SignInSettingsServiceClient{f.as("acme-admin").signInSettings(), second.as("acme-admin").signInSettings()}
	for i := 0; ; i++ {
		_, err := both[i%2].TestSignInDraft(t.Context(), connect.NewRequest(&apiv1.TestSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: draft.GetRevision()}))
		if i == 10 {
			if connect.CodeOf(err) != connect.CodeResourceExhausted {
				t.Errorf("the eleventh test: %v", err)
			}
			break
		}
		if err != nil {
			t.Fatalf("test number %d: %v", i, err)
		}
	}
}

// After a restore, nobody knows which passwords the directory has got since the backup. So it gets none until it was
// quiet for long enough, and what a test has shown doesn't count any more.
func TestIntegrationNoTriesAfterARestore(t *testing.T) {
	t.Parallel()
	d := newDirectory(t)
	base := dbtest.New(t)
	f := newFixtureOn(t, base.App, keepsSecrets(t), reachesItself(t))
	f.organizations()
	s := ldapSettings("Directory", d.server)
	s.GetLdap().Ca = d.ca
	admin := f.as("acme-admin").signInSettings()
	draft := call(t, admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: s, Secret: readersPassword}).GetDraft()
	test := func() *apiv1.TestSignInDraftResponse {
		t.Helper()
		return call(t, f.as("acme-admin").signInSettings().TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: draft.GetRevision()})
	}
	if !test().GetDraft().GetPassed() || d.bound() != 1 {
		t.Fatal("it doesn't work before")
	}
	owner := base.Owner(t)
	run := func(sql string) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	run(afterRestoring(t))
	if one := call(t, f.as("acme-admin").signInSettings().GetSignInSettings, &apiv1.GetSignInSettingsRequest{}).GetDrafts()[0]; one.GetPassed() || one.GetTestedAt() != nil {
		t.Errorf("after a restore, it's %v", one)
	}
	if r := test(); r.GetDraft().GetPassed() || !strings.Contains(steps(r), "restored from a backup") || d.bound() != 1 {
		t.Errorf("right after a restore:\n%s", steps(r))
	}
	run(`UPDATE sign_on_tries SET tried_at = tried_at - interval '30 minutes' WHERE account <> sha256('tests')`)
	if test(); d.bound() != 1 {
		t.Error("after 30 minutes, it sends a password")
	}
	run(`UPDATE sign_on_tries SET tried_at = tried_at - interval '1 minute' WHERE account <> sha256('tests')`)
	if r := test(); !r.GetDraft().GetPassed() || d.bound() != 2 {
		t.Errorf("after 31 minutes:\n%s", steps(r))
	}
	// A backup from before there was a place for that. restore.sh writes this one once all is running.
	run(`INSERT INTO restores (org_id, restored_at, backup_from) SELECT org_id, now(), now() FROM organizations`)
	if r := test(); !strings.Contains(steps(r), "restored from a backup") || d.bound() != 2 {
		t.Errorf("after restoring an old backup:\n%s", steps(r))
	}
}

// A server that nobody has told where it may go says so, and goes on.
func TestIntegrationWithoutAGuard(t *testing.T) {
	t.Parallel()
	f := newFixture(t, keepsSecrets(t), func(c *Config) { c.Outbound = nil })
	f.organizations()
	admin := f.as("acme-admin").signInSettings()
	id := call(t, admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: ldapSettings("x", "ldap.invalid"), Secret: "x"}).GetDraft().GetDraftId()
	refused(t, "testing", admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: id, Revision: 1}, connect.CodeFailedPrecondition, "isn't set up")
	call(t, admin.GetSignInSettings, &apiv1.GetSignInSettingsRequest{})
}

// Tries in the same instant at two servers of ours: if they didn't take turns, several would see the same number.
func TestIntegrationTriesInTheSameInstant(t *testing.T) {
	t.Parallel()
	base := dbtest.New(t)
	f := newFixtureOn(t, base.App)
	f.organizations()
	servers := []*Server{f.srv, newFixtureOn(t, base.App).srv}
	for n := range 8 {
		who := "somebody " + strconv.Itoa(n)
		var taken atomic.Int32
		var all sync.WaitGroup
		begin := make(chan struct{})
		for i := range 24 {
			all.Go(func() {
				<-begin
				switch _, err := servers[i%2].takeTry(t.Context(), "acme", who, mostTries, quietFor); {
				case err == nil:
					taken.Add(1)
				case connect.CodeOf(err) != connect.CodeResourceExhausted:
					t.Error(err)
				}
			})
		}
		close(begin)
		all.Wait()
		if got := taken.Load(); got != mostTries {
			t.Errorf("%s has %d tries", who, got)
		}
	}
}
