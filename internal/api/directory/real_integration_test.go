//go:build integration

package directory

import (
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// Real servers. ../testdata/directories/test.sh starts them and runs this.
func TestIntegrationRealDirectories(t *testing.T) {
	file := os.Getenv("PANOPTES_TEST_DIRECTORIES")
	if file == "" {
		t.Skip("PANOPTES_TEST_DIRECTORIES isn't set. testdata/directories/test.sh starts two for this")
	}
	ca, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		settings Settings
		blind    string // an account that may sign in, and sees nothing
		people   People
		lockout  Lockout
		wrong    uint32
	}{
		{Settings{Kind: ActiveDirectory, Servers: []string{"samba"}, BindDN: "CN=reader,CN=Users,DC=example,DC=test", Base: "OU=Staff,DC=example,DC=test", Domain: "EXAMPLE"}, "",
			People{Found: 5}, Lockout{true, 5, 15 * time.Minute}, 0x52e},
		{Settings{Kind: OpenLDAP, Servers: []string{"openldap"}, BindDN: "cn=reader,dc=example,dc=test", Base: "ou=people,dc=example,dc=test"}, "cn=blind,dc=example,dc=test",
			// Only Kim is locked for good. None of the passwords was changed since they were loaded.
			People{Found: 4, WithoutState: 3, WithoutChange: 4}, Lockout{}, 0},
	} {
		t.Run(string(tt.settings.Kind), func(t *testing.T) {
			tt.settings.CA = string(ca)
			var root string
			for _, start := range []bool{false, true} {
				tt.settings.StartTLS = start
				clean, err := tt.settings.Clean()
				if err != nil {
					t.Fatal(err)
				}
				d := New(clean, secret, guard(t))
				var s *Session
				for began := time.Now(); ; time.Sleep(time.Second) {
					if s, err = d.Connect(t.Context(), ""); err == nil {
						break
					}
					if time.Since(began) > 90*time.Second {
						t.Fatalf("StartTLS %t: %v, %v", start, err, cause(err))
					}
				}
				defer s.Close()
				if err := s.SignIn(); err != nil {
					t.Fatalf("StartTLS %t: %v, %v", start, err, cause(err))
				}
				id, err := s.Root(t.Context())
				if err != nil || len(id) != 36 || root != "" && id != root {
					t.Errorf("the directory is %q, and was %q, %v, %v", id, root, err, cause(err))
				}
				root = id
				if p, err := s.Look(t.Context()); err != nil || p != tt.people {
					t.Errorf("there are %+v, %v, want %+v", p, err, tt.people)
				}
				if l, err := s.Lockout(t.Context()); err != nil || l != tt.lockout {
					t.Errorf("wrong passwords: %+v, %v, want %+v", l, err, tt.lockout)
				}
				t.Logf("StartTLS %t: the directory is %s", start, id)
			}
			ask := func(account, password string) *Session {
				settings := tt.settings
				settings.BindDN = account
				s, err := New(settings, password, guard(t)).Connect(t.Context(), "")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(s.Close)
				return s
			}
			reader := ask(tt.settings.BindDN, secret)
			people(t, reader)
			groups(t, reader)
			computers(t, tt.settings, tt.blind)
			err := ask(tt.settings.BindDN, "a wrong one").SignIn()
			if e, ok := err.(*Error); !ok || e.Why != Refused || e.Code != tt.wrong { //nolint:errorlint // it's never wrapped
				t.Errorf("a wrong password: %v, %v", err, cause(err))
			}
			// Nobody has signed in on this one.
			if p, err := ask(tt.settings.BindDN, secret).Look(t.Context()); err == nil && p.Found > 0 {
				t.Errorf("a stranger sees %+v", p)
			}
			if tt.blind != "" {
				s := ask(tt.blind, secret)
				if err := s.SignIn(); err != nil {
					t.Fatal(err)
				}
				if p, err := s.Look(t.Context()); err == nil && p.Found > 0 {
					t.Errorf("an account without rights sees %+v", p)
				}
			}
		})
	}
}

// groups asks who's in which.
func groups(t *testing.T, s *Session) {
	t.Helper()
	ctx, ad := t.Context(), s.d.Kind == ActiveDirectory
	ids, names := map[string]string{}, []string{"Inner", "Outer", "Other"}
	if ad {
		names = append(names, "Domain Users")
	} else {
		names = append(names, "Deep5", "Deep6")
	}
	var all []string
	for _, name := range names {
		g, err := s.FindGroup(ctx, strings.ToLower(name))
		if err != nil || g.Name != name {
			t.Fatalf("%s is %+v, %v, %v", name, g, err, cause(err))
		}
		ids[g.ID] = name
		if again, err := s.GroupByID(ctx, g.ID); err != nil || *again != *g {
			t.Errorf("%s by its ID is %+v, %v, %v", name, again, err, cause(err))
		}
		all = append(all, g.ID)
	}
	for typed, why := range map[string]Why{"nobody": NoEntry, "*": NoEntry, "In*": NoEntry, "": NoEntry, "sam": NoEntry, "cn=nobody,dc=example,dc=test": NoEntry} {
		if g, err := s.FindGroup(ctx, typed); WhyOf(err) != why {
			t.Errorf("%q finds the group %+v, %v", typed, g, err)
		}
	}
	dn := "cn=Inner,dc=example,dc=test"
	if ad {
		dn = "CN=Inner,CN=Users,DC=example,DC=test"
		if g, err := s.FindGroup(ctx, "Mail"); WhyOf(err) != OnlyMail {
			t.Errorf("a group for mail is %+v, %v", g, err)
		}
	}
	if g, err := s.FindGroup(ctx, dn); err != nil || ids[g.ID] != "Inner" {
		t.Errorf("by its whole name, it's %+v, %v", g, err)
	}
	for name, want := range map[string][2]string{"sam": {"Domain Users Inner Outer", "Inner Outer"}, "robin": {"Domain Users Other", "Deep5 Other"}, "must": {"Domain Users", ""}} {
		p, err := s.Find(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		in, err := s.In(ctx, p, all)
		var got []string
		for _, id := range in {
			got = append(got, ids[id])
		}
		slices.Sort(got)
		i := 1
		if ad {
			i = 0
		}
		if err != nil || strings.Join(got, " ") != want[i] {
			t.Errorf("%s is in %q, %v, %v, want %q", name, got, err, cause(err), want[i])
		}
	}
}

// people signs people in, as the page does.
func people(t *testing.T, s *Session) {
	t.Helper()
	ctx, ad := t.Context(), s.d.Kind == ActiveDirectory
	if err := s.SignIn(); err != nil {
		t.Fatal(err)
	}
	sam, err := s.Find(ctx, " SAM ")
	if err != nil {
		t.Fatalf("Sam: %v, %v", err, cause(err))
	}
	if sam.Username != "sam" || sam.Off || !sam.Known || len(sam.ID) != 36 {
		t.Errorf("Sam is %+v", sam)
	}
	if again, err := s.ByID(ctx, sam.ID); err != nil || *again != *sam {
		t.Errorf("by the ID, it's %+v, %v, %v", again, err, cause(err))
	}
	if err := s.Prove(ctx, sam, secret); err != nil {
		t.Errorf("the right password: %v, %v", err, cause(err))
	}
	for _, wrong := range []string{"", "x", secret + " ", secret + "\x00", strings.Repeat("x", maxPassword+1)} {
		if err := s.Prove(ctx, sam, wrong); WhyOf(err) != Refused {
			t.Errorf("the password %.20q: %v", wrong, err)
		}
	}
	for _, name := range []string{"", "nobody", "*", "sa*", "sam)(uid=*", `sam\2a`, "sam\x00", `OTHER\sam`, "reader", strings.Repeat("x", 5000)} {
		if p, err := s.Find(ctx, name); WhyOf(err) != NoEntry {
			t.Errorf("%.30q finds %+v, %v", name, p, err)
		}
	}
	kim, err := s.Find(ctx, "kim")
	if err != nil || !kim.Off {
		t.Fatalf("Kim, who's disabled, is %+v, %v", kim, err)
	}
	if err := s.Prove(ctx, kim, secret); WhyOf(err) != Refused || ad && err.(*Error).Code != 0x533 { //nolint:errorlint,forcetypeassert // it's never wrapped
		t.Errorf("Kim, with the right password: %v", err)
	}
	must, err := s.Find(ctx, "must")
	if err != nil || must.Off {
		t.Fatalf("somebody who has to change the password is %+v, %v", must, err)
	}
	if err := s.Prove(ctx, must, secret); err == nil || ad && err.(*Error).Code != 0x773 || !ad && WhyOf(err) != MustChange { //nolint:errorlint,forcetypeassert // the same
		t.Errorf("a password that has to be changed: %v, %v", err, cause(err))
	}
	if _, err := s.ByID(ctx, "00000000-0000-0000-0000-000000000001"); WhyOf(err) != NoEntry {
		t.Errorf("an ID of nobody's: %v", err)
	}
	if ok, err := s.AnybodyElse(ctx, sam.ID); err != nil || !ok {
		t.Errorf("nobody but Sam: %v, %v", ok, err)
	}
	if ad {
		for _, name := range []string{`example\sam`, "sam@example.test"} {
			if p, err := s.Find(ctx, name); err != nil || p.ID != sam.ID {
				t.Errorf("%s is %+v, %v", name, p, err)
			}
		}
		if gone, err := s.Find(ctx, "expired"); err != nil || !gone.Off {
			t.Errorf("somebody whose account has expired is %+v, %v", gone, err)
		}
		if sam.Changed.IsZero() || time.Since(sam.Changed) > time.Hour || time.Since(sam.Changed) < -time.Minute {
			t.Errorf("Sam's password was changed %v", sam.Changed)
		}
	}
}

// computers reads real computer objects from Samba AD DC, and verifies OpenLDAP returns Unsupported.
func computers(t *testing.T, base Settings, _ string) {
	t.Helper()
	ctx, ad := t.Context(), base.Kind == ActiveDirectory

	open := func(override func(*Settings), password string) *Session {
		t.Helper()
		s := base
		if override != nil {
			override(&s)
		}
		clean, err := s.Clean()
		if err != nil {
			t.Fatal(err)
		}
		sess, err := New(clean, password, guard(t)).Connect(ctx, "")
		if err != nil {
			t.Fatalf("connect: %v, %v", err, cause(err))
		}
		t.Cleanup(sess.Close)
		if err := sess.SignIn(); err != nil {
			t.Fatalf("sign in: %v, %v", err, cause(err))
		}
		return sess
	}

	// Wrong certificate must fail before binding against the real server (LDAPS and StartTLS).
	_, otherCA := authority(t, "other.example.test", time.Now().Add(time.Hour))
	for _, start := range []bool{false, true} {
		badCert := base
		badCert.StartTLS = start
		badCert.CA = otherCA
		if _, err := New(badCert, secret, guard(t)).Connect(ctx, ""); WhyOf(err) != UnknownCA {
			t.Errorf("wrong CA against real %s (StartTLS=%t): got %v (%v), want UnknownCA", base.Kind, start, err, cause(err))
		}
	}

	if !ad {
		sess := open(nil, secret)
		if _, err := sess.ReadComputers(ctx, ComputerOptions{Pause: -1}, nil); WhyOf(err) != Unsupported {
			t.Errorf("%s ReadComputers: got %v, want Unsupported", base.Kind, err)
		}
		return
	}

	for _, start := range []bool{false, true} {
		sess := open(func(s *Settings) {
			s.StartTLS = start
			s.Base = "OU=Workstations,DC=example,DC=test"
		}, secret)
		byCN := map[string]Computer{}
		read, err := sess.ReadComputers(ctx, ComputerOptions{PageSize: 2, Pause: -1}, func(c Computer) error {
			byCN[strings.ToLower(c.CN)] = c
			return nil
		})
		if err != nil {
			t.Fatalf("StartTLS=%t ReadComputers: %v (%v)", start, err, cause(err))
		}
		if read.Count != 4 || read.Skipped != 0 || read.Duplicates != 0 || read.Truncated || read.Pages < 2 {
			t.Errorf("StartTLS=%t read=%+v, want 4 computers across >=2 pages", start, read)
		}
		wk := byCN["wkstn-01"]
		if len(wk.ID) != 36 || !strings.HasPrefix(wk.SID, "S-1-5-21-") || wk.HostName != "wkstn-01.example.test" ||
			strings.ToLower(wk.Account) != "wkstn-01" || wk.OS != "Windows 11 Pro" || wk.OSVersion != "10.0 (26100)" ||
			wk.LastLogon.IsZero() || wk.PwdLastSet.IsZero() || wk.Created.IsZero() || wk.Disabled {
			t.Errorf("StartTLS=%t wkstn-01=%+v", start, wk)
		}
		if srv := byCN["srv-01"]; srv.OS != "Windows Server 2025 Standard" || srv.OSVersion != "10.0 (26100)" || srv.Disabled {
			t.Errorf("StartTLS=%t srv-01=%+v", start, srv)
		}
		if old := byCN["old-pc"]; !old.Disabled || old.OS != "Windows 10 Enterprise" {
			t.Errorf("StartTLS=%t old-pc=%+v", start, old)
		}
		if weird := byCN["weird-pc"]; utf8.RuneCountInString(weird.OS) != maxOS {
			t.Errorf("StartTLS=%t weird-pc OS len=%d, want %d (%q)", start, utf8.RuneCountInString(weird.OS), maxOS, weird.OS)
		}
		limitedRead, err := sess.ReadComputers(ctx, ComputerOptions{PageSize: 2, Limit: 3, Pause: -1}, nil)
		if err != nil || limitedRead.Count != 3 || !limitedRead.Truncated {
			t.Errorf("StartTLS=%t limited read: %+v, %v", start, limitedRead, err)
		}
	}
	// The usual way: the whole domain, and a login as people know it.
	whole := base
	whole.Base, whole.BindDN = "", "reader@example.test"
	clean, err := whole.CleanForComputers()
	if err != nil {
		t.Fatal(err)
	}
	all, err := New(clean, secret, guard(t)).Connect(ctx, "")
	if err != nil {
		t.Fatalf("the whole domain: %v, %v", err, cause(err))
	}
	t.Cleanup(all.Close)
	if err := all.SignIn(); err != nil {
		t.Fatalf("a login as name@domain: %v, %v", err, cause(err))
	}
	if root, err := all.Root(ctx); err != nil || len(root) != 36 {
		t.Errorf("the whole domain is %q, %v", root, err)
	}
	found := map[string]bool{}
	var list []Computer
	read, err := all.ReadComputers(ctx, ComputerOptions{PageSize: 2, Pause: -1}, func(c Computer) error {
		list = append(list, c)
		found[strings.ToLower(c.CN)] = true
		return nil
	})
	// The four of the test, and the domain controller itself, which is in another place.
	if err != nil || read.Count != 5 || read.InvalidSkipped != 0 || read.Truncated || !found["wkstn-01"] || !found["old-pc"] {
		t.Errorf("the whole domain: %+v, %v, %v", read, found, err)
	}
	// People by their permanent IDs, among them Sam, whose department is known. The groups have such IDs, too, and aren't people.
	var ids []string
	for n := range 100 {
		ids = append(ids, DomainOf(list)+"-"+strconv.Itoa(1100+n))
	}
	ids = append(ids, "S-1-5-21-1-2-3-1100") // another domain's
	var asked int
	sams := 0
	if err := all.ReadPeople(ctx, ids, 0, func(some []string, people []KnownPerson) error {
		asked += len(some)
		for _, p := range people {
			if p.FullName == "Inner" || p.FullName == "Outer" {
				t.Errorf("a group is a person: %+v", p)
			}
			if p.FullName == "Sam Rivers" && p.Department == "Library" {
				sams++
			}
		}
		return nil
	}); err != nil || asked != len(ids) || sams != 1 {
		t.Errorf("asked about %d of %d, Sam was there %d times, %v", asked, len(ids), sams, err)
	}
	missing := open(func(s *Settings) { s.Base = "OU=Missing,DC=example,DC=test" }, secret)
	if _, err := missing.ReadComputers(ctx, ComputerOptions{Pause: -1}, nil); WhyOf(err) != WrongBase {
		t.Errorf("missing OU: got %v, want WrongBase", err)
	}
}
