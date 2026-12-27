//go:build integration

package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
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
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/api/directory"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

func (b *browser) directoryComputers() apiv1connect.DirectoryComputersServiceClient {
	return apiv1connect.NewDirectoryComputersServiceClient(b, b.f.web.URL)
}

type mockADComputer struct {
	guid       int
	rid        uint32
	cn         string
	host       string
	os         string
	osVer      string
	disabled   bool
	lastLogon  string
	pwdLastSet string
	created    string
}

type mockADServer struct {
	server, ca string
	mu         sync.Mutex
	password   string
	computers  []mockADComputer
	refuseAll  bool
}

func startMockAD(t *testing.T, password string, list []mockADComputer) *mockADServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mock-ad"},
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	m := &mockADServer{server: "localhost:" + port, ca: ca, password: password, computers: slices.Clone(list)}

	var domainGUID [16]byte
	domainGUID[0], domainGUID[15] = 7, 9
	makeGUID := func(n int) string {
		var b [16]byte
		binary.LittleEndian.PutUint32(b[0:4], uint32(n+1)) //nolint:gosec // test
		b[15] = 0x55
		return string(b[:])
	}
	makeSID := func(rid uint32) string {
		b := make([]byte, 28)
		b[0], b[1], b[7] = 1, 5, 5
		binary.LittleEndian.PutUint32(b[8:12], 21)
		binary.LittleEndian.PutUint32(b[12:16], 100)
		binary.LittleEndian.PutUint32(b[16:20], 200)
		binary.LittleEndian.PutUint32(b[20:24], 300)
		binary.LittleEndian.PutUint32(b[24:28], rid)
		return string(b)
	}
	msg := func(id int64, op *ber.Packet) *ber.Packet {
		p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
		p.AppendChild(op)
		return p
	}
	res := func(id int64, tag ber.Tag, code uint16, cookie []byte) *ber.Packet {
		r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
		r.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), ""))
		r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		out := msg(id, r)
		if tag == ldap.ApplicationSearchResultDone && cookie != nil {
			cv := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
			cv.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 0, ""))
			cv.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(cookie), ""))
			ctrl := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
			ctrl.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, ldap.ControlTypePaging, ""))
			ctrl.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(cv.Bytes()), ""))
			ctrls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
			ctrls.AppendChild(ctrl)
			out.AppendChild(ctrls)
		}
		return out
	}
	entry := func(id int64, dn string, attrs map[string]string) *ber.Packet {
		e := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
		e.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, ""))
		list := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		for k, v := range attrs {
			one := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
			one.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, k, ""))
			set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
			set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, ""))
			one.AppendChild(set)
			list.AppendChild(one)
		}
		e.AppendChild(list)
		return msg(id, e)
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
				for {
					p, err := ber.ReadPacket(tc)
					if err != nil || len(p.Children) < 2 {
						return
					}
					id, _ := p.Children[0].Value.(int64)
					op := p.Children[1]
					var out []*ber.Packet
					switch op.Tag {
					case ldap.ApplicationBindRequest:
						pass := op.Children[2].Data.String()
						m.mu.Lock()
						ok := !m.refuseAll && pass == m.password
						m.mu.Unlock()
						if ok {
							out = []*ber.Packet{res(id, ldap.ApplicationBindResponse, 0, nil)}
						} else {
							out = []*ber.Packet{res(id, ldap.ApplicationBindResponse, ldap.LDAPResultInvalidCredentials, nil)}
						}
					case ldap.ApplicationSearchRequest:
						base := op.Children[0].Data.String()
						scope, _ := op.Children[1].Value.(int64)
						switch {
						case base == "":
							out = []*ber.Packet{
								entry(id, "", map[string]string{"defaultNamingContext": "DC=example,DC=test"}),
								res(id, ldap.ApplicationSearchResultDone, 0, nil),
							}
						case scope == ldap.ScopeBaseObject && strings.EqualFold(base, "DC=example,DC=test"):
							out = []*ber.Packet{
								entry(id, "DC=example,DC=test", map[string]string{"objectGUID": string(domainGUID[:])}),
								res(id, ldap.ApplicationSearchResultDone, 0, nil),
							}
						default:
							m.mu.Lock()
							items := slices.Clone(m.computers)
							m.mu.Unlock()
							for _, it := range items {
								uac := "4096"
								if it.disabled {
									uac = "4098"
								}
								out = append(out, entry(id, "CN="+it.cn+",OU=Workstations,DC=example,DC=test", map[string]string{
									"objectGUID":             makeGUID(it.guid),
									"objectSid":              makeSID(it.rid),
									"dNSHostName":            it.host,
									"cn":                     it.cn,
									"sAMAccountName":         it.cn + "$",
									"operatingSystem":        it.os,
									"operatingSystemVersion": it.osVer,
									"lastLogonTimestamp":     it.lastLogon,
									"pwdLastSet":             it.pwdLastSet,
									"whenCreated":            it.created,
									"userAccountControl":     uac,
								}))
							}
							out = append(out, res(id, ldap.ApplicationSearchResultDone, 0, []byte{}))
						}
					}
					for _, pkt := range out {
						if _, err := tc.Write(pkt.Bytes()); err != nil {
							return
						}
					}
				}
			}()
		}
	}()
	return m
}

func localOutbound(t *testing.T) func(*Config) {
	t.Helper()
	d, err := outbound.ParseDestination("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	g, err := outbound.New(outbound.Config{Allow: []outbound.Destination{d}})
	if err != nil {
		t.Fatal(err)
	}
	return func(c *Config) { c.Outbound = g }
}

func TestIntegrationDirectoryComputersLifecycleAndGuards(t *testing.T) {
	t.Parallel()
	ad := startMockAD(t, "reader-secret", []mockADComputer{
		{guid: 1, rid: 1101, cn: "WKSTN-01", host: "wkstn-01.example.test", os: "Windows 10 Pro", osVer: "10.0 (26100)", lastLogon: "133790000000000000", pwdLastSet: "133795000000000000", created: "20250101000000.0Z"},
		{guid: 2, rid: 1102, cn: "SRV-01", host: "srv-01.example.test", os: "Windows Server 2025 Standard", osVer: "10.0 (26100)", lastLogon: "133790000000000000", created: "20250102000000.0Z"},
		{guid: 3, rid: 1103, cn: "LTSC-01", host: "ltsc-01.example.test", os: "Windows 10 Enterprise LTSC", osVer: "10.0 (19044)", created: "20250103000000.0Z"},
		{guid: 4, rid: 1104, cn: "OLD-PC", host: "old-pc.example.test", os: "Windows 10 Enterprise", osVer: "10.0 (19045)", disabled: true},
		{guid: 5, rid: 1105, cn: "LINUX-01", host: "linux-01.example.test", os: "Ubuntu", osVer: "24.04"},
	})
	f := newFixture(t, keepsSecrets(t), localOutbound(t))
	f.networks()
	b := f.as("acme-admin")
	dc := b.directoryComputers()

	// Create source -> tests immediately, turns on right away, and schedules a read.
	createResp := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Secret: "reader-secret",
		Settings: &apiv1.DirectoryComputerSourceSettings{
			Name:           "Office AD",
			Servers:        []string{ad.server},
			Ca:             ad.ca,
			ServiceAccount: "CN=reader,DC=example,DC=test",
			Base:           "OU=Workstations,DC=example,DC=test",
		},
	})
	created := createResp.GetSource()
	if !createResp.GetPassed() || !created.GetOn() || created.GetTurnedOff() {
		t.Fatalf("new working source should pass test and turn on immediately: %+v", createResp)
	}
	// Turning off marks turned_off = true; Turn on resumes it without needing a separate Test step.
	call(t, dc.TurnOffDirectoryComputerSource, &apiv1.TurnOffDirectoryComputerSourceRequest{SourceId: created.GetSourceId()})
	turned := call(t, dc.TurnOnDirectoryComputerSource, &apiv1.TurnOnDirectoryComputerSourceRequest{
		SourceId: created.GetSourceId(), Revision: created.GetRevision(),
	}).GetSource()
	if !turned.GetOn() || turned.GetTurnedOff() {
		t.Fatalf("expected source on after TurnOn: %+v", turned)
	}
	// Advance past the 15m Read now limit from Create/TurnOn's initial read request.
	f.clock.advance(20 * time.Minute)

	readNow := func() *apiv1.DirectoryComputerSource {
		t.Helper()
		call(t, dc.ReadDirectoryComputersNow, &apiv1.ReadDirectoryComputersNowRequest{SourceId: created.GetSourceId()})
		if err := f.srv.syncDueComputerSources(t.Context()); err != nil {
			t.Fatal(err)
		}
		for _, s := range call(t, dc.ListDirectoryComputerSources, &apiv1.ListDirectoryComputerSourcesRequest{}).GetSources() {
			if s.GetSourceId() == created.GetSourceId() {
				return s
			}
		}
		t.Fatal("source not found")
		return nil
	}

	firstSrc := readNow()
	if firstSrc.GetEnabledComputers() != 4 || firstSrc.GetDisabledComputers() != 1 || firstSrc.GetLastTruncated() || firstSrc.GetDropHeldAt() != nil {
		t.Fatalf("first read: %+v", firstSrc)
	}

	// Verify searchable list, Windows 11 build parsing, LTSC edition preserved, non-Windows separated.
	list := call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: created.GetSourceId()})
	if list.GetTotal() != 5 || list.GetEnabledTotal() != 4 || list.GetDisabledTotal() != 1 || list.GetGoneTotal() != 0 || list.GetWindowsTotal() != 4 || list.GetOtherTotal() != 1 {
		t.Fatalf("counts mismatch: %+v", list)
	}
	byCN := map[string]*apiv1.DirectoryComputer{}
	for _, c := range list.GetComputers() {
		byCN[c.GetCn()] = c
	}
	if c := byCN["WKSTN-01"]; c.GetRelease() != "Windows 11 24H2" || !c.GetIsWindows() || c.GetOsChangedAt() != nil || c.GetPwdLastSetAt() == nil {
		t.Errorf("WKSTN-01 mismatch: %+v", c)
	}
	if c := byCN["SRV-01"]; c.GetRelease() != "Windows Server 2025" || !c.GetIsWindows() {
		t.Errorf("SRV-01 mismatch: %+v", c)
	}
	if c := byCN["LTSC-01"]; c.GetOs() != "Windows 10 Enterprise LTSC" || c.GetRelease() != "Windows 10 21H2" {
		t.Errorf("LTSC-01 mismatch: %+v", c)
	}
	if c := byCN["LINUX-01"]; c.GetIsWindows() || c.GetRelease() != "" || c.GetOs() != "Ubuntu" {
		t.Errorf("LINUX-01 mismatch: %+v", c)
	}

	// Search & filters.
	ltsc := call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{Search: "LTSC"})
	if ltsc.GetTotal() != 1 || ltsc.GetComputers()[0].GetCn() != "LTSC-01" {
		t.Errorf("search LTSC: %+v", ltsc)
	}
	other := call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{System: apiv1.DirectoryComputerSystemFilter_DIRECTORY_COMPUTER_SYSTEM_FILTER_OTHER})
	if other.GetTotal() != 1 || other.GetComputers()[0].GetCn() != "LINUX-01" {
		t.Errorf("filter OTHER: %+v", other)
	}

	// Change OS version on WKSTN-01 and remove OLD-PC: 1st miss does NOT mark gone, os_changed_at is recorded.
	ad.mu.Lock()
	ad.computers[0].osVer = "10.0 (26200)"
	ad.computers = slices.Delete(ad.computers, 3, 4) // drop OLD-PC
	ad.mu.Unlock()
	f.clock.advance(24 * time.Hour)
	readNow()
	after1 := call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: created.GetSourceId()})
	if after1.GetGoneTotal() != 0 {
		t.Fatalf("1st miss must not mark gone yet: gone=%d", after1.GetGoneTotal())
	}
	for _, c := range after1.GetComputers() {
		if c.GetCn() == "WKSTN-01" && (c.GetRelease() != "Windows 11 25H2" || c.GetOsChangedAt() == nil) {
			t.Errorf("expected updated release and os_changed_at: %+v", c)
		}
	}

	// 2nd complete read without OLD-PC marks it gone.
	f.clock.advance(24 * time.Hour)
	readNow()
	after2 := call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{
		SourceId: created.GetSourceId(),
		State:    apiv1.DirectoryComputerStateFilter_DIRECTORY_COMPUTER_STATE_FILTER_GONE,
	})
	if after2.GetTotal() != 1 || after2.GetComputers()[0].GetCn() != "OLD-PC" || after2.GetComputers()[0].GetGoneAt() == nil {
		t.Fatalf("expected OLD-PC marked gone after 2nd miss: %+v", after2)
	}

	// >20% and >=10 sudden-drop guard: load 12 computers, then hide 11.
	// Read 1 holds back; if they come back in between, it clears cleanly;
	// if three consecutive complete reads agree, they are marked gone automatically.
	var twelve []mockADComputer
	for i := range 12 {
		twelve = append(twelve, mockADComputer{guid: 100 + i, rid: uint32(2000 + i), cn: fmt.Sprintf("PC-%02d", i+1), host: fmt.Sprintf("pc-%02d.example.test", i+1), os: "Windows 11 Pro", osVer: "10.0 (26100)"}) //nolint:gosec // test
	}
	ad.mu.Lock()
	ad.computers = twelve
	ad.mu.Unlock()
	f.clock.advance(24 * time.Hour)
	readNow()
	// Keep only 1 of the 12 (11 missing >= 10 and > 20%).
	ad.mu.Lock()
	ad.computers = twelve[:1]
	ad.mu.Unlock()
	f.clock.advance(24 * time.Hour)
	held1 := readNow()
	if held1.GetDropHeldAt() == nil || held1.GetDropHeldReads() != 1 || held1.GetDropHeldCount() < 10 {
		t.Fatalf("expected 1st sudden-drop read to hold back: %+v", held1)
	}
	// If they come back in between, the hold resets and nothing is marked gone.
	ad.mu.Lock()
	ad.computers = twelve
	ad.mu.Unlock()
	f.clock.advance(24 * time.Hour)
	recovered := readNow()
	if recovered.GetDropHeldAt() != nil || recovered.GetDropHeldReads() != 0 {
		t.Fatalf("expected recovery to clear drop hold: %+v", recovered)
	}
	// Now disappear for three consecutive complete reads: read 1 held, read 2 held, read 3 marks them gone.
	ad.mu.Lock()
	ad.computers = twelve[:1]
	ad.mu.Unlock()
	f.clock.advance(24 * time.Hour)
	d1 := readNow()
	if d1.GetDropHeldAt() == nil || d1.GetDropHeldReads() != 1 {
		t.Fatalf("drop read 1: %+v", d1)
	}
	f.clock.advance(24 * time.Hour)
	d2 := readNow()
	if d2.GetDropHeldAt() == nil || d2.GetDropHeldReads() != 2 {
		t.Fatalf("drop read 2: %+v", d2)
	}
	f.clock.advance(24 * time.Hour)
	d3 := readNow()
	if d3.GetDropHeldAt() != nil || d3.GetDropHeldReads() != 0 || d3.GetGoneComputers() < 11 {
		t.Fatalf("expected 3rd consecutive sudden-drop read to mark missing computers gone: %+v", d3)
	}

	// UPN login (name@domain) + empty base (whole domain via defaultNamingContext) passes and turns on right away.
	dc = f.as("acme-admin").directoryComputers()
	wholeResp := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Secret: "reader-secret",
		Settings: &apiv1.DirectoryComputerSourceSettings{
			Name:           "Whole Domain AD",
			Servers:        []string{ad.server},
			Ca:             ad.ca,
			ServiceAccount: "panoptes@example.test",
			Base:           "",
		},
	})
	wholeDomain := wholeResp.GetSource()
	if !wholeResp.GetPassed() || !wholeDomain.GetOn() || wholeDomain.GetSettings().GetBase() != "" || wholeDomain.GetSettings().GetServiceAccount() != "panoptes@example.test" {
		t.Fatalf("expected UPN + empty base save to pass and turn on: %+v", wholeResp)
	}

	// Incomplete (truncated) read must never mark anything missed or gone.
	f.clock.advance(time.Hour)
	row, err := f.srv.getComputerSource(t.Context(), f.pool, "acme", created.GetSourceId())
	if err != nil {
		t.Fatal(err)
	}
	ad.mu.Lock()
	ad.computers = twelve
	ad.mu.Unlock()
	if res, err := f.srv.syncComputerSource(t.Context(), row, directory.ComputerOptions{Limit: 3, Pause: -1}); err != nil || !res.truncated {
		t.Fatalf("expected truncated sync: %+v, %v", res, err)
	}
}

func TestIntegrationDirectoryComputersReuseSignInLoginSharesPause(t *testing.T) {
	t.Parallel()
	ad := startMockAD(t, "good-secret", []mockADComputer{
		{guid: 1, rid: 1101, cn: "WKSTN-01", host: "wkstn-01.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
	})
	f := newFixture(t, keepsSecrets(t), localOutbound(t))
	f.networks()
	// Seed an Active Directory sign-in provider in sign_on_providers.
	sealed, err := f.srv.directoryBox().Seal([]byte("good-secret"), "acme", "ad-signin")
	if err != nil {
		t.Fatal(err)
	}
	cfgJSON := `{"kind":"active_directory","servers":["` + ad.server + `"],"ca":` + strconv.Quote(ad.ca) + `,"bind_dn":"CN=reader,DC=example,DC=test","base":"OU=Staff,DC=example,DC=test"}`
	f.exec(`INSERT INTO sign_on_providers (org_id, provider_id, issuer, from_files, created_at, kind, name, config, secret)
		VALUES ('acme', 'ad-signin', $4, false, $1, 'ldap', 'Office Sign-in', $2::jsonb, $3)`, noon, cfgJSON, sealed, directoryIssuer+"00000007-0000-0000-0000-000000000009")

	b := f.as("acme-admin")
	dc := b.directoryComputers()

	listed := call(t, dc.ListDirectoryComputerSources, &apiv1.ListDirectoryComputerSourcesRequest{})
	if len(listed.GetSignInDirectories()) != 1 || listed.GetSignInDirectories()[0].GetDirectoryId() != "ad-signin" {
		t.Fatalf("expected sign-in AD option: %+v", listed.GetSignInDirectories())
	}

	createdResp := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Settings: &apiv1.DirectoryComputerSourceSettings{
			Name:              "Office Computers",
			SignInDirectoryId: "ad-signin",
			ReuseLogin:        true,
			Base:              "OU=Workstations,DC=example,DC=test",
		},
	})
	src := createdResp.GetSource()
	if !createdResp.GetPassed() || !src.GetOn() {
		t.Fatalf("reused login save should pass and turn on: %+v", createdResp)
	}

	// Now simulate password rotation: AD refuses bind -> shared sign_on_providers.waits_until must be set!
	ad.mu.Lock()
	ad.refuseAll = true
	ad.mu.Unlock()
	row, err := f.srv.getComputerSource(t.Context(), f.pool, "acme", src.GetSourceId())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.syncComputerSource(t.Context(), row, directory.ComputerOptions{Pause: -1}); err != nil {
		t.Fatal(err)
	}
	var waits *time.Time
	if err := f.pool.QueryRow(t.Context(), `SELECT waits_until FROM sign_on_providers WHERE org_id = 'acme' AND provider_id = 'ad-signin'`).Scan(&waits); err != nil {
		t.Fatal(err)
	}
	if waits == nil || !waits.After(time.Now()) {
		t.Fatalf("expected shared waits_until to be set on sign_on_providers, got %v", waits)
	}
}

func TestIntegrationDirectoryComputersResealAndLostSecret(t *testing.T) {
	t.Parallel()
	ad := startMockAD(t, "reader-secret", []mockADComputer{
		{guid: 1, rid: 1101, cn: "WKSTN-01", host: "wkstn-01.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
	})
	f := newFixture(t, keepsSecrets(t), localOutbound(t))
	f.networks()
	dc := f.as("acme-admin").directoryComputers()

	created := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Secret: "reader-secret",
		Settings: &apiv1.DirectoryComputerSourceSettings{
			Name:           "Office AD",
			Servers:        []string{ad.server},
			Ca:             ad.ca,
			ServiceAccount: "CN=reader,DC=example,DC=test",
			Base:           "OU=Workstations,DC=example,DC=test",
		},
	}).GetSource()

	// Rotate PANOPTES_SECRETS_KEY with old key still present -> reseal re-encrypts secret.
	oldKey := strings.Repeat("a1", secrets.KeySize)
	newKey := strings.Repeat("b2", secrets.KeySize)
	both, err := secrets.Parse(newKey + "\n" + oldKey)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.cfg.Secrets = both
	f.srv.reseal(t.Context())

	// Drop the old key -> the resealed secret still opens and tests cleanly.
	onlyNew, err := secrets.Parse(newKey)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.cfg.Secrets = onlyNew
	f.srv.reseal(t.Context())
	listed := call(t, dc.ListDirectoryComputerSources, &apiv1.ListDirectoryComputerSourcesRequest{}).GetSources()
	if len(listed) != 1 || listed[0].GetSecretLost() {
		t.Fatalf("secret should survive key rotation after reseal: %+v", listed)
	}
	row, err := f.srv.getComputerSource(t.Context(), f.pool, "acme", created.GetSourceId())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.syncComputerSource(t.Context(), row, directory.ComputerOptions{Pause: -1}); err != nil {
		t.Fatalf("sync after reseal should pass: %v", err)
	}
	if got := call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: created.GetSourceId()}).GetTotal(); got != 1 {
		t.Fatalf("expected 1 computer after reseal sync, got %d", got)
	}

	// Switch to an unrelated key without resealing -> secret is lost, updating without a new password refuses.
	otherKey, err := secrets.Parse(strings.Repeat("c3", secrets.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	f.srv.cfg.Secrets = otherKey
	listed = call(t, dc.ListDirectoryComputerSources, &apiv1.ListDirectoryComputerSourcesRequest{}).GetSources()
	if !listed[0].GetSecretLost() {
		t.Fatalf("expected SecretLost=true under unrelated key: %+v", listed[0])
	}
	refused(t, "update with lost secret", dc.UpdateDirectoryComputerSource, &apiv1.UpdateDirectoryComputerSourceRequest{
		SourceId: created.GetSourceId(),
		Revision: created.GetRevision(),
		Settings: created.GetSettings(),
	}, connect.CodeInvalidArgument, "enter it again")
}

// pagedMockAD is an in-process TLS LDAP mock supporting RFC 2696 paging, bind counting,
// domain GUID switching, base filtering, page-2 hold/disconnect, and raw extra entries.
type pagedMockAD struct {
	server, ca string
	mu         sync.Mutex
	password   string
	domainGUID [16]byte
	computers  []mockADComputer
	extraRaw   []map[string]string
	pageSize   int
	holdPage2  bool
	dropPage2  bool
	page2Hit   chan struct{}
	page2Go    chan struct{}
	page2Once  sync.Once
	binds      atomic.Int32
	filterBase bool
	// people are a full name and a department for the last number of a permanent ID, and asked of whom of them it was asked.
	people map[uint32][2]string
	asked  []uint32
	// noPeople refuses to answer about them.
	noPeople bool
}

// ridsIn returns the last numbers of the permanent IDs that a filter names.
func ridsIn(filter *ber.Packet) (out []uint32) {
	if filter.Tag == ldap.FilterEqualityMatch && len(filter.Children) == 2 && filter.Children[0].Data.String() == "objectSid" {
		if raw := filter.Children[1].Data.Bytes(); len(raw) == 28 {
			return []uint32{binary.LittleEndian.Uint32(raw[24:])}
		}
	}
	for _, c := range filter.Children {
		out = append(out, ridsIn(c)...)
	}
	return out
}

func startPagedMockAD(t *testing.T, password string, list []mockADComputer) *pagedMockAD {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "paged-mock-ad"},
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}))
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	m := &pagedMockAD{
		server:    "localhost:" + port,
		ca:        ca,
		password:  password,
		computers: slices.Clone(list),
		page2Hit:  make(chan struct{}),
		page2Go:   make(chan struct{}),
	}
	m.domainGUID[0], m.domainGUID[15] = 7, 9

	makeGUID := func(n int) string {
		var b [16]byte
		binary.LittleEndian.PutUint32(b[0:4], uint32(n+1)) //nolint:gosec // test
		b[15] = 0x55
		return string(b[:])
	}
	makeSID := func(rid uint32) string {
		b := make([]byte, 28)
		b[0], b[1], b[7] = 1, 5, 5
		binary.LittleEndian.PutUint32(b[8:12], 21)
		binary.LittleEndian.PutUint32(b[12:16], 100)
		binary.LittleEndian.PutUint32(b[16:20], 200)
		binary.LittleEndian.PutUint32(b[20:24], 300)
		binary.LittleEndian.PutUint32(b[24:28], rid)
		return string(b)
	}
	msg := func(id int64, op *ber.Packet) *ber.Packet {
		p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
		p.AppendChild(op)
		return p
	}
	res := func(id int64, tag ber.Tag, code uint16, cookie []byte) *ber.Packet {
		r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
		r.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), ""))
		r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		out := msg(id, r)
		if tag == ldap.ApplicationSearchResultDone && cookie != nil {
			cv := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
			cv.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 0, ""))
			cv.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(cookie), ""))
			ctrl := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
			ctrl.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, ldap.ControlTypePaging, ""))
			ctrl.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(cv.Bytes()), ""))
			ctrls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
			ctrls.AppendChild(ctrl)
			out.AppendChild(ctrls)
		}
		return out
	}
	entry := func(id int64, dn string, attrs map[string]string) *ber.Packet {
		e := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
		e.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, ""))
		list := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		for k, v := range attrs {
			one := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
			one.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, k, ""))
			set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
			set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, ""))
			one.AppendChild(set)
			list.AppendChild(one)
		}
		e.AppendChild(list)
		return msg(id, e)
	}
	readCookie := func(p *ber.Packet) (int, int) {
		if len(p.Children) < 3 {
			return 0, 0
		}
		for _, c := range p.Children[2].Children {
			if len(c.Children) < 2 || c.Children[0].Data.String() != ldap.ControlTypePaging {
				continue
			}
			val := ber.DecodePacket(c.Children[len(c.Children)-1].ByteValue)
			if val == nil || len(val.Children) < 2 {
				continue
			}
			sz, _ := val.Children[0].Value.(int64)
			off, _ := strconv.Atoi(string(val.Children[1].ByteValue))
			return int(sz), off
		}
		return 0, 0
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
				for {
					p, err := ber.ReadPacket(tc)
					if err != nil || len(p.Children) < 2 {
						return
					}
					id, _ := p.Children[0].Value.(int64)
					op := p.Children[1]
					var out []*ber.Packet
					switch op.Tag {
					case ldap.ApplicationBindRequest:
						m.binds.Add(1)
						pass := op.Children[2].Data.String()
						m.mu.Lock()
						ok := pass == m.password
						m.mu.Unlock()
						if ok {
							out = []*ber.Packet{res(id, ldap.ApplicationBindResponse, 0, nil)}
						} else {
							out = []*ber.Packet{res(id, ldap.ApplicationBindResponse, ldap.LDAPResultInvalidCredentials, nil)}
						}
					case ldap.ApplicationSearchRequest:
						base := op.Children[0].Data.String()
						scope, _ := op.Children[1].Value.(int64)
						m.mu.Lock()
						dg := m.domainGUID
						items := slices.Clone(m.computers)
						extras := slices.Clone(m.extraRaw)
						ps := m.pageSize
						hold2 := m.holdPage2
						drop2 := m.dropPage2
						filterBase := m.filterBase
						rids := ridsIn(op.Children[6])
						m.asked = append(m.asked, rids...)
						people, noPeople := maps.Clone(m.people), m.noPeople
						m.mu.Unlock()
						switch {
						case len(rids) > 0 && noPeople:
							out = []*ber.Packet{res(id, ldap.ApplicationSearchResultDone, ldap.LDAPResultBusy, nil)}
						case len(rids) > 0:
							for _, rid := range rids {
								if p, ok := people[rid]; ok {
									out = append(out, entry(id, fmt.Sprintf("CN=%d,OU=People,DC=example,DC=test", rid), map[string]string{"objectSid": makeSID(rid), "displayName": p[0], "department": p[1]}))
								}
							}
							out = append(out, res(id, ldap.ApplicationSearchResultDone, 0, nil))
						case base == "":
							out = []*ber.Packet{
								entry(id, "", map[string]string{"defaultNamingContext": "DC=example,DC=test"}),
								res(id, ldap.ApplicationSearchResultDone, 0, nil),
							}
						case scope == ldap.ScopeBaseObject && strings.EqualFold(base, "DC=example,DC=test"):
							out = []*ber.Packet{
								entry(id, "DC=example,DC=test", map[string]string{"objectGUID": string(dg[:])}),
								res(id, ldap.ApplicationSearchResultDone, 0, nil),
							}
						default:
							reqSize, offset := readCookie(p)
							if offset > 0 && reqSize > 0 && drop2 {
								return
							}
							if offset > 0 && reqSize > 0 && hold2 {
								m.page2Once.Do(func() { close(m.page2Hit) })
								<-m.page2Go
							}
							type rawRow struct {
								dn    string
								attrs map[string]string
							}
							var all []rawRow
							for _, it := range items {
								ou := "OU=Workstations,DC=example,DC=test"
								if strings.HasPrefix(it.cn, "SMALL-") {
									ou = "OU=Small,DC=example,DC=test"
								}
								dn := "CN=" + it.cn + "," + ou
								if filterBase && !strings.HasSuffix(strings.ToLower(dn), strings.ToLower(base)) {
									continue
								}
								uac := "4096"
								if it.disabled {
									uac = "4098"
								}
								all = append(all, rawRow{
									dn: dn,
									attrs: map[string]string{
										"objectGUID":             makeGUID(it.guid),
										"objectSid":              makeSID(it.rid),
										"dNSHostName":            it.host,
										"cn":                     it.cn,
										"sAMAccountName":         it.cn + "$",
										"operatingSystem":        it.os,
										"operatingSystemVersion": it.osVer,
										"lastLogonTimestamp":     it.lastLogon,
										"pwdLastSet":             it.pwdLastSet,
										"whenCreated":            it.created,
										"userAccountControl":     uac,
									},
								})
							}
							for i, ex := range extras {
								all = append(all, rawRow{
									dn:    fmt.Sprintf("CN=EXTRA-%d,OU=Workstations,DC=example,DC=test", i),
									attrs: ex,
								})
							}
							limit := len(all)
							if ps > 0 {
								limit = ps
							}
							if reqSize > 0 && reqSize < limit {
								limit = reqSize
							}
							if offset > len(all) {
								offset = len(all)
							}
							end := min(offset+limit, len(all))
							for _, row := range all[offset:end] {
								out = append(out, entry(id, row.dn, row.attrs))
							}
							next := []byte{}
							if end < len(all) {
								next = []byte(strconv.Itoa(end))
							}
							out = append(out, res(id, ldap.ApplicationSearchResultDone, 0, next))
						}
					}
					for _, pkt := range out {
						if _, err := tc.Write(pkt.Bytes()); err != nil {
							return
						}
					}
				}
			}()
		}
	}()
	return m
}

// forPeople sets a mock up as a directory that people sign in with, through CN=reader. more is added to its settings.
func (m *pagedMockAD) forPeople(t *testing.T, f *fixture, more string) *liveDirectory {
	t.Helper()
	sealed, err := f.srv.directoryBox().Seal([]byte(m.password), "acme", "ad-signin")
	if err != nil {
		t.Fatal(err)
	}
	cfg := `{"kind":"active_directory","servers":["` + m.server + `"],"ca":` + strconv.Quote(m.ca) + `,"bind_dn":"CN=reader,DC=example,DC=test","base":"DC=example,DC=test"` + more + `}`
	f.exec(`INSERT INTO sign_on_providers (org_id, provider_id, issuer, from_files, created_at, kind, name, config, secret)
		VALUES ('acme', 'ad-signin', $4, false, $1, 'ldap', 'Office Sign-in', $2::jsonb, $3)`, noon, cfg, sealed, directoryIssuer+"00000007-0000-0000-0000-000000000009")
	return m.live(t, f)
}

func (m *pagedMockAD) live(t *testing.T, f *fixture) *liveDirectory {
	t.Helper()
	d, err := f.srv.directoryWhere(t.Context(), "acme", "provider_id", "ad-signin")
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (f *fixture) computerSource(id string) *computerSourceRow {
	f.t.Helper()
	r, err := f.srv.getComputerSource(f.t.Context(), f.pool, "acme", id)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

// withTime returns a fixture, and what lets time pass there: for the server, and for whatever goes by the database's own clock.
func withTime(t *testing.T) (*fixture, func(time.Duration)) {
	t.Helper()
	base := dbtest.New(t)
	f := newFixtureOn(t, base.App, keepsSecrets(t), localOutbound(t))
	f.networks()
	owner := base.Owner(t)
	return f, func(d time.Duration) {
		t.Helper()
		for _, sql := range []string{
			`UPDATE sign_on_tries SET tried_at = tried_at - $1::interval`,
			`UPDATE sign_on_providers SET waits_until = waits_until - $1::interval`,
			`UPDATE directory_computer_sources SET refused_at = refused_at - $1::interval, accepted_at = accepted_at - $1::interval`,
		} {
			if _, err := owner.Exec(t.Context(), sql, d); err != nil {
				t.Fatal(err)
			}
		}
		f.clock.advance(d)
	}
}

// readDue reads what's due, and returns how many passwords that sent.
func (m *pagedMockAD) readDue(t *testing.T, f *fixture) int32 {
	t.Helper()
	before := m.binds.Load()
	if err := f.srv.syncDueComputerSources(t.Context()); err != nil {
		t.Fatal(err)
	}
	return m.binds.Load() - before
}

// One account signs people in and reads computers. It counts as one, and nothing here asks for a second one.
func TestIntegrationDirectoryComputersOneAccountForBoth(t *testing.T) {
	t.Parallel()
	ad := startPagedMockAD(t, "old-secret", []mockADComputer{{guid: 1, rid: 1101, cn: "PC-01", host: "pc-01.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"}})
	f, later := withTime(t)
	// The domain is strict: people have one try. The password that's reused is theirs, so it needs none of its own.
	ad.forPeople(t, f, `,"tries":1`)
	dc := f.as("acme-admin").directoryComputers()
	made := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Settings: &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", SignInDirectoryId: "ad-signin", ReuseLogin: true},
	})
	if !made.GetPassed() || !made.GetSource().GetOn() || !made.GetSource().GetReading() {
		t.Fatalf("one press isn't enough: %+v", made)
	}
	id := made.GetSource().GetSourceId()
	if n := ad.readDue(t, f); n != 1 {
		t.Fatalf("the first read sent %d passwords", n)
	}
	source := func() *apiv1.DirectoryComputerSource {
		t.Helper()
		return call(t, f.as("acme-admin").directoryComputers().ListDirectoryComputerSources, &apiv1.ListDirectoryComputerSourcesRequest{}).GetSources()[0]
	}
	if s := source(); s.GetEnabledComputers() != 1 || s.GetReading() || s.GetLastError() != "" {
		t.Fatalf("after the first read: %+v", s)
	}

	// Somebody changes the password in the directory. It's sent once, and then neither side sends it again.
	f.exec(`UPDATE sign_on_providers SET config = config - 'tries'`)
	ad.mu.Lock()
	ad.password = "new-secret"
	ad.mu.Unlock()
	later(25 * time.Hour)
	if n := ad.readDue(t, f); n != 1 {
		t.Fatalf("the old password was sent %d times", n)
	}
	if s := source(); !strings.Contains(s.GetLastError(), "refused the login") || !strings.Contains(s.GetLastError(), "once a day") || s.GetEnabledComputers() != 1 {
		t.Errorf("after the refusal: %+v", s)
	}
	before := ad.binds.Load()
	if _, err := f.srv.openDirectory(t.Context(), ad.live(t, f)); !errors.Is(err, errWaiting) || ad.binds.Load() != before {
		t.Errorf("a sign-in after the refusal: %v, and it sent %d passwords", err, ad.binds.Load()-before)
	}
	// The pause is over after half an hour. The password is as wrong as before, so it isn't sent before the next day.
	for range 5 {
		later(4 * time.Hour)
		if n := ad.readDue(t, f); n != 0 {
			t.Fatalf("a password that was refused was sent again on the same day, %d times", n)
		}
	}

	// Somebody enters the new one under Signing in. It counts here too, and nobody has to press anything.
	sealed, err := f.srv.directoryBox().Seal([]byte("new-secret"), "acme", "ad-signin")
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE sign_on_providers SET secret = $1, revision = revision + 1, waits_until = NULL`, sealed) // as TurnOnDirectory does it
	if err := pgx.BeginFunc(t.Context(), f.pool, func(tx pgx.Tx) error {
		return sharedLoginTaken(t.Context(), tx, "acme", "ad-signin", f.clock.now(), f.clock.now())
	}); err != nil {
		t.Fatal(err)
	}
	if n := ad.readDue(t, f); n != 1 {
		t.Fatalf("the new password was sent %d times", n)
	}
	if s := source(); s.GetLastError() != "" || s.GetFailingSince() != nil {
		t.Errorf("with the new password: %+v", s)
	}
	if got := f.computerSource(id); got.nextRead == nil || got.nextRead.Sub(f.clock.now()) != computerSyncEvery {
		t.Errorf("the next read is at %v", got.nextRead)
	}
}

// People may sign in some other way by now, and the directory is off. Its login still reads computers, and only deleting it ends that.
func TestIntegrationDirectoryComputersWithADirectoryThatsOff(t *testing.T) {
	t.Parallel()
	ad := startPagedMockAD(t, "good-secret", []mockADComputer{{guid: 1, rid: 1101, cn: "PC-01", host: "pc-01.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"}})
	f, later := withTime(t)
	ad.forPeople(t, f, "")
	turnOff := func() {
		t.Helper()
		call(t, f.as("acme-admin").signInSettings().TurnOffDirectory, &apiv1.TurnOffDirectoryRequest{DirectoryId: "ad-signin"})
	}
	all := func() *apiv1.ListDirectoryComputerSourcesResponse {
		t.Helper()
		return call(t, f.as("acme-admin").directoryComputers().ListDirectoryComputerSources, &apiv1.ListDirectoryComputerSourcesRequest{})
	}
	// A day later, it's read again, and nothing is wrong.
	nextDay := func(what string) {
		t.Helper()
		later(25 * time.Hour)
		if n := ad.readDue(t, f); n != 1 {
			t.Errorf("%s: it was read %d times", what, n)
		}
		if s := all().GetSources()[0]; s.GetLastError() != "" || !s.GetOn() || s.GetEnabledComputers() != 1 || !s.GetLastCompleteAt().AsTime().Equal(f.clock.now()) {
			t.Errorf("%s: %+v", what, s)
		}
	}

	turnOff()
	if o := all().GetSignInDirectories(); len(o) != 1 || o[0].GetOn() || len(o[0].GetServers()) != 1 {
		t.Fatalf("one that's off isn't offered: %+v", o)
	}
	made := call(t, f.as("acme-admin").directoryComputers().CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Settings: &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", SignInDirectoryId: "ad-signin", ReuseLogin: true},
	})
	if !made.GetPassed() || !made.GetSource().GetOn() {
		t.Fatalf("its login doesn't work here: %+v", made)
	}
	nextDay("while it's off")
	// As TurnOnDirectory does it.
	f.exec(`UPDATE sign_on_providers SET off_since = NULL, revision = revision + 1, waits_until = NULL, last_server = NULL`)
	nextDay("after turning it on")
	turnOff()
	nextDay("after turning it off again")

	// Changing the password there would turn it on for people again. So the way out is here.
	ad.mu.Lock()
	ad.password = "new-secret"
	ad.mu.Unlock()
	later(25 * time.Hour)
	if n := ad.readDue(t, f); n != 1 {
		t.Errorf("the old password was sent %d times", n)
	}
	src := all().GetSources()[0]
	if !strings.Contains(src.GetLastError(), "untick") {
		t.Errorf("after the refusal, it says %q", src.GetLastError())
	}
	own := call(t, f.as("acme-admin").directoryComputers().UpdateDirectoryComputerSource, &apiv1.UpdateDirectoryComputerSourceRequest{
		SourceId: src.GetSourceId(), Revision: src.GetRevision(), Secret: "new-secret",
		Settings: &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", Servers: []string{ad.server}, Ca: ad.ca, ServiceAccount: "CN=reader,DC=example,DC=test"},
	})
	if !own.GetPassed() {
		t.Fatalf("with a login of its own: %+v", own)
	}
	nextDay("with a login of its own")

	// Back to the shared one, and then it's deleted there.
	ad.mu.Lock()
	ad.password = "good-secret"
	ad.mu.Unlock()
	f.exec(`UPDATE sign_on_providers SET waits_until = NULL`)
	back := call(t, f.as("acme-admin").directoryComputers().UpdateDirectoryComputerSource, &apiv1.UpdateDirectoryComputerSourceRequest{
		SourceId: src.GetSourceId(), Revision: own.GetSource().GetRevision(), Settings: made.GetSource().GetSettings(),
	})
	if !back.GetPassed() {
		t.Fatalf("back to the shared login: %+v", back)
	}
	nextDay("with the shared login again")
	call(t, f.as("acme-admin").signInSettings().RemoveDirectory, &apiv1.RemoveDirectoryRequest{DirectoryId: "ad-signin"})
	later(25 * time.Hour)
	if n := ad.readDue(t, f); n != 0 {
		t.Errorf("a login that was deleted was sent %d times", n)
	}
	if r := all(); len(r.GetSignInDirectories()) != 0 || !r.GetSources()[0].GetSignInRemoved() || r.GetSources()[0].GetEnabledComputers() != 1 {
		t.Errorf("after deleting it: %+v", r)
	}
}

// Whatever is wrong with a login that only reads computers, people get in.
func TestIntegrationDirectoryComputersOwnLoginNeverStopsPeople(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		tries int
		login string
		// sent is how many wrong passwords go out, over days.
		sent int32
	}{
		"another account, though people have only one try":     {1, "CN=Computers,DC=example,DC=test", 1},
		"it may be the same account, and people have one try":  {1, "computers@example.test", 0},
		"it may be the same account, and people have two":      {2, "computers@example.test", 1},
		"it's the same account, written like that":             {2, "CN=reader,DC=example,DC=test", 1},
		"it's the same account, and people have only this one": {1, "reader@example.test", 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ad := startPagedMockAD(t, "peoples-secret", nil)
			f := newFixture(t, keepsSecrets(t), localOutbound(t))
			f.networks()
			live := ad.forPeople(t, f, fmt.Sprintf(`,"tries":%d`, tt.tries))
			src := call(t, f.as("acme-admin").directoryComputers().CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
				Secret:   "a wrong one",
				Settings: &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", Servers: []string{ad.server}, Ca: ad.ca, ServiceAccount: tt.login},
			})
			if src.GetPassed() || src.GetSource().GetOn() {
				t.Fatalf("a wrong password works: %+v", src)
			}
			// As if it had worked once, and its password was changed then. For the directory, the tries are all from the same half hour.
			f.exec(`UPDATE directory_computer_sources SET enabled = true, refused_at = NULL`)
			for range 3 {
				ad.readDue(t, f)
				f.clock.advance(25 * time.Hour)
			}
			if got := ad.binds.Load(); got != tt.sent {
				t.Errorf("%d wrong passwords went out, want %d", got, tt.sent)
			}
			session, err := f.srv.openDirectory(t.Context(), live)
			if err != nil {
				t.Fatalf("people can't sign in: %v", err)
			}
			session.Close()
		})
	}
}

// Signing in and reading computers count together. Whatever happens at once, at two servers of ours, the account never gets more
// wrong passwords than it may have, and that number is chosen so that the domain doesn't lock it.
func TestIntegrationDirectoryComputersTriesTogether(t *testing.T) {
	t.Parallel()
	for i := range 2 * directory.MostTries {
		// Also with a directory that's off: then nobody signs in through it, and its account can be locked all the same.
		tries, off := i/2+1, i%2 == 1
		t.Run(fmt.Sprintf("%d, off %t", tries, off), func(t *testing.T) {
			t.Parallel()
			ad := startPagedMockAD(t, "old-secret", nil)
			base := dbtest.New(t)
			f := newFixtureOn(t, base.App, keepsSecrets(t), localOutbound(t))
			f.networks()
			live := ad.forPeople(t, f, fmt.Sprintf(`,"tries":%d`, tries))
			if off {
				call(t, f.as("acme-admin").signInSettings().TurnOffDirectory, &apiv1.TurnOffDirectoryRequest{DirectoryId: "ad-signin"})
			}
			dc := f.as("acme-admin").directoryComputers()
			shared := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
				Settings: &apiv1.DirectoryComputerSourceSettings{Name: "Shared", SignInDirectoryId: "ad-signin", ReuseLogin: true},
			})
			if !shared.GetPassed() {
				t.Fatalf("the shared login doesn't work: %+v", shared)
			}
			ids := []string{shared.GetSource().GetSourceId()}
			// Somebody has typed the same account in once more, in both ways to write it.
			for _, login := range []string{"CN=reader,DC=example,DC=test", "reader@example.test"} {
				ids = append(ids, call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
					Secret:   "old-secret",
					Settings: &apiv1.DirectoryComputerSourceSettings{Name: login, Servers: []string{ad.server}, Ca: ad.ca, ServiceAccount: login},
				}).GetSource().GetSourceId())
			}
			f.exec(`UPDATE directory_computer_sources SET enabled = true`)
			ad.mu.Lock()
			ad.password = "new-secret"
			ad.mu.Unlock()

			before := ad.binds.Load()
			servers := []*fixture{f, newFixtureOn(t, base.App, keepsSecrets(t), localOutbound(t))}
			for round := range 3 {
				// Each round begins as if no pause was known, such as after somebody has saved another password.
				f.exec(`UPDATE sign_on_providers SET waits_until = NULL`)
				f.exec(`UPDATE directory_computer_sources SET refused_at = NULL`)
				var rows []*computerSourceRow
				for _, id := range ids {
					rows = append(rows, f.computerSource(id))
				}
				var all sync.WaitGroup
				for _, one := range servers {
					for range 3 {
						if off {
							break
						}
						all.Go(func() {
							if session, err := one.srv.openDirectory(t.Context(), live); err == nil {
								session.Close()
								t.Error("somebody signed in with the old password")
							}
						})
					}
					for _, row := range rows {
						all.Go(func() {
							if _, err := one.srv.syncComputerSource(t.Context(), row, directory.ComputerOptions{}); err != nil {
								t.Error(err)
							}
						})
						all.Go(func() {
							if _, _, problem, _ := one.srv.probeComputerSource(t.Context(), row); problem == "" {
								t.Error("a test passed with the old password")
							}
						})
					}
				}
				all.Wait()
				if got := int(ad.binds.Load() - before); got < 1 || got > tries {
					t.Fatalf("after round %d, the account has had %d wrong passwords, and may have %d", round+1, got, tries)
				}
			}
		})
	}
}

// Tries are kept for longer than they count. They count from the last time on that it was quiet for the whole window, and people's refusals
// for as long as people had none, whatever else was tried meanwhile.
func TestIntegrationDirectoryComputersCountAfterAPause(t *testing.T) {
	t.Parallel()
	f, later := withTime(t)
	wrong := func(login string) bool {
		t.Helper()
		sent, err := f.srv.takeServiceTry(t.Context(), serviceTry{orgID: "acme", bindDN: login, most: 2, quiet: quietFor, all: true})
		if errors.Is(err, errSpent) {
			return false
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := sent(directory.Refused); err != nil {
			t.Fatal(err)
		}
		return true
	}
	const reader, people = "CN=reader,DC=example,DC=test", "CN=people,DC=example,DC=test"
	for i, step := range []struct {
		after time.Duration
		goes  bool
	}{
		{0, true}, {20 * time.Minute, true}, {0, false}, {20 * time.Minute, false}, // the last one was 20 minutes ago, though the first was 40
		{12 * time.Minute, true},                  // quiet for 32 minutes
		{time.Minute, true}, {time.Minute, false}, // those from before the pause don't count again
	} {
		later(step.after)
		if goes := wrong(reader); goes != step.goes {
			t.Errorf("step %d: it goes out: %t, want %t", i+1, goes, step.goes)
		}
	}

	d := &liveDirectory{orgID: "acme", id: "people", revision: 1, config: directory.Settings{BindDN: people}}
	comes := func() error {
		t.Helper()
		sent, err := f.srv.sendLive(t.Context(), d, 2, quietFor)
		if err != nil {
			return err
		}
		return sent(directory.Refused)
	}
	if err := comes(); err != nil {
		t.Fatal(err)
	}
	later(20 * time.Minute)
	if !wrong(people) {
		t.Fatal("there's none left for a draft")
	}
	later(12 * time.Minute)
	if err := comes(); err != nil {
		t.Errorf("32 minutes after people's last one, a draft in between keeps them out: %v", err)
	}
}

// Somebody turns a directory on under Signing in, whose login a source shares. The test before that has shown that the directory takes the
// password. That says nothing about what came after the test.
func TestIntegrationDirectoryComputersTurnedOnUnderSigningIn(t *testing.T) {
	t.Parallel()
	for name, changedSince := range map[string]bool{"with the new password": false, "changed again since the test": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ad := startPagedMockAD(t, "first-secret", []mockADComputer{{guid: 1, rid: 1101, cn: "PC-01", os: "Windows 11 Pro", osVer: "10.0 (26100)"}})
			f, later := withTime(t)
			f.exec(`UPDATE users SET owner = true WHERE org_id = 'acme' AND user_id = 'acme-admin'`)
			ad.forPeople(t, f, "")
			made := call(t, f.as("acme-admin").directoryComputers().CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
				Settings: &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", SignInDirectoryId: "ad-signin", ReuseLogin: true},
			})
			if n := ad.readDue(t, f); !made.GetPassed() || n != 1 {
				t.Fatalf("at the beginning, %d passwords went out: %v", n, made)
			}
			changes := func(password string) {
				ad.mu.Lock()
				defer ad.mu.Unlock()
				ad.password = password
			}
			refused := func() {
				t.Helper()
				call(t, f.as("acme-admin").directoryComputers().ReadDirectoryComputersNow, &apiv1.ReadDirectoryComputersNowRequest{SourceId: made.GetSource().GetSourceId()})
				if n := ad.readDue(t, f); n != 1 || f.computerSource(made.GetSource().GetSourceId()).failingSince == nil {
					t.Fatalf("the old password went out %d times", n)
				}
			}
			if !changedSince {
				changes("second-secret")
				later(time.Hour)
				refused()
				later(time.Hour)
			}
			// Somebody edits it, and tests it. The test itself is another test's.
			admin := f.as("acme-admin").signInSettings()
			draft := call(t, admin.EditDirectory, &apiv1.EditDirectoryRequest{DirectoryId: "ad-signin"}).GetDraft()
			if !changedSince {
				secret := "second-secret"
				draft = call(t, admin.UpdateSignInDraft, &apiv1.UpdateSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: draft.GetRevision(), Settings: draft.GetSettings(), Secret: &secret}).GetDraft()
			}
			f.exec(`UPDATE sign_on_drafts SET tested_revision = revision, proved_revision = revision, passed = true, tested_at = $1, directory = '00000007-0000-0000-0000-000000000009'`, f.clock.now())
			want := int32(1)
			if changedSince {
				changes("second-secret")
				later(20 * time.Minute)
				refused()
				want = 0
			}
			later(10 * time.Minute)
			call(t, f.as("acme-admin").signInSettings().TurnOnDirectory, &apiv1.TurnOnDirectoryRequest{DraftId: draft.GetDraftId(), Revision: draft.GetRevision()})
			if n := ad.readDue(t, f); n != want {
				t.Errorf("after turning it on, %d passwords went out, want %d", n, want)
			}
			if r := f.computerSource(made.GetSource().GetSourceId()); (r.failingSince != nil) != changedSince {
				t.Errorf("after turning it on, it has failed since %v", r.failingSince)
			}
		})
	}
}

// What the directory has counted is written down, also if what follows from it can't be. Until then, nobody sees the one without the other.
func TestIntegrationDirectoryComputersARefusalIsWrittenAlone(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	state := func() (all string) {
		t.Helper()
		if err := f.pool.QueryRow(t.Context(), `SELECT coalesce(string_agg(state, ' '), '') FROM sign_on_tries`).Scan(&all); err != nil {
			t.Fatal(err)
		}
		return all
	}
	broken := errors.New("somebody else has it")
	var meanwhile string
	sent, err := f.srv.takeServiceTry(t.Context(), serviceTry{orgID: "acme", bindDN: "CN=reader,DC=example,DC=test", most: 2, quiet: quietFor, all: true, also: func(ctx context.Context, tx pgx.Tx, _ directory.Why) error {
		meanwhile = state()
		if err := writeTry(ctx, tx, "acme", "half", [sha256.Size]byte{}, "half", ""); err != nil {
			t.Error(err)
		}
		return broken
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := sent(directory.Refused); !errors.Is(err, broken) {
		t.Errorf("nobody hears that the rest wasn't written: %v", err)
	}
	if after := state(); meanwhile != "open" || after != "refused" {
		t.Errorf("before the rest was written, it was %q, and after that %q", meanwhile, after)
	}
}

// The database's clock was set back, so what was written before that is later than now. Nobody waits for it, and the right password ends it.
func TestIntegrationDirectoryComputersAClockThatIsSetBack(t *testing.T) {
	t.Parallel()
	f, later := withTime(t)
	const reader = "CN=reader,DC=example,DC=test"
	people := &liveDirectory{orgID: "acme", id: "people", revision: 1, config: directory.Settings{BindDN: reader}}
	ctx, cancel := context.WithTimeout(t.Context(), 2*answered-2*time.Second) // before sendByItself gives up by itself
	defer cancel()
	byItself := func(accepted *time.Time) error {
		t.Helper()
		sent, err := f.srv.sendByItself(ctx, unasked{orgID: "acme", login: reader, quiet: quietFor, still: func(context.Context, pgx.Tx) (*time.Time, error) { return accepted, nil }})
		if err != nil {
			return err
		}
		return sent("")
	}
	var wait *notYetError

	// This server ended while a password was on its way.
	if _, err := f.srv.sendLive(ctx, people, 1, quietFor); err != nil {
		t.Fatal(err)
	}
	later(-time.Hour)
	if err := byItself(nil); !errors.As(err, &wait) {
		t.Errorf("with one that's an hour ahead, it's %v", err)
	}
	sent, err := f.srv.sendLive(ctx, people, 1, quietFor)
	if err != nil {
		t.Fatalf("people wait for one that's an hour ahead: %v", err)
	}
	if err := sent(""); err != nil {
		t.Fatal(err)
	}
	if err := byItself(nil); err != nil {
		t.Errorf("once the password was right, it's %v", err)
	}

	// A refusal, and then the clock goes back by two days.
	if sent, err = f.srv.sendLive(ctx, people, 9, quietFor); err != nil {
		t.Fatal(err)
	}
	if err := sent(directory.Refused); err != nil {
		t.Fatal(err)
	}
	later(-48 * time.Hour)
	if err := byItself(nil); !errors.As(err, &wait) {
		t.Errorf("after a refusal, it's %v", err)
	}
	if sent, err = f.srv.takeServiceTry(ctx, serviceTry{orgID: "acme", bindDN: reader, most: 9, quiet: quietFor, all: true}); err != nil {
		t.Fatal(err)
	}
	if err := sent(""); err != nil {
		t.Fatal(err)
	}
	if err := byItself(nil); err != nil {
		t.Errorf("a refusal from before counts for two days, though the password was right since: %v", err)
	}

	// The directory took the password while the clock was ahead. A refusal since then is as good as ever.
	if sent, err = f.srv.sendLive(ctx, people, 9, quietFor); err != nil {
		t.Fatal(err)
	}
	if err := sent(directory.Refused); err != nil {
		t.Fatal(err)
	}
	var ahead time.Time
	if err := f.pool.QueryRow(ctx, `SELECT clock_timestamp() + interval '2 days'`).Scan(&ahead); err != nil {
		t.Fatal(err)
	}
	if err := byItself(&ahead); !errors.As(err, &wait) {
		t.Errorf("after a refusal, a password goes out because it was right in two days: %v", err)
	}
}

// Somebody else asks with the same account, again and again. Whoever reads computers has people's turn meanwhile, so it doesn't wait for long.
func TestIntegrationDirectoryComputersGiveUpTheirTurn(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	const reader = "CN=reader,DC=example,DC=test"
	hash := sha256.Sum256([]byte(accountOf(reader)))
	var others sync.WaitGroup
	ctx, cancel := context.WithTimeout(t.Context(), 4*answered)
	defer func() {
		cancel()
		others.Wait()
	}()
	asks := func(n int) error {
		_, err := f.pool.Exec(ctx, `INSERT INTO sign_on_tries (org_id, try_id, account, tried_at, login) VALUES ('acme', $1, $2, clock_timestamp(), 'dn')`, fmt.Sprintf("another %d", n), hash[:])
		return err
	}
	if err := asks(0); err != nil {
		t.Fatal(err)
	}
	others.Go(func() {
		for n := 1; ; n++ {
			select {
			case <-time.After(time.Second):
			case <-ctx.Done():
				return
			}
			if err := asks(n); err != nil && ctx.Err() == nil {
				t.Error(err)
				return
			}
		}
	})
	began := time.Now()
	_, err := f.srv.sendByItself(ctx, unasked{orgID: "acme", login: reader, quiet: quietFor, still: func(context.Context, pgx.Tx) (*time.Time, error) { return nil, nil }})
	var wait *notYetError
	if took := time.Since(began); !errors.As(err, &wait) || took > 3*answered {
		t.Errorf("after %s, it's %v", took, err)
	}
}

// Two directories have nothing to do with each other. If one's service account is written as name@domain, it could be anybody's, but a
// wrong password there, or a server that doesn't answer, mustn't keep people out of the other. A login that only reads computers counts for
// both, and leaves them one try.
func TestIntegrationDirectoryComputersOneDirectoryNeverStopsAnother(t *testing.T) {
	t.Parallel()
	for _, login := range []string{"CN=reader,DC=example,DC=test", "reader@example.test"} {
		t.Run(login, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.networks()
			one := &liveDirectory{orgID: "acme", id: "one", revision: 1, config: directory.Settings{BindDN: login}}
			other := &liveDirectory{orgID: "acme", id: "other", revision: 1, config: directory.Settings{BindDN: "reader@other.test"}}
			for range 3 {
				sent, err := f.srv.sendLive(t.Context(), other, 9, quietFor)
				if err != nil {
					t.Fatal(err)
				}
				if err := sent(directory.Refused); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.srv.sendLive(t.Context(), other, 9, quietFor); err != nil { // no answer yet
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			sent, err := f.srv.sendLive(ctx, one, 1, quietFor)
			if err != nil {
				t.Fatalf("people wait because of another directory: %v", err)
			}
			if err := sent(""); err != nil {
				t.Fatal(err)
			}
			// Two that read computers were refused. That's two of three, and people have the third.
			for range 2 {
				sent, err := f.srv.takeServiceTry(t.Context(), serviceTry{orgID: "acme", bindDN: "computers@example.test", most: 9, quiet: quietFor, all: true})
				if err != nil {
					t.Fatal(err)
				}
				if err := sent(directory.Refused); err != nil {
					t.Fatal(err)
				}
			}
			if sent, err = f.srv.sendLive(ctx, one, 3, quietFor); err != nil {
				t.Fatalf("there's none left for people: %v", err)
			}
			if err := sent(directory.Refused); err != nil {
				t.Fatal(err)
			}
			if _, err := f.srv.sendLive(ctx, one, 3, quietFor); !errors.Is(err, errWaiting) {
				t.Errorf("after three wrong ones, it's %v", err)
			}
		})
	}
}

// threeLogins are sources with one account: the login that's shared with Signing in, which is off, and a copy in each way to write it.
func (m *pagedMockAD) threeLogins(t *testing.T, f *fixture, tries int) (shared, dn, upn *apiv1.DirectoryComputerSource) {
	t.Helper()
	m.forPeople(t, f, fmt.Sprintf(`,"tries":%d`, tries))
	call(t, f.as("acme-admin").signInSettings().TurnOffDirectory, &apiv1.TurnOffDirectoryRequest{DirectoryId: "ad-signin"})
	dc := f.as("acme-admin").directoryComputers()
	add := func(secret string, settings *apiv1.DirectoryComputerSourceSettings) *apiv1.DirectoryComputerSource {
		t.Helper()
		r := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{Secret: secret, Settings: settings})
		if !r.GetPassed() {
			t.Fatalf("%s doesn't work: %v", settings.GetName(), r)
		}
		return r.GetSource()
	}
	shared = add("", &apiv1.DirectoryComputerSourceSettings{Name: "Shared", SignInDirectoryId: "ad-signin", ReuseLogin: true})
	dn = add(m.password, &apiv1.DirectoryComputerSourceSettings{Name: "Copy", Servers: []string{m.server}, Ca: m.ca, ServiceAccount: "CN=reader,DC=example,DC=test"})
	upn = add(m.password, &apiv1.DirectoryComputerSourceSettings{Name: "Another copy", Servers: []string{m.server}, Ca: m.ca, ServiceAccount: "reader@example.test"})
	return shared, dn, upn
}

// The directory only begins to count anew once an account was quiet for half an hour. So a wrong password that somebody types in the
// middle counts for the next read too, whichever of the three it is.
func TestIntegrationDirectoryComputersPasswordsInARow(t *testing.T) {
	t.Parallel()
	ad := startPagedMockAD(t, "old-secret", []mockADComputer{{guid: 1, rid: 1101, cn: "PC-01", os: "Windows 11 Pro", osVer: "10.0 (26100)"}})
	f, later := withTime(t)
	shared, dn, _ := ad.threeLogins(t, f, 2)
	if n := ad.readDue(t, f); n != 3 {
		t.Fatalf("the first reads sent %d passwords", n)
	}
	now := func(id string) {
		t.Helper()
		call(t, f.as("acme-admin").directoryComputers().ReadDirectoryComputersNow, &apiv1.ReadDirectoryComputersNowRequest{SourceId: id})
	}
	ad.mu.Lock()
	ad.password = "new-secret"
	ad.mu.Unlock()
	later(20 * time.Minute)
	now(shared.GetSourceId())
	if n := ad.readDue(t, f); n != 1 {
		t.Fatalf("at the beginning, %d passwords went out", n)
	}
	later(20 * time.Minute)
	before := ad.binds.Load()
	saved := call(t, f.as("acme-admin").directoryComputers().UpdateDirectoryComputerSource, &apiv1.UpdateDirectoryComputerSourceRequest{
		SourceId: dn.GetSourceId(), Revision: dn.GetRevision(), Settings: dn.GetSettings(), Secret: "a wrong one",
	})
	if n := ad.binds.Load() - before; saved.GetPassed() || n != 1 {
		t.Fatalf("saving a wrong one sent %d passwords: %v", n, saved)
	}
	later(12 * time.Minute)
	now(shared.GetSourceId())
	if n := ad.readDue(t, f); n != 0 {
		t.Errorf("after 32 minutes, the account got %d more", n)
	}
	// Nor on the same day. The next day, one of the three is tried, and that's the answer for all of them.
	for range 5 {
		later(4 * time.Hour)
		now(shared.GetSourceId()) // whoever presses that hasn't entered another password
		if n := ad.readDue(t, f); n != 0 {
			t.Errorf("on the same day, the account got %d more", n)
		}
	}
	later(5 * time.Hour)
	if n := ad.readDue(t, f); n != 1 {
		t.Errorf("on the next day, the account got %d wrong passwords", n)
	}
	// One of them has the right password now. The others can't keep it waiting, and it's read each day.
	later(25 * time.Hour)
	saved = call(t, f.as("acme-admin").directoryComputers().UpdateDirectoryComputerSource, &apiv1.UpdateDirectoryComputerSourceRequest{
		SourceId: dn.GetSourceId(), Revision: saved.GetSource().GetRevision(), Settings: dn.GetSettings(), Secret: "new-secret",
	})
	if !saved.GetPassed() {
		t.Fatalf("the right one: %v", saved)
	}
	for day := range 4 {
		ad.readDue(t, f)
		if r := f.computerSource(dn.GetSourceId()); r.failingSince != nil || r.lastGood == nil || f.clock.now().Sub(*r.lastGood) > 26*time.Hour {
			t.Errorf("day %d: the right one was read at %v, and failed since %v", day, r.lastGood, r.failingSince)
		}
		later(25 * time.Hour)
	}
}

// The older source has an old password, and the newer one the right one. When the directory is away, both have failed, and nobody can tell
// which is right. They take turns, so that the right one is read again.
func TestIntegrationDirectoryComputersTakeTurns(t *testing.T) {
	t.Parallel()
	ad := startPagedMockAD(t, "old-secret", []mockADComputer{{guid: 1, rid: 1101, cn: "PC-01", os: "Windows 11 Pro", osVer: "10.0 (26100)"}})
	f, later := withTime(t)
	var ids []string
	add := func(name, secret string) {
		t.Helper()
		r := call(t, f.as("acme-admin").directoryComputers().CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
			Secret:   secret,
			Settings: &apiv1.DirectoryComputerSourceSettings{Name: name, Servers: []string{ad.server}, Ca: ad.ca, ServiceAccount: "CN=reader,DC=example,DC=test"},
		})
		if !r.GetPassed() {
			t.Fatalf("%s: %v", name, r)
		}
		ids = append(ids, r.GetSource().GetSourceId())
	}
	add("Older", "old-secret")
	ad.mu.Lock()
	ad.password = "new-secret"
	ad.mu.Unlock()
	add("Newer", "new-secret")
	away := func(server string) {
		t.Helper()
		f.exec(`UPDATE directory_computer_sources SET config = jsonb_set(config, '{servers,0}', to_jsonb($1::text))`, server)
	}
	ad.readDue(t, f)
	later(25 * time.Hour)
	away("127.0.0.1:1")
	ad.readDue(t, f)
	for _, id := range ids {
		if f.computerSource(id).failingSince == nil {
			t.Fatal("the directory is away, and it was read")
		}
	}
	away(ad.server)
	for range 3 {
		later(25 * time.Hour)
		ad.readDue(t, f)
	}
	if r := f.computerSource(ids[1]); r.failingSince != nil || r.lastGood == nil {
		t.Errorf("the right one was read at %v, and has failed since %v", r.lastGood, r.failingSince)
	}
}

// A refusal is about the password that was sent. It counts if somebody has renamed the source meanwhile, and not for another password.
func TestIntegrationDirectoryComputersRefusedMeanwhile(t *testing.T) {
	t.Parallel()
	ad := startPagedMockAD(t, "good-secret", nil)
	f, _ := withTime(t)
	settings := &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", Servers: []string{ad.server}, Ca: ad.ca, ServiceAccount: "CN=computers,DC=example,DC=test"}
	src := call(t, f.as("acme-admin").directoryComputers().CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{Secret: "good-secret", Settings: settings}).GetSource()
	for secret, want := range map[string]bool{"": true, "good-secret": false} {
		row := f.computerSource(src.GetSourceId())
		res, err := f.srv.resolveComputerSource(t.Context(), row)
		if err != nil {
			t.Fatal(err)
		}
		f.exec(`DELETE FROM sign_on_tries`)
		sent, err := f.srv.sendComputers(t.Context(), row, res, true)
		if err != nil {
			t.Fatal(err)
		}
		settings.Name += "!"
		src = call(t, f.as("acme-admin").directoryComputers().UpdateDirectoryComputerSource, &apiv1.UpdateDirectoryComputerSourceRequest{SourceId: src.GetSourceId(), Revision: src.GetRevision(), Settings: settings, Secret: secret}).GetSource()
		if err := sent(directory.Refused); err != nil {
			t.Fatal(err)
		}
		var refused bool
		if err := f.pool.QueryRow(t.Context(), `SELECT refused_at IS NOT NULL FROM directory_computer_sources`).Scan(&refused); err != nil || refused != want {
			t.Errorf("saved with the password %q meanwhile: refused %v, %v", secret, refused, err)
		}
		f.exec(`UPDATE directory_computer_sources SET refused_at = NULL`)
	}
}

// Whoever deletes or changes a login doesn't take back what was sent with it. The directory has counted it for the account.
func TestIntegrationDirectoryComputersTriesOfALoginThatsGone(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(*fixture, *apiv1.DirectoryComputerSource){
		"deleted": func(f *fixture, copied *apiv1.DirectoryComputerSource) {
			call(f.t, f.as("acme-admin").directoryComputers().DeleteDirectoryComputerSource, &apiv1.DeleteDirectoryComputerSourceRequest{SourceId: copied.GetSourceId()})
		},
		"changed": func(f *fixture, copied *apiv1.DirectoryComputerSource) {
			f.exec(`UPDATE directory_computer_sources SET config = jsonb_set(config, '{bind_dn}', '"CN=another,DC=example,DC=test"'), refused_at = NULL, enabled = false, revision = revision + 1 WHERE source_id = $1`, copied.GetSourceId())
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ad := startPagedMockAD(t, "old-secret", nil)
			f, later := withTime(t)
			shared, dn, upn := ad.threeLogins(t, f, 3)
			call(t, f.as("acme-admin").directoryComputers().DeleteDirectoryComputerSource, &apiv1.DeleteDirectoryComputerSourceRequest{SourceId: dn.GetSourceId()})
			ad.readDue(t, f)
			ad.mu.Lock()
			ad.password = "new-secret"
			ad.mu.Unlock()
			later(20 * time.Minute)
			now := func(id string) int32 {
				t.Helper()
				call(t, f.as("acme-admin").directoryComputers().ReadDirectoryComputersNow, &apiv1.ReadDirectoryComputersNowRequest{SourceId: id})
				return ad.readDue(t, f)
			}
			if n := now(upn.GetSourceId()); n != 1 {
				t.Fatalf("the copy sent %d passwords", n)
			}
			end(f, upn)
			for _, wait := range []time.Duration{5 * time.Minute, 2 * time.Hour, 20 * time.Hour} {
				later(wait)
				if n := now(shared.GetSourceId()); n != 0 {
					t.Errorf("%s later, the same password went out %d times", wait, n)
				}
			}
			later(3 * time.Hour)
			if n := now(shared.GetSourceId()); n != 1 {
				t.Errorf("a day later, it went out %d times", n)
			}
		})
	}
}

// What the version before has written down counts, and so does a try whose answer never came because a server ended. Without an answer, it's
// only for half an hour. A refusal is evidence for a day.
func TestIntegrationDirectoryComputersTriesFromBefore(t *testing.T) {
	t.Parallel()
	ad := startPagedMockAD(t, "good-secret", nil)
	f, later := withTime(t)
	ad.threeLogins(t, f, 3)
	ad.readDue(t, f)
	for name, state := range map[string]string{"refused": "refused", "lost": "lost", "open, and then the server ended": "open"} {
		later(25 * time.Hour)
		f.exec(`INSERT INTO sign_on_tries (org_id, try_id, account, tried_at, settings) VALUES ('acme', $1, sha256('service cn=reader,dc=example,dc=test'), clock_timestamp() - interval '10 minutes', 'ad-signin 1')`, name)
		f.exec(`UPDATE sign_on_tries SET state = $2 WHERE try_id = $1`, name, state)
		if n := ad.readDue(t, f); n != 0 {
			t.Errorf("%s: %d passwords went out ten minutes later", name, n)
		}
		later(22 * time.Minute)
		want := int32(3)
		if state == "refused" {
			want = 0
		}
		f.exec(`UPDATE directory_computer_sources SET next_read_at = NULL, last_read_at = NULL`) // whenever they'd be due
		if n := ad.readDue(t, f); n != want {
			t.Errorf("%s: %d passwords went out after half an hour, want %d", name, n, want)
		}
		later(24 * time.Hour)
		if n := ad.readDue(t, f); n != 3 {
			t.Errorf("%s: %d passwords went out a day later, want those of all three", name, n)
		}
	}
}

func TestMayBeTheSame(t *testing.T) {
	t.Parallel()
	const dn = "CN=reader,OU=Services,DC=example,DC=com"
	for login, want := range map[string]bool{
		"cn=Reader, ou=services,dc=example,dc=com":  true,
		"CN=reader,OU=Laboratory,DC=example,DC=com": false, // another one that's called the same
		"CN=reader,OU=Services,DC=example,DC=org":   false,
		"CN=another,OU=Services,DC=example,DC=com":  false,
		"reader@example.com":                        true,
		"another@example.com":                       true, // only the directory knows whose that is
		`EXAMPLE\another`:                           true,
	} {
		if got := mayBeTheSame(dn, login); got != want {
			t.Errorf("%s: %v", login, got)
		}
		if got := mayBeTheSame(login, dn); got != want {
			t.Errorf("%s, the other way round: %v", login, got)
		}
	}
}

// Active Directory makes no difference between capital and small letters, whichever they are and however they're written.
func TestAccountOfOtherLetters(t *testing.T) {
	t.Parallel()
	const want = "CN=Prüfer,DC=example,DC=com"
	for _, login := range []string{"cn=PRÜFER,dc=example,dc=com", `CN=PR\C3\9CFER,DC=example,DC=com`, `cn=pr\c3\bcfer, dc=example, dc=com`} {
		if accountOf(login) != accountOf(want) || !mayBeTheSame(login, want) {
			t.Errorf("%s counts as another account: %s", login, accountOf(login))
		}
	}
	if accountOf("CN=Prufer,DC=example,DC=com") == accountOf(want) {
		t.Error("two names are one account")
	}
}

// Whoever shares the login shares the directory: another one behind the same name is noticed at the first try.
func TestIntegrationDirectoryComputersOfTheWrongDirectory(t *testing.T) {
	t.Parallel()
	ad := startPagedMockAD(t, "good-secret", []mockADComputer{{guid: 1, rid: 1101, cn: "PC-01", os: "Windows 11 Pro", osVer: "10.0 (26100)"}})
	f, _ := withTime(t)
	ad.forPeople(t, f, "")
	ad.mu.Lock()
	ad.domainGUID[0] = 99
	ad.mu.Unlock()
	made := call(t, f.as("acme-admin").directoryComputers().CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Settings: &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", SignInDirectoryId: "ad-signin", ReuseLogin: true},
	})
	if made.GetPassed() || made.GetSource().GetOn() || !strings.Contains(steps(&apiv1.TestSignInDraftResponse{Steps: made.GetSteps()}), "another directory than the one under Signing in") {
		t.Errorf("another directory: %v", made)
	}
}

// A directory that doesn't answer says nothing against the settings. A refusal does.
func TestIntegrationDirectoryComputersWithoutAnAnswer(t *testing.T) {
	t.Parallel()
	gone, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nobody := gone.Addr().String()
	_ = gone.Close()
	ad := startPagedMockAD(t, "good-secret", []mockADComputer{{guid: 1, rid: 1101, cn: "PC-01", os: "Windows 11 Pro", osVer: "10.0 (26100)"}})
	f, later := withTime(t)
	dc := f.as("acme-admin").directoryComputers()
	settings := &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", Servers: []string{nobody}, Ca: ad.ca, ServiceAccount: "CN=computers,DC=example,DC=test"}
	made := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{Secret: "good-secret", Settings: settings})
	if src := made.GetSource(); made.GetPassed() || !src.GetOn() || !strings.Contains(src.GetLastError(), "tries again every hour") {
		t.Fatalf("without an answer: %v", made)
	}
	// It's back an hour later. (Here, it's at another address then.)
	f.exec(`UPDATE directory_computer_sources SET config = jsonb_set(config, '{servers,0}', to_jsonb($1::text))`, ad.server)
	if n := ad.readDue(t, f); n != 0 {
		t.Errorf("it was tried %d times right away", n)
	}
	later(61 * time.Minute)
	if n := ad.readDue(t, f); n != 1 || f.computerSource(made.GetSource().GetSourceId()).enabledCount != 1 {
		t.Errorf("an hour later, it was tried %d times", n)
	}
	// The same with a shared login. Every minute would be too often, whether it never had an answer or somebody has just changed it.
	ad.forPeople(t, f, "")
	servers := func(server string) {
		t.Helper()
		f.exec(`UPDATE sign_on_providers SET config = jsonb_set(config, '{servers,0}', to_jsonb($1::text)), revision = revision + 1`, server)
	}
	servers(nobody)
	shared := call(t, f.as("acme-admin").directoryComputers().CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Settings: &apiv1.DirectoryComputerSourceSettings{Name: "Shared AD", SignInDirectoryId: "ad-signin", ReuseLogin: true},
	})
	id := shared.GetSource().GetSourceId()
	if shared.GetPassed() || !shared.GetSource().GetOn() {
		t.Fatalf("a shared login without an answer: %v", shared)
	}
	later(2 * time.Minute)
	ad.readDue(t, f)
	if r := f.computerSource(id); r.lastRead != nil {
		t.Errorf("two minutes later, it was tried again")
	}
	servers(nobody) // somebody has changed it: that's tried at once, and then it's an hour again
	ad.readDue(t, f)
	tried := f.computerSource(id).lastRead
	later(2 * time.Minute)
	ad.readDue(t, f)
	if again := f.computerSource(id).lastRead; tried == nil || again == nil || !again.Equal(*tried) {
		t.Errorf("after a change, it was tried at %v and at %v", tried, again)
	}
	servers(ad.server)
	if n := ad.readDue(t, f); n != 1 || f.computerSource(id).enabledCount != 1 {
		t.Errorf("with the right server, it was read %d times", n)
	}

	settings.Name, settings.Servers = "Refused AD", []string{ad.server}
	dc = f.as("acme-admin").directoryComputers()
	refused := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{Secret: "a wrong one", Settings: settings})
	if refused.GetPassed() || refused.GetSource().GetOn() {
		t.Errorf("after a refusal: %v", refused)
	}
	// Whoever has only mistyped it enters it again, and doesn't wait for a day.
	mended := call(t, dc.UpdateDirectoryComputerSource, &apiv1.UpdateDirectoryComputerSourceRequest{
		SourceId: refused.GetSource().GetSourceId(), Revision: refused.GetSource().GetRevision(), Settings: settings, Secret: "good-secret",
	})
	if n := ad.readDue(t, f); !mended.GetPassed() || n != 1 {
		t.Errorf("with the right password, it was read %d times: %v", n, mended)
	}
}

// With another base, only what's outside of it goes. What's missing below it is missed like on any other day, and what's gone stays.
func TestIntegrationDirectoryComputersBelowAnotherBase(t *testing.T) {
	t.Parallel()
	pc := func(guid int, cn string) mockADComputer {
		return mockADComputer{guid: guid, rid: uint32(1100 + guid), cn: cn, os: "Windows 11 Pro", osVer: "10.0 (26100)"} //nolint:gosec // test
	}
	ad := startPagedMockAD(t, "reader-secret", []mockADComputer{pc(1, "SMALL-HERE"), pc(2, "SMALL-AWAY"), pc(3, "SMALL-GONE"), pc(4, "OUTSIDE")})
	ad.filterBase = true
	f, later := withTime(t)
	dc := f.as("acme-admin").directoryComputers()
	settings := &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", Servers: []string{ad.server}, Ca: ad.ca, ServiceAccount: "CN=computers,DC=example,DC=test"}
	src := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{Secret: "reader-secret", Settings: settings}).GetSource()
	ad.readDue(t, f)
	f.exec(`UPDATE directory_computers SET gone_at = $1 WHERE cn = 'SMALL-GONE'`, f.clock.now())
	state := func() string {
		t.Helper()
		var out []string
		rows, _ := f.pool.Query(t.Context(), `SELECT cn || CASE WHEN gone_at IS NOT NULL THEN ' gone' WHEN missed_reads > 0 THEN ' missed' ELSE '' END FROM directory_computers ORDER BY cn`)
		var one string
		if _, err := pgx.ForEachRow(rows, []any{&one}, func() error { out = append(out, one); return nil }); err != nil {
			t.Fatal(err)
		}
		return strings.Join(out, ", ")
	}
	ad.mu.Lock()
	ad.computers = []mockADComputer{pc(1, "SMALL-HERE"), pc(4, "OUTSIDE")}
	ad.mu.Unlock()
	for _, tt := range []struct{ base, want string }{
		{"dc=EXAMPLE,dc=test", "OUTSIDE, SMALL-AWAY missed, SMALL-GONE gone, SMALL-HERE"}, // the same place, written in full
		{"OU=Small,DC=example,DC=test", "SMALL-AWAY gone, SMALL-GONE gone, SMALL-HERE"},
	} {
		later(25 * time.Hour)
		settings.Base = tt.base
		saved := call(t, f.as("acme-admin").directoryComputers().UpdateDirectoryComputerSource, &apiv1.UpdateDirectoryComputerSourceRequest{SourceId: src.GetSourceId(), Revision: src.GetRevision(), Settings: settings})
		if src = saved.GetSource(); !saved.GetPassed() {
			t.Fatalf("%s: %v", tt.base, saved)
		}
		ad.readDue(t, f)
		if got := state(); got != tt.want {
			t.Errorf("below %s: %s, want %s", tt.base, got, tt.want)
		}
	}
}

// Many are missing for three days. One that's only missing on the third isn't gone with them.
func TestIntegrationDirectoryComputersOneMoreOnTheThirdDay(t *testing.T) {
	t.Parallel()
	var all []mockADComputer
	for i := range 14 {
		all = append(all, mockADComputer{guid: i + 1, rid: uint32(1101 + i), cn: fmt.Sprintf("PC-%02d", i), os: "Windows 11 Pro", osVer: "10.0 (26100)"}) //nolint:gosec // test
	}
	ad := startPagedMockAD(t, "reader-secret", all)
	f, later := withTime(t)
	call(t, f.as("acme-admin").directoryComputers().CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Secret:   "reader-secret",
		Settings: &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", Servers: []string{ad.server}, Ca: ad.ca, ServiceAccount: "CN=computers,DC=example,DC=test"},
	})
	ad.readDue(t, f)
	for _, left := range []int{3, 3, 2} {
		ad.mu.Lock()
		ad.computers = all[:left]
		ad.mu.Unlock()
		later(25 * time.Hour)
		ad.readDue(t, f)
	}
	var gone, late int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(gone_at), count(gone_at) FILTER (WHERE cn = 'PC-02') FROM directory_computers`).Scan(&gone, &late); err != nil || gone != 11 || late != 0 {
		t.Errorf("%d are gone, and %d of them only since today, %v", gone, late, err)
	}
}

// A read belongs to whoever has claimed it, as long as the source is on. Nothing of any other is stored.
func TestIntegrationDirectoryComputersReadByOne(t *testing.T) {
	t.Parallel()
	ad := startPagedMockAD(t, "reader-secret", []mockADComputer{
		{guid: 1, rid: 1101, cn: "PC-01", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
		{guid: 2, rid: 1102, cn: "PC-02", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
	})
	ad.pageSize = 1
	release := sync.OnceFunc(func() { close(ad.page2Go) })
	t.Cleanup(release)
	f, _ := withTime(t)
	src := call(t, f.as("acme-admin").directoryComputers().CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Secret:   "reader-secret",
		Settings: &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", Servers: []string{ad.server}, Ca: ad.ca, ServiceAccount: "CN=computers,DC=example,DC=test"},
	}).GetSource()
	row := f.computerSource(src.GetSourceId())
	ad.mu.Lock()
	ad.holdPage2 = true
	ad.mu.Unlock()
	over := make(chan error, 1)
	go func() {
		_, err := f.srv.syncComputerSource(t.Context(), row, directory.ComputerOptions{})
		over <- err
	}()
	select {
	case <-ad.page2Hit:
	case <-time.After(10 * time.Second):
		t.Fatal("it never came to the second page")
	}
	before := ad.binds.Load()
	if _, err := f.srv.syncComputerSource(t.Context(), row, directory.ComputerOptions{}); err != nil || ad.binds.Load() != before {
		t.Errorf("another server has read the same one again, %v", err)
	}
	dc := f.as("acme-admin").directoryComputers()
	call(t, dc.TurnOffDirectoryComputerSource, &apiv1.TurnOffDirectoryComputerSourceRequest{SourceId: src.GetSourceId()})
	release()
	if err := <-over; err != nil {
		t.Fatal(err)
	}
	if r := f.computerSource(src.GetSourceId()); r.enabledCount != 0 || r.lastRead != nil || r.enabled {
		t.Errorf("it was turned off meanwhile, and has %d computers from %v", r.enabledCount, r.lastRead)
	}
	call(t, dc.TurnOnDirectoryComputerSource, &apiv1.TurnOnDirectoryComputerSourceRequest{SourceId: src.GetSourceId(), Revision: src.GetRevision()})
	if ad.readDue(t, f) != 1 || f.computerSource(src.GetSourceId()).enabledCount != 2 {
		t.Error("after turning it on, it wasn't read")
	}
	// Pressing it again doesn't read it again.
	if again := call(t, dc.TurnOnDirectoryComputerSource, &apiv1.TurnOnDirectoryComputerSourceRequest{SourceId: src.GetSourceId(), Revision: src.GetRevision()}); again.GetSource().GetReading() {
		t.Errorf("turning on what's on: %v", again)
	}
}

// A computer that two directories of the list have is there once: the one that still has it counts.
func TestIntegrationDirectoryComputersInTwoSources(t *testing.T) {
	t.Parallel()
	pc := func(guid int, cn string) mockADComputer {
		return mockADComputer{guid: guid, rid: uint32(1100 + guid), cn: cn, host: strings.ToLower(cn) + ".example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"} //nolint:gosec // test
	}
	ad := startPagedMockAD(t, "reader-secret", []mockADComputer{pc(1, "PC-01"), pc(2, "PC-02"), pc(3, "SMALL-03"), pc(4, "PC-04")})
	ad.filterBase = true
	f := newFixture(t, keepsSecrets(t), localOutbound(t))
	f.networks()
	ids := map[string]string{}
	for name, base := range map[string]string{"Workstations": "OU=Workstations,DC=example,DC=test", "Small": "OU=Small,DC=example,DC=test", "Everything": ""} {
		ids[name] = call(t, f.as("acme-admin").directoryComputers().CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
			Secret:   "reader-secret",
			Settings: &apiv1.DirectoryComputerSourceSettings{Name: name, Servers: []string{ad.server}, Ca: ad.ca, ServiceAccount: "CN=computers,DC=example,DC=test", Base: base},
		}).GetSource().GetSourceId()
	}
	totals := func(source string) (total, enabled, gone uint32) {
		t.Helper()
		l := call(t, f.as("acme-admin").directoryComputers().ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: ids[source]})
		if int(l.GetTotal()) != len(l.GetComputers()) {
			t.Errorf("%q says %d, and shows %d", source, l.GetTotal(), len(l.GetComputers()))
		}
		return l.GetTotal(), l.GetEnabledTotal(), l.GetGoneTotal()
	}
	ad.readDue(t, f)
	if total, enabled, _ := totals(""); total != 4 || enabled != 4 {
		t.Errorf("four computers in overlapping directories count as %d, and %d enabled", total, enabled)
	}
	if total, _, _ := totals("Everything"); total != 4 {
		t.Errorf("one directory by itself has %d", total)
	}

	// One moves from the base of the first to that of the second. Nobody reads the third any more.
	call(t, f.as("acme-admin").directoryComputers().TurnOffDirectoryComputerSource, &apiv1.TurnOffDirectoryComputerSourceRequest{SourceId: ids["Everything"]})
	ad.mu.Lock()
	ad.computers = []mockADComputer{pc(1, "PC-01"), pc(2, "SMALL-02"), pc(3, "SMALL-03"), pc(4, "PC-04")}
	ad.mu.Unlock()
	for range 2 {
		f.clock.advance(25 * time.Hour)
		ad.readDue(t, f)
	}
	if _, _, gone := totals("Workstations"); gone != 1 {
		t.Fatalf("%d are gone from the first directory", gone)
	}
	if total, enabled, gone := totals(""); total != 4 || enabled != 4 || gone != 0 {
		t.Errorf("after the move: %d, %d enabled, %d gone", total, enabled, gone)
	}
	// One is deleted. The directory that nobody reads doesn't keep it alive.
	ad.mu.Lock()
	ad.computers = ad.computers[1:]
	ad.mu.Unlock()
	for range 2 {
		f.clock.advance(25 * time.Hour)
		ad.readDue(t, f)
	}
	if total, enabled, gone := totals(""); total != 4 || enabled != 3 || gone != 1 {
		t.Errorf("after one was deleted: %d, %d enabled, %d gone", total, enabled, gone)
	}
}

// A computer's name leads to its device, if the computer has signed in to the network itself. A wrong device would be worse than none.
func TestIntegrationDirectoryComputersLeadToTheirDevices(t *testing.T) {
	t.Parallel()
	var list []mockADComputer
	for i, cn := range []string{"LAPTOP", "DOCKED-1", "DOCKED-2", "SILENT", "BEFORE", "AFTER", "GUEST", "TWICE", "HIDDEN", "RETURNS", "VISITS", "BOTH", "HALF"} {
		list = append(list, mockADComputer{guid: i + 1, rid: uint32(1101 + i), cn: cn, os: "Windows 11 Pro", osVer: "10.0 (26100)"}) //nolint:gosec // test
	}
	ad := startPagedMockAD(t, "reader-secret", list)
	f := newFixture(t, keepsSecrets(t), localOutbound(t))
	f.networks()
	call(t, f.as("acme-admin").directoryComputers().CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Secret:   "reader-secret",
		Settings: &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", Servers: []string{ad.server}, Ca: ad.ca, ServiceAccount: "CN=computers,DC=example,DC=test"},
	})
	ad.readDue(t, f)

	f.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'east', 'East', 'east'), ('acme', 'west', 'West', 'west')`)
	mac := func(n int) string { return fmt.Sprintf("02:00:5e:00:53:%02x", n) }
	for n, id := range []string{"cable", "wifi", "dock", "again", "guest", "one", "hidden", "dock2", "left", "right", "known"} {
		status := "active"
		if id == "hidden" {
			status = "retired"
		}
		f.device("acme", id, status)
		f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1, $2)`, mac(n), id)
	}
	f.exec(`UPDATE devices SET visitor_since = $1 WHERE device_id = 'guest'`, noon)
	// Two devices have the same MAC address, each in an address space of its own.
	f.device("acme", "other", "active")
	f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ('acme', $1, 'lab', 'other')`, mac(5))
	now := f.clock.now()
	server := "east"
	signsIn := func(rid, at int, first, last time.Duration) {
		t.Helper()
		f.exec(`INSERT INTO signin_seen (org_id, server_id, mac, kind, identity_key, account, first_at, last_at, whole, policies) VALUES ('acme', $5, $1, 'computer', $2, 'EXAMPLE\PC$', $3, $4, true, '{}')`,
			mac(at), fmt.Sprintf("S-1-5-21-100-200-300-%d", rid), now.Add(-first), now.Add(-last), server)
	}
	const day = 24 * time.Hour
	signsIn(1101, 0, 90*day, 9*day)  // the laptop, by cable
	signsIn(1101, 1, 60*day, 1*day)  // and by Wi-Fi, which is newer
	signsIn(1102, 2, 50*day, 3*day)  // two at one dock
	signsIn(1103, 2, 40*day, 20*day) //
	signsIn(1105, 3, 90*day, 30*day) // one was set up anew, with another account
	signsIn(1106, 3, 29*day, 1*day)
	signsIn(1107, 4, 9*day, 1*day)
	signsIn(1108, 5, 9*day, 1*day)
	signsIn(1109, 6, 9*day, 1*day)
	// One comes back to a dock after another was there, and tells another sign-in server than the first time.
	signsIn(1110, 7, 60*day, 60*day)
	signsIn(1111, 7, 30*day, 30*day)
	signsIn(1112, 8, 9*day, 1*day) // at two devices at the very same time
	signsIn(1112, 9, 9*day, 1*day)
	signsIn(1113, 10, 9*day, 1*day) // the same, and nobody knows what the other one is
	signsIn(1113, 11, 9*day, 1*day)
	server = "west"
	signsIn(1110, 7, 1*day, 1*day)
	server = "east"

	got := map[string]string{}
	for _, c := range call(t, f.as("acme-admin").directoryComputers().ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{}).GetComputers() {
		got[c.GetCn()] = c.GetDeviceId()
	}
	want := map[string]string{"LAPTOP": "wifi", "DOCKED-1": "", "DOCKED-2": "", "SILENT": "", "BEFORE": "", "AFTER": "again", "GUEST": "", "TWICE": "", "HIDDEN": "", "RETURNS": "", "VISITS": "", "BOTH": "", "HALF": ""}
	if !maps.Equal(got, want) {
		t.Errorf("they lead to %v, want %v", got, want)
	}
	// Somebody else signs in at the laptop's Wi-Fi, just now. Nobody can tell whose that is any more, and the older cable is no answer.
	signsIn(1104, 1, 0, 0)
	for _, name := range []string{"LAPTOP", "SILENT"} {
		if c := call(t, f.as("acme-admin").directoryComputers().ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{Search: name}).GetComputers()[0]; c.GetDeviceId() != "" {
			t.Errorf("with another computer there, %s leads to %q", name, c.GetDeviceId())
		}
	}
}

// What somebody changes during a read counts at once, and one that's off isn't read.
func TestIntegrationDirectoryComputersChangedWhileReading(t *testing.T) {
	t.Parallel()
	ad := startPagedMockAD(t, "reader-secret", []mockADComputer{
		{guid: 1, rid: 1101, cn: "PC-01", host: "pc-01.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
		{guid: 2, rid: 1102, cn: "PC-02", host: "pc-02.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
	})
	ad.pageSize = 1
	release := sync.OnceFunc(func() { close(ad.page2Go) })
	t.Cleanup(release)
	f := newFixture(t, keepsSecrets(t), localOutbound(t))
	f.networks()
	dc := f.as("acme-admin").directoryComputers()
	settings := &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", Servers: []string{ad.server}, Ca: ad.ca, ServiceAccount: "CN=computers,DC=example,DC=test"}
	src := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{Secret: "reader-secret", Settings: settings}).GetSource()
	source := func() *apiv1.DirectoryComputerSource {
		t.Helper()
		return call(t, dc.ListDirectoryComputerSources, &apiv1.ListDirectoryComputerSourcesRequest{}).GetSources()[0]
	}

	ad.mu.Lock()
	ad.holdPage2 = true
	ad.mu.Unlock()
	over := make(chan error, 1)
	go func() { over <- f.srv.syncDueComputerSources(t.Context()) }()
	select {
	case <-ad.page2Hit:
	case <-time.After(10 * time.Second):
		t.Fatal("it never came to the second page")
	}
	if s := source(); !s.GetReading() {
		t.Errorf("nobody sees that it's being read: %+v", s)
	}
	settings.Name = "Renamed AD"
	call(t, dc.UpdateDirectoryComputerSource, &apiv1.UpdateDirectoryComputerSourceRequest{SourceId: src.GetSourceId(), Revision: src.GetRevision(), Settings: settings})
	release()
	if err := <-over; err != nil {
		t.Fatal(err)
	}
	if s := source(); s.GetReading() || s.GetEnabledComputers() != 0 {
		t.Errorf("after a read with settings that changed: %+v", s)
	}
	if ad.readDue(t, f) != 1 || source().GetEnabledComputers() != 2 {
		t.Errorf("it wasn't read again with the new settings: %+v", source())
	}

	f.clock.advance(25 * time.Hour)
	row := f.computerSource(src.GetSourceId())
	call(t, f.as("acme-admin").directoryComputers().TurnOffDirectoryComputerSource, &apiv1.TurnOffDirectoryComputerSourceRequest{SourceId: src.GetSourceId()})
	before := ad.binds.Load()
	if _, err := f.srv.syncComputerSource(t.Context(), row, directory.ComputerOptions{}); err != nil || ad.binds.Load() != before {
		t.Errorf("one that was just turned off was read: %v", err)
	}
}

// Whoever changes directories for people locks those first, and then users. Changes here do the same, or two of them could
// wait for each other.
func TestIntegrationDirectoryComputersLockLikeDirectories(t *testing.T) {
	t.Parallel()
	ad := startPagedMockAD(t, "good-secret", nil)
	f := newFixture(t, keepsSecrets(t), localOutbound(t))
	f.networks()
	ad.forPeople(t, f, "")
	dc := f.as("acme-admin").directoryComputers()
	tx, err := f.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := tx.Exec(t.Context(), `SELECT FROM sign_on_providers WHERE org_id = 'acme' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	over := make(chan error, 1)
	go func() {
		_, err := dc.CreateDirectoryComputerSource(t.Context(), connect.NewRequest(&apiv1.CreateDirectoryComputerSourceRequest{
			Settings: &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", SignInDirectoryId: "ad-signin", ReuseLogin: true},
		}))
		over <- err
	}()
	for waits, until := false, time.Now().Add(10*time.Second); !waits; time.Sleep(20 * time.Millisecond) {
		if err := f.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, int32(tx.Conn().PgConn().PID())).Scan(&waits); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(until) {
			t.Fatal("it doesn't wait for the directories")
		}
	}
	if _, err := tx.Exec(t.Context(), `SELECT FROM users WHERE org_id = 'acme' AND user_id = 'acme-admin' FOR NO KEY UPDATE NOWAIT`); err != nil {
		t.Errorf("it has locked a user before the directories: %v", err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-over; err != nil {
		t.Error(err)
	}
}

func TestIntegrationDirectoryComputersSignInWhileReading(t *testing.T) {
	t.Parallel()
	ad := startPagedMockAD(t, "good-secret", []mockADComputer{
		{guid: 1, rid: 1101, cn: "PC-01", host: "pc-01.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
		{guid: 2, rid: 1102, cn: "PC-02", host: "pc-02.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
	})
	ad.pageSize = 1
	t.Cleanup(func() {
		select {
		case <-ad.page2Go:
		default:
			close(ad.page2Go)
		}
	})

	f := newFixture(t, keepsSecrets(t), localOutbound(t))
	f.networks()
	liveDir := ad.forPeople(t, f, "")
	dc := f.as("acme-admin").directoryComputers()
	src := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Settings: &apiv1.DirectoryComputerSourceSettings{
			Name:              "Office Computers",
			SignInDirectoryId: "ad-signin",
			ReuseLogin:        true,
			Base:              "",
		},
	}).GetSource()

	row, err := f.srv.getComputerSource(t.Context(), f.pool, "acme", src.GetSourceId())
	if err != nil {
		t.Fatal(err)
	}
	ad.mu.Lock()
	ad.holdPage2 = true
	ad.mu.Unlock()
	syncDone := make(chan error, 1)
	go func() {
		_, err := f.srv.syncComputerSource(t.Context(), row, directory.ComputerOptions{PageSize: 1, Pause: -1})
		syncDone <- err
	}()

	select {
	case <-ad.page2Hit:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for page 2 to be held")
	}

	// While page 2 is held open, Signing in must open a session right away without waiting for the read to finish.
	signInCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	sess, err := f.srv.openDirectory(signInCtx, liveDir)
	close(ad.page2Go)
	if err != nil {
		t.Fatalf("user sign-in blocked while computer read was on page 2: %v", err)
	}
	sess.Close()
	if err := <-syncDone; err != nil {
		t.Fatalf("sync failed after releasing page 2: %v", err)
	}
}

func TestIntegrationDirectoryComputersBindCounting(t *testing.T) {
	t.Parallel()
	ad := startPagedMockAD(t, "real-secret", []mockADComputer{
		{guid: 1, rid: 1101, cn: "PC-01", host: "pc-01.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
	})
	f := newFixture(t, keepsSecrets(t), localOutbound(t))
	f.networks()
	live := ad.forPeople(t, f, "")
	dc := f.as("acme-admin").directoryComputers()
	// Create tests immediately (1 bind on the wire, fails -> stays off).
	createResp := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Secret: "wrong-1",
		Settings: &apiv1.DirectoryComputerSourceSettings{
			Name:           "UPN Source",
			Servers:        []string{ad.server},
			Ca:             ad.ca,
			ServiceAccount: "reader@example.test",
			Base:           "OU=Workstations,DC=example,DC=test",
		},
	})
	src := createResp.GetSource()
	if createResp.GetPassed() || src.GetOn() {
		t.Fatalf("expected failed create with wrong password: %+v", createResp)
	}
	afterFirst := ad.binds.Load()
	if afterFirst != 1 {
		t.Fatalf("expected 1 bind after first save, got %d", afterFirst)
	}

	// Changing only the base must not clear the refusal, or send the password again.
	rev := src.GetRevision()
	baseOnly := call(t, dc.UpdateDirectoryComputerSource, &apiv1.UpdateDirectoryComputerSourceRequest{
		SourceId: src.GetSourceId(),
		Revision: rev,
		Settings: &apiv1.DirectoryComputerSourceSettings{
			Name:           "UPN Source",
			Servers:        []string{ad.server},
			Ca:             ad.ca,
			ServiceAccount: "reader@example.test",
			Base:           "OU=Other,DC=example,DC=test",
		},
	}).GetSource()
	rev = baseOnly.GetRevision()
	if ad.binds.Load() != afterFirst {
		t.Fatalf("base-only edit cleared refusal pause and sent %d extra binds", ad.binds.Load()-afterFirst)
	}

	// Changing password repeatedly still caps total wire binds at MostTries-1 (keeping last try for Signing in).
	for i := range 4 {
		upd := call(t, dc.UpdateDirectoryComputerSource, &apiv1.UpdateDirectoryComputerSourceRequest{
			SourceId: src.GetSourceId(),
			Revision: rev,
			Secret:   fmt.Sprintf("wrong-%d", i+2),
			Settings: &apiv1.DirectoryComputerSourceSettings{
				Name:           "UPN Source",
				Servers:        []string{ad.server},
				Ca:             ad.ca,
				ServiceAccount: "reader@example.test",
				Base:           "OU=Other,DC=example,DC=test",
			},
		}).GetSource()
		rev = upd.GetRevision()
	}
	if got := int(ad.binds.Load()); got != directory.MostTries-1 {
		t.Fatalf("wire binds=%d, want %d (MostTries-1 kept for Signing in)", got, directory.MostTries-1)
	}

	// Nobody but the directory knows whether that name@domain is another DN's account. So the two count together, up to the most
	// that one account may have, whoever adds how many of them.
	for i := range 3 {
		call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
			Secret: "wrong-other",
			Settings: &apiv1.DirectoryComputerSourceSettings{
				Name:           fmt.Sprintf("Other CN %d", i),
				Servers:        []string{ad.server},
				Ca:             ad.ca,
				ServiceAccount: "CN=Panoptes Service,DC=example,DC=test",
			},
		})
	}
	if got := int(ad.binds.Load()); got != directory.MostTries {
		t.Fatalf("%d wrong passwords went out for what may be one account, want %d", got, directory.MostTries)
	}
	// The account of the people has its last try all the same.
	session, err := f.srv.openDirectory(t.Context(), live)
	if err != nil {
		t.Fatalf("people can't sign in: %v", err)
	}
	session.Close()
}

func TestIntegrationDirectoryComputersBulkAndReadNow(t *testing.T) {
	t.Parallel()
	const n = 2000
	many := make([]mockADComputer, n)
	for i := range n {
		many[i] = mockADComputer{
			guid:  5000 + i,
			rid:   uint32(10000 + i), //nolint:gosec // test
			cn:    fmt.Sprintf("BULK-%04d", i+1),
			host:  fmt.Sprintf("bulk-%04d.example.test", i+1),
			os:    "Windows 11 Pro",
			osVer: "10.0 (26100)",
		}
	}
	ad := startPagedMockAD(t, "reader-secret", many)
	ad.pageSize = 500
	t.Cleanup(func() {
		select {
		case <-ad.page2Go:
		default:
			close(ad.page2Go)
		}
	})

	f := newFixture(t, keepsSecrets(t), localOutbound(t))
	f.networks()
	dc := f.as("acme-admin").directoryComputers()

	src := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Secret: "reader-secret",
		Settings: &apiv1.DirectoryComputerSourceSettings{
			Name:           "Large AD",
			Servers:        []string{ad.server},
			Ca:             ad.ca,
			ServiceAccount: "CN=reader,DC=example,DC=test",
			Base:           "OU=Workstations,DC=example,DC=test",
		},
	}).GetSource()
	f.clock.advance(20 * time.Minute)
	ad.mu.Lock()
	ad.holdPage2 = true
	ad.mu.Unlock()

	// ReadDirectoryComputersNow must return immediately without touching AD (even while page 2 would block!).
	before := ad.binds.Load()
	call(t, dc.ReadDirectoryComputersNow, &apiv1.ReadDirectoryComputersNowRequest{SourceId: src.GetSourceId()})
	if ad.binds.Load() != before {
		t.Fatalf("ReadDirectoryComputersNow must only mark due, not bind synchronously (binds=%d)", ad.binds.Load()-before)
	}
	// Watcher picks up the requested read and bulk-stores all 2,000 computers via CopyFrom.
	close(ad.page2Go)
	if err := f.srv.syncDueComputerSources(t.Context()); err != nil {
		t.Fatalf("syncDueComputerSources: %v", err)
	}
	list := call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: src.GetSourceId(), PageSize: 10})
	if list.GetTotal() != n || list.GetEnabledTotal() != n {
		t.Fatalf("expected %d computers stored via CopyFrom, got total=%d enabled=%d", n, list.GetTotal(), list.GetEnabledTotal())
	}
}

func TestIntegrationDirectoryComputersMissInterval(t *testing.T) {
	t.Parallel()
	var twelve []mockADComputer
	for i := range 12 {
		twelve = append(twelve, mockADComputer{guid: 10 + i, rid: uint32(1000 + i), cn: fmt.Sprintf("PC-%02d", i+1), host: fmt.Sprintf("pc-%02d.example.test", i+1), os: "Windows 11 Pro", osVer: "10.0 (26100)"}) //nolint:gosec // test
	}
	ad := startPagedMockAD(t, "reader-secret", twelve)
	f := newFixture(t, keepsSecrets(t), localOutbound(t))
	f.networks()
	dc := f.as("acme-admin").directoryComputers()

	src := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Secret: "reader-secret",
		Settings: &apiv1.DirectoryComputerSourceSettings{
			Name:           "Interval AD",
			Servers:        []string{ad.server},
			Ca:             ad.ca,
			ServiceAccount: "CN=reader,DC=example,DC=test",
			Base:           "OU=Workstations,DC=example,DC=test",
		},
	}).GetSource()

	syncNow := func() {
		t.Helper()
		row, err := f.srv.getComputerSource(t.Context(), f.pool, "acme", src.GetSourceId())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.srv.syncComputerSource(t.Context(), row, directory.ComputerOptions{Pause: -1}); err != nil {
			t.Fatal(err)
		}
	}
	syncNow()

	// Drop 1 computer and run two complete reads 1 hour apart -> must NOT be marked gone yet.
	ad.mu.Lock()
	ad.computers = twelve[1:]
	ad.mu.Unlock()
	f.clock.advance(time.Hour)
	syncNow()
	f.clock.advance(time.Hour)
	syncNow()
	list := call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: src.GetSourceId()})
	if list.GetGoneTotal() != 0 {
		t.Fatalf("two reads 1 hour apart must not mark a computer gone: gone=%d", list.GetGoneTotal())
	}

	// After 20+ hours, next complete read marks it gone.
	f.clock.advance(21 * time.Hour)
	syncNow()
	list = call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: src.GetSourceId()})
	if list.GetGoneTotal() != 1 {
		t.Fatalf("after 20+ hours, computer should be marked gone: gone=%d", list.GetGoneTotal())
	}

	// Restore all 12, then drop 11 and run 3 reads 1 hour apart -> must stay held at 1, not gone.
	ad.mu.Lock()
	ad.computers = twelve
	ad.mu.Unlock()
	f.clock.advance(time.Hour)
	syncNow()

	ad.mu.Lock()
	ad.computers = twelve[:1]
	ad.mu.Unlock()
	for range 3 {
		f.clock.advance(time.Hour)
		syncNow()
	}
	list = call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: src.GetSourceId()})
	if list.GetGoneTotal() != 0 {
		t.Fatalf("three sudden-drop reads 1 hour apart must not mark computers gone: gone=%d", list.GetGoneTotal())
	}
	cur, err := f.srv.getComputerSource(t.Context(), f.pool, "acme", src.GetSourceId())
	if err != nil {
		t.Fatal(err)
	}
	if cur.dropHeldReads != 1 {
		t.Fatalf("expected drop_held_reads=1 within 20h window, got %d", cur.dropHeldReads)
	}

	// Advance 21h for read 2 (held=2), then another 21h for read 3 (marked gone).
	f.clock.advance(21 * time.Hour)
	syncNow()
	cur, _ = f.srv.getComputerSource(t.Context(), f.pool, "acme", src.GetSourceId())
	if cur.dropHeldReads != 2 {
		t.Fatalf("expected drop_held_reads=2 after 21h, got %d", cur.dropHeldReads)
	}
	f.clock.advance(21 * time.Hour)
	syncNow()
	list = call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: src.GetSourceId()})
	if list.GetGoneTotal() != 11 {
		t.Fatalf("expected 11 computers marked gone after 3 daily reads >=20h apart, got %d", list.GetGoneTotal())
	}
}

func TestIntegrationDirectoryComputersRootAndBaseChange(t *testing.T) {
	t.Parallel()
	ad := startPagedMockAD(t, "reader-secret", []mockADComputer{
		{guid: 1, rid: 1101, cn: "SMALL-01", host: "small-01.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
		{guid: 2, rid: 1102, cn: "SMALL-02", host: "small-02.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
		{guid: 3, rid: 1103, cn: "OTHER-01", host: "other-01.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
		{guid: 4, rid: 1104, cn: "OTHER-02", host: "other-02.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
	})
	ad.filterBase = true
	f := newFixture(t, keepsSecrets(t), localOutbound(t))
	f.networks()
	dc := f.as("acme-admin").directoryComputers()

	src := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Secret: "reader-secret",
		Settings: &apiv1.DirectoryComputerSourceSettings{
			Name:           "Root AD",
			Servers:        []string{ad.server},
			Ca:             ad.ca,
			ServiceAccount: "CN=reader,DC=example,DC=test",
			Base:           "DC=example,DC=test",
		},
	}).GetSource()

	syncNow := func() {
		t.Helper()
		row, err := f.srv.getComputerSource(t.Context(), f.pool, "acme", src.GetSourceId())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.srv.syncComputerSource(t.Context(), row, directory.ComputerOptions{Pause: -1}); err != nil {
			t.Fatal(err)
		}
	}
	syncNow()

	// Switch the server's permanent domain GUID -> sync must refuse and mark nothing gone.
	ad.mu.Lock()
	ad.domainGUID[0] = 99
	ad.mu.Unlock()
	f.clock.advance(24 * time.Hour)
	syncNow()
	afterWrongRoot, err := f.srv.getComputerSource(t.Context(), f.pool, "acme", src.GetSourceId())
	if err != nil {
		t.Fatal(err)
	}
	if afterWrongRoot.lastError == "" || afterWrongRoot.goneCount != 0 {
		t.Fatalf("expected error and 0 gone when directory permanent ID changed: err=%q gone=%d", afterWrongRoot.lastError, afterWrongRoot.goneCount)
	}

	// Restore domain GUID and narrow base to OU=Small -> out-of-scope rows must be deleted, not marked gone.
	ad.mu.Lock()
	ad.domainGUID[0] = 7
	ad.mu.Unlock()
	dc = f.as("acme-admin").directoryComputers()
	upd := call(t, dc.UpdateDirectoryComputerSource, &apiv1.UpdateDirectoryComputerSourceRequest{
		SourceId: src.GetSourceId(),
		Revision: src.GetRevision(),
		Settings: &apiv1.DirectoryComputerSourceSettings{
			Name:           "Root AD",
			Servers:        []string{ad.server},
			Ca:             ad.ca,
			ServiceAccount: "CN=reader,DC=example,DC=test",
			Base:           "OU=Small,DC=example,DC=test",
		},
	}).GetSource()
	f.clock.advance(24 * time.Hour)
	syncNow()
	list := call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: src.GetSourceId()})
	if list.GetTotal() != 2 || list.GetGoneTotal() != 0 {
		t.Fatalf("changing base must delete out-of-scope rows without marking them gone: total=%d gone=%d", list.GetTotal(), list.GetGoneTotal())
	}

	// activeBefore is counted BEFORE storing new computers:
	// Start with 12 computers in OU=Small; then 11 of those 12 vanish while 50 new ones appear.
	// Pre-upsert ratio is 11/12 (91% -> drop held!), whereas post-upsert would be 11/62 (17.7% -> missed!).
	_ = upd
	var batchA []mockADComputer
	batchA = append(batchA,
		mockADComputer{guid: 1, rid: 1101, cn: "SMALL-01", host: "small-01.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
		mockADComputer{guid: 2, rid: 1102, cn: "SMALL-02", host: "small-02.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
	)
	for i := range 10 {
		batchA = append(batchA, mockADComputer{guid: 200 + i, rid: uint32(3000 + i), cn: fmt.Sprintf("SMALL-A%02d", i+1), host: fmt.Sprintf("small-a%02d.example.test", i+1), os: "Windows 11 Pro", osVer: "10.0 (26100)"}) //nolint:gosec // test
	}
	ad.mu.Lock()
	ad.computers = batchA
	ad.mu.Unlock()
	f.clock.advance(24 * time.Hour)
	syncNow()

	var batchB []mockADComputer
	batchB = append(batchB, batchA[0]) // keep 1 of the 12 -> 11 missing
	for i := range 50 {
		batchB = append(batchB, mockADComputer{guid: 400 + i, rid: uint32(4000 + i), cn: fmt.Sprintf("SMALL-B%02d", i+1), host: fmt.Sprintf("small-b%02d.example.test", i+1), os: "Windows 11 Pro", osVer: "10.0 (26100)"}) //nolint:gosec // test
	}
	ad.mu.Lock()
	ad.computers = batchB
	ad.mu.Unlock()
	f.clock.advance(24 * time.Hour)
	syncNow()
	afterSwap, err := f.srv.getComputerSource(t.Context(), f.pool, "acme", src.GetSourceId())
	if err != nil {
		t.Fatal(err)
	}
	if afterSwap.dropHeldAt == nil || afterSwap.dropHeldTotal != 12 || afterSwap.dropHeldCount != 11 {
		t.Fatalf("expected drop guard on pre-upsert activeBefore=12 missing=11, got held=%v count=%d total=%d", afterSwap.dropHeldAt, afterSwap.dropHeldCount, afterSwap.dropHeldTotal)
	}
}

func TestIntegrationDirectoryComputersEmptyAndSkipped(t *testing.T) {
	t.Parallel()
	initial := []mockADComputer{
		{guid: 1, rid: 1101, cn: "PC-01", host: "pc-01.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
		{guid: 2, rid: 1102, cn: "PC-02", host: "pc-02.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
		{guid: 3, rid: 1103, cn: "PC-03", host: "pc-03.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
	}
	ad := startPagedMockAD(t, "reader-secret", initial)
	f := newFixture(t, keepsSecrets(t), localOutbound(t))
	f.networks()
	dc := f.as("acme-admin").directoryComputers()

	src := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Secret: "reader-secret",
		Settings: &apiv1.DirectoryComputerSourceSettings{
			Name:           "Small AD",
			Servers:        []string{ad.server},
			Ca:             ad.ca,
			ServiceAccount: "CN=reader,DC=example,DC=test",
			Base:           "OU=Workstations,DC=example,DC=test",
		},
	}).GetSource()

	syncNow := func() {
		t.Helper()
		row, err := f.srv.getComputerSource(t.Context(), f.pool, "acme", src.GetSourceId())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.srv.syncComputerSource(t.Context(), row, directory.ComputerOptions{Pause: -1}); err != nil {
			t.Fatal(err)
		}
	}
	syncNow()

	// Empty reads (0 computers) on a small source (<10) must never mark anything gone, even after 3 daily reads.
	ad.mu.Lock()
	ad.computers = nil
	ad.mu.Unlock()
	for range 3 {
		f.clock.advance(24 * time.Hour)
		syncNow()
	}
	list := call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: src.GetSourceId()})
	if list.GetGoneTotal() != 0 {
		t.Fatalf("empty reads must never mark computers gone: gone=%d", list.GetGoneTotal())
	}
	if r := f.computerSource(src.GetSourceId()); r.failingSince == nil || !strings.Contains(r.lastError, "returned no computers") {
		t.Errorf("nobody hears about empty reads: %v, %q", r.failingSince, r.lastError)
	}
	// Whoever has mended it needn't wait for long until it can be read again.
	f.clock.advance(2 * time.Minute)
	call(t, f.as("acme-admin").directoryComputers().ReadDirectoryComputersNow, &apiv1.ReadDirectoryComputersNowRequest{SourceId: src.GetSourceId()})

	// Non-trust skipped entry (missing objectGUID) makes the read incomplete -> omitted PC-03 stays untouched.
	ad.mu.Lock()
	ad.computers = initial[:2]
	ad.extraRaw = []map[string]string{{"cn": "NO-GUID", "userAccountControl": "4096"}}
	ad.mu.Unlock()
	for range 2 {
		f.clock.advance(24 * time.Hour)
		syncNow()
	}
	list = call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: src.GetSourceId()})
	if list.GetGoneTotal() != 0 {
		t.Fatalf("read with non-trust skipped entry must be incomplete: gone=%d", list.GetGoneTotal())
	}
	// It was read, so it isn't failing. But something is missing, and that's said.
	if r := f.computerSource(src.GetSourceId()); r.failingSince != nil || !strings.Contains(r.lastError, "permanent ID") {
		t.Errorf("after entries without an ID: %v, %q", r.failingSince, r.lastError)
	}

	// Interdomain trust account (0x800 = 2048) skipped is normal -> read IS complete, PC-03 IS marked gone after 2 daily reads.
	ad.mu.Lock()
	ad.computers = initial[:2]
	ad.extraRaw = []map[string]string{{"cn": "TRUST$", "userAccountControl": "2048"}}
	ad.mu.Unlock()
	for range 2 {
		f.clock.advance(24 * time.Hour)
		syncNow()
	}
	list = call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: src.GetSourceId()})
	if list.GetGoneTotal() != 1 {
		t.Fatalf("trust-account skip should still complete and mark PC-03 gone: gone=%d", list.GetGoneTotal())
	}
}

func TestIntegrationDirectoryComputersCancelAndRetry(t *testing.T) {
	t.Parallel()
	ad := startPagedMockAD(t, "reader-secret", []mockADComputer{
		{guid: 1, rid: 1101, cn: "PC-01", host: "pc-01.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
		{guid: 2, rid: 1102, cn: "PC-02", host: "pc-02.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
	})
	f := newFixture(t, keepsSecrets(t), localOutbound(t))
	f.networks()
	dc := f.as("acme-admin").directoryComputers()

	src := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Secret: "reader-secret",
		Settings: &apiv1.DirectoryComputerSourceSettings{
			Name:           "Retry AD",
			Servers:        []string{ad.server},
			Ca:             ad.ca,
			ServiceAccount: "CN=reader,DC=example,DC=test",
			Base:           "OU=Workstations,DC=example,DC=test",
		},
	}).GetSource()
	// Clear Create's initial next_read_at so we can verify cancelled sync leaves nextRead nil.
	f.exec(`UPDATE directory_computer_sources SET next_read_at = NULL, read_requested_at = NULL WHERE source_id = $1`, src.GetSourceId())

	// Cancelled ctx writes nothing (neither last_read_at nor failing_since nor last_error nor next_read_at).
	row, err := f.srv.getComputerSource(t.Context(), f.pool, "acme", src.GetSourceId())
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := f.srv.syncComputerSource(cancelled, row, directory.ComputerOptions{Pause: -1}); err == nil {
		t.Fatal("expected cancelled context error")
	}
	afterCancel, err := f.srv.getComputerSource(t.Context(), f.pool, "acme", src.GetSourceId())
	if err != nil {
		t.Fatal(err)
	}
	if afterCancel.lastRead != nil || afterCancel.failingSince != nil || afterCancel.lastError != "" || afterCancel.nextRead != nil {
		t.Fatalf("cancelled sync wrote state: lastRead=%v failingSince=%v lastError=%q nextRead=%v",
			afterCancel.lastRead, afterCancel.failingSince, afterCancel.lastError, afterCancel.nextRead)
	}

	// Transient mid-read failure (page 2 drops) schedules a retry in 1 hour (not 1 minute, not 24 hours).
	ad.mu.Lock()
	ad.pageSize = 1
	ad.dropPage2 = true
	ad.mu.Unlock()
	beforeFail := ad.binds.Load()
	if err := f.srv.syncDueComputerSources(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ad.binds.Load() != beforeFail+1 {
		t.Fatalf("expected 1 failed attempt, got %d", ad.binds.Load()-beforeFail)
	}
	// 5 minutes later: must NOT spin and retry yet.
	f.clock.advance(5 * time.Minute)
	if err := f.srv.syncDueComputerSources(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ad.binds.Load() != beforeFail+1 {
		t.Fatalf("transient failure retried too soon (5m): binds=%d", ad.binds.Load()-beforeFail)
	}
	// 65 minutes later: retries after 1 hour and succeeds once the DC is healthy again.
	ad.mu.Lock()
	ad.dropPage2 = false
	ad.mu.Unlock()
	f.clock.advance(60 * time.Minute)
	if err := f.srv.syncDueComputerSources(t.Context()); err != nil {
		t.Fatal(err)
	}
	if ad.binds.Load() != beforeFail+2 {
		t.Fatalf("expected retry after 1 hour, got binds=%d", ad.binds.Load()-beforeFail)
	}
	list := call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: src.GetSourceId()})
	if list.GetTotal() != 2 {
		t.Fatalf("expected 2 computers after 1-hour retry succeeded, got %d", list.GetTotal())
	}
}

func TestIntegrationDirectoryComputersTruncatedMidReadLaggingAndCleanup(t *testing.T) {
	t.Parallel()
	ad := startPagedMockAD(t, "reader-secret", []mockADComputer{
		{guid: 1, rid: 1101, cn: "PC-01", host: "pc-01.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)", lastLogon: "133790000000000000", pwdLastSet: "133795000000000000"},
		{guid: 2, rid: 1102, cn: "PC-02", host: "pc-02.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
		{guid: 3, rid: 1103, cn: "PC-03", host: "pc-03.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
		{guid: 4, rid: 1104, cn: "PC-04", host: "pc-04.example.test", os: "Windows 11 Pro", osVer: "10.0 (26100)"},
	})
	f := newFixture(t, keepsSecrets(t), localOutbound(t))
	f.networks()
	dc := f.as("acme-admin").directoryComputers()

	src := call(t, dc.CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Secret: "reader-secret",
		Settings: &apiv1.DirectoryComputerSourceSettings{
			Name:           "Guard AD",
			Servers:        []string{ad.server},
			Ca:             ad.ca,
			ServiceAccount: "CN=reader,DC=example,DC=test",
			Base:           "OU=Workstations,DC=example,DC=test",
		},
	}).GetSource()

	syncWith := func(opts directory.ComputerOptions) {
		t.Helper()
		row, err := f.srv.getComputerSource(t.Context(), f.pool, "acme", src.GetSourceId())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.srv.syncComputerSource(t.Context(), row, opts); err != nil {
			t.Fatal(err)
		}
	}
	syncWith(directory.ComputerOptions{Pause: -1})

	// Two truncated reads 24h apart must leave missed_reads = 0 and gone_at IS NULL for all 4 computers.
	for range 2 {
		f.clock.advance(24 * time.Hour)
		syncWith(directory.ComputerOptions{PageSize: 2, Limit: 2, Pause: -1})
	}
	var missedOrGone int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM directory_computers WHERE org_id = 'acme' AND source_id = $1 AND (missed_reads > 0 OR gone_at IS NOT NULL)`, src.GetSourceId()).Scan(&missedOrGone); err != nil {
		t.Fatal(err)
	}
	if missedOrGone != 0 {
		t.Fatalf("truncated reads marked %d computers missed or gone", missedOrGone)
	}

	// Mid-read page-2 disconnect must also leave missed_reads = 0 and gone_at IS NULL.
	ad.mu.Lock()
	ad.pageSize = 2
	ad.dropPage2 = true
	ad.mu.Unlock()
	f.clock.advance(24 * time.Hour)
	syncWith(directory.ComputerOptions{PageSize: 2, Pause: -1})
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM directory_computers WHERE org_id = 'acme' AND source_id = $1 AND (missed_reads > 0 OR gone_at IS NOT NULL)`, src.GetSourceId()).Scan(&missedOrGone); err != nil {
		t.Fatal(err)
	}
	if missedOrGone != 0 {
		t.Fatalf("mid-read page-2 disconnect marked %d computers missed or gone", missedOrGone)
	}

	// Lagging DC returning older lastLogonTimestamp & pwdLastSet with older OS must NOT roll back PC-01.
	ad.mu.Lock()
	ad.dropPage2 = false
	ad.pageSize = 0
	ad.computers[0].os = "Windows 10 Pro"
	ad.computers[0].osVer = "10.0 (19045)"
	ad.computers[0].lastLogon = "133500000000000000"
	ad.computers[0].pwdLastSet = "133500000000000000"
	ad.mu.Unlock()
	f.clock.advance(24 * time.Hour)
	syncWith(directory.ComputerOptions{Pause: -1})
	list := call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: src.GetSourceId(), Search: "PC-01"})
	if len(list.GetComputers()) != 1 || list.GetComputers()[0].GetRelease() != "Windows 11 24H2" || list.GetComputers()[0].GetOsChangedAt() != nil {
		t.Fatalf("lagging DC rolled back PC-01 OS version: %+v", list.GetComputers())
	}
	// The same if it doesn't say when the computer signed in, or not even what it runs.
	for os, times := range map[string][2]string{"Windows 10 Pro": {"", "133500000000000000"}, "": {"133790000000000000", "133795000000000000"}} {
		ad.mu.Lock()
		ad.computers[0].os, ad.computers[0].lastLogon, ad.computers[0].pwdLastSet = os, times[0], times[1]
		ad.mu.Unlock()
		f.clock.advance(24 * time.Hour)
		syncWith(directory.ComputerOptions{Pause: -1})
		if c := call(t, f.as("acme-admin").directoryComputers().ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: src.GetSourceId(), Search: "PC-01"}).GetComputers()[0]; c.GetRelease() != "Windows 11 24H2" || c.GetOsChangedAt() != nil {
			t.Errorf("without a time, and with the system %q: %v", os, c)
		}
	}
	// Nor if it's only the version that can't be read any more.
	ad.mu.Lock()
	ad.computers[0].os, ad.computers[0].osVer, ad.computers[0].lastLogon, ad.computers[0].pwdLastSet = "Windows 11 Pro", "", "133800000000000000", "133800000000000000"
	ad.mu.Unlock()
	f.clock.advance(24 * time.Hour)
	syncWith(directory.ComputerOptions{Pause: -1})
	if c := call(t, f.as("acme-admin").directoryComputers().ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: src.GetSourceId(), Search: "PC-01"}).GetComputers()[0]; c.GetRelease() != "Windows 11 24H2" || c.GetOsChangedAt() != nil {
		t.Errorf("without its version: %v", c)
	}
	// If the login may read neither time, nobody can tell which is newer. Then it's what was read.
	ad.mu.Lock()
	ad.computers[0].os, ad.computers[0].osVer, ad.computers[0].lastLogon, ad.computers[0].pwdLastSet = "Windows 11 Pro", "10.0 (26200)", "", ""
	ad.mu.Unlock()
	f.clock.advance(24 * time.Hour)
	syncWith(directory.ComputerOptions{Pause: -1})
	if c := call(t, f.as("acme-admin").directoryComputers().ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: src.GetSourceId(), Search: "PC-01"}).GetComputers()[0]; c.GetRelease() != "Windows 11 25H2" {
		t.Errorf("without both times: %v", c)
	}
	// A login that may not read whether a computer is disabled doesn't enable it.
	f.exec(`UPDATE directory_computers SET disabled = true WHERE cn = 'PC-02'`)
	ad.mu.Lock()
	was := ad.computers[1]
	ad.computers = slices.Delete(ad.computers, 1, 2)
	ad.extraRaw = []map[string]string{{"objectGUID": "\x03" + strings.Repeat("\x00", 14) + "\x55", "cn": "PC-02", "operatingSystem": "Windows 11 Pro", "operatingSystemVersion": "10.0 (26100)"},
		{"objectGUID": "\x63" + strings.Repeat("\x00", 14) + "\x55", "cn": "NEW-PC"}}
	ad.mu.Unlock()
	f.clock.advance(24 * time.Hour)
	syncWith(directory.ComputerOptions{Pause: -1})
	if c := call(t, f.as("acme-admin").directoryComputers().ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: src.GetSourceId(), Search: "PC-02"}).GetComputers()[0]; !c.GetDisabled() {
		t.Errorf("without its state: %v", c)
	}
	// Nor does it call a new one enabled.
	if c := call(t, f.as("acme-admin").directoryComputers().ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: src.GetSourceId(), Search: "NEW-PC"}); c.GetTotal() != 1 || !c.GetComputers()[0].GetStateUnknown() || c.GetEnabledTotal() != 0 || f.computerSource(src.GetSourceId()).unknownCount != 1 {
		t.Errorf("a new one without its state: %v", c)
	}
	f.exec(`DELETE FROM directory_computers WHERE cn = 'NEW-PC'`)
	ad.mu.Lock()
	ad.computers, ad.extraRaw = slices.Insert(ad.computers, 1, was), nil
	ad.mu.Unlock()
	dc = f.as("acme-admin").directoryComputers()

	// Long-gone rows (gone_at > 1 year ago) are pruned automatically during complete sync.
	f.exec(`UPDATE directory_computers SET gone_at = $2 WHERE org_id = 'acme' AND source_id = $1 AND cn = 'PC-04'`, src.GetSourceId(), f.clock.now().AddDate(-1, -1, 0))
	ad.mu.Lock()
	ad.computers = ad.computers[:3]
	ad.mu.Unlock()
	f.clock.advance(24 * time.Hour)
	syncWith(directory.ComputerOptions{Pause: -1})
	all := call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: src.GetSourceId()})
	if all.GetTotal() != 3 || all.GetGoneTotal() != 0 {
		t.Fatalf("expected PC-04 (>1 year gone) to be pruned: total=%d gone=%d", all.GetTotal(), all.GetGoneTotal())
	}

	// Long multibyte UTF-8 search string must not crash Postgres (cutTo truncates by runes).
	longUTF8 := strings.Repeat("ü", 150)
	_ = call(t, dc.ListDirectoryComputers, &apiv1.ListDirectoryComputersRequest{SourceId: src.GetSourceId(), Search: longUTF8})
}

// A directory is read again while somebody merges two devices. One of its computers has changed, and another one is new, and their devices go into
// the queue one after the other. The merge has the new one's and wants the other. Postgres ends one of the two, and the read tries again.
func TestIntegrationDirectoryComputersReadBesideAMerge(t *testing.T) {
	t.Parallel()
	changed, added := mockADComputer{guid: 1, rid: 1101, cn: "PC-01", os: "Windows 11 Pro", osVer: "10.0 (26100)"}, mockADComputer{guid: 2, rid: 1102, cn: "PC-02", os: "Windows 11 Pro", osVer: "10.0 (26200)"}
	ad := startPagedMockAD(t, "reader-secret", []mockADComputer{changed})
	f := newFixture(t, keepsSecrets(t), localOutbound(t))
	f.networks()
	id := call(t, f.as("acme-admin").directoryComputers().CreateDirectoryComputerSource, &apiv1.CreateDirectoryComputerSourceRequest{
		Secret:   "reader-secret",
		Settings: &apiv1.DirectoryComputerSourceSettings{Name: "Office AD", Servers: []string{ad.server}, Ca: ad.ca, ServiceAccount: "CN=computers,DC=example,DC=test"},
	}).GetSource().GetSourceId()
	ad.readDue(t, f)
	f.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'east', 'East', 'east')`)
	for n, device := range map[uint32]string{1101: "b-changed", 1102: "a-new"} {
		f.device("acme", device, "active")
		mac := fmt.Sprintf("02:00:5e:00:53:%02x", n-1100)
		f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, mac, device)
		f.exec(`INSERT INTO signin_seen (org_id, server_id, mac, kind, identity_key, account, first_at, last_at, whole, policies) VALUES ('acme', 'east', $1::text::macaddr, 'computer', $2, 'PC$', $3, $3, true, '{}')`, mac, inDomain(n), noon)
	}
	f.exec(`INSERT INTO classify_queue (org_id, device_id, baseline) SELECT org_id, device_id, false FROM devices WHERE device_id IN ('a-new', 'b-changed') ON CONFLICT DO NOTHING`)
	changed.osVer = "10.0 (26300)"
	ad.mu.Lock()
	ad.computers = []mockADComputer{changed, added}
	ad.mu.Unlock()

	merge, err := f.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer merge.Rollback(context.WithoutCancel(t.Context())) //nolint:errcheck // it's committed by then
	if _, err := merge.Exec(t.Context(), `SELECT classify_again('acme', ARRAY['a-new'])`); err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	row := f.computerSource(id)
	go func() {
		_, err := f.srv.syncComputerSource(t.Context(), row, directory.ComputerOptions{Pause: -1})
		read <- err
	}()
	for end, waits := time.Now().Add(20*time.Second), false; !waits; time.Sleep(10 * time.Millisecond) {
		if err := f.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, int32(merge.Conn().PgConn().PID())).Scan(&waits); err != nil { //nolint:gosec // a process ID
			t.Fatal(err)
		}
		if time.Now().After(end) {
			t.Fatal("the read doesn't wait for the merge")
		}
	}
	if _, err := f.pool.Exec(t.Context(), `SELECT 1 FROM classify_queue WHERE device_id = 'b-changed' FOR UPDATE NOWAIT`); err == nil {
		t.Fatal("the read holds nothing that the merge wants, so this tests nothing")
	}
	time.Sleep(200 * time.Millisecond) // so that it's the read that has waited for a second first, and that Postgres ends
	if _, err := merge.Exec(t.Context(), `UPDATE device_macs SET device_id = 'a-new' WHERE org_id = 'acme' AND device_id = 'b-changed'`); err != nil {
		t.Fatalf("the merge: %v", err)
	}
	if err := merge.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-read; err != nil {
		t.Errorf("the read: %v", err)
	}
	var builds string
	if err := f.pool.QueryRow(t.Context(), `SELECT string_agg(cn || ' ' || os_version, ', ' ORDER BY cn) FROM directory_computers`).Scan(&builds); err != nil || builds != "PC-01 10.0 (26300), PC-02 10.0 (26200)" {
		t.Errorf("the directory has %s, %v", builds, err)
	}
}
