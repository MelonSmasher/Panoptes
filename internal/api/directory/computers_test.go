package directory

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// searchAttributes extracts the requested attribute list from a BER SearchRequest packet.
func searchAttributes(op *ber.Packet) []string {
	if op.Tag != ldap.ApplicationSearchRequest || len(op.Children) < 8 {
		return nil
	}
	var attrs []string
	for _, c := range op.Children[7].Children {
		attrs = append(attrs, c.Data.String())
	}
	return attrs
}

// searchPaging extracts RFC 2696 page size and cookie from an LDAPMessage's optional controls.
func searchPaging(msg *ber.Packet) (size int64, cookie []byte, ok bool) {
	if len(msg.Children) < 3 {
		return 0, nil, false
	}
	for _, c := range msg.Children[2].Children {
		if len(c.Children) < 2 || c.Children[0].Data.String() != ldap.ControlTypePaging {
			continue
		}
		raw := c.Children[len(c.Children)-1].ByteValue
		val := ber.DecodePacket(raw)
		if val == nil || len(val.Children) < 2 {
			return 0, nil, false
		}
		sz, _ := val.Children[0].Value.(int64)
		return sz, val.Children[1].ByteValue, true
	}
	return 0, nil, false
}

// resultWithPaging returns a SearchResultDone message carrying an RFC 2696 paging control.
func resultWithPaging(id int64, code uint16, cookie []byte) *ber.Packet {
	r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultDone, nil, "")
	r.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), ""))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))

	m := message(id, r)
	ctrlVal := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	ctrlVal.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 0, ""))
	ctrlVal.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(cookie), ""))

	ctrl := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
	ctrl.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, ldap.ControlTypePaging, ""))
	ctrl.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(ctrlVal.Bytes()), ""))

	controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
	controls.AppendChild(ctrl)
	m.AppendChild(controls)
	return m
}

// serveMsg is like serve, handing the whole LDAPMessage (including controls) to says.
func serveMsg(t *testing.T, says func(id int64, msg *ber.Packet) []*ber.Packet) *hostile {
	t.Helper()
	cert, ca := authority(t, "localhost", time.Now().Add(time.Hour))
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := &hostile{t: t, ln: ln, cert: cert, ca: ca}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{h.cert}, MinVersion: tls.VersionTLS12})
				for {
					p, err := ber.ReadPacket(tc)
					if err != nil || len(p.Children) < 2 {
						return
					}
					id, _ := p.Children[0].Value.(int64)
					h.mu.Lock()
					cuts := h.cuts
					h.mu.Unlock()
					answers := says(id, p)
					if answers == nil {
						return // server chose to hang up
					}
					for _, answer := range answers {
						b := answer.Bytes()
						if cuts > 0 {
							_, _ = tc.Write(b[:min(cuts, len(b))])
							return
						}
						if _, err := tc.Write(b); err != nil {
							return
						}
					}
				}
			}()
		}
	}()
	return h
}

func makeGUIDBytes(n int) string {
	var b [16]byte
	binary.LittleEndian.PutUint32(b[0:4], uint32(n+1)) //nolint:gosec // test helper
	b[15] = 0x42
	return string(b[:])
}

func makeSIDBytes(rid uint32) string {
	b := make([]byte, 28)
	b[0], b[1], b[7] = 1, 5, 5
	binary.LittleEndian.PutUint32(b[8:12], 21)
	binary.LittleEndian.PutUint32(b[12:16], 1001)
	binary.LittleEndian.PutUint32(b[16:20], 2002)
	binary.LittleEndian.PutUint32(b[20:24], 3003)
	binary.LittleEndian.PutUint32(b[24:28], rid)
	return string(b)
}

// LAPS, password, key, delegation, ACL, BitLocker, group, person and creator-SID attributes must
// never be requested, neither in the allow-list nor on the wire.
func TestComputerAttributesNeverAskForSecrets(t *testing.T) {
	t.Parallel()
	forbidden := []string{
		// Wildcards and empty request (which means all user attributes in LDAP).
		"*", "+", "",
		// Legacy and Windows LAPS attributes.
		"ms-Mcs-AdmPwd",
		"ms-Mcs-AdmPwdExpirationTime",
		"msLAPS-Password",
		"msLAPS-EncryptedPassword",
		"msLAPS-EncryptedPasswordHistory",
		"msLAPS-EncryptedDSRMPassword",
		"msLAPS-EncryptedDSRMPasswordHistory",
		"msLAPS-PasswordExpirationTime",
		"msLAPS-CurrentPasswordVersion",
		// Passwords, hashes, key credentials, gMSA, delegation, TPM, BitLocker, certs, SPNs, ACLs.
		"userPassword",
		"unicodePwd",
		"lmPwdHistory",
		"ntPwdHistory",
		"supplementalCredentials",
		"msDS-KeyCredentialLink",
		"msDS-ManagedPassword",
		"msDS-AllowedToActOnBehalfOfOtherIdentity",
		"msDS-AllowedToDelegateTo",
		"msTPM-OwnerInformation",
		"msFVE-RecoveryPassword",
		"msFVE-RecoveryInformation",
		"userCertificate",
		"servicePrincipalName",
		"ntSecurityDescriptor",
		"unixUserPassword",
		"krbPrincipalKey",
		"ipaNTHash",
		// Groups, people, and excluded attributes (including creator SID value and uSNChanged).
		"memberOf",
		"tokenGroups",
		"member",
		"userPrincipalName",
		"mail",
		"description",
		"managedBy",
		"mS-DS-CreatorSID",
		"uSNChanged",
	}
	isForbidden := func(attr string) bool {
		return slices.ContainsFunc(forbidden, func(f string) bool { return strings.EqualFold(f, attr) })
	}

	allowed := ComputerAttributes(ActiveDirectory)
	if len(allowed) == 0 {
		t.Fatal("empty allow-list for ActiveDirectory")
	}
	for _, a := range allowed {
		if isForbidden(a) {
			t.Errorf("allow-list includes forbidden attribute %q", a)
		}
	}

	var mu sync.Mutex
	var wire [][]string
	var filters []string
	h := serveMsg(t, func(id int64, msg *ber.Packet) []*ber.Packet {
		op := msg.Children[1]
		if op.Tag == ldap.ApplicationBindRequest {
			return []*ber.Packet{result(id, ldap.ApplicationBindResponse, 0, "")}
		}
		if op.Tag == ldap.ApplicationSearchRequest {
			f, _ := ldap.DecompileFilter(op.Children[6])
			mu.Lock()
			wire = append(wire, searchAttributes(op))
			filters = append(filters, f)
			mu.Unlock()
			return []*ber.Packet{resultWithPaging(id, 0, nil)}
		}
		return nil
	})
	s := connected(t, h.at())
	if _, err := s.ReadComputers(t.Context(), ComputerOptions{Pause: -1}, nil); err != nil {
		t.Fatalf("ReadComputers: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(wire) != 1 || filters[0] != "(objectCategory=computer)" {
		t.Fatalf("unexpected searches: filters=%v attrs=%v", filters, wire)
	}
	for i, attrs := range wire {
		if len(attrs) == 0 {
			t.Errorf("search %d sent empty attribute list (requests all attributes)", i)
		}
		for _, a := range attrs {
			if isForbidden(a) {
				t.Errorf("search %d requested forbidden attribute %q on the wire", i, a)
			}
		}
	}
}

// 20,000 computers paged across 40 pages of 500, plus limit truncation and exact-boundary completion.
func TestReadComputers20000(t *testing.T) {
	t.Parallel()
	const total = 20_000
	var abandoned atomic.Int32

	makeServer := func(trailingEmpty bool) *hostile {
		return serveMsg(t, func(id int64, msg *ber.Packet) []*ber.Packet {
			op := msg.Children[1]
			switch op.Tag {
			case ldap.ApplicationBindRequest:
				return []*ber.Packet{result(id, ldap.ApplicationBindResponse, 0, "")}
			case ldap.ApplicationSearchRequest:
				size, cookie, ok := searchPaging(msg)
				if !ok {
					t.Errorf("search missing RFC 2696 paging control")
					return []*ber.Packet{result(id, ldap.ApplicationSearchResultDone, ldap.LDAPResultUnwillingToPerform, "no paging")}
				}
				if size == 0 {
					abandoned.Add(1)
					return []*ber.Packet{resultWithPaging(id, 0, nil)}
				}
				offset := 0
				if len(cookie) > 0 {
					var err error
					offset, err = strconv.Atoi(string(cookie))
					if err != nil {
						return []*ber.Packet{result(id, ldap.ApplicationSearchResultDone, ldap.LDAPResultProtocolError, "bad cookie")}
					}
				}
				end := min(offset+int(size), total)
				packets := make([]*ber.Packet, 0, end-offset+1)
				for i := offset; i < end; i++ {
					name := fmt.Sprintf("PC-%05d", i+1)
					packets = append(packets, entry(id, "CN="+name+",OU=Workstations,DC=example,DC=test", map[string]string{
						"objectGUID":             makeGUIDBytes(i),
						"objectSid":              makeSIDBytes(uint32(1000 + i)), //nolint:gosec // bounded
						"dNSHostName":            strings.ToLower(name) + ".example.test",
						"cn":                     name,
						"sAMAccountName":         name + "$",
						"operatingSystem":        "Windows 10 Pro",
						"operatingSystemVersion": "10.0 (26100)",
						"lastLogonTimestamp":     "133790000000000000",
						"pwdLastSet":             "133795000000000000",
						"whenCreated":            "20260115120000.0Z",
						"userAccountControl":     "4096",
					}))
				}
				var nextCookie []byte
				if end < total || trailingEmpty && offset < total {
					nextCookie = []byte(strconv.Itoa(end))
				}
				packets = append(packets, resultWithPaging(id, 0, nextCookie))
				return packets
			}
			return nil
		})
	}

	h := makeServer(false)
	s := connected(t, h.at())
	seen := make(map[string]struct{}, total)
	read, err := s.ReadComputers(t.Context(), ComputerOptions{PageSize: 500, Pause: -1}, func(c Computer) error {
		seen[c.ID] = struct{}{}
		return nil
	})
	if err != nil {
		t.Fatalf("20,000 computers read failed: %v (%v)", err, cause(err))
	}
	if read.Count != total || len(seen) != total || read.Pages != 40 || read.Skipped != 0 || read.Duplicates != 0 || read.Truncated {
		t.Errorf("got %+v (unique=%d), want count=%d pages=40", read, len(seen), total)
	}

	// Exact boundary with trailing empty page: Limit == total must not claim Truncated.
	sExact := connected(t, makeServer(true).at())
	readExact, err := sExact.ReadComputers(t.Context(), ComputerOptions{PageSize: 500, Limit: total, Pause: -1}, nil)
	if err != nil || readExact.Count != total || readExact.Truncated {
		t.Errorf("exact boundary: %+v, %v", readExact, err)
	}

	// Truncation below total stops early and sends RFC 2696 abandon (size=0).
	abandoned.Store(0)
	var got int
	readLim, err := s.ReadComputers(t.Context(), ComputerOptions{PageSize: 500, Limit: 1200, Pause: -1}, func(Computer) error {
		got++
		return nil
	})
	if err != nil || !readLim.Truncated || readLim.Count != 1200 || got != 1200 || readLim.Pages != 3 {
		t.Errorf("limited read: %+v (got=%d), %v", readLim, got, err)
	}
	if abandoned.Load() == 0 {
		t.Errorf("expected RFC 2696 abandon control on early stop")
	}
}

func TestReadComputersPacingAndDuplicates(t *testing.T) {
	t.Parallel()
	const pages = 4
	h := serveMsg(t, func(id int64, msg *ber.Packet) []*ber.Packet {
		op := msg.Children[1]
		if op.Tag == ldap.ApplicationBindRequest {
			return []*ber.Packet{result(id, ldap.ApplicationBindResponse, 0, "")}
		}
		if op.Tag != ldap.ApplicationSearchRequest {
			return nil
		}
		_, cookie, _ := searchPaging(msg)
		page, _ := strconv.Atoi(string(cookie))
		var next []byte
		if page+1 < pages {
			next = []byte(strconv.Itoa(page + 1))
		}
		// Repeat GUID 0 on page 2 to verify deduplication across pages.
		guidIdx := page
		if page == 2 {
			guidIdx = 0
		}
		return []*ber.Packet{
			entry(id, fmt.Sprintf("CN=pc-%d,DC=example,DC=test", page), map[string]string{
				"objectGUID": makeGUIDBytes(guidIdx),
				"cn":         fmt.Sprintf("pc-%d", page),
			}),
			resultWithPaging(id, 0, next),
		}
	})
	s := connected(t, h.at())
	began := time.Now()
	var ids []string
	read, err := s.ReadComputers(t.Context(), ComputerOptions{PageSize: 1, Pause: 15 * time.Millisecond}, func(c Computer) error {
		ids = append(ids, c.ID)
		return nil
	})
	elapsed := time.Since(began)
	if err != nil || read.Count != 3 || read.Duplicates != 1 || read.Pages != pages || len(ids) != 3 {
		t.Fatalf("got %+v ids=%d, %v", read, len(ids), err)
	}
	if elapsed < 3*15*time.Millisecond {
		t.Errorf("expected at least 3 pauses (45ms), finished in %v", elapsed)
	}
}

func TestReadComputersBrokenConnection(t *testing.T) {
	t.Parallel()

	t.Run("mid-page TCP drop", func(t *testing.T) {
		t.Parallel()
		h := serveMsg(t, func(id int64, msg *ber.Packet) []*ber.Packet {
			if msg.Children[1].Tag != ldap.ApplicationSearchRequest {
				return []*ber.Packet{result(id, ldap.ApplicationBindResponse, 0, "")}
			}
			return []*ber.Packet{
				entry(id, "CN=pc-1,DC=example,DC=test", map[string]string{"objectGUID": makeGUIDBytes(1), "cn": "pc-1"}),
				resultWithPaging(id, 0, nil),
			}
		})
		h.cuts = 12
		s := connected(t, h.at())
		if _, err := s.ReadComputers(t.Context(), ComputerOptions{Pause: -1}, nil); WhyOf(err) != Broken {
			t.Errorf("mid-page drop: got %v, want Broken", err)
		}
	})

	t.Run("hangup between pages", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		h := serveMsg(t, func(id int64, msg *ber.Packet) []*ber.Packet {
			if msg.Children[1].Tag != ldap.ApplicationSearchRequest {
				return []*ber.Packet{result(id, ldap.ApplicationBindResponse, 0, "")}
			}
			if calls.Add(1) == 1 {
				return []*ber.Packet{
					entry(id, "CN=pc-1,DC=example,DC=test", map[string]string{"objectGUID": makeGUIDBytes(1), "cn": "pc-1"}),
					resultWithPaging(id, 0, []byte("page2")),
				}
			}
			return nil // drop connection on page 2
		})
		s := connected(t, h.at())
		read, err := s.ReadComputers(t.Context(), ComputerOptions{Pause: -1}, nil)
		if WhyOf(err) != Broken || read.Count != 1 {
			t.Errorf("between-page drop: %+v, %v, want Broken", read, err)
		}
	})

	t.Run("oversized page exceeds wire cap", func(t *testing.T) {
		t.Parallel()
		huge := strings.Repeat("A", maxComputerPageBytes+1024)
		h := serveMsg(t, func(id int64, msg *ber.Packet) []*ber.Packet {
			if msg.Children[1].Tag != ldap.ApplicationSearchRequest {
				return []*ber.Packet{result(id, ldap.ApplicationBindResponse, 0, "")}
			}
			return []*ber.Packet{
				entry(id, "CN=huge,DC=example,DC=test", map[string]string{"objectGUID": makeGUIDBytes(1), "operatingSystem": huge}),
				resultWithPaging(id, 0, nil),
			}
		})
		s := connected(t, h.at())
		if _, err := s.ReadComputers(t.Context(), ComputerOptions{Pause: -1}, nil); WhyOf(err) != Broken {
			t.Errorf("oversized page: got %v, want Broken", err)
		}
	})

	t.Run("oversized cookie rejected", func(t *testing.T) {
		t.Parallel()
		bigCookie := bytes.Repeat([]byte("c"), maxCookieBytes+1)
		h := serveMsg(t, func(id int64, msg *ber.Packet) []*ber.Packet {
			if msg.Children[1].Tag != ldap.ApplicationSearchRequest {
				return []*ber.Packet{result(id, ldap.ApplicationBindResponse, 0, "")}
			}
			return []*ber.Packet{
				entry(id, "CN=loop,DC=example,DC=test", map[string]string{"objectGUID": makeGUIDBytes(1), "cn": "loop"}),
				resultWithPaging(id, 0, bigCookie),
			}
		})
		s := connected(t, h.at())
		if _, err := s.ReadComputers(t.Context(), ComputerOptions{Pause: -1}, nil); WhyOf(err) != Broken {
			t.Errorf("oversized cookie: got %v, want Broken", err)
		}
	})

	t.Run("repeated cookie loop with duplicate entries stops cleanly", func(t *testing.T) {
		t.Parallel()
		h := serveMsg(t, func(id int64, msg *ber.Packet) []*ber.Packet {
			if msg.Children[1].Tag != ldap.ApplicationSearchRequest {
				return []*ber.Packet{result(id, ldap.ApplicationBindResponse, 0, "")}
			}
			size, _, _ := searchPaging(msg)
			if size == 0 {
				return []*ber.Packet{resultWithPaging(id, 0, nil)}
			}
			out := make([]*ber.Packet, 0, 51)
			for range 50 {
				out = append(out, entry(id, "CN=loop,DC=example,DC=test", map[string]string{"objectGUID": makeGUIDBytes(1), "cn": "loop"}))
			}
			return append(out, resultWithPaging(id, 0, []byte("same-cookie")))
		})
		s := connected(t, h.at())
		if _, err := s.ReadComputers(t.Context(), ComputerOptions{Limit: 10, Pause: -1}, nil); WhyOf(err) != Broken {
			t.Errorf("repeated cookie loop: got %v, want Broken", err)
		}
	})

	t.Run("infinite duplicate GUID flood", func(t *testing.T) {
		t.Parallel()
		var n atomic.Int32
		h := serveMsg(t, func(id int64, msg *ber.Packet) []*ber.Packet {
			if msg.Children[1].Tag != ldap.ApplicationSearchRequest {
				return []*ber.Packet{result(id, ldap.ApplicationBindResponse, 0, "")}
			}
			size, _, _ := searchPaging(msg)
			if size == 0 {
				return []*ber.Packet{resultWithPaging(id, 0, nil)}
			}
			out := make([]*ber.Packet, 0, 51)
			for range 50 {
				out = append(out, entry(id, "CN=dup,DC=example,DC=test", map[string]string{"objectGUID": makeGUIDBytes(1), "cn": "dup"}))
			}
			return append(out, resultWithPaging(id, 0, []byte(strconv.Itoa(int(n.Add(1))))))
		})
		s := connected(t, h.at())
		if _, err := s.ReadComputers(t.Context(), ComputerOptions{Limit: 10, Pause: -1}, nil); WhyOf(err) != Broken {
			t.Errorf("duplicate flood: got %v, want Broken", err)
		}
	})

	t.Run("infinite empty pages", func(t *testing.T) {
		t.Parallel()
		var n atomic.Int32
		h := serveMsg(t, func(id int64, msg *ber.Packet) []*ber.Packet {
			if msg.Children[1].Tag != ldap.ApplicationSearchRequest {
				return []*ber.Packet{result(id, ldap.ApplicationBindResponse, 0, "")}
			}
			size, _, _ := searchPaging(msg)
			if size == 0 {
				return []*ber.Packet{resultWithPaging(id, 0, nil)}
			}
			return []*ber.Packet{resultWithPaging(id, 0, []byte(strconv.Itoa(int(n.Add(1)))))}
		})
		s := connected(t, h.at())
		if _, err := s.ReadComputers(t.Context(), ComputerOptions{Pause: -1}, nil); WhyOf(err) != Broken {
			t.Errorf("empty page loop: got %v, want Broken", err)
		}
	})

	t.Run("LDAP error codes", func(t *testing.T) {
		t.Parallel()
		for _, tt := range []struct {
			code uint16
			want Why
		}{
			{ldap.LDAPResultSizeLimitExceeded, Broken},
			{ldap.LDAPResultNoSuchObject, WrongBase},
			{ldap.LDAPResultInsufficientAccessRights, NoRight},
		} {
			h := serveMsg(t, func(id int64, msg *ber.Packet) []*ber.Packet {
				if msg.Children[1].Tag != ldap.ApplicationSearchRequest {
					return []*ber.Packet{result(id, ldap.ApplicationBindResponse, 0, "")}
				}
				return []*ber.Packet{result(id, ldap.ApplicationSearchResultDone, tt.code, "nope")}
			})
			s := connected(t, h.at())
			if _, err := s.ReadComputers(t.Context(), ComputerOptions{Pause: -1}, nil); WhyOf(err) != tt.want {
				t.Errorf("code %d: got %v, want %s", tt.code, err, tt.want)
			}
		}
	})

	t.Run("context cancelled", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		h := serveMsg(t, func(id int64, msg *ber.Packet) []*ber.Packet {
			return []*ber.Packet{resultWithPaging(id, 0, nil)}
		})
		s := connected(t, h.at())
		if _, err := s.ReadComputers(ctx, ComputerOptions{Pause: -1}, nil); WhyOf(err) != Broken {
			t.Errorf("cancelled ctx: got %v, want Broken", err)
		}
	})

	t.Run("callback error stops read", func(t *testing.T) {
		t.Parallel()
		stopErr := errors.New("stop now")
		h := serveMsg(t, func(id int64, msg *ber.Packet) []*ber.Packet {
			if msg.Children[1].Tag != ldap.ApplicationSearchRequest {
				return []*ber.Packet{result(id, ldap.ApplicationBindResponse, 0, "")}
			}
			size, _, _ := searchPaging(msg)
			if size == 0 {
				return []*ber.Packet{resultWithPaging(id, 0, nil)}
			}
			return []*ber.Packet{
				entry(id, "CN=pc-1,DC=example,DC=test", map[string]string{"objectGUID": makeGUIDBytes(1), "cn": "pc-1"}),
				resultWithPaging(id, 0, []byte("more")),
			}
		})
		s := connected(t, h.at())
		if _, err := s.ReadComputers(t.Context(), ComputerOptions{Pause: -1}, func(Computer) error { return stopErr }); !errors.Is(err, stopErr) {
			t.Errorf("callback error: got %v, want %v", err, stopErr)
		}
	})

	t.Run("unsupported directory kinds", func(t *testing.T) {
		t.Parallel()
		for _, kind := range []Kind{OpenLDAP, FreeIPA} {
			h := serveMsg(t, func(id int64, msg *ber.Packet) []*ber.Packet {
				return []*ber.Packet{result(id, ldap.ApplicationBindResponse, 0, "")}
			})
			s := connected(t, h.at(func(s *Settings) { s.Kind = kind }))
			if _, err := s.ReadComputers(t.Context(), ComputerOptions{Pause: -1}, nil); WhyOf(err) != Unsupported {
				t.Errorf("%s: got %v, want Unsupported", kind, err)
			}
			if attrs := ComputerAttributes(kind); attrs != nil {
				t.Errorf("%s: ComputerAttributes=%v, want nil", kind, attrs)
			}
		}
	})
}

func TestReadComputersWrongCertificate(t *testing.T) {
	t.Parallel()
	wrongHost, wrongHostCA := authority(t, "other.example.test", time.Now().Add(time.Hour))
	expired, expiredCA := authority(t, "localhost", time.Now().Add(-time.Hour))
	good, _ := authority(t, "localhost", time.Now().Add(time.Hour))
	_, untrustedCA := authority(t, "localhost", time.Now().Add(time.Hour))

	for _, tt := range []struct {
		name string
		cert tls.Certificate
		ca   string
		want Why
	}{
		{"wrong hostname", wrongHost, wrongHostCA, WrongName},
		{"expired", expired, expiredCA, Expired},
		{"unknown CA", good, untrustedCA, UnknownCA},
	} {
		h := serveWith(t, false, tt.cert, tt.ca, fine())
		if _, err := h.at().Connect(t.Context(), ""); WhyOf(err) != tt.want {
			t.Errorf("%s: got %v, want %s", tt.name, err, tt.want)
		}
		if h.all() != "" {
			t.Errorf("%s: bytes sent despite failed TLS: %q", tt.name, h.all())
		}
	}
}

func TestReadComputersStrangeNamesAndOverlongValues(t *testing.T) {
	t.Parallel()
	overlongName := strings.Repeat("x", 10_000)
	overlongHost := strings.Repeat("a", 300) + ".example.test"
	overlongDN := "CN=" + strings.Repeat("z", 1500) + ",DC=example,DC=test"
	valid253 := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)

	entries := []struct {
		dn    string
		attrs map[string]string
	}{
		{
			dn: "CN=Normal,OU=Workstations,DC=example,DC=test",
			attrs: map[string]string{
				"objectGUID":             makeGUIDBytes(1),
				"objectSid":              makeSIDBytes(1101),
				"dNSHostName":            "  WKSTN-01.EXAMPLE.TEST.  ",
				"cn":                     "WKSTN-01",
				"sAMAccountName":         "WKSTN-01$",
				"operatingSystem":        "Windows 10 Pro",
				"operatingSystemVersion": "10.0 (26100)",
				"lastLogonTimestamp":     "133790000000000000",
				"pwdLastSet":             "133795000000000000",
				"whenCreated":            "20250601103000.0Z",
				"userAccountControl":     "4096",
			},
		},
		{
			// Unicode, spaces, punctuation, control chars, bidi override, invalid UTF-8, disabled flag.
			dn: "CN=Weird,OU=Workstations,DC=example,DC=test",
			attrs: map[string]string{
				"objectGUID":             makeGUIDBytes(2),
				"objectSid":              "bad-sid",
				"dNSHostName":            "pc-\u202e02.example.test",
				"cn":                     "Büro PC (Lab #2)\x00\r\n\u202e\xff\xfe",
				"sAMAccountName":         "PC$2\t\n$",
				"operatingSystem":        "Windows\x00 11\u202e 日本語\xff",
				"operatingSystemVersion": "10.0\r\n (22631)",
				"lastLogonTimestamp":     "9223372036854775807",
				"pwdLastSet":             "0",
				"whenCreated":            "not-a-date",
				"userAccountControl":     "4098", // WORKSTATION_TRUST_ACCOUNT | ACCOUNTDISABLE
			},
		},
		{
			// Overlong values everywhere: host > 253 dropped, text fields truncated, DN capped.
			dn: overlongDN,
			attrs: map[string]string{
				"objectGUID":             makeGUIDBytes(3),
				"dNSHostName":            overlongHost,
				"cn":                     overlongName,
				"sAMAccountName":         overlongName + "$",
				"operatingSystem":        overlongName,
				"operatingSystemVersion": overlongName,
				"lastLogonTimestamp":     "0",
				"pwdLastSet":             "not-a-number",
			},
		},
		{
			// Hostname at exact 253-byte boundary with trailing dot is accepted.
			dn: "CN=Exact253,DC=example,DC=test",
			attrs: map[string]string{
				"objectGUID":  makeGUIDBytes(4),
				"dNSHostName": valid253 + ".",
				"cn":          "Exact253",
			},
		},
		{
			// Interdomain trust account (bit 0x800 = 2048) filtered out in Go.
			dn: "CN=TRUST$,DC=example,DC=test",
			attrs: map[string]string{
				"objectGUID":         makeGUIDBytes(5),
				"cn":                 "TRUST",
				"userAccountControl": "2048",
			},
		},
		{
			// Missing permanent ID skipped.
			dn:    "CN=NoGUID,DC=example,DC=test",
			attrs: map[string]string{"cn": "NoGUID"},
		},
	}

	h := serveMsg(t, func(id int64, msg *ber.Packet) []*ber.Packet {
		op := msg.Children[1]
		if op.Tag == ldap.ApplicationBindRequest {
			return []*ber.Packet{result(id, ldap.ApplicationBindResponse, 0, "")}
		}
		if op.Tag != ldap.ApplicationSearchRequest {
			return nil
		}
		out := make([]*ber.Packet, 0, len(entries)+1)
		for _, e := range entries {
			out = append(out, entry(id, e.dn, e.attrs))
		}
		return append(out, resultWithPaging(id, 0, nil))
	})

	s := connected(t, h.at())
	var got []Computer
	read, err := s.ReadComputers(t.Context(), ComputerOptions{Pause: -1}, func(c Computer) error {
		got = append(got, c)
		return nil
	})
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if read.Count != 4 || read.Skipped != 2 || len(got) != 4 {
		t.Fatalf("got count=%d skipped=%d len=%d, want 4/2/4", read.Count, read.Skipped, len(got))
	}

	// 0: Normal
	c0 := got[0]
	if c0.HostName != "wkstn-01.example.test" || c0.CN != "WKSTN-01" || c0.Account != "WKSTN-01" ||
		c0.SID != "S-1-5-21-1001-2002-3003-1101" || c0.OS != "Windows 10 Pro" || c0.OSVersion != "10.0 (26100)" ||
		c0.Disabled || c0.LastLogon.IsZero() || !c0.PwdLastSet.After(c0.LastLogon) ||
		!c0.Created.Equal(time.Date(2025, 6, 1, 10, 30, 0, 0, time.UTC)) {
		t.Errorf("normal entry mismatch: %+v", c0)
	}

	// 1: Weird chars & disabled
	c1 := got[1]
	if c1.HostName != "" {
		t.Errorf("hostname with bidi control must be dropped, got %q", c1.HostName)
	}
	if c1.CN != "Büro PC (Lab #2)" || c1.Account != "PC$2" || c1.OS != "Windows 11 日本語" || c1.OSVersion != "10.0 (22631)" {
		t.Errorf("weird entry cleaning mismatch: %+v", c1)
	}
	if !c1.Disabled || c1.SID != "" || !c1.LastLogon.IsZero() || !c1.PwdLastSet.IsZero() || !c1.Created.IsZero() {
		t.Errorf("weird entry flags mismatch: %+v", c1)
	}

	// 2: Overlong values bounded cleanly
	c2 := got[2]
	if c2.HostName != "" {
		t.Errorf("overlong hostname must be dropped, got len=%d", len(c2.HostName))
	}
	if utf8.RuneCountInString(c2.CN) != maxComputerName || utf8.RuneCountInString(c2.Account) != maxComputerName ||
		utf8.RuneCountInString(c2.OS) != maxOS || utf8.RuneCountInString(c2.OSVersion) != maxOS ||
		utf8.RuneCountInString(c2.DN) != maxText {
		t.Errorf("overlong bounds mismatch: cn=%d acc=%d os=%d ver=%d dn=%d",
			utf8.RuneCountInString(c2.CN), utf8.RuneCountInString(c2.Account),
			utf8.RuneCountInString(c2.OS), utf8.RuneCountInString(c2.OSVersion), utf8.RuneCountInString(c2.DN))
	}
	if !c2.LastLogon.IsZero() || !c2.PwdLastSet.IsZero() {
		t.Errorf("zero/invalid timestamps must decode as zero time: %+v", c2)
	}

	// 3: Exact 253-byte hostname accepted
	if got[3].HostName != valid253 {
		t.Errorf("253-byte hostname should be accepted, got len=%d", len(got[3].HostName))
	}
}

func TestParseADWindowsRelease(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		osName, osVer string
		wantRelease   string
		wantWin       bool
	}{
		// Windows 11 often still reports "Windows 10 ..." in AD operatingSystem; build >= 22000 decides.
		{"Windows 10 Pro", "10.0 (26100)", "Windows 11 24H2", true},
		{"Windows 11 Enterprise", "10.0 (22631)", "Windows 11 23H2", true},
		{"Windows 11 Pro", "10.0 (26200)", "Windows 11 25H2", true},
		{"Windows 11 Enterprise", "10.0 (26300)", "Windows 11 26H2", true},
		{"Windows 11 Enterprise", "10.0 (28000)", "Windows 11 26H1", true},
		{"Windows 10 Enterprise LTSC", "10.0 (19044)", "Windows 10 21H2", true},
		{"Windows 10 Pro", "10.0 (19045)", "Windows 10 22H2", true},
		// Server vs Client disambiguation on shared build 26100 and 17763.
		{"Windows Server 2025 Standard", "10.0 (26100)", "Windows Server 2025", true},
		{"Windows Server 2022 Datacenter", "10.0 (20348)", "Windows Server 2022", true},
		{"Windows Server 2019 Standard", "10.0 (17763)", "Windows Server 2019", true},
		{"Windows Server® 2008 Standard", "6.0 (6003)", "Windows Server 2008", true},
		{"Windows 7 Professional", "6.1 (7601)", "Windows 7", true},
		{"Windows Server 2008 R2 Standard", "6.1 (7601)", "Windows Server 2008 R2", true},
		// Dotted and 4-part parenthesized builds parse cleanly; bogus major.minor is rejected.
		{"Windows 11 Pro", "10.0.22621", "Windows 11 22H2", true},
		{"Windows 11 Pro", "10.0 (26100.1742)", "Windows 11 24H2", true},
		{"Windows 11 Pro", "99.0 (26100)", "", true},
		{"Windows 11 Pro", "garbage (26100)", "", true},
		// Unknown client builds >= 22000 resolve to "Windows 11" even when operatingSystem says "Windows 10".
		{"Windows 10 Pro", "10.0 (29999)", "Windows 11", true},
		{"Windows 11 Insider", "10.0 (29999)", "Windows 11", true},
		{"Windows Server Insider", "10.0 (29999)", "", true},
		{"Windows Server Datacenter", "10.0 (25398)", "Windows Server 23H2", true},
		{"Windows 11 Enterprise", "10.0 (25398)", "Windows 11", true}, // that build is only known as a server's
		{"Windows 11 Pro", "", "", true},
		// Non-Windows domain-joined hosts never produce a Windows release.
		{"Ubuntu", "24.04", "", false},
		{"Red Hat Enterprise Linux", "9.4", "", false},
		{"", "10.0 (26100)", "", false},
	} {
		rel, win := ParseADWindowsRelease(tt.osName, tt.osVer)
		if rel != tt.wantRelease || win != tt.wantWin {
			t.Errorf("ParseADWindowsRelease(%q, %q) = (%q, %t), want (%q, %t)", tt.osName, tt.osVer, rel, win, tt.wantRelease, tt.wantWin)
		}
	}
}

func TestCleanForComputersAndEmptyBase(t *testing.T) {
	t.Parallel()
	// Valid UPN login and empty base (whole domain).
	s, err := (Settings{
		Kind:    ActiveDirectory,
		Servers: []string{"dc1.example.com"},
		BindDN:  " panoptes@example.com ",
		Base:    " ",
	}).CleanForComputers()
	if err != nil {
		t.Fatalf("valid UPN + empty base failed: %v", err)
	}
	if s.BindDN != "panoptes@example.com" || s.Base != "" {
		t.Fatalf("unexpected cleaned settings: %+v", s)
	}
	// DN login and explicit OU base still work.
	if _, err := (Settings{
		Kind:    ActiveDirectory,
		Servers: []string{"dc1.example.com"},
		BindDN:  "CN=reader,DC=example,DC=com",
		Base:    "OU=Workstations,DC=example,DC=com",
	}).CleanForComputers(); err != nil {
		t.Fatalf("valid DN + OU base failed: %v", err)
	}
	// Bad logins and bases are rejected.
	for _, bad := range []string{"", "panoptes", "panoptes@localhost", "panoptes@a..b", "a b@example.com", `ACME\panoptes`, "@example.com", "panoptes@.example.com", "panoptes@a@b.com", "panoptes\n@example.com", "panoptes\x00@example.com"} {
		_, err := (Settings{Kind: ActiveDirectory, Servers: []string{"dc1.example.com"}, BindDN: bad}).CleanForComputers()
		var inv *InvalidError
		if !errors.As(err, &inv) || inv.Field != "bind_dn" {
			t.Errorf("bad login %q: got %v, want InvalidError(bind_dn)", bad, err)
		}
	}
	if _, err := (Settings{Kind: ActiveDirectory, Servers: []string{"dc1.example.com"}, BindDN: "panoptes@example.com", Base: "not-a-dn"}).CleanForComputers(); err == nil {
		t.Error("expected malformed base to be rejected")
	}

	// Empty base resolves defaultNamingContext from RootDSE for both Root() and ReadComputers().
	var searchedBases []string
	var mu sync.Mutex
	h := serveMsg(t, func(id int64, msg *ber.Packet) []*ber.Packet {
		op := msg.Children[1]
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			return []*ber.Packet{result(id, ldap.ApplicationBindResponse, 0, "")}
		case ldap.ApplicationSearchRequest:
			base := op.Children[0].Data.String()
			scope, _ := op.Children[1].Value.(int64)
			mu.Lock()
			searchedBases = append(searchedBases, base)
			mu.Unlock()
			switch {
			case base == "":
				return []*ber.Packet{
					entry(id, "", map[string]string{"defaultNamingContext": "DC=example,DC=test"}),
					result(id, ldap.ApplicationSearchResultDone, 0, ""),
				}
			case scope == ldap.ScopeBaseObject:
				return []*ber.Packet{
					entry(id, "DC=example,DC=test", map[string]string{"objectGUID": makeGUIDBytes(0)}),
					result(id, ldap.ApplicationSearchResultDone, 0, ""),
				}
			default:
				return []*ber.Packet{
					entry(id, "CN=PC-01,CN=Computers,DC=example,DC=test", map[string]string{
						"objectGUID":         makeGUIDBytes(1),
						"cn":                 "PC-01",
						"sAMAccountName":     "PC-01$",
						"operatingSystem":    "Windows 11 Pro",
						"userAccountControl": "4096",
					}),
					resultWithPaging(id, 0, nil),
				}
			}
		}
		return nil
	})
	_, port, _ := net.SplitHostPort(h.ln.Addr().String())
	cfg, err := (Settings{Kind: ActiveDirectory, Servers: []string{"localhost:" + port}, CA: h.ca, BindDN: "panoptes@example.test", Base: ""}).CleanForComputers()
	if err != nil {
		t.Fatal(err)
	}
	sess := connected(t, New(cfg, secret, guard(t, "127.0.0.1", "::1")))
	if err := sess.SignIn(); err != nil {
		t.Fatalf("UPN SignIn: %v", err)
	}
	if _, err := sess.Root(t.Context()); err != nil {
		t.Fatalf("Root with empty base: %v", err)
	}
	var got []Computer
	read, err := sess.ReadComputers(t.Context(), ComputerOptions{Pause: -1}, func(c Computer) error {
		got = append(got, c)
		return nil
	})
	if err != nil || read.Count != 1 || len(got) != 1 || got[0].CN != "PC-01" {
		t.Fatalf("ReadComputers with empty base: read=%+v got=%+v err=%v", read, got, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(searchedBases, "DC=example,DC=test") {
		t.Errorf("expected search against defaultNamingContext, saw bases: %v", searchedBases)
	}
}

func TestCleanHostNameAndFutureTimestamps(t *testing.T) {
	t.Parallel()
	for _, good := range []string{"wkstn-01.example.com", "WKSTN_01.EXAMPLE.COM.", "singlelabel"} {
		if got := cleanHostName(good); got == "" {
			t.Errorf("cleanHostName(%q) unexpectedly dropped", good)
		}
	}
	for _, bad := range []string{
		"",
		"pc..example.com",
		"-bad.example.com",
		"bad-.example.com",
		strings.Repeat("a", 64) + ".example.com",
		"рс-01.example.com", // Cyrillic homoglyphs
		"=CMD(1).example.com",
		"pc[1].example.com",
	} {
		if got := cleanHostName(bad); got != "" {
			t.Errorf("cleanHostName(%q) = %q, want empty", bad, got)
		}
	}

	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	if !dropFuture(now.Add(48*time.Hour), now).IsZero() {
		t.Error("expected timestamp 48h in the future to be dropped")
	}
	if dropFuture(now.Add(12*time.Hour), now).IsZero() {
		t.Error("expected timestamp within 24h clock skew to be kept")
	}
	// Year 2099 FILETIME and year 9999 GeneralizedTime must both be dropped.
	if !dropFuture(adTimestamp("157469184000000000"), now).IsZero() {
		t.Error("expected year 2099 FILETIME to be dropped")
	}
	if !dropFuture(generalized("99991231235959.0Z"), now).IsZero() {
		t.Error("expected year 9999 GeneralizedTime to be dropped")
	}
}

// Only an empty cookie says that a page was the last one. A server that forgets it could have more.
func TestReadComputersWithoutTheLastCookie(t *testing.T) {
	t.Parallel()
	h := serveMsg(t, func(id int64, msg *ber.Packet) []*ber.Packet {
		if msg.Children[1].Tag == ldap.ApplicationBindRequest {
			return []*ber.Packet{result(id, ldap.ApplicationBindResponse, 0, "")}
		}
		_, cookie, _ := searchPaging(msg)
		one := entry(id, "CN=pc-"+string(cookie)+",DC=example,DC=test", map[string]string{"objectGUID": makeGUIDBytes(len(cookie)), "cn": "pc"})
		if len(cookie) == 0 {
			return []*ber.Packet{one, resultWithPaging(id, 0, []byte("more"))}
		}
		return []*ber.Packet{one, result(id, ldap.ApplicationSearchResultDone, 0, "")}
	})
	if read, err := connected(t, h.at()).ReadComputers(t.Context(), ComputerOptions{Pause: -1}, nil); WhyOf(err) != Broken {
		t.Errorf("it's complete with %+v, %v", read, err)
	}
}
