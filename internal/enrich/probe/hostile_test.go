package probe

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

// A device can have 256 ports with the largest page that there is on each. What's kept of a page mustn't
// keep all of it in memory until the scan is over.
//
// It isn't parallel, because it looks at the memory of the whole process.
func TestPagesAreLetGo(t *testing.T) {
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	web := &site{scheme: "http", to: netip.MustParseAddrPort("192.0.2.1:80")}
	const pages = 16
	for what, body := range map[string][]byte{
		"€ in three bytes each":          bytes.Repeat([]byte{0x80}, maxBody),
		"a short title in a long string": []byte("<title>" + strings.Repeat(" ", maxBody-100) + "x</title>"),
	} {
		keep := make([]*enrichv1.Service, 0, pages)
		before := heap()
		for range pages {
			s := &enrichv1.Service{Data: strings.Repeat("x", 1<<20), Http: &enrichv1.Http{}}
			web.describe(s, &page{status: http.StatusOK, header: http.Header{"Content-Type": {"text/html; charset=windows-1252"}}, body: body})
			contract.Tidy(s)
			keep = append(keep, s)
		}
		most := uint64(pages * 2 * (contract.MaxHTML + contract.MaxData))
		if after := heap(); after > before+most {
			t.Errorf("%s: %d pages take %d kB, want at most %d", what, pages, (after-before)>>10, most>>10)
		}
		runtime.KeepAlive(keep)
	}
}

// Some characters take three times as much room in UTF-8. Hundreds of pages are read at once, and
// nobody looks at more of one than this.
func TestDecodedPagesHaveALimit(t *testing.T) {
	t.Parallel()
	for contentType, body := range map[string][]byte{
		"text/html; charset=windows-1252": bytes.Repeat([]byte{0x80}, maxBody),
		"text/html; charset=utf-16le":     bytes.Repeat([]byte{0x00, 0x4e}, maxBody/2),
		"text/html":                       bytes.Repeat([]byte("a"), maxBody),
	} {
		if text := decode(body, contentType); len(text) > maxBody || len(text) < maxBody-utf8.UTFMax {
			t.Errorf("%s: %d bytes become %d", contentType, len(body), len(text))
		}
	}
	if text := decode([]byte{'a', 0x80}, "text/html; charset=windows-1252"); text != "a€" {
		t.Errorf("a short page is %q", text)
	}
}

// Whatever an SSH server says, up to the point where it would have to know a secret.
func FuzzSSH(f *testing.F) {
	files, err := filepath.Glob("testdata/ssh*")
	if err != nil {
		f.Fatal(err)
	}
	for _, file := range files {
		b, err := os.ReadFile(file) //nolint:gosec // our own files
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	list := func(s string) []byte { return append([]byte{0, 0, 0, byte(len(s))}, s...) }
	offer := append([]byte{8, 20}, make([]byte, 16)...)
	for _, s := range []string{"curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
		offer = append(offer, list(s)...)
	}
	offer = append(offer, make([]byte, 5+8)...)
	packet := append([]byte{0, 0, 0, byte(len(offer))}, offer...)
	f.Add(append([]byte("hello\r\nSSH-2.0-OpenSSH_9.6\r\n"), packet...))
	reply := []byte{0, 0, 0, 12, 6, 31, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	f.Add(append(append([]byte("SSH-2.0-x\r\n"), packet...), reply...))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 128<<10 {
			return
		}
		s := askSSH(t.Context(), &cannedAddr{canned{r: bytes.NewReader(b)}})
		s2 := askSSH(t.Context(), &cannedAddr{canned{r: bytes.NewReader(b)}})
		if !proto.Equal(s, s2) {
			t.Fatal("nondeterministic askSSH")
		}
		s.ObservedAt = timestamppb.New(time.Unix(1, 0))
		contract.Tidy(s)
		if s.GetProtocol() != "ssh" {
			t.Error("it isn't SSH any more")
		}
		if err := contract.CheckService(s); err != nil {
			t.Errorf("SSH service failed CheckService: %v", err)
		}
	})
}

// Servers that go on with TLS, or don't.
func FuzzUpgrade(f *testing.F) {
	f.Add("220 mx.example ESMTP\r\n", []byte("250-mx.example\r\n250 STARTTLS\r\n220 go\r\n\x16\x03\x03"))
	f.Add("* OK IMAP4\r\n", []byte("a OK\r\n\x15\x03\x01\x00\x02\x02\x28"))
	f.Add("+OK\r\n", []byte("+OK\r\n"))
	f.Add("220 ftp\r\n", []byte("234 go\r\n\x16\x03\x03\x00\x04\x02\x00\x00\x00"))
	f.Fuzz(func(t *testing.T, greeting string, b []byte) {
		if len(greeting) > 16<<10 || len(b) > 64<<10 {
			return
		}
		run := func() *enrichv1.Service {
			canned := func(context.Context, netip.AddrPort) (net.Conn, error) {
				return &cannedAddr{canned{r: bytes.NewReader(b)}}, nil
			}
			to := netip.MustParseAddrPort("192.0.2.10:25")
			conn, _ := canned(t.Context(), to)
			s := &session{Prober: New(replays{canned}), to: to, conn: conn, heard: []byte(greeting)}
			return s.greeted(t.Context())
		}
		service := run()
		service2 := run()
		if !proto.Equal(service, service2) {
			t.Fatal("nondeterministic greeted/upgrade")
		}
		if service != nil {
			service.ObservedAt = timestamppb.New(time.Unix(1, 0))
			contract.Tidy(service)
			if err := contract.CheckService(service); err != nil {
				t.Errorf("upgraded service failed CheckService: %v", err)
			}
		}
	})
}

func FuzzCertificate(f *testing.F) {
	for _, key := range []crypto.Signer{must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)), must(rsa.GenerateKey(rand.Reader, 2048))} {
		c := &x509.Certificate{
			SerialNumber: big.NewInt(77), NotBefore: time.Unix(1e9, 0), NotAfter: time.Unix(2e9, 0), Subject: pkix.Name{CommonName: "nas.example", Organization: []string{"Example"}},
			DNSNames: []string{"nas.example", "www.nas.example"}, IPAddresses: []net.IP{net.IPv4(192, 0, 2, 1)}, SubjectKeyId: []byte{1, 2, 3}, IsCA: true, BasicConstraintsValid: true,
		}
		f.Add(must(x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 64<<10 {
			return
		}
		c, err := x509.ParseCertificate(b)
		if err != nil {
			return
		}
		cert1 := certificate(c)
		cert2 := certificate(c)
		if !proto.Equal(cert1, cert2) {
			t.Fatal("nondeterministic certificate")
		}
		s := &enrichv1.Service{ObservedAt: timestamppb.New(time.Unix(1, 0)), Ssl: &enrichv1.Ssl{Cert: cert1}}
		contract.Tidy(s)
		if err := contract.CheckService(s); err != nil {
			t.Errorf("certificate failed CheckService: %v", err)
		}
	})
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
