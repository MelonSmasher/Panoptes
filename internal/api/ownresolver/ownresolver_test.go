package ownresolver

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func fileWith(t *testing.T, text string) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestWhichServers(t *testing.T) {
	t.Parallel()
	for text, want := range map[string][]string{
		"nameserver 127.0.0.11\nsearch example.com\noptions ndots:0\n":                           {"127.0.0.11:53"},
		"# nameserver 192.0.2.1\n; nameserver 192.0.2.2\nnameserver\t192.0.2.53 # ours\n":        {"192.0.2.53:53"},
		"nameserver 2001:db8::53\nnameserver nonsense\nnameserver 192.0.2.53":                    {"[2001:db8::53]:53", "192.0.2.53:53"},
		"nameserver 192.0.2.1\nnameserver 192.0.2.2\nnameserver 192.0.2.3\nnameserver 192.0.2.4": {"192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53"},
		"": nil, "search example.com\n": nil,
	} {
		got, err := read(fileWith(t, text))
		var texts []string
		for _, s := range got {
			texts = append(texts, s.String())
		}
		if !slices.Equal(texts, want) || (want == nil) != errors.Is(err, ErrNone) {
			t.Errorf("%q has %q, %v; want %q", text, texts, err, want)
		}
	}
	if _, err := (Resolver{filepath.Join(t.TempDir(), "none")}).Names(t.Context(), netip.MustParseAddr("192.0.2.7")); !errors.Is(err, ErrNone) {
		t.Errorf("without a file: %v", err)
	}
}

// server answers like a DNS server, with one name for 192.0.2.7, two addresses for pc-01.example.com, and nothing for anybody else. It says
// what it was asked.
func server(t *testing.T) (netip.AddrPort, <-chan string) {
	t.Helper()
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	asked := make(chan string, 10)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
				continue
			}
			q := m.Questions[0]
			asked <- q.Type.String() + " " + q.Name.String()
			m.Response, m.RCode, m.Additionals = true, dnsmessage.RCodeNameError, nil
			if q.Name.String() == "7.2.0.192.in-addr.arpa." {
				m.RCode = dnsmessage.RCodeSuccess
				m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class}, Body: &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName("old.example.com.")}}}
			}
			if q.Name.String() == "pc-01.example.com." {
				m.RCode = dnsmessage.RCodeSuccess
				header := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class}
				if q.Type == dnsmessage.TypeA {
					m.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}}}}
				} else {
					m.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::7").As16()}}}
				}
			}
			if raw, err := m.Pack(); err == nil {
				_, _ = conn.WriteToUDPAddrPort(raw, from)
			}
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort(), asked
}

// Whatever Go's resolver would rather ask, it only gets this server.
func TestOnlyTheServerIsAsked(t *testing.T) {
	t.Parallel()
	at, asked := server(t)
	names, err := only(at).LookupAddr(t.Context(), "192.0.2.7")
	if err != nil || !slices.Equal(names, []string{"old.example.com."}) {
		t.Errorf("it's called %q, %v", names, err)
	}
	if got := <-asked; got != "TypePTR 7.2.0.192.in-addr.arpa." {
		t.Errorf("it was asked for %s", got)
	}
	none := (*net.DNSError)(nil)
	if _, err := only(at).LookupAddr(t.Context(), "192.0.2.8"); !errors.As(err, &none) || !none.IsNotFound {
		t.Errorf("one without a name: %v", err)
	}
}

// A computer's name is asked for as it is, for both kinds of addresses, and never with a domain of this server's own behind it.
func TestAddresses(t *testing.T) {
	t.Parallel()
	at, asked := server(t)
	for _, name := range []string{"pc-01.example.com", "pc-01.example.com."} {
		got, err := addresses(t.Context(), only(at), name)
		slices.SortFunc(got, netip.Addr.Compare)
		if want := []netip.Addr{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("2001:db8::7")}; err != nil || !slices.Equal(got, want) {
			t.Errorf("%s is at %v, %v", name, got, err)
		}
	}
	none := (*net.DNSError)(nil)
	if got, err := addresses(t.Context(), only(at), "nobody"); !errors.As(err, &none) || !none.IsNotFound || len(got) > 0 {
		t.Errorf("a name that nobody has is at %v, %v", got, err)
	}
	questions := map[string]int{}
	for len(asked) > 0 {
		questions[<-asked]++
	}
	want := map[string]int{"TypeA pc-01.example.com.": 2, "TypeAAAA pc-01.example.com.": 2, "TypeA nobody.": 1, "TypeAAAA nobody.": 1}
	if !maps.Equal(questions, want) {
		t.Errorf("the server was asked for %v, want %v", questions, want)
	}
	if _, err := (Resolver{filepath.Join(t.TempDir(), "none")}).Addresses(t.Context(), "pc-01.example.com"); !errors.Is(err, ErrNone) {
		t.Errorf("without a file: %v", err)
	}
}

func TestItDoesntWaitForLong(t *testing.T) {
	t.Parallel()
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0"))) // it never answers
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	began := time.Now()
	if _, err := only(conn.LocalAddr().(*net.UDPAddr).AddrPort()).LookupAddr(ctx, "192.0.2.7"); err == nil || time.Since(began) > 5*time.Second {
		t.Errorf("after %s: %v", time.Since(began), err)
	}
}
