package mdns_test

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"
	"github.com/miekg/dns"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/parsers/mdns"
)

// addPackets seeds a fuzz test with every fixture.
func addPackets(f *testing.F) {
	for _, name := range packets(f) {
		f.Add(packet(f, name))
	}
}

func FuzzParse(f *testing.F) {
	addPackets(f)
	f.Fuzz(func(t *testing.T, payload []byte) {
		before := bytes.Clone(payload)
		m, err := mdns.Parse(payload)
		if !bytes.Equal(before, payload) {
			t.Fatal("Parse changed its input")
		}
		var skipped *mdns.SkippedError
		if err != nil && !errors.As(err, &skipped) {
			if m != nil {
				t.Fatalf("a message and the error %v", err)
			}
			return
		}
		if m == nil {
			t.Fatal("no message and no error")
		}
		checkMessage(t, m)
		compareWithLibrary(t, payload, m, skipped)
	})
}

// checkMessage checks what the contract says about every message.
func checkMessage(t *testing.T, m *envelopev1.MdnsMessage) {
	t.Helper()
	raw, err := proto.Marshal(m)
	if err != nil {
		t.Fatalf("the message can't be sent: %v", err)
	}
	if len(raw) > 512<<10 {
		t.Fatalf("the message has %d bytes", len(raw))
	}
	for _, q := range m.GetQuestions() {
		checkName(t, q.GetName())
	}
	for _, r := range m.GetRecords() {
		checkName(t, r.GetName())
		if r.GetSection() == envelopev1.MdnsSection_MDNS_SECTION_UNSPECIFIED {
			t.Fatal("a record with no section")
		}
		has := r.GetData() != nil
		switch r.GetType() {
		case typeA:
			has = len(r.GetIp()) == 4
		case typeAAAA:
			has = len(r.GetIp()) == 16 && net.IP(r.GetIp()).To4() == nil
		case typePTR:
			checkName(t, r.GetPtr())
		case typeSRV:
			checkName(t, r.GetSrv().GetTarget())
		case typeTXT:
			for _, e := range r.GetTxt().GetEntries() {
				if e.GetKey() == "" || strings.Contains(e.GetKey(), "=") {
					t.Fatalf("an attribute with the key %q", e.GetKey())
				}
			}
		default:
			has = !has
		}
		if !has {
			t.Fatalf("the wrong data: %v", r)
		}
	}
}

func checkName(t *testing.T, name string) {
	t.Helper()
	buf := make([]byte, 256)
	n, err := dns.PackDomainName(name, buf, 0, nil, false)
	if err != nil {
		t.Fatalf("the name %q can't be asked for: %v", name, err)
	}
	again, _, err := dns.UnpackDomainName(buf[:n], 0)
	if err != nil || again != name {
		t.Fatalf("the name %q comes back as %q: %v", name, again, err)
	}
}

// compareWithLibrary checks the message against a general DNS library's reading of the same
// packet, when the library accepts it.
func compareWithLibrary(t *testing.T, payload []byte, m *envelopev1.MdnsMessage, skipped *mdns.SkippedError) {
	t.Helper()
	var want dns.Msg
	if skipped != nil || want.Unpack(payload) != nil {
		return
	}
	if want.Response != m.GetResponse() {
		t.Fatalf("response is %v", m.GetResponse())
	}
	var questions []dns.Question
	for _, q := range want.Question {
		if c := q.Qclass &^ (1 << 15); c == dns.ClassINET || c == dns.ClassANY {
			questions = append(questions, q)
		}
	}
	if len(questions) != len(m.GetQuestions()) {
		t.Fatalf("%d questions, want %d", len(m.GetQuestions()), len(questions))
	}
	for i, q := range m.GetQuestions() {
		if w := questions[i]; q.GetName() != w.Name || uint16(q.GetType()) != w.Qtype {
			t.Fatalf("question %d is %v, want %v", i, q, w)
		}
	}

	records := m.GetRecords()
	for _, section := range [][]dns.RR{want.Answer, want.Ns, want.Extra} {
		for _, rr := range section {
			h := rr.Header()
			if h.Class&^(1<<15) != dns.ClassINET || h.Rrtype == dns.TypeOPT {
				continue
			}
			if len(records) == 0 {
				t.Fatalf("%v is missing", rr)
			}
			r := records[0]
			records = records[1:]
			if r.GetName() != h.Name || uint16(r.GetType()) != h.Rrtype || r.GetTtlSeconds() != h.Ttl ||
				r.GetCacheFlush() != (h.Class&(1<<15) != 0) {
				t.Fatalf("got %v, want %v", r, rr)
			}
			same := true
			switch rr := rr.(type) {
			case *dns.A:
				same = net.IP(r.GetIp()).Equal(rr.A)
			case *dns.AAAA:
				same = net.IP(r.GetIp()).Equal(rr.AAAA)
			case *dns.PTR:
				same = r.GetPtr() == rr.Ptr
			case *dns.SRV:
				s := r.GetSrv()
				same = s.GetTarget() == rr.Target && s.GetPort() == uint32(rr.Port) &&
					s.GetWeight() == uint32(rr.Weight) && s.GetPriority() == uint32(rr.Priority)
			}
			if !same {
				t.Fatalf("got %v, want %v", r, rr)
			}
		}
	}
	if len(records) != 0 {
		t.Fatalf("records from nowhere: %s", cmp.Diff(nil, records[0].String()))
	}
}

// Whatever a packet says, what's worked out from it is bounded, clean and in order.
func FuzzServices(f *testing.F) {
	for _, name := range packets(f) {
		f.Add(packet(f, name), "192.0.2.30", int64(1))
	}
	f.Fuzz(func(t *testing.T, payload []byte, from string, seed int64) {
		m, _ := mdns.Parse(payload)
		source, _ := netip.ParseAddr(from)
		own := func(a netip.Addr) bool { return a.AsSlice()[0]&1 == 1 }

		hosts := map[string]mdns.Host{}
		for _, h := range mdns.Hosts(m) {
			hosts[mdns.Key(h.Name)] = h
		}
		for _, h := range mdns.Relayed(source, own, m) {
			if !cmp.Equal(hosts[mdns.Key(h.Name)].Addrs, h.Addrs, cmp.Comparer(func(a, b netip.Addr) bool { return a == b })) {
				t.Fatalf("a relayed host the message doesn't have: %v", h)
			}
			if len(h.Addrs) == 0 || slices.Contains(h.Addrs, source.Unmap().WithZone("")) || slices.ContainsFunc(h.Addrs, own) {
				t.Fatalf("%v relays itself: %v", source, h)
			}
		}
		if !slices.IsSorted(mdns.Withdrawn(m)) {
			t.Fatalf("out of order: %q", mdns.Withdrawn(m))
		}
		claims := mdns.Claims(m)
		all := mdns.Assemble(claims)
		for i, instance := range all {
			if i > 0 && all[i-1].Key() >= instance.Key() {
				t.Fatalf("%q comes after %q", instance.Key(), all[i-1].Key())
			}
			checkInstance(t, instance)
			for _, q := range instance.Missing() {
				checkName(t, q.GetName())
			}
			shuffled := proto.CloneOf(instance.TXT)
			shuffleAttributes(shuffled, seed)
			if again := (&mdns.Instance{Label: instance.Label, Service: instance.Service, SRV: instance.SRV, TXT: shuffled}); again.Banner() != instance.Banner() {
				t.Fatalf("the order of attributes changed %q to %q", instance.Banner(), again.Banner())
			}
		}
	})
}

// shuffleAttributes changes the order, except that the first of each repeated key stays first.
func shuffleAttributes(txt *envelopev1.MdnsTxt, seed int64) {
	seen := map[string]bool{}
	unique := slices.DeleteFunc(txt.GetEntries(), func(e *envelopev1.MdnsTxtEntry) bool {
		k := mdns.Key(e.GetKey())
		repeats := seen[k]
		seen[k] = true
		return repeats
	})
	rand.New(rand.NewPCG(uint64(seed), 0)).Shuffle(len(unique), func(i, j int) { unique[i], unique[j] = unique[j], unique[i] })
	if txt != nil {
		txt.Entries = unique
	}
}

func checkInstance(t *testing.T, i *mdns.Instance) {
	t.Helper()
	banner := i.Banner()
	if len(banner) > mdns.MaxBanner {
		t.Fatalf("a banner of %d bytes", len(banner))
	}
	for _, s := range append(strings.Split(banner, "\n"), i.Label, i.Service) {
		if !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
			t.Fatalf("unclean text %q", s)
		}
	}
	if i.Transport != "tcp" && i.Transport != "udp" || !strings.HasSuffix(i.Service, "._"+i.Transport) {
		t.Fatalf("the service %q on %q", i.Service, i.Transport)
	}
	if !slices.IsSortedFunc(i.Addrs, netip.Addr.Compare) || len(slices.Compact(slices.Clone(i.Addrs))) != len(i.Addrs) {
		t.Fatalf("addresses %v", i.Addrs)
	}
}

// Ingest can meet names that didn't come from Parse, so they may not be well formed.
func FuzzAnyName(f *testing.F) {
	f.Add(frontDesk, "ty", []byte("Example Printer"))
	f.Add(`\1.\12.\999.\`, "", []byte{0xff})
	f.Add(`a\._._tcp._udp.x`, "\n", []byte("\n"))
	f.Fuzz(func(t *testing.T, name, key string, value []byte) {
		mdns.HostName(name)
		if mdns.Key(mdns.Key(name)) != mdns.Key(name) {
			t.Fatalf("the key of %q isn't its own key", name)
		}
		attributes := &envelopev1.MdnsRecord{Name: name, TtlSeconds: 1, Data: &envelopev1.MdnsRecord_Txt{Txt: &envelopev1.MdnsTxt{
			Entries: []*envelopev1.MdnsTxtEntry{{Key: key, Value: value}},
		}}}
		for _, i := range mdns.Assemble([]*envelopev1.MdnsRecord{attributes, srv(name, name, 1, 1), ptr(name, name, 1)}) {
			checkInstance(t, i)
		}
		mdns.Withdrawn(says(ptr(name, name, 0), srv(name, name, 1, 0)))
	})
}
