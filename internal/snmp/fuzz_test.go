package snmp

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/snmp/oid"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// FuzzValues exercises every SNMP value decoder (text, mac, address, oid, uint32, uint64, typedAddress)
// on arbitrary wire bytes and OID indexes, checking UTF-8 validity, NUL freedom, and determinism.
func FuzzValues(f *testing.F) {
	f.Add([]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}, "1.4.192.0.2.1")
	f.Add([]byte("aa bb cc dd ee ff\x00"), "2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1")
	f.Add([]byte("text with \xff and \x00"), "2.8193.3512.0.0.0.0.0.1")
	f.Add([]byte{}, "1.192.0.2.1")
	f.Add([]byte{192, 0, 2, 1}, "1.4.192.0.2.1")
	f.Add([]byte("\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xc0\x00\x02\x01"), "1.4.192.0.2.1")
	f.Add([]byte("fe80::1%eth0"), "1.4.192.0.2.1")
	f.Fuzz(func(t *testing.T, raw []byte, idx string) {
		if len(raw) > maxValue*2 || len(idx) > 1024 {
			return
		}
		v := value{kind: gosnmp.OctetString, is: raw}
		if s, ok := v.text(); ok {
			if !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
				t.Fatalf("text() returned invalid or NUL string: %q", s)
			}
			if s2, ok2 := v.text(); !ok2 || s != s2 {
				t.Fatalf("nondeterministic text(): %q vs %q", s, s2)
			}
		}
		if m, ok := v.mac(); ok {
			if len(m) != 0 && len(m) != 6 {
				t.Fatalf("mac() returned %d bytes", len(m))
			}
			if m2, ok2 := v.mac(); !ok2 || !bytes.Equal(m, m2) {
				t.Fatal("nondeterministic mac()")
			}
		}
		if a, ok := v.address(); ok {
			// A value that can be read, and is no address, gives none.
			if a.Is4In6() || a.Zone() != "" || !a.IsValid() && (len(raw) == 4 || len(raw) == 16) {
				t.Fatalf("address() of %x is %v", raw, a)
			}
		}
		if o, err := oid.Parse(idx); err == nil {
			if a, ok := plainAddress(o); ok && (!a.IsValid() || a.Is4In6()) {
				t.Fatalf("plainAddress(%v) = %v", o, a)
			}
			if a, ok := typedAddress(o); ok && (!a.IsValid() || a.Is4In6()) {
				t.Fatalf("typedAddress(%v) = %v", o, a)
			}
			ifIndex := uint32(1)
			if a, ok := typedAddressFor(o, penFortinet, &ifIndex); ok && (!a.IsValid() || a.Is4In6()) {
				t.Fatalf("typedAddressFor(%v) = %v", o, a)
			}
		}
	})
}

// FuzzTables builds a synthetic SNMP view from fuzz bytes and walks all table decoders under a
// tight budget, verifying contract invariants, budget bounds, and determinism.
func FuzzTables(f *testing.F) {
	f.Add(uint8(0), uint8(0), []byte{1, 2, 0, 1, 6, 0x02, 0, 0x5e, 0, 0x53, 1})
	f.Add(uint8(3), uint8(1), []byte{0, 1, 0, 2, 1, 192, 0, 2, 1, 6, 0x02, 0, 0x5e, 0, 0x53, 2})
	f.Add(uint8(5), uint8(2), []byte{2, 4, 1, 4, 192, 0, 2, 9, 4, 0xff, 0x00, 'a', 'b'})
	tables := []table{
		system, ifTable, ifXTable, dot1dBasePortTable, dot1dTpFdbTable, dot1qTpFdbTable,
		dot1qVlanCurrentTable, dot1qVlanStaticTable, dot1qPortVlanTable,
		ipNetToMediaTable, ipNetToPhysicalTable, ipv6NetToMediaTable,
		ipAddrTable, ipAddressTable, lldpLocPortTable, lldpRemTable, cdpCacheTable,
	}
	methods := []envelopev1.Method{
		envelopev1.Method_METHOD_SNMP_SYSTEM, envelopev1.Method_METHOD_SNMP_INTERFACES,
		envelopev1.Method_METHOD_SNMP_ADDRESSES, envelopev1.Method_METHOD_SNMP_LLDP,
		envelopev1.Method_METHOD_SNMP_FDB, envelopev1.Method_METHOD_SNMP_NEIGHBORS,
	}
	profileList := []profile{standard{}, ciscoIOS{}, extremeEXOS{}}
	f.Fuzz(func(t *testing.T, methodIdx, profileIdx uint8, data []byte) {
		if len(data) < 4 || len(data) > 4096 {
			return
		}
		view := snmptest.NewView()
		pos := 0
		for cells := 0; cells < 64 && pos+4 <= len(data); cells++ {
			tbl := tables[int(data[pos])%len(tables)]
			col := uint32(data[pos+1] % 22)
			idxLen := int(data[pos+2] % 8)
			kind := data[pos+3] % 5
			pos += 4
			if pos+idxLen >= len(data) {
				break
			}
			var parts []string
			for i := range idxLen {
				parts = append(parts, strconv.Itoa(int(data[pos+i])))
			}
			pos += idxLen
			valLen := int(data[pos] % 32)
			pos++
			if pos+valLen > len(data) {
				valLen = len(data) - pos
			}
			raw := data[pos : pos+valLen]
			pos += valLen
			name := tbl.entry.String() + "." + strconv.Itoa(int(col))
			if len(parts) > 0 {
				name += "." + strings.Join(parts, ".")
			}
			var val snmptest.Value
			switch kind {
			case 0:
				val = snmptest.Bytes(raw...)
			case 1:
				var n uint32
				if len(raw) >= 4 {
					n = binary.BigEndian.Uint32(raw)
				} else if len(raw) > 0 {
					n = uint32(raw[0])
				}
				val = snmptest.Int(int64(int32(n)))
			case 2:
				var n uint32
				if len(raw) >= 4 {
					n = binary.BigEndian.Uint32(raw)
				}
				val = snmptest.Gauge(n)
			case 3:
				val = snmptest.OID("1.3.6.1.4.1." + strconv.Itoa(int(col)))
			default:
				val = snmptest.Str(string(raw))
			}
			view.Set(name, val)
		}
		m := methods[int(methodIdx)%len(methods)]
		p := profileList[int(profileIdx)%len(profileList)]
		runOnce := func() []*envelopev1.SnapshotChunk {
			a := testAgent(t, map[string]*snmptest.View{"": view})
			s := open(t, testDevice(), a)
			s.limits.tried = true
			s.budget = &budget{maxCells: 200, maxPayload: 32 << 10, maxMembers: 1000}
			var out []*envelopev1.SnapshotChunk
			_ = s.collect(t.Context(), m, p, func(chunk *envelopev1.SnapshotChunk) {
				checkContract(t, 0, chunk)
				if b, err := proto.Marshal(chunk); err != nil || len(b) > 1<<20 {
					t.Errorf("chunk marshal failed or oversized (%d bytes): %v", len(b), err)
				}
				// Clear non-deterministic snapshot IDs and timestamps for comparison.
				c := proto.CloneOf(chunk)
				c.Header.SnapshotId, c.Header.StartedAt, c.Header.CompletedAt = "", nil, nil
				out = append(out, c)
			})
			return out
		}
		first := runOnce()
		second := runOnce()
		if !slices.EqualFunc(first, second, func(a, b *envelopev1.SnapshotChunk) bool { return proto.Equal(a, b) }) {
			t.Fatalf("nondeterministic SNMP table decode for method %v", m)
		}
	})
}
