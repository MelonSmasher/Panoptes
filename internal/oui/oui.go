// Package oui says which company a hardware address was registered to, from the lists the
// IEEE Registration Authority publishes. A copy of the lists is built in, so it works
// offline, and Vendors can fetch newer ones.
package oui

import (
	"bufio"
	"context"
	_ "embed" // for the built-in lists
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

//go:generate go run ./update registry.txt

// Vendor is what's known about who made the device with a hardware address.
type Vendor struct {
	// Name is the company's name, without its legal form: "Apple", not "Apple, Inc.". It's
	// empty when there's no telling, and Unknown says why.
	Name string
	// Registered is the name as the company registered it.
	Registered string
	Unknown    Unknown
}

// Unknown is why an address has no vendor. It's empty if it has one.
type Unknown string

const (
	// Unassigned means that nobody has registered the address's block.
	Unassigned Unknown = "unassigned"
	// Private means that whoever registered the block paid for not being listed.
	Private Unknown = "private"
	// Local means that the address was made up on the spot, by a phone hiding its own or by
	// a hypervisor, say. Whatever the lists have for its first digits is a coincidence, but for
	// those of stacks.
	Local Unknown = "local"
	// Group means that it's a multicast or broadcast address, which no device has.
	Group Unknown = "group"
)

// String returns the vendor's name, or "unknown" and the reason.
func (v Vendor) String() string {
	if v.Unknown != "" {
		return "unknown (" + string(v.Unknown) + ")"
	}
	return v.Name
}

// block is a range of addresses that share their first bits.
type block struct {
	bits   uint8
	prefix uint64 // those bits, right-aligned
}

// sizes are the lengths a block can have, in bits, longest first: MA-S and IAB, MA-M, MA-L.
var sizes = [...]uint8{36, 28, 24}

// Registry is one edition of the lists. It never changes, so it can be shared.
type Registry struct {
	names map[block]string // as registered
}

// stacks is the one company whose switches make an address of their own from a registered one, in a way that it
// documents: a stack takes the address of one of its members, and sets the bit for locally administered ones. So
// 02:04:96 is 00:04:96, and it goes for each of the company's blocks. See "Assigning a MAC Address to a Stack" in the
// ExtremeXOS User Guide, version 31.7. Others can only be here if they document the same: phones make their
// addresses up, and one in 540 begins like that of some maker of network gear by chance. For these blocks alone, it's
// about one in 40,000.
const stacks = "Extreme Networks"

// Lookup returns the vendor of a hardware address. Where a registered block is part of a
// larger one, the smaller one counts.
func (r *Registry) Lookup(mac [6]byte) Vendor {
	switch {
	case mac[0]&0x01 != 0:
		return Vendor{Unknown: Group}
	case mac[0]&0x02 != 0:
		mac[0] &^= 0x02
		if v := r.Lookup(mac); v.Name == stacks {
			return v
		}
		return Vendor{Unknown: Local}
	case mac == [6]byte{}: // no address at all, though the block is someone's
		return Vendor{Unknown: Unassigned}
	}
	var addr uint64
	for _, b := range mac {
		addr = addr<<8 | uint64(b)
	}
	for _, bits := range sizes {
		name, ok := r.names[block{bits, addr >> (48 - bits)}]
		switch {
		case !ok:
		case strings.EqualFold(name, "Private"):
			return Vendor{Unknown: Private}
		case strings.EqualFold(name, "IEEE Registration Authority"):
			// It's divided into smaller blocks, and the one with this address is still free.
			return Vendor{Unknown: Unassigned}
		default:
			return Vendor{Name: Clean(name), Registered: name}
		}
	}
	return Vendor{Unknown: Unassigned}
}

// Len returns how many blocks are registered.
func (r *Registry) Len() int { return len(r.names) }

// add registers a block, written as its first hexadecimal digits. In the few blocks that
// were given out twice, the first name in the alphabet wins, whatever order they come in.
func (r *Registry) add(digits, name string) error {
	bits := 4 * len(digits)
	if bits > 255 || !slices.Contains(sizes[:], uint8(bits)) {
		return fmt.Errorf("%q isn't a block's prefix", digits)
	}
	prefix, err := strconv.ParseUint(digits, 16, 64)
	if err != nil {
		return fmt.Errorf("%q isn't a block's prefix", digits)
	}
	if name = tidy(name); name == "" {
		return fmt.Errorf("block %s has no name", digits)
	}
	b := block{uint8(bits), prefix}
	if old, ok := r.names[b]; !ok || name < old {
		r.names[b] = name
	}
	return nil
}

// WriteTo writes the registry in the format of registry.txt: a prefix, a tab and a name on
// each line, in order.
func (r *Registry) WriteTo(w io.Writer) (int64, error) {
	lines := make([]string, 0, len(r.names))
	for b, name := range r.names {
		lines = append(lines, fmt.Sprintf("%0*X\t%s\n", int(b.bits)/4, b.prefix, name))
	}
	slices.Sort(lines)
	n, err := io.WriteString(w, strings.Join(lines, ""))
	return int64(n), err
}

// parse reads what WriteTo wrote. Lines that start with # are comments.
func parse(rd io.Reader) (*Registry, error) {
	r := &Registry{names: map[block]string{}}
	sc := bufio.NewScanner(rd)
	for line := 1; sc.Scan(); line++ {
		if strings.HasPrefix(sc.Text(), "#") {
			continue
		}
		digits, name, _ := strings.Cut(sc.Text(), "\t")
		if err := r.add(digits, name); err != nil {
			return nil, fmt.Errorf("oui: line %d: %w", line, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("oui: %w", err)
	}
	return r, nil
}

//go:embed registry.txt
var registry string

// Embedded returns the lists that were built in.
var Embedded = sync.OnceValue(func() *Registry {
	r, err := parse(strings.NewReader(registry))
	if err != nil {
		panic(err) // a test reads the same file
	}
	return r
})

// Vendors looks addresses up in the newest lists it has: the built-in ones, until Refresh
// has fetched others. The zero value is ready, and any number of goroutines can use it.
type Vendors struct {
	fetched atomic.Pointer[Registry]
}

func (v *Vendors) registry() *Registry {
	if r := v.fetched.Load(); r != nil {
		return r
	}
	return Embedded()
}

// Lookup returns the vendor of a hardware address.
func (v *Vendors) Lookup(mac [6]byte) Vendor { return v.registry().Lookup(mac) }

// errShrunk means that the fetched lists are missing too much to be believed.
var errShrunk = errors.New("oui: the lists have shrunk by more than a tenth")

// Refresh fetches the lists from the IEEE, which updates them daily. If anything is wrong
// with them, it returns an error and Lookup keeps using the ones it had. client may be nil.
func (v *Vendors) Refresh(ctx context.Context, client *http.Client) error {
	return v.refresh(ctx, client, Source)
}

func (v *Vendors) refresh(ctx context.Context, client *http.Client, source string) error {
	r, err := fetch(ctx, client, source)
	if err != nil {
		return err
	}
	// Blocks are only ever added, give or take a few.
	if have := v.registry().Len(); r.Len() < have-have/10 {
		return fmt.Errorf("%w, from %d blocks to %d", errShrunk, have, r.Len())
	}
	v.fetched.Store(r)
	return nil
}
