package rtsp

import (
	"encoding/binary"
	"errors"
)

const (
	// maxPicture is how big a picture can be, as it's sent.
	maxPicture = 8 << 20
	maxUnits   = 2000
)

// unpacker puts a picture together from its packets (RFC 3550, with 6184, 7798 and 2435 for what's in them).
type unpacker struct {
	t *track
	// sets are the newest parameter sets, by their kind.
	sets map[byte][]byte
	// next is the number that the next packet has to have.
	next    uint16
	started bool
	// time is that of the picture that's being put together. broken says that a part of it is missing.
	time   uint32
	broken bool
	size   int
	units  [][]byte
	part   []byte // a unit that isn't whole yet
	key    bool   // it can be read without any picture before it
	jpeg   jpegParts
}

func newUnpacker(t *track) *unpacker {
	u := &unpacker{t: t, sets: map[byte][]byte{}, broken: true} // it starts somewhere in the middle
	for _, s := range t.sets {
		u.keep(s)
	}
	return u
}

// add takes a packet, and returns a picture if that made one whole.
func (u *unpacker) add(packet []byte) ([]byte, error) {
	if len(packet) < 12 || packet[0]>>6 != 2 {
		return nil, nil
	}
	last, kind := packet[1]&0x80 != 0, packet[1]&0x7f
	number, at := binary.BigEndian.Uint16(packet[2:]), binary.BigEndian.Uint32(packet[4:])
	b := packet[12:]
	if n := 4 * int(packet[0]&15); n <= len(b) {
		b = b[n:]
	} else {
		return nil, nil
	}
	if packet[0]&0x10 != 0 { // something extra comes first
		if len(b) < 4 || 4+4*int(binary.BigEndian.Uint16(b[2:])) > len(b) {
			return nil, nil
		}
		b = b[4+4*int(binary.BigEndian.Uint16(b[2:])):]
	}
	if packet[0]&0x20 != 0 && len(b) > 0 { // and something at the end that means nothing
		if n := int(b[len(b)-1]); n <= len(b) {
			b = b[:len(b)-n]
		}
	}
	if kind != u.t.kind {
		return nil, nil
	}
	lost := u.started && number != u.next
	fresh := !u.started || at != u.time
	if fresh {
		// Without what's lost, nobody knows whether this is where a picture starts.
		u.reset(at, lost || !u.started && u.t.codec != JPEG && !u.starts(b))
	} else if lost {
		u.broken = true
	}
	u.started, u.next = true, number+1
	if len(b) == 0 {
		return nil, nil
	}
	if u.size += len(b); u.size > maxPicture {
		return nil, errors.New("rtsp: the picture is too big")
	}
	var err error
	switch u.t.codec {
	case JPEG:
		err = u.jpeg.add(b)
	case H264:
		u.add264(b)
	case H265:
		u.add265(b)
	}
	if err != nil {
		u.broken = true
	}
	if !last || u.broken {
		return nil, nil
	}
	if u.t.codec == JPEG {
		return u.jpeg.file()
	}
	return u.stream(), nil
}

func (u *unpacker) reset(at uint32, broken bool) {
	u.time, u.broken, u.size, u.units, u.part, u.key, u.jpeg = at, broken, 0, nil, nil, false, jpegParts{}
}

// starts reports whether a packet can be the first of a picture that stands for itself: a parameter set, or the
// beginning of a unit. The first packet that we get can be from the middle.
func (u *unpacker) starts(b []byte) bool {
	if u.t.codec == H264 {
		return len(b) > 1 && (b[0]&31 != 28 || b[1]&0x80 != 0)
	}
	return len(b) > 2 && (b[0]>>1&63 != 49 || b[2]&0x80 != 0)
}

func (u *unpacker) add264(b []byte) {
	switch kind := b[0] & 31; {
	case kind >= 1 && kind <= 23:
		u.unit(b)
	case kind == 24: // several in one packet
		for b = b[1:]; len(b) > 2; {
			n := int(binary.BigEndian.Uint16(b))
			if n == 0 || 2+n > len(b) {
				u.broken = true
				return
			}
			u.unit(b[2 : 2+n])
			b = b[2+n:]
		}
	case kind == 28 && len(b) > 2: // a part of one
		u.fragment(b[1], []byte{b[0]&0xe0 | b[1]&31}, b[2:])
	default:
		u.broken = true
	}
}

func (u *unpacker) add265(b []byte) {
	if len(b) < 3 {
		u.broken = true
		return
	}
	switch kind := b[0] >> 1 & 63; {
	case kind < 48:
		u.unit(b)
	case kind == 48:
		for b = b[2:]; len(b) > 2; {
			n := int(binary.BigEndian.Uint16(b))
			if n < 2 || 2+n > len(b) {
				u.broken = true
				return
			}
			u.unit(b[2 : 2+n])
			b = b[2+n:]
		}
	case kind == 49 && len(b) > 3:
		u.fragment(b[2], []byte{b[0]&0x81 | b[2]&63<<1, b[1]}, b[3:])
	default:
		u.broken = true
	}
}

// fragment takes a part of a unit. flags say whether it's the first or the last one.
func (u *unpacker) fragment(flags byte, head, b []byte) {
	if flags&0x80 != 0 {
		u.part = append([]byte{}, head...)
	} else if u.part == nil {
		u.broken = true
		return
	}
	u.part = append(u.part, b...)
	if flags&0x40 != 0 {
		u.unit(u.part)
		u.part = nil
	}
}

// unit takes a whole one.
func (u *unpacker) unit(b []byte) {
	if len(b) < 3 || len(u.units) >= maxUnits {
		u.broken = true
		return
	}
	// first says that a slice has the upper left corner: the first bit after the head.
	set, slice, key, first := false, false, false, false
	if u.t.codec == H264 {
		kind := b[0] & 31
		set, slice, key, first = kind == 7 || kind == 8, kind >= 1 && kind <= 5, kind == 5, b[1]&0x80 != 0
	} else {
		kind := b[0] >> 1 & 63
		set, slice, key, first = kind >= 32 && kind <= 34, kind < 32, kind >= 16 && kind <= 21, b[2]&0x80 != 0
	}
	switch {
	case set:
		u.keep(b)
	case slice && first != (len(u.units) == 0):
		u.broken = true // we came in the middle, or it's two pictures
	case slice:
		u.key = key && (u.key || len(u.units) == 0)
		u.units = append(u.units, append([]byte{}, b...))
	}
}

func (u *unpacker) keep(b []byte) {
	if len(b) >= 3 && len(b) < 4096 {
		// A stream could have several of a kind, with numbers of their own. Those of cameras have one.
		kind := b[0] & 31
		if u.t.codec == H265 {
			kind = b[0] >> 1 & 63
		}
		u.sets[kind] = append([]byte{}, b...)
	}
}

// stream returns what a decoder needs for the picture, or nil if it can't be read by itself.
func (u *unpacker) stream() []byte {
	kinds := []byte{7, 8}
	if u.t.codec == H265 {
		kinds = []byte{32, 33, 34}
	}
	if !u.key || len(u.units) == 0 || u.part != nil {
		return nil
	}
	var out []byte
	add := func(b []byte) { out = append(append(out, 0, 0, 0, 1), b...) }
	for _, k := range kinds {
		s := u.sets[k]
		if s == nil {
			return nil
		}
		add(s)
	}
	for _, b := range u.units {
		add(b)
	}
	return out
}
