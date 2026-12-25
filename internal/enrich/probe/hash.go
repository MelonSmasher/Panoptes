package probe

import (
	"encoding/base64"
	"encoding/binary"
	"math/bits"

	"google.golang.org/protobuf/proto"
)

// Hash returns the signed 32-bit MurmurHash3, with the seed 0, that Shodan uses for all its
// hashes.
func Hash(b []byte) int32 {
	const c1, c2 = 0xcc9e2d51, 0x1b873593
	var h uint32
	mix := func(k uint32) uint32 { return bits.RotateLeft32(k*c1, 15) * c2 }
	n := len(b)
	for ; len(b) >= 4; b = b[4:] {
		h = bits.RotateLeft32(h^mix(binary.LittleEndian.Uint32(b)), 13)*5 + 0xe6546b64
	}
	var k uint32
	for i := len(b) - 1; i >= 0; i-- {
		k = k<<8 | uint32(b[i])
	}
	if len(b) > 0 {
		h ^= mix(k)
	}
	h ^= uint32(n) //nolint:gosec // that's how it's defined
	h = (h ^ h>>16) * 0x85ebca6b
	h = (h ^ h>>13) * 0xc2b2ae35
	return int32(h ^ h>>16) //nolint:gosec // likewise
}

func hashOf(s string) *int32 { return proto.Int32(Hash([]byte(s))) }

// FaviconHash returns the hash that Shodan gives an icon. It's over the base64 of it, in lines
// of 76 characters.
func FaviconHash(icon []byte) int32 {
	text := base64.StdEncoding.EncodeToString(icon)
	var lines []byte
	for len(text) > 0 {
		n := min(76, len(text))
		lines = append(append(lines, text[:n]...), '\n')
		text = text[n:]
	}
	return Hash(lines)
}
