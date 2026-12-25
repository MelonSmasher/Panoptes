package eye

import (
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// maxChunk is about how large one chunk of a snapshot gets. The message bus takes four times
// as much, headers and envelope included.
const maxChunk = 256 << 10

// split divides a whole snapshot into chunks of about limit bytes each. Every list in its rows
// is divided between them, and everything else is in all of them.
func split(whole *envelopev1.SnapshotChunk, limit int) []*envelopev1.SnapshotChunk {
	if proto.Size(whole) <= limit {
		return []*envelopev1.SnapshotChunk{whole}
	}
	m := whole.ProtoReflect()
	field := m.WhichOneof(m.Descriptor().Oneofs().ByName("rows"))
	if field == nil {
		return []*envelopev1.SnapshotChunk{whole}
	}
	rows := m.Get(field).Message()

	// What every chunk has: the header, and what's in the rows message besides lists.
	var lists []protoreflect.FieldDescriptor
	common := rows.New()
	rows.Range(func(f protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if f.IsList() {
			lists = append(lists, f)
		} else {
			common.Set(f, v)
		}
		return true
	})
	var chunks []*envelopev1.SnapshotChunk
	var current protoreflect.Message // the rows of the last chunk
	size := 0
	next := func() {
		chunk := &envelopev1.SnapshotChunk{Header: whole.GetHeader()}
		current = proto.Clone(common.Interface()).ProtoReflect()
		chunk.ProtoReflect().Set(field, protoreflect.ValueOfMessage(current))
		size = proto.Size(chunk)
		chunks = append(chunks, chunk)
	}
	next()
	base := size
	for _, f := range lists {
		list := rows.Get(f).List()
		for i := range list.Len() {
			n := elementSize(f, list.Get(i))
			if size+n > limit && size > base {
				next()
			}
			current.Mutable(f).List().Append(list.Get(i))
			size += n
		}
	}
	for i, chunk := range chunks {
		chunk.ChunkIndex, chunk.ChunkCount = uint32(i), uint32(len(chunks)) //nolint:gosec // far fewer
	}
	return chunks
}

// elementSize is how much an element adds to the encoding of its list.
func elementSize(f protoreflect.FieldDescriptor, v protoreflect.Value) int {
	n := 10 // the most that a number takes
	switch f.Kind() {
	case protoreflect.MessageKind:
		n = protowire.SizeBytes(proto.Size(v.Message().Interface()))
	case protoreflect.BytesKind:
		n = protowire.SizeBytes(len(v.Bytes()))
	case protoreflect.StringKind:
		n = protowire.SizeBytes(len(v.String()))
	}
	return protowire.SizeTag(f.Number()) + n
}
