package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Two people can have the same settings open. Whoever saves last would take back what the other one has done, and neither would
// hear of it. So everything that's saved as a whole comes with a revision, which goes back with what's saved. If the settings
// aren't that any more, nothing is saved. A page from before there were revisions sends none, and replaces whatever is there.
//
// A revision is a hash of the settings themselves. So it's only another one if they are, and not because a rule has run.

// noneYet is the revision of something that nobody has said anything about yet.
const noneYet = "none"

var errChangedSince = refuse(connect.CodeAborted, "somebody has changed this since you opened it")

// revisionOf returns the revision of some settings: messages, text, numbers or lists of those. Not a struct of ours: with a new field
// in it, everything would have another revision after an update.
//
// Secrets go in as they're stored, encrypted. So with a new secrets key, a switch with a secret of its own has another revision once.
// That's better than a counter: whoever writes a secret somewhere and forgets to count would have it overwritten without a word.
func revisionOf(settings ...any) string {
	h := sha256.New()
	for _, one := range settings {
		// A message leaves out what isn't set. So with a new field, whatever doesn't have it yet keeps its revision.
		var raw []byte
		if m, ok := one.(proto.Message); ok {
			if m.ProtoReflect().IsValid() {
				m = proto.Clone(m)
				withoutNames(m.ProtoReflect())
				raw, _ = proto.MarshalOptions{Deterministic: true}.Marshal(m) // ours can always be encoded
			}
		} else {
			raw, _ = json.Marshal(one) //nolint:errchkjson // the same goes for these
		}
		_, _ = fmt.Fprintf(h, "%d:", len(raw))
		_, _ = h.Write(raw)
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:12])
}

// withoutNames takes out what other things are called. They can get another name without anybody changing these settings.
func withoutNames(m protoreflect.Message) {
	if named, ok := m.Interface().(*apiv1.Named); ok {
		named.Name = ""
		return
	}
	m.Range(func(f protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case f.Message() == nil || f.IsMap():
		case f.IsList():
			for i := range v.List().Len() {
				withoutNames(v.List().Get(i).Message())
			}
		default:
			withoutNames(v.Message())
		}
		return true
	})
}

// unchanged refuses to replace settings that aren't what somebody has seen. Whoever calls it has made sure that nobody else can
// change them until the end of the transaction.
func unchanged(seen, is string) error {
	if seen != "" && seen != is {
		return errChangedSince
	}
	return nil
}

// editFields are the ones that the revision of Edits has a part for, in this order. New ones go at the end.
var editFields = []string{"name", "notes", "known", "type", "maker", "model", "system", "virtual", "reverse_proxy"}

// editsRevision has a part for each field, so that nobody is stopped by a change to one that they don't touch.
func editsRevision(e *apiv1.Edits) string {
	parts := make([]string, 0, len(editFields))
	for _, value := range []any{e.GetName(), e.GetNotes(), e.GetKnown(), e.GetType(), e.GetMaker(), e.GetModel(), e.GetSystem(), e.GetVirtual(), e.GetReverseProxy()} {
		parts = append(parts, revisionOf(value)[:8])
	}
	return strings.Join(parts, ".")
}

// unchangedFields is unchanged for some of the fields of Edits.
func unchangedFields(seen, is string, fields []string) error {
	if seen == "" {
		return nil
	}
	before, now := strings.Split(seen, "."), strings.Split(is, ".")
	for i, field := range editFields {
		if slices.Contains(fields, field) && (i >= len(before) || before[i] != now[i]) {
			return errChangedSince
		}
	}
	return nil
}
