// Package wire says what the central services put on the bus, and reads it back.
//
// Everything they send is a bare protobuf message: events, index triggers, enrichment
// jobs, commands and eye configs. Each pattern of subjects has one type of message. The
// Panoptes-Type header has its full protobuf name, Nats-Msg-Id has the message's ID, and
// the organization is in the subject. (What eyes and workers send travels in an Envelope
// instead.)
//
// The area that owns a type registers it, from an init function in the package that
// defines how it's used. Whoever writes such messages and whoever reads them both import
// that package. This one registers events and index triggers itself.
//
// It has no database behind it, so eyes and workers can use it.
package wire

import (
	"fmt"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

// TypeHeader is the header with the message's full protobuf name.
const TypeHeader = "Panoptes-Type"

// The patterns of subjects that central services publish on. In every one of them, the
// first wildcard is the organization.
const (
	Events        = "evt.*.*.*"                       // evt.<org>.<object>.<what>
	IndexTriggers = "idx.*.*"                         // idx.<org>.<device>
	EnrichJobs    = "enrich.*.*.*"                    // enrich.<org>.<aspace>.<device>, or enrich.<org>.<aspace>=<site>.<device>
	EyeConfigs    = "$KV." + EyeConfigBucket + ".*.*" // $KV.eye-config.<org>.<eye>
	Commands      = "cmd.*.*"                         // cmd.<org>.<eye>
)

// EyeConfigBucket is the key-value bucket that eyes read their config from.
const EyeConfigBucket = "eye-config"

// EventSubject is where events of one type, such as "device.new", are published.
func EventSubject(orgID, eventType string) string { return "evt." + orgID + "." + eventType }

// IndexSubject is where a device's index trigger is published.
func IndexSubject(orgID, deviceID string) string { return "idx." + orgID + "." + deviceID }

// EnrichSubject is where the pending enrichment job of a device is published.
func EnrichSubject(orgID, addressSpaceID, deviceID string) string {
	return "enrich." + orgID + "." + addressSpaceID + "." + deviceID
}

// SiteLane takes the place of the address space in EnrichSubject for a job that only the workers of one site get. Without a site, it's
// the address space itself.
func SiteLane(addressSpaceID, siteID string) string {
	if siteID == "" {
		return addressSpaceID
	}
	return addressSpaceID + "=" + siteID
}

// EyeConfigSubject is where an eye's config is published. It's the subject behind the key
// <org>.<eye> of the bucket.
func EyeConfigSubject(orgID, eyeID string) string {
	return "$KV." + EyeConfigBucket + "." + orgID + "." + eyeID
}

// EventType returns an event's type, such as "device.ip_changed", or "" if it has none this
// program knows.
func EventType(ev *eventsv1.Event) string {
	m := ev.ProtoReflect()
	field := m.WhichOneof(m.Descriptor().Oneofs().ByName("detail"))
	if field == nil {
		return ""
	}
	return strings.Replace(string(field.Name()), "_", ".", 1)
}

// Type is what's published on one pattern of subjects.
type Type struct {
	// Pattern is one of the constants above, or another of the same kind.
	Pattern string
	// Message is an empty message of the type that's published.
	Message proto.Message
	// Older holds the types that were published before it, which may still be waiting in a
	// stream. Readers take those too. A new type needs its readers upgraded first.
	Older []proto.Message
	// Subject returns the subject a message belongs on, going by the IDs inside it. It fails
	// for a message this program can't make sense of. It's nil if the message has no IDs.
	Subject func(proto.Message) (string, error)
}

var registered []Type

// Register adds a type. Call it from init. It panics on a mistake, such as a pattern whose
// subjects already have a type.
func Register(t Type) {
	tokens := strings.Split(t.Pattern, ".")
	if !slices.Contains(tokens, "*") || slices.Contains(tokens, "") || slices.Contains(tokens, ">") {
		panic(fmt.Sprintf("wire: bad pattern %q", t.Pattern))
	}
	if t.Message == nil {
		panic(fmt.Sprintf("wire: no message for %s", t.Pattern))
	}
	for _, other := range registered {
		if overlap(tokens, strings.Split(other.Pattern, ".")) {
			panic(fmt.Sprintf("wire: %s and %s share subjects", t.Pattern, other.Pattern))
		}
	}
	registered = append(registered, t)
}

func init() {
	Register(Type{Pattern: Events, Message: (*eventsv1.Event)(nil), Subject: func(m proto.Message) (string, error) {
		ev := m.(*eventsv1.Event)
		typ := EventType(ev)
		if typ == "" {
			return "", fmt.Errorf("%w: an event newer than this program", ErrUnknownType)
		}
		return EventSubject(ev.GetOrgId(), typ), nil
	}})
	Register(Type{Pattern: IndexTriggers, Message: (*eventsv1.IndexTrigger)(nil), Subject: func(m proto.Message) (string, error) {
		tr := m.(*eventsv1.IndexTrigger)
		return IndexSubject(tr.GetOrgId(), tr.GetDeviceId()), nil
	}})
}

// overlap reports whether some subject matches both patterns.
func overlap(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] && a[i] != "*" && b[i] != "*" {
			return false
		}
	}
	return true
}

// match returns what each wildcard of a pattern stands for in a subject.
func match(pattern, subject string) ([]string, bool) {
	p, s := strings.Split(pattern, "."), strings.Split(subject, ".")
	if len(p) != len(s) {
		return nil, false
	}
	var wild []string
	for i := range p {
		switch {
		case p[i] == "*" && s[i] != "":
			wild = append(wild, s[i])
		case p[i] != s[i]:
			return nil, false
		}
	}
	return wild, true
}

// typeOn returns the type that belongs on a subject.
func typeOn(subject string) (Type, error) {
	for _, t := range registered {
		if _, ok := match(t.Pattern, subject); ok {
			return t, nil
		}
	}
	return Type{}, fmt.Errorf("%w: none is registered for %s", ErrUnknownType, subject)
}

// NameOn returns the full protobuf name of the type that's published on a subject.
func NameOn(subject string) (string, error) {
	t, err := typeOn(subject)
	if err != nil {
		return "", err
	}
	return nameOf(t.Message), nil
}

// Reads reports whether readers of a subject take messages of this type: the one that's
// published there now, or an older one.
func Reads(subject, name string) bool {
	t, err := typeOn(subject)
	return err == nil && t.find(name) != nil
}

// Check makes sure that a message is of the type published on a subject, and that its own
// IDs belong there. It returns the type's full protobuf name.
func Check(subject string, m proto.Message) (string, error) {
	t, err := typeOn(subject)
	if err != nil {
		return "", err
	}
	name := nameOf(m)
	if want := nameOf(t.Message); name != want {
		return "", fmt.Errorf("%w: %s takes %s, not %s", ErrWrongSubject, subject, want, name)
	}
	return name, t.checkIDs(subject, m)
}

// find returns the message type with this name, if readers of t take it.
func (t Type) find(name string) protoreflect.MessageType {
	for _, m := range append([]proto.Message{t.Message}, t.Older...) {
		if nameOf(m) == name {
			return m.ProtoReflect().Type()
		}
	}
	return nil
}

func (t Type) checkIDs(subject string, m proto.Message) error {
	wild, _ := match(t.Pattern, subject)
	if o, ok := m.(interface{ GetOrgId() string }); ok && o.GetOrgId() != wild[0] {
		return fmt.Errorf("%w: a message for organization %q is on %s", ErrWrongSubject, o.GetOrgId(), subject)
	}
	// Older types have other fields, and so their IDs go unchecked.
	if t.Subject == nil || nameOf(m) != nameOf(t.Message) {
		return nil
	}
	want, err := t.Subject(m)
	if err != nil {
		return err
	}
	if want != subject {
		return fmt.Errorf("%w: a message for %s is on %s", ErrWrongSubject, want, subject)
	}
	return nil
}

func nameOf(m proto.Message) string { return string(m.ProtoReflect().Descriptor().FullName()) }
