// Package natsauth decides who gets onto the message bus. It holds the keys of the NATS
// operator and its accounts, signs the JWT that each eye, worker and central service logs in
// with, and revokes them.
//
// What an identity may do once it's on is in the permissions package below this one.
package natsauth

import (
	"regexp"

	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

// EyeConfigStream is the stream behind the bucket that eyes read their config from.
const EyeConfigStream = "KV_" + wire.EyeConfigBucket

// HeartbeatStream has the newest heartbeat of each eye, hb.<org>.<eye>, for a minute. Whoever wants to
// hear them reads it, through a consumer of its own that's named after the role.
const HeartbeatStream = "HB"

var validID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ValidID reports whether an ID can stand in a subject as a single token, the way the
// database keeps them. Anything else in a permission, such as a wildcard, would open up
// more than it should.
func ValidID(id string) bool { return validID.MatchString(id) }

// InboxPrefix is where the replies to one identity go. Every client sets it as its custom
// inbox prefix, because nobody may subscribe to anyone else's.
func InboxPrefix(nkey string) string { return "_INBOX." + nkey }

// EyeConfigConsumer is the name of the durable consumer on EyeConfigStream that one eye
// reads its config through. IDs never contain a "=", so no two eyes share a name.
func EyeConfigConsumer(orgID, eyeID string) string { return orgID + "=" + eyeID }

// EnrichConsumer is the name of the durable consumer that the workers of one address space
// share. It's on the stream of enrichment jobs.
func EnrichConsumer(orgID, addressSpaceID string) string { return orgID + "=" + addressSpaceID }

// SiteLane stands in for an address space in the subjects and the consumers of jobs that only the workers of one site get. No ID has
// a "=", so it's never an address space's own.
func SiteLane(addressSpaceID, siteID string) string {
	return wire.SiteLane(addressSpaceID, siteID)
}

// EyeSubject is what eyes call a subject of the central services, in the account that eyes have to
// themselves. They publish and subscribe to these, and to nothing else but their inbox.
//
// The prefix isn't there for looks. A client chooses where the answer to its request goes, and the
// server doesn't check whether that's any of its business. But it never takes a subject that starts
// with "$JS." for that. So no eye can aim an answer at another eye's subjects.
func EyeSubject(central string) string { return eyePrefix + central }

// WorkerSubject is the same for workers.
func WorkerSubject(central string) string { return workerPrefix + central }

// Names is what eyes and workers say about the subjects that they use, so that people can be told about one
// that's too old. It goes up when those change.
const Names = 1

const (
	eyePrefix    = "$JS.eye."
	workerPrefix = "$JS.worker."
)
