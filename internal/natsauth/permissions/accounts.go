package permissions

import (
	"time"

	"github.com/nats-io/jwt/v2"

	"github.com/melonsmasher/panoptes/internal/natsauth"
)

// This file is everything that gets from one account to another. Eyes have an account of their own,
// and so do workers. All streams are in the central one, so nothing out there can answer under "$JS.".
//
// The point is where answers go. A client says where it wants the answer to its request, and the
// server doesn't check that. In one account, an eye could have the answers to its own requests put
// anywhere: on a neighbor's subjects, or back into the stream they were about. Between accounts, the
// centre never gets to see the subject that the client chose. It answers a one-time subject of the
// server's, and the server passes that on into the client's own account. There, everything but an
// inbox has a name that the server doesn't take for an answer: see natsauth.EyeSubject.

// How long the server remembers where the answer to a request goes. It does that for every request
// with an answer, so this is what a flood of requests costs memory for. It forgets them after this time
// at the earliest, and after twice that at the latest. Somebody whose answer comes later than that never
// gets it, and has to ask again.
//
// There's one answer to each. If there could be more, the server would remember each request for the
// whole time, also after it was answered. So nobody out there may ask for several messages at once, or
// for signs of life while it waits.
const (
	// A stream takes a message, or notes that somebody is done with one, right away.
	storedWithin = 5 * time.Second
	ackedWithin  = 2 * time.Second
	// Asking for a message that isn't there yet takes as long as whoever asks wants to wait. An eye waits
	// 5 seconds for a config, and a worker for a job. One that comes at the last moment has to get there
	// too. If it didn't, nobody would have it until the time for handling it is up.
	configWithin = 7 * time.Second
	jobWithin    = 7 * time.Second
	// Only the centre can ask an eye for something, and an eye may take this long.
	commandWithin = replyWithin
)

// How many connections eyes and workers can have, each kind all together. The server takes 65536, and
// there has to be room for the central services whatever happens out there.
const (
	maxEyeConnections    = 30_000
	maxWorkerConnections = 10_000
)

// link is a subject that one account offers, and another one uses.
type link struct {
	// subject is what it's called in the account that has it, and local in the one that uses it. Each
	// "*" in the first is $1, $2 and so on in the second.
	subject, local string
	// within is how long an answer may take. Without it, the server knows of none, and doesn't replace the
	// subject that the sender gives for one. Whoever takes these in must not answer: for heartbeats, see
	// NoAck on their stream, in internal/relay.
	within time.Duration
}

// for eyes, and for workers. This is all they have of the centre.
var (
	centreForEyes = []link{
		{"obs.*.*.*.*", natsauth.EyeSubject("obs.$1.$2.$3.$4"), storedWithin},
		{"$JS.API.CONSUMER.MSG.NEXT.KV_eye-config.*", "$JS.API.CONSUMER.MSG.NEXT.KV_eye-config.$1", configWithin},
		{"$JS.ACK.KV_eye-config.>", "$JS.ACK.KV_eye-config.>", ackedWithin},
	}
	centreForWorkers = []link{
		{"results.*.*.*", natsauth.WorkerSubject("results.$1.$2.$3"), storedWithin},
		{"$JS.API.CONSUMER.MSG.NEXT.ENRICH.*", "$JS.API.CONSUMER.MSG.NEXT.ENRICH.$1", jobWithin},
		{"$JS.ACK.ENRICH.>", "$JS.ACK.ENRICH.>", ackedWithin},
	}
	eyesForCentre = []link{
		{natsauth.EyeSubject("hb.*.*"), "hb.$1.$2", 0},
		{natsauth.EyeSubject("cmd.*.*"), "cmd.$1.$2", commandWithin},
	}
)

// Accounts describes the three accounts, but for the keys that sign for them and who's revoked.
func Accounts(ids natsauth.Accounts) (central, eyes, workers natsauth.Account) {
	central = natsauth.Account{ID: ids.Central, Name: "panoptes", Streams: true}
	eyes = natsauth.Account{ID: ids.Eyes, Name: "eyes", Connections: maxEyeConnections}
	workers = natsauth.Account{ID: ids.Workers, Name: "workers", Connections: maxWorkerConnections}
	connect(&central, &eyes, centreForEyes)
	connect(&central, &workers, centreForWorkers)
	connect(&eyes, &central, eyesForCentre)
	return central, eyes, workers
}

// connect has one account offer these to another.
func connect(from, to *natsauth.Account, links []link) {
	for _, l := range links {
		out := &jwt.Export{Subject: jwt.Subject(l.subject), Type: jwt.Stream}
		if l.within > 0 {
			out.Type, out.ResponseType, out.ResponseThreshold = jwt.Service, jwt.ResponseTypeSingleton, l.within
		}
		from.Exports.Add(out)
		to.Imports.Add(&jwt.Import{Subject: out.Subject, LocalSubject: jwt.RenamingSubject(l.local), Account: from.ID, Type: out.Type})
	}
}
