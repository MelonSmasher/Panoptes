// Package permissions says what each identity may do on the message bus. This file and accounts.go
// are the whole of it: whatever isn't listed here is refused by the NATS server. Only the owner of
// the project approves changes to them.
//
// Eyes and workers get their JWTs from the enrollment endpoint, which strangers can talk to. So
// its two signing keys are worth no more than the templates here, EyeTemplate and WorkerTemplate.
// The server has them, and puts the tags of a JWT into them. A JWT from the endpoint says exactly
// who its holder is, and then the template comes to exactly that identity's own subjects. Whoever
// takes the keys can write other tags, and wildcards too. That gets them what all eyes and all
// workers together may do, and nothing beyond it:
//
//   - with the key for eyes: publish observations and heartbeats, take delivery of the sealed
//     configs, and hear and answer commands
//   - with the key for workers: take delivery of jobs, and publish results
//
// Three things that aren't obvious from the subjects:
//
//   - Creating or changing a stream, or a consumer that pushes, is as good as publishing on
//     any subject, because either can make the server copy messages to a subject of one's
//     choice. So only the relay may do it, with one narrow exception for the api, below. The
//     others use consumers that the relay has made for them.
//   - An eye reads its config through one consumer that's named in the subject of every
//     request. Everything else that reads a bucket (kv.Get, kv.Watch, the stream API) names
//     what it wants in the request's body, which the server doesn't check.
//   - The server doesn't check where a client asks for its replies to go. That's why eyes and
//     workers aren't in the account of the central services, and why their subjects have names of
//     their own: see accounts.go. What an eye can still do is to have a reply put into the inbox of
//     another one, if it finds out the whole of its name, which has a random part. So nobody trusts
//     what's in an inbox. A config opens only if the api sealed it for that eye.
package permissions

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"

	"github.com/melonsmasher/panoptes/internal/natsauth"
)

// Grant is what a user JWT says about its holder.
type Grant = natsauth.Grant

// Limits. NATS can't limit how many messages a user sends, only how big they are. How many of them
// can wait in a stream is up to the stream.
const (
	// maxPayload is the largest message an eye or a worker can send, headers included. It's
	// also the NATS server's own default.
	maxPayload = 1 << 20
	// maxSubscriptions is far more than an eye or a worker needs, which is an inbox, a
	// command subject and one for each consumer it's reading.
	maxSubscriptions = 100

	// An eye answers a command once, within this time.
	maxReplies  = 1
	replyWithin = 2 * time.Minute
)

// observationKinds are the last tokens of an eye's subjects for observations. Each subject can only
// hold so much in the stream, so an eye doesn't get to make up others.
func observationKinds() []string { return []string{"snapshot", "passive", "gap"} }

// EyeTemplate is what the holder of a JWT from the key for eyes may do. The tags are org, site and
// eye.
func EyeTemplate() jwt.UserPermissionLimits {
	const org, site, eye = "{{tag(org)}}", "{{tag(site)}}", "{{tag(eye)}}"
	consumer := natsauth.EyeConfigConsumer(org, eye)
	pub := publish{
		natsauth.EyeSubject("hb." + org + "." + eye),
		"$JS.API.CONSUMER.MSG.NEXT.KV_eye-config." + consumer,
		"$JS.ACK.KV_eye-config." + consumer + ".>",
	}
	for _, kind := range observationKinds() {
		pub = append(pub, natsauth.EyeSubject("obs."+org+"."+site+"."+eye+"."+kind))
	}
	g := limited(grant(holder, pub, subscribe{natsauth.EyeSubject("cmd." + org + "." + eye)}))
	// It may publish on the reply subject of a message it was sent, and nowhere else.
	g.Resp = &jwt.ResponsePermission{MaxMsgs: maxReplies, Expires: replyWithin}
	return g
}

// Eye is for the collector with this ID and this public nkey, at this site.
func Eye(orgID, siteID, eyeID, nkey string) (Grant, error) {
	if err := check(nkey, orgID, siteID, eyeID); err != nil {
		return Grant{}, err
	}
	return Grant{Tags: []string{"org:" + orgID, "site:" + siteID, "eye:" + eyeID}}, nil
}

// WorkerTemplate is what the holder of a JWT from the key for workers may do. The tags are org and
// worker, space for each address space, and site for each site that it's only for. The server repeats a subject for every
// space and every site, and leaves it out if there's none.
func WorkerTemplate() jwt.UserPermissionLimits {
	const org, worker, space, site = "{{tag(org)}}", "{{tag(worker)}}", "{{tag(space)}}", "{{tag(site)}}"
	consumer := natsauth.EnrichConsumer(org, space)
	own := natsauth.EnrichConsumer(org, natsauth.SiteLane(space, site))
	return limited(grant(holder, publish{
		"$JS.API.CONSUMER.MSG.NEXT.ENRICH." + consumer,
		"$JS.ACK.ENRICH." + consumer + ".>",
		"$JS.API.CONSUMER.MSG.NEXT.ENRICH." + own,
		"$JS.ACK.ENRICH." + own + ".>",
		natsauth.WorkerSubject("results." + org + "." + space + "." + worker),
	}, nil))
}

// MaxSpaces is how many address spaces a worker can have. While the role results is down, that many results
// can wait from it in the stream, times the most for each address space: see maxResults in internal/relay.
// With this many, they take up half of it at most. The server itself could take 500.
const MaxSpaces = 20

// MaxSites is how many sites a worker can be for.
const MaxSites = 50

// MaxLanes is how many a worker's sites times its address spaces can be. For each, it needs a subscription, and there are maxSubscriptions.
const MaxLanes = 64

// Worker is for the enrichment worker with this ID and this public nkey, which an admin has
// assigned these address spaces, and maybe some sites that it's only for.
func Worker(orgID, workerID, nkey string, addressSpaceIDs []string, siteIDs ...string) (Grant, error) {
	if err := check(nkey, slices.Concat([]string{orgID, workerID}, addressSpaceIDs, siteIDs)...); err != nil {
		return Grant{}, err
	}
	if len(addressSpaceIDs) > MaxSpaces {
		return Grant{}, fmt.Errorf("permissions: a worker can't have more than %d address spaces", MaxSpaces)
	}
	if len(siteIDs) > MaxSites {
		return Grant{}, fmt.Errorf("permissions: a worker can't have more than %d sites", MaxSites)
	}
	if len(addressSpaceIDs)*len(siteIDs) > MaxLanes {
		return Grant{}, fmt.Errorf("permissions: a worker can't have more than %d sites, times its address spaces", MaxLanes)
	}
	tags := []string{"org:" + orgID, "worker:" + workerID}
	for _, id := range addressSpaceIDs {
		tags = append(tags, "space:"+id)
	}
	for _, id := range siteIDs {
		tags = append(tags, "site:"+id)
	}
	return Grant{Tags: tags}, nil
}

// The central services that use the bus. Each has the name of its role in the panoptes
// binary.
const (
	API      = "api"
	Indexer  = "indexer"
	Ingest   = "ingest"
	Notifier = "notifier"
	Relay    = "relay"
	Results  = "results"
)

// Services lists them.
func Services() []string { return []string{API, Indexer, Ingest, Notifier, Relay, Results} }

// Service is for a process that runs these central services, with this public nkey. It may
// do what any of them may. To keep them apart, run them as separate processes.
//
// They serve the whole installation, so their subjects aren't limited to an organization.
func Service(nkey string, services ...string) (Grant, error) {
	if err := check(nkey); err != nil {
		return Grant{}, err
	}
	if len(services) == 0 {
		return Grant{}, errors.New("permissions: no services")
	}
	var pub publish
	var sub subscribe
	for _, service := range services {
		switch service {
		case API:
			pub = append(pub,
				"cmd.*.*",
				// The consumers that eyes read their config through, and no others: the filter is
				// part of the subject, and the server holds the request to it. It also refuses a
				// consumer that delivers back into its own stream, so this doesn't let the api
				// publish a config. At worst, the api could copy sealed configs to some other
				// subject.
				"$JS.API.CONSUMER.CREATE.KV_eye-config.*.$KV.eye-config.*.*",
			)
			pub = append(pub, consume("HB", "api")...)
		case Ingest:
			pub = append(append(pub, "cmd.*.*"), consume("OBS", "ingest")...)
		case Results:
			pub = append(pub, consume("RESULTS", "results")...)
		case Indexer:
			pub = append(pub, consume("IDX", "indexer")...)
		case Notifier:
			pub = append(pub, consume("EVT", "notifier")...)
			pub = append(pub, consume("HB", "notifier")...)
		case Relay:
			pub = append(pub,
				"evt.>",
				"enrich.>",
				"idx.>",
				"$KV.eye-config.>", // nobody else has this
				"$JS.API.INFO",
				"$JS.API.STREAM.CREATE.KV_eye-config",
				"$JS.API.STREAM.UPDATE.KV_eye-config",
			)
			for _, stream := range []string{"EVT", "ENRICH", "HB", "IDX", "OBS", "RESULTS"} {
				pub = append(pub,
					"$JS.API.STREAM.CREATE."+stream,
					"$JS.API.STREAM.UPDATE."+stream,
					"$JS.API.CONSUMER.CREATE."+stream+".>",
				)
			}
		default:
			return Grant{}, fmt.Errorf("permissions: there's no service %q", service)
		}
	}
	return Grant{UserPermissionLimits: grant(nkey, pub, sub)}, nil
}

// consume is what it takes to read a stream through a consumer that's already there.
func consume(stream, consumer string) publish {
	return publish{
		"$JS.API.CONSUMER.INFO." + stream + "." + consumer,
		"$JS.API.CONSUMER.MSG.NEXT." + stream + "." + consumer,
		"$JS.ACK." + stream + "." + consumer + ".>",
	}
}

// AccountUpdater is for a user of the system account that hands the server new versions of
// an account's JWT, with this public nkey. The server only takes one that the
// operator has signed.
func AccountUpdater(nkey string) (jwt.UserPermissionLimits, error) {
	if err := check(nkey); err != nil {
		return jwt.UserPermissionLimits{}, err
	}
	// It also sees who's connected and how much they send, and can cut a connection.
	return limited(grant(nkey,
		publish{"$SYS.REQ.CLAIMS.UPDATE", "$SYS.REQ.ACCOUNT.*.CONNZ", "$SYS.REQ.SERVER.*.KICK"},
		subscribe{"$SYS.ACCOUNT.*.CONNECT", "$SYS.ACCOUNT.*.DISCONNECT"})), nil
}

type (
	publish   []string
	subscribe []string
)

// holder stands for the nkey in a template. The server takes it from the JWT, whose holder has to
// sign with it, so it's the one thing in a template that can't be made up.
const holder = "{{subject()}}"

// grant allows these subjects, and the identity's own inbox. Nobody gets the shared
// _INBOX.>.
func grant(nkey string, pub publish, sub subscribe) jwt.UserPermissionLimits {
	var g jwt.UserPermissionLimits
	g.Pub.Allow = unique(pub)
	if len(pub) == 0 {
		// NATS takes an empty list to mean everything.
		g.Pub.Deny = jwt.StringList{">"}
	}
	g.Sub.Allow = unique(append(sub, natsauth.InboxPrefix(nkey)+".>"))
	g.Subs, g.Data, g.Payload = jwt.NoLimit, jwt.NoLimit, jwt.NoLimit
	// No websockets, MQTT or leaf nodes.
	g.AllowedConnectionTypes = jwt.StringList{jwt.ConnectionTypeStandard}
	return g
}

func limited(g jwt.UserPermissionLimits) jwt.UserPermissionLimits {
	g.Subs, g.Payload = maxSubscriptions, maxPayload
	return g
}

func unique(subjects []string) jwt.StringList {
	sorted := slices.Clone(subjects)
	slices.Sort(sorted)
	return slices.Compact(sorted)
}

// check refuses whatever would turn a subject into a different one, above all a wildcard.
func check(nkey string, ids ...string) error {
	if len(nkey) != 56 || !nkeys.IsValidPublicUserKey(nkey) { // longer ones aren't Ed25519
		return errors.New("permissions: not a user's public nkey")
	}
	for _, id := range ids {
		if !natsauth.ValidID(id) {
			return fmt.Errorf("permissions: %q can't be used in a subject", id)
		}
	}
	return nil
}
