// Package contract is what the central services and the workers agree on: enrichment jobs, and
// the results that come back. It registers the type of the jobs with package wire, so whoever
// writes or reads them imports it.
//
// Neither side takes the other's word for anything. A worker checks a job before it connects
// to what's in it, and the results role checks a result before it goes by it. What takes a
// database, such as whether there was such a job, isn't checked here.
package contract

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/oklog/ulid/v2"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

func init() {
	wire.Register(wire.Type{Pattern: wire.EnrichJobs, Message: (*enrichv1.Job)(nil), Subject: func(m proto.Message) (string, error) {
		j := m.(*enrichv1.Job)
		return wire.EnrichSubject(j.GetOrgId(), wire.SiteLane(j.GetAddressSpaceId(), j.GetForSiteId()), j.GetDeviceId()), nil
	}})
}

var (
	// ErrMalformed means that a message isn't what it should be.
	ErrMalformed = errors.New("malformed message")
	// ErrNewer means that it's from a program that's newer than this one.
	ErrNewer = errors.New("the message is of a version or type that this program doesn't know")
	// ErrNotFromWorker means that the message says it's from someone other than its subject
	// does.
	ErrNotFromWorker = errors.New("the message isn't from that worker")
)

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrMalformed}, args...)...)
}

// MaxMessage is the largest result, envelope included, that a worker may send. The server
// refuses anything above 1 MiB, headers included.
const MaxMessage = 1<<20 - 4<<10

// Worker is who a worker is, for what it sends about one address space.
type Worker struct{ OrgID, AddressSpaceID, WorkerID string }

// ResultSubject is where the worker sends its results.
func (w Worker) ResultSubject() string {
	return "results." + w.OrgID + "." + w.AddressSpaceID + "." + w.WorkerID
}

// Wrap encodes a result the way it's sent. The ID goes into the Nats-Msg-Id header as well. If
// the message has to be sent again, send the same bytes with the same ID.
func (w Worker) Wrap(r *enrichv1.Result) (id string, data []byte, err error) {
	body, err := anypb.New(r)
	if err != nil {
		return "", nil, err
	}
	id = ulid.Make().String()
	data, err = proto.Marshal(&envelopev1.Envelope{
		SchemaVersion: envelopev1.SchemaVersion_SCHEMA_VERSION_1,
		MessageId:     id,
		Producer: &envelopev1.Producer{
			Type:  envelopev1.ProducerType_PRODUCER_TYPE_WORKER,
			OrgId: w.OrgID, ProducerId: w.WorkerID,
		},
		CreatedAt: timestamppb.Now(),
		Kind:      envelopev1.Kind_KIND_AREA_MESSAGE,
		Payload:   &envelopev1.Envelope_AreaMessage{AreaMessage: body},
	})
	if err != nil {
		return "", nil, err
	}
	if len(data) > MaxMessage {
		return "", nil, fmt.Errorf("the result is %d bytes, more than the %d that can be sent", len(data), MaxMessage)
	}
	return id, data, nil
}

// A Result is one that has arrived, and has passed CheckResult.
type Result struct {
	Worker
	MessageID string
	// SentAt is what the worker's clock said.
	SentAt time.Time
	*enrichv1.Result
}

// OpenResult decodes a result and checks it, also against the subject that it came on. The
// server only lets a worker publish on its own.
func OpenResult(subject string, data []byte) (*Result, error) {
	t := strings.Split(subject, ".")
	if len(t) != 4 || t[0] != "results" {
		return nil, malformed("%q isn't a subject for results", subject)
	}
	w := Worker{OrgID: t[1], AddressSpaceID: t[2], WorkerID: t[3]}
	env := &envelopev1.Envelope{}
	if err := proto.Unmarshal(data, env); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	// The version comes first: in a newer one, nothing else has to mean what it does here.
	switch v := env.GetSchemaVersion(); {
	case v == envelopev1.SchemaVersion_SCHEMA_VERSION_UNSPECIFIED:
		return nil, malformed("it has no schema version")
	case v != envelopev1.SchemaVersion_SCHEMA_VERSION_1:
		return nil, fmt.Errorf("%w: schema version %d", ErrNewer, v)
	}
	p := env.GetProducer()
	if p.GetType() != envelopev1.ProducerType_PRODUCER_TYPE_WORKER || p.GetOrgId() != w.OrgID || p.GetProducerId() != w.WorkerID {
		return nil, fmt.Errorf("%w: it says it's from %q of %q", ErrNotFromWorker, p.GetProducerId(), p.GetOrgId())
	}
	r := &Result{Worker: w, MessageID: env.GetMessageId(), Result: &enrichv1.Result{}}
	body := env.GetAreaMessage()
	switch {
	case env.GetKind() != envelopev1.Kind_KIND_AREA_MESSAGE || body == nil:
		return nil, malformed("it's a %v without a message inside", env.GetKind())
	case env.GetMessageId() == "":
		return nil, malformed("it has no ID")
	case env.GetCreatedAt().CheckValid() != nil:
		return nil, malformed("it has no time")
	case !body.MessageIs(r.Result):
		return nil, fmt.Errorf("%w: it holds a %q", ErrNewer, body.GetTypeUrl())
	}
	if err := body.UnmarshalTo(r.Result); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	r.SentAt = env.GetCreatedAt().AsTime()
	return r, CheckResult(r.Result)
}
