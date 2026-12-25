// Package bus is what an eye and the central services agree on for the messages between them
// that aren't observations: heartbeats, commands and the replies to those.
//
// Whoever sends commands or reads heartbeats uses it, so nothing in here has to do with
// collecting.
package bus

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/oklog/ulid/v2"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

func init() {
	wire.Register(wire.Type{Pattern: wire.Commands, Message: (*eyev1.Command)(nil)})
}

const (
	// HeartbeatInterval is how often an eye sends one when nothing changes.
	HeartbeatInterval = 30 * time.Second
	// Heartbeats is the subject of those of all eyes. The central services don't subscribe to it: see
	// Listen.
	Heartbeats = "hb.*.*"
	// Names is what this version of the eye says in heartbeats about the names of its subjects.
	Names = natsauth.Names
	// replyWait is how long an eye gets to answer a command, if the caller sets no limit.
	replyWait = 10 * time.Second
)

// HeartbeatSubject is where an eye sends its heartbeats.
func HeartbeatSubject(orgID, eyeID string) string { return "hb." + orgID + "." + eyeID }

// CommandSubject is where an eye listens for commands.
func CommandSubject(orgID, eyeID string) string { return "cmd." + orgID + "." + eyeID }

var (
	// ErrMalformed means that a message isn't what it should be.
	ErrMalformed = errors.New("malformed message")
	// ErrNewer means that it's from a program that's newer than this one.
	ErrNewer = errors.New("the message is of a version or type that this program doesn't know")
	// ErrNotFromEye means that the message says it's from someone other than its subject does.
	ErrNotFromEye = errors.New("the message isn't from that eye")
	// ErrNoAnswer means that the eye isn't connected, or didn't answer in time.
	ErrNoAnswer = errors.New("the eye didn't answer")
)

// Eye is who an eye is, for what it sends.
type Eye struct{ OrgID, SiteID, EyeID string }

// Envelope returns an envelope without a payload, with a new ID.
func (e Eye) Envelope(configVersion uint64) *envelopev1.Envelope {
	env := &envelopev1.Envelope{
		SchemaVersion: envelopev1.SchemaVersion_SCHEMA_VERSION_1,
		MessageId:     ulid.Make().String(),
		Producer:      e.Producer(),
		CreatedAt:     timestamppb.Now(),
	}
	if configVersion > 0 {
		env.ConfigVersion = &configVersion
	}
	return env
}

// Producer says that the eye made a message.
func (e Eye) Producer() *envelopev1.Producer {
	return &envelopev1.Producer{
		Type:  envelopev1.ProducerType_PRODUCER_TYPE_EYE,
		OrgId: e.OrgID, SiteId: &e.SiteID, ProducerId: e.EyeID,
	}
}

// Wrap encodes a heartbeat or a reply the way it's sent.
func (e Eye) Wrap(m proto.Message, configVersion uint64) ([]byte, error) {
	body, err := anypb.New(m)
	if err != nil {
		return nil, err
	}
	env := e.Envelope(configVersion)
	env.Kind = envelopev1.Kind_KIND_AREA_MESSAGE
	env.Payload = &envelopev1.Envelope_AreaMessage{AreaMessage: body}
	return proto.Marshal(env)
}

// A Heartbeat is one that has arrived.
type Heartbeat struct {
	Eye
	// SentAt is what the eye's clock said.
	SentAt time.Time
	*eyev1.Heartbeat
}

// OpenHeartbeat decodes a heartbeat and checks it against the subject that it came on. The
// server only lets an eye publish on its own.
func OpenHeartbeat(subject string, data []byte) (*Heartbeat, error) {
	t := strings.Split(subject, ".")
	if len(t) != 3 || t[0] != "hb" {
		return nil, fmt.Errorf("%w: %q isn't a subject for heartbeats", ErrMalformed, subject)
	}
	h := &Heartbeat{Heartbeat: &eyev1.Heartbeat{}}
	env, err := unwrap(t[1], t[2], data, h.Heartbeat)
	if err != nil {
		return nil, err
	}
	h.Eye = Eye{OrgID: t[1], SiteID: env.GetProducer().GetSiteId(), EyeID: t[2]}
	h.SentAt = env.GetCreatedAt().AsTime()
	return h, nil
}

// unwrap decodes what Wrap has made into m, if it's from that eye.
func unwrap(orgID, eyeID string, data []byte, m proto.Message) (*envelopev1.Envelope, error) {
	env := &envelopev1.Envelope{}
	if err := proto.Unmarshal(data, env); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	// The version comes first: in a newer one, nothing else has to mean what it does here.
	switch v := env.GetSchemaVersion(); {
	case v == envelopev1.SchemaVersion_SCHEMA_VERSION_UNSPECIFIED:
		return nil, fmt.Errorf("%w: it has no schema version", ErrMalformed)
	case v != envelopev1.SchemaVersion_SCHEMA_VERSION_1:
		return nil, fmt.Errorf("%w: schema version %d", ErrNewer, v)
	}
	p := env.GetProducer()
	if p.GetType() != envelopev1.ProducerType_PRODUCER_TYPE_EYE || p.GetOrgId() != orgID || p.GetProducerId() != eyeID {
		return nil, fmt.Errorf("%w: it says it's from %q of %q", ErrNotFromEye, p.GetProducerId(), p.GetOrgId())
	}
	body := env.GetAreaMessage()
	switch {
	case env.GetKind() != envelopev1.Kind_KIND_AREA_MESSAGE || body == nil:
		return nil, fmt.Errorf("%w: it's a %v without a message inside", ErrMalformed, env.GetKind())
	case env.GetCreatedAt().CheckValid() != nil:
		return nil, fmt.Errorf("%w: it has no time", ErrMalformed)
	case !body.MessageIs(m):
		return nil, fmt.Errorf("%w: it holds a %q", ErrNewer, body.GetTypeUrl())
	}
	if err := body.UnmarshalTo(m); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return env, nil
}

// Send sends a command to an eye and waits for its answer, which comes before the work is
// done. Without a deadline in ctx, it waits for 10 seconds. If the eye isn't connected, or
// doesn't answer, the error is ErrNoAnswer.
func Send(ctx context.Context, nc *nats.Conn, orgID, eyeID string, command *eyev1.Command) (*eyev1.CommandReply, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, replyWait)
		defer cancel()
	}
	msg, err := newCommand(orgID, eyeID, command)
	if err != nil {
		return nil, err
	}
	answer, err := nc.RequestMsgWithContext(ctx, msg)
	switch {
	case errors.Is(err, nats.ErrNoResponders), errors.Is(err, context.DeadlineExceeded), errors.Is(err, nats.ErrTimeout):
		return nil, fmt.Errorf("%w: %w", ErrNoAnswer, err)
	case err != nil:
		return nil, fmt.Errorf("sending a command to eye %s: %w", eyeID, err)
	}
	reply := &eyev1.CommandReply{}
	if _, err := unwrap(orgID, eyeID, answer.Data, reply); err != nil {
		return nil, fmt.Errorf("the answer of eye %s: %w", eyeID, err)
	}
	return reply, nil
}

// Tell sends a command to an eye, and doesn't wait for an answer. There won't be one: nobody gets
// to know whether the eye was there. It's for what does no harm if it gets lost.
func Tell(nc *nats.Conn, orgID, eyeID string, command *eyev1.Command) error {
	msg, err := newCommand(orgID, eyeID, command)
	if err != nil {
		return err
	}
	if err := nc.PublishMsg(msg); err != nil {
		return fmt.Errorf("sending a command to eye %s: %w", eyeID, err)
	}
	return nil
}

func newCommand(orgID, eyeID string, command *eyev1.Command) (*nats.Msg, error) {
	body, err := proto.Marshal(command)
	if err != nil {
		return nil, err
	}
	msg := nats.NewMsg(CommandSubject(orgID, eyeID))
	msg.Data = body
	msg.Header.Set(wire.TypeHeader, string(command.ProtoReflect().Descriptor().FullName()))
	msg.Header.Set(nats.MsgIdHdr, ulid.Make().String())
	return msg, nil
}
