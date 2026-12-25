// Package enroll is what an eye and the central services agree on so that an eye can join,
// stay and be told what to do: the enrollment token, the signatures that prove who's asking,
// and the sealed config.
//
// The two sides are in the packages below it, server and client. This one has no database
// behind it, so eyes can use it.
package enroll

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"github.com/nats-io/nkeys"
	"golang.org/x/crypto/nacl/box"
	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

// Whoever writes configs and whoever reads them both import this package, and so agree on
// the type.
func init() {
	wire.Register(wire.Type{Pattern: wire.EyeConfigs, Message: (*enrollv1.SealedEyeConfig)(nil)})
}

// These come first in what's sealed, inside and outside. If something else is ever sealed to or
// between the same keys, it can't pass for a config. Configs with "panoptes eye config v1" had one
// layer only, which the api's own key could open again. Nobody takes those any more.
const (
	configLabel = "panoptes eye config v2\n"
	outerLabel  = "panoptes sealed eye config v2\n"
)

// ErrNotOurs means that a config can't be opened, or isn't meant for this eye. It's either
// damaged or someone else's work, so ignore it and keep the last good one.
var ErrNotOurs = errors.New("this config wasn't sealed by the api for this eye")

// SealConfig seals a config twice, so that only the eye with this public curve key can read it,
// and so that the eye can tell that the api wrote it.
//
// The inner layer is NaCl's sealed box. Its sender's key is made for this one config and thrown
// away, so nothing but the eye's key opens it: not even the api's, which another process has too.
// The outer layer is a box between the api's curve key and the eye's. Either of the two opens
// that, and it only proves who wrote what's inside.
func SealConfig(config *enrollv1.EyeConfig, api nkeys.KeyPair, eyeCurveKey string) (*enrollv1.SealedEyeConfig, error) {
	if config.GetVersion() == 0 || config.GetOrgId() == "" || config.GetEyeId() == "" {
		return nil, errors.New("enroll: the config doesn't say which version it is, or for whom")
	}
	recipient, err := rawPublic(eyeCurveKey)
	if err != nil {
		return nil, errors.New("enroll: that isn't the eye's public curve key")
	}
	plain, err := proto.Marshal(config)
	if err != nil {
		return nil, fmt.Errorf("enroll: encoding a config: %w", err)
	}
	inner, err := box.SealAnonymous([]byte(outerLabel), append([]byte(configLabel), plain...), recipient, rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("enroll: sealing a config: %w", err)
	}
	sealed, err := api.Seal(inner, eyeCurveKey)
	if err != nil {
		return nil, fmt.Errorf("enroll: sealing a config: %w", err)
	}
	return &enrollv1.SealedEyeConfig{Version: config.GetVersion(), Sealed: sealed}, nil
}

// rawPublic returns the 32 bytes of a public curve key.
func rawPublic(key string) (*[32]byte, error) {
	if !ValidCurveKey(key) {
		return nil, errors.New("enroll: that isn't a public curve key")
	}
	raw, err := nkeys.Decode(nkeys.PrefixByteCurve, []byte(key))
	if err != nil || len(raw) != 32 {
		return nil, errors.New("enroll: that isn't a public curve key")
	}
	return (*[32]byte)(raw), nil
}

// rawPair returns both halves of a curve key.
func rawPair(key nkeys.KeyPair) (public, private *[32]byte, err error) {
	text, err := key.PublicKey()
	if err != nil {
		return nil, nil, fmt.Errorf("enroll: a curve key: %w", err)
	}
	if public, err = rawPublic(text); err != nil {
		return nil, nil, err
	}
	seed, err := key.Seed()
	if err != nil {
		return nil, nil, fmt.Errorf("enroll: a curve key: %w", err)
	}
	prefix, raw, err := nkeys.DecodeSeed(seed)
	if err != nil || prefix != nkeys.PrefixByteCurve || len(raw) != 32 {
		return nil, nil, errors.New("enroll: that isn't the seed of a curve key")
	}
	return public, (*[32]byte)(raw), nil
}

// Opener opens the configs of one eye.
type Opener struct {
	OrgID, EyeID string
	// Key is the eye's curve key.
	Key nkeys.KeyPair
	// API is the api's public curve key, which the eye has known since it enrolled.
	API string
}

// Open returns what's inside, or ErrNotOurs. The organization, the eye, the version and the
// purpose are all in the inner layer, and have to be right: a config for another eye, or an older
// one under a newer number, is refused although the api did write it.
func (o Opener) Open(sealed *enrollv1.SealedEyeConfig) (*enrollv1.EyeConfig, error) {
	public, private, err := rawPair(o.Key)
	if err != nil {
		return nil, err
	}
	outer, err := o.Key.Open(sealed.GetSealed(), o.API)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotOurs, err)
	}
	inner, ok := bytes.CutPrefix(outer, []byte(outerLabel))
	if !ok {
		return nil, fmt.Errorf("%w: it isn't a sealed config, or it was sealed by an old version", ErrNotOurs)
	}
	plain, ok := box.OpenAnonymous(nil, inner, public, private)
	if !ok {
		return nil, fmt.Errorf("%w: the inner layer doesn't open", ErrNotOurs)
	}
	plain, ok = bytes.CutPrefix(plain, []byte(configLabel))
	if !ok {
		return nil, fmt.Errorf("%w: it isn't a config", ErrNotOurs)
	}
	config := &enrollv1.EyeConfig{}
	if err := proto.Unmarshal(plain, config); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotOurs, err)
	}
	if config.GetOrgId() != o.OrgID || config.GetEyeId() != o.EyeID {
		return nil, fmt.Errorf("%w: it's for the eye %s of %s", ErrNotOurs, config.GetEyeId(), config.GetOrgId())
	}
	if v := config.GetVersion(); v == 0 || v != sealed.GetVersion() {
		return nil, fmt.Errorf("%w: it says it's version %d on the outside, and %d on the inside", ErrNotOurs, sealed.GetVersion(), v)
	}
	return config, nil
}

// Applied describes a config for the heartbeat, from the bytes that came out of the bucket.
func Applied(version uint64, value []byte) *enrollv1.AppliedEyeConfig {
	sum := sha256.Sum256(value)
	return &enrollv1.AppliedEyeConfig{Version: version, Sha256: sum[:]}
}

// ValidCurveKey reports whether this is a public curve key, in the one length that the
// database takes.
func ValidCurveKey(key string) bool { return len(key) == 56 && nkeys.IsValidPublicCurveKey(key) }

// ConfigAckWait is how long an eye has to store a config before it's delivered again. That's also
// how long a config stays out of sight that got lost on the way to an eye, so it's short.
const ConfigAckWait = 5 * time.Second

// ConfigConsumer is the consumer that an eye reads its config through. The central services
// create it, because the eye isn't allowed to.
func ConfigConsumer(orgID, eyeID string) jetstream.ConsumerConfig {
	return jetstream.ConsumerConfig{
		Durable:       natsauth.EyeConfigConsumer(orgID, eyeID),
		Description:   "The config of one eye",
		FilterSubject: wire.EyeConfigSubject(orgID, eyeID),
		DeliverPolicy: jetstream.DeliverLastPerSubjectPolicy,
		AckPolicy:     jetstream.AckExplicitPolicy,
		AckWait:       ConfigAckWait,
	}
}
