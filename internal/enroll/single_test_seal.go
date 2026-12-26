package enroll

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/nats-io/nkeys"
	"golang.org/x/crypto/nacl/box"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
)

// Domain-separation labels for one-shot single-device login tests. These are intentionally
// distinct from configLabel and outerLabel so a sealed config can never open as a test and a
// sealed test can never open as a config.
const (
	singleTestLabel      = "panoptes single test v1\n"
	singleTestOuterLabel = "panoptes sealed single test v1\n"

	// SingleTestTTL is the single shared lifetime of a one-shot single-device test, set by
	// SealSingleTest itself and enforced by SingleTestOpener.
	SingleTestTTL = 30 * time.Second
	// SingleTestClockSkew is the clock skew tolerated when checking TestSingleDevice expiry.
	SingleTestClockSkew = time.Minute
	// SingleTestMaxLifetime equals SingleTestTTL.
	SingleTestMaxLifetime = SingleTestTTL
	// singleTestMinNonce is the minimum nonce length in bytes.
	singleTestMinNonce = 16
)

// SealSingleTest double-seals a one-shot single-device login test to eyeCurveKey, setting
// ExpiresAt to time.Now().Add(SingleTestTTL), and authenticates the outer layer with the API's
// curve key.
func SealSingleTest(payload *eyev1.SingleDeviceTestPayload, api nkeys.KeyPair, eyeCurveKey string) ([]byte, error) {
	return SealSingleTestAt(payload, api, eyeCurveKey, time.Now())
}

// SealSingleTestAt is SealSingleTest with an explicit clock (for server/test clocks). It always
// sets ExpiresAt to now.Add(SingleTestTTL) on a cloned payload so caller and eye never disagree.
func SealSingleTestAt(payload *eyev1.SingleDeviceTestPayload, api nkeys.KeyPair, eyeCurveKey string, now time.Time) ([]byte, error) {
	if payload == nil {
		return nil, errors.New("enroll: single-device test payload is empty")
	}
	if now.IsZero() {
		now = time.Now()
	}
	cloned := proto.Clone(payload).(*eyev1.SingleDeviceTestPayload)
	cloned.ExpiresAt = timestamppb.New(now.Add(SingleTestTTL))
	return sealSingleTestRaw(cloned, api, eyeCurveKey)
}

func sealSingleTestRaw(payload *eyev1.SingleDeviceTestPayload, api nkeys.KeyPair, eyeCurveKey string) ([]byte, error) {
	if err := validateSingleTestPayload(payload); err != nil {
		return nil, err
	}
	recipient, err := rawPublic(eyeCurveKey)
	if err != nil {
		return nil, errors.New("enroll: that isn't the eye's public curve key")
	}
	plain, err := proto.Marshal(payload)
	if err != nil {
		return nil, errors.New("enroll: encoding a single-device test")
	}
	inner, err := box.SealAnonymous([]byte(singleTestOuterLabel), append([]byte(singleTestLabel), plain...), recipient, rand.Reader)
	if err != nil {
		return nil, errors.New("enroll: sealing a single-device test")
	}
	sealed, err := api.Seal(inner, eyeCurveKey)
	if err != nil {
		return nil, errors.New("enroll: sealing a single-device test")
	}
	return sealed, nil
}

func validateSingleTestPayload(p *eyev1.SingleDeviceTestPayload) error {
	if p == nil {
		return errors.New("enroll: single-device test payload is empty")
	}
	if p.GetOrgId() == "" || p.GetEyeId() == "" || p.GetAddressSpaceId() == "" {
		return errors.New("enroll: single-device test is missing org, eye, or address space")
	}
	if ip, ok := netip.AddrFromSlice(p.GetIp()); !ok || !ip.Unmap().IsValid() {
		return errors.New("enroll: single-device test IP is invalid")
	}
	if p.GetPort() == 0 || p.GetPort() > 65535 {
		return errors.New("enroll: single-device test port is invalid")
	}
	if p.GetKind() < enrollv1.SingleDevice_KIND_PRINTER || p.GetKind() > enrollv1.SingleDevice_KIND_STORAGE {
		return errors.New("enroll: single-device test kind is invalid")
	}
	if p.GetCredentials() == nil || p.GetCredentials().GetKind() == nil {
		return errors.New("enroll: single-device test has no credentials")
	}
	if len(p.GetNonce()) < singleTestMinNonce {
		return errors.New("enroll: single-device test nonce is too short")
	}
	if p.GetExpiresAt() == nil {
		return errors.New("enroll: single-device test has no expiry")
	}
	return nil
}

// SingleTestOpener opens one-shot single-device login tests for one eye using its current curve key
// only, enforcing org/eye binding, expiry with ±1m clock skew, and single-use nonce replay protection.
type SingleTestOpener struct {
	OrgID, EyeID string
	// Key returns the eye's current curve key. Only the current key is accepted.
	Key func() (nkeys.KeyPair, error)
	// API is the API's public curve key known since enrollment.
	API string
	// Now returns the current time (defaults to time.Now).
	Now func() time.Time

	mu   sync.Mutex
	seen map[string]time.Time // nonce -> expires_at
}

// Open verifies, decrypts, and consumes a one-shot sealed single-device test.
func (o *SingleTestOpener) Open(sealed []byte) (*eyev1.SingleDeviceTestPayload, error) {
	if o == nil || o.Key == nil {
		return nil, fmt.Errorf("%w: no key to open test", ErrNotOurs)
	}
	key, err := o.Key()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotOurs, err)
	}
	public, private, err := rawPair(key)
	if err != nil {
		return nil, err
	}
	outer, err := key.Open(sealed, o.API)
	if err != nil {
		return nil, fmt.Errorf("%w: outer layer rejected", ErrNotOurs)
	}
	inner, ok := bytes.CutPrefix(outer, []byte(singleTestOuterLabel))
	if !ok {
		return nil, fmt.Errorf("%w: wrong outer label", ErrNotOurs)
	}
	plain, ok := box.OpenAnonymous(nil, inner, public, private)
	if !ok {
		return nil, fmt.Errorf("%w: inner layer rejected", ErrNotOurs)
	}
	plain, ok = bytes.CutPrefix(plain, []byte(singleTestLabel))
	if !ok {
		return nil, fmt.Errorf("%w: wrong inner label", ErrNotOurs)
	}
	p := &eyev1.SingleDeviceTestPayload{}
	if err := proto.Unmarshal(plain, p); err != nil {
		return nil, fmt.Errorf("%w: invalid test payload", ErrNotOurs)
	}
	if err := validateSingleTestPayload(p); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotOurs, err)
	}
	if p.GetOrgId() != o.OrgID || p.GetEyeId() != o.EyeID {
		return nil, fmt.Errorf("%w: test is for another org or eye", ErrNotOurs)
	}
	now := time.Now()
	if o.Now != nil {
		now = o.Now()
	}
	exp := p.GetExpiresAt().AsTime()
	if now.After(exp.Add(SingleTestClockSkew)) {
		return nil, fmt.Errorf("%w: test has expired", ErrNotOurs)
	}
	if exp.After(now.Add(SingleTestTTL + SingleTestClockSkew)) {
		return nil, fmt.Errorf("%w: test expiry is too far in the future", ErrNotOurs)
	}
	nonceKey := string(p.GetNonce())
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.seen == nil {
		o.seen = map[string]time.Time{}
	}
	for k, prevExp := range o.seen {
		if now.After(prevExp.Add(SingleTestClockSkew)) {
			delete(o.seen, k)
		}
	}
	if _, replayed := o.seen[nonceKey]; replayed {
		return nil, fmt.Errorf("%w: test nonce already used", ErrNotOurs)
	}
	o.seen[nonceKey] = exp
	return p, nil
}
