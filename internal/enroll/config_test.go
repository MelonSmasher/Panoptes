package enroll

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"golang.org/x/crypto/nacl/box"
	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

func newCurveKey(t *testing.T) (key nkeys.KeyPair, public string) {
	t.Helper()
	key, err := nkeys.CreateCurveKeys()
	if err != nil {
		t.Fatal(err)
	}
	public, err = key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return key, public
}

func eastConfig(version uint64) *enrollv1.EyeConfig {
	return &enrollv1.EyeConfig{
		Version: version, OrgId: "acme", EyeId: "east", SiteId: "hq",
		Ranges: []*enrollv1.Range{{
			RangeId: "r1", SiteId: "hq", AddressSpaceId: "home",
			Prefix: &envelopev1.IpPrefix{NetworkIp: []byte{192, 0, 2, 0}, Length: 24},
			Reach:  &enrollv1.Range_Attached{Attached: &enrollv1.AttachedRange{Interface: "vlan30"}},
		}},
		InfrastructureDevices: []*enrollv1.InfrastructureDevice{{
			InfrastructureDeviceId: "switch-1", Ip: []byte{192, 0, 2, 5}, Profile: enrollv1.SnmpProfile_SNMP_PROFILE_AUTO,
			Credentials: &enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_Community{Community: &enrollv1.SnmpCommunity{Community: "made-up-community"}}},
			Vrfs:        []*enrollv1.SnmpVrf{{Name: "guest", Community: "another-made-up-one"}},
		}},
	}
}

func TestSealAndOpen(t *testing.T) {
	t.Parallel()
	api, apiPublic := newCurveKey(t)
	east, eastPublic := newCurveKey(t)
	config := eastConfig(7)
	sealed, err := SealConfig(config, api, eastPublic)
	if err != nil {
		t.Fatal(err)
	}
	if sealed.GetVersion() != 7 {
		t.Errorf("the version on the outside is %d, want 7", sealed.GetVersion())
	}
	value, err := proto.Marshal(sealed)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"vlan30", "home", "acme", "made-up-community", "another-made-up-one"} {
		if bytes.Contains(value, []byte(secret)) {
			t.Errorf("the bucket would hold %q in the open", secret)
		}
	}
	opener := Opener{OrgID: "acme", EyeID: "east", Key: east, API: apiPublic}
	got, err := opener.Open(sealed)
	if err != nil || !proto.Equal(got, config) {
		t.Errorf("opened %v with the error %v, want %v", got, err, config)
	}
	if sum := sha256.Sum256(value); !proto.Equal(Applied(7, value), &enrollv1.AppliedEyeConfig{Version: 7, Sha256: sum[:]}) {
		t.Errorf("the heartbeat would say %v", Applied(7, value))
	}
}

func TestOpenRejects(t *testing.T) {
	t.Parallel()
	api, apiPublic := newCurveKey(t)
	stranger, _ := newCurveKey(t)
	east, eastPublic := newCurveKey(t)
	_, westPublic := newCurveKey(t)
	opener := Opener{OrgID: "acme", EyeID: "east", Key: east, API: apiPublic}

	seal := func(config *enrollv1.EyeConfig, from nkeys.KeyPair, to string) *enrollv1.SealedEyeConfig {
		t.Helper()
		sealed, err := SealConfig(config, from, to)
		if err != nil {
			t.Fatal(err)
		}
		return sealed
	}
	change := func(f func(*enrollv1.SealedEyeConfig)) *enrollv1.SealedEyeConfig {
		sealed := seal(eastConfig(7), api, eastPublic)
		f(sealed)
		return sealed
	}
	otherEye, otherOrg := eastConfig(7), eastConfig(7)
	otherEye.EyeId, otherOrg.OrgId = "west", "other"
	// What someone with the api's key could make.
	wrapped := func(version uint64, outer []byte) *enrollv1.SealedEyeConfig {
		t.Helper()
		sealed, err := api.Seal(outer, eastPublic)
		if err != nil {
			t.Fatal(err)
		}
		return &enrollv1.SealedEyeConfig{Version: version, Sealed: sealed}
	}
	inside := func(sealed *enrollv1.SealedEyeConfig, to string) []byte { // the outer layer's content
		t.Helper()
		outer, err := api.Open(sealed.GetSealed(), to)
		if err != nil {
			t.Fatal(err)
		}
		return outer
	}
	anonymous := func(plain string) []byte {
		t.Helper()
		recipient, err := rawPublic(eastPublic)
		if err != nil {
			t.Fatal(err)
		}
		inner, err := box.SealAnonymous([]byte(outerLabel), []byte(plain), recipient, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return inner
	}
	encoded, err := proto.Marshal(eastConfig(7))
	if err != nil {
		t.Fatal(err)
	}
	good := inside(seal(eastConfig(7), api, eastPublic), eastPublic)
	flipped := bytes.Clone(good)
	flipped[len(flipped)-1] ^= 1

	for name, sealed := range map[string]*enrollv1.SealedEyeConfig{
		"nothing":                          {},
		"garbage":                          {Version: 7, Sealed: []byte("garbage")},
		"sealed by someone else":           seal(eastConfig(7), stranger, eastPublic),
		"sealed for another eye":           seal(eastConfig(7), api, westPublic),
		"another eye's, with this key":     seal(otherEye, api, eastPublic),
		"another organization's":           seal(otherOrg, api, eastPublic),
		"an old one with a higher version": change(func(s *enrollv1.SealedEyeConfig) { s.Version = 8 }),
		"without a version":                change(func(s *enrollv1.SealedEyeConfig) { s.Version = 0 }),
		"one flipped bit":                  change(func(s *enrollv1.SealedEyeConfig) { s.Sealed[len(s.Sealed)-1] ^= 1 }),
		"cut short":                        change(func(s *enrollv1.SealedEyeConfig) { s.Sealed = s.Sealed[:len(s.Sealed)/2] }),
		"something else from the api":      wrapped(7, []byte("something else")),

		"sealed the old way":                         wrapped(7, append([]byte("panoptes eye config v1\n"), encoded...)),
		"the old way inside":                         wrapped(7, anonymous("panoptes eye config v1\n"+string(encoded))),
		"another purpose inside":                     wrapped(7, anonymous("panoptes eye report v1\n"+string(encoded))),
		"no purpose inside":                          wrapped(7, anonymous(string(encoded))),
		"no inner layer":                             wrapped(7, append([]byte(outerLabel), append([]byte(configLabel), encoded...)...)),
		"the inner layer alone":                      {Version: 7, Sealed: good},
		"one flipped bit in the inner layer":         wrapped(7, flipped),
		"an inner layer that's cut short":            wrapped(7, good[:len(good)-20]),
		"an old inner layer under a higher number":   wrapped(8, good),
		"another eye's inner layer":                  wrapped(7, inside(seal(otherEye, api, eastPublic), eastPublic)),
		"an inner layer that's sealed to other keys": wrapped(7, inside(seal(eastConfig(7), api, westPublic), westPublic)),
	} {
		if got, err := opener.Open(sealed); !errors.Is(err, ErrNotOurs) {
			t.Errorf("%s: opened %v, with the error %v", name, got, err)
		}
	}
}

// Every single byte counts, wherever it is.
func TestOpenRejectsAnyChange(t *testing.T) {
	t.Parallel()
	api, apiPublic := newCurveKey(t)
	east, eastPublic := newCurveKey(t)
	opener := Opener{OrgID: "acme", EyeID: "east", Key: east, API: apiPublic}
	sealed, err := SealConfig(eastConfig(7), api, eastPublic)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opener.Open(sealed); err != nil {
		t.Fatal(err)
	}
	for i := range sealed.GetSealed() {
		sealed.Sealed[i] ^= 0x10
		if _, err := opener.Open(sealed); !errors.Is(err, ErrNotOurs) {
			t.Errorf("with another byte %d, the error is %v", i, err)
		}
		sealed.Sealed[i] ^= 0x10
	}
	outer, err := api.Open(sealed.GetSealed(), eastPublic)
	if err != nil {
		t.Fatal(err)
	}
	for i := range outer {
		outer[i] ^= 0x10
		again, err := api.Seal(outer, eastPublic)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := opener.Open(&enrollv1.SealedEyeConfig{Version: 7, Sealed: again}); !errors.Is(err, ErrNotOurs) {
			t.Errorf("with another byte %d in the outer layer, the error is %v", i, err)
		}
		outer[i] ^= 0x10
	}
}

// The role enrollment has the api's curve key, and anyone may know an eye's public one. Together,
// they open a box between the two, whoever sealed it. What's inside must stay closed all the same.
func TestTheApisKeyDoesNotOpenAConfig(t *testing.T) {
	t.Parallel()
	api, _ := newCurveKey(t)
	_, eastPublic := newCurveKey(t)
	sealed, err := SealConfig(eastConfig(7), api, eastPublic)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := (Opener{OrgID: "acme", EyeID: "east", Key: api, API: eastPublic}).Open(sealed); !errors.Is(err, ErrNotOurs) {
		t.Errorf("the api's key opens %v, with the error %v", got, err)
	}
	outer, err := api.Open(sealed.GetSealed(), eastPublic)
	if err != nil {
		t.Fatalf("the outer layer proves nothing if it isn't between these keys: %v", err)
	}
	for _, secret := range []string{"vlan30", "home", "acme", "made-up-community", "another-made-up-one"} {
		if bytes.Contains(outer, []byte(secret)) {
			t.Errorf("%q can be read with the api's key", secret)
		}
	}
	inner := bytes.TrimPrefix(outer, []byte(outerLabel))
	public, private, err := rawPair(api)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := box.OpenAnonymous(nil, inner, public, private); ok {
		t.Error("the inner layer opens with the api's key")
	}
	// The sender's key is the first thing in the inner layer. It isn't the api's, and it's
	// another one every time.
	if bytes.Equal(inner[:32], public[:]) {
		t.Error("the inner layer comes from the api's key")
	}
	again, err := SealConfig(eastConfig(7), api, eastPublic)
	if err != nil {
		t.Fatal(err)
	}
	if outer, err = api.Open(again.GetSealed(), eastPublic); err != nil || bytes.Equal(inner[:32], bytes.TrimPrefix(outer, []byte(outerLabel))[:32]) {
		t.Errorf("two configs were sealed with the same key, or: %v", err)
	}
}

func TestSealRejects(t *testing.T) {
	t.Parallel()
	api, _ := newCurveKey(t)
	user, err := nkeys.CreateUser()
	if err != nil {
		t.Fatal(err)
	}
	userPublic, err := user.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	_, eastPublic := newCurveKey(t)
	if _, err := SealConfig(eastConfig(0), api, eastPublic); err == nil {
		t.Error("a config without a version was sealed")
	}
	if _, err := SealConfig(&enrollv1.EyeConfig{Version: 1}, api, eastPublic); err == nil {
		t.Error("a config for nobody was sealed")
	}
	for _, key := range []string{"", userPublic, strings.ToLower(eastPublic)} {
		if _, err := SealConfig(eastConfig(1), api, key); err == nil {
			t.Errorf("a config was sealed to %q", key)
		}
	}
}

// TestConfigsAreRegistered checks that the outbox takes configs, and that a reader gets
// them back out.
func TestConfigsAreRegistered(t *testing.T) {
	t.Parallel()
	sealed := &enrollv1.SealedEyeConfig{Version: 7, Sealed: []byte("x")}
	subject := wire.EyeConfigSubject("acme", "east")
	name, err := wire.Check(subject, sealed)
	if err != nil || name != "panoptes.enroll.v1.SealedEyeConfig" {
		t.Fatalf("the type is %q, with the error %v", name, err)
	}
	consumer, err := wire.NewConsumer(wire.EyeConfigs, "acme", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	value, err := proto.Marshal(sealed)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := consumer.Decode(subject, nats.Header{wire.TypeHeader: {name}}, value)
	if err != nil || !proto.Equal(msg.Body, sealed) {
		t.Errorf("read %v, with the error %v", msg, err)
	}
	// A server's reply that landed on this subject has no type.
	if _, err := consumer.Decode(subject, nil, nil); !errors.Is(err, wire.ErrUnknownType) {
		t.Errorf("a message without a type: %v", err)
	}
}
