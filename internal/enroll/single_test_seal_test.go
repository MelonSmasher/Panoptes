package enroll

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/nats-io/nkeys"
	"golang.org/x/crypto/nacl/box"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
)

func TestSealAndOpenSingleTest(t *testing.T) {
	t.Parallel()
	api, apiPublic := newCurveKey(t)
	stranger, _ := newCurveKey(t)
	eyeCur, eyeCurPub := newCurveKey(t)
	eyeOld, eyeOldPub := newCurveKey(t)
	_, otherEyePub := newCurveKey(t)

	now := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	newPayload := func() *eyev1.SingleDeviceTestPayload {
		nonce := make([]byte, 16)
		_, _ = rand.Read(nonce)
		return &eyev1.SingleDeviceTestPayload{
			OrgId:          "acme",
			EyeId:          "east",
			AddressSpaceId: "lan",
			Ip:             []byte{192, 0, 2, 50},
			Port:           161,
			Kind:           enrollv1.SingleDevice_KIND_UPS,
			Credentials: &enrollv1.SnmpCredentials{
				Kind: &enrollv1.SnmpCredentials_User{User: &enrollv1.SnmpUser{
					Name:           "ups-ro",
					AuthProtocol:   enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA256,
					AuthPassphrase: "never-leak-this-auth-secret",
					PrivProtocol:   enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES128,
					PrivPassphrase: "never-leak-this-priv-secret",
				}},
			},
			Nonce:     nonce,
			ExpiresAt: timestamppb.New(now.Add(30 * time.Second)),
		}
	}

	opener := &SingleTestOpener{
		OrgID: "acme",
		EyeID: "east",
		Key:   func() (nkeys.KeyPair, error) { return eyeCur, nil },
		API:   apiPublic,
		Now:   func() time.Time { return now },
	}

	// Happy path: SealSingleTestAt sets ExpiresAt itself to now + SingleTestTTL, and ciphertext does not contain secrets.
	p := newPayload()
	p.ExpiresAt = nil
	sealed, err := SealSingleTestAt(p, api, eyeCurPub, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"never-leak-this-auth-secret", "never-leak-this-priv-secret", "ups-ro"} {
		if bytes.Contains(sealed, []byte(secret)) {
			t.Fatalf("sealed test contains plaintext %q", secret)
		}
	}
	got, err := opener.Open(sealed)
	if err != nil {
		t.Fatalf("Open got err=%v", err)
	}
	if !got.GetExpiresAt().AsTime().Equal(now.Add(SingleTestTTL)) {
		t.Fatalf("SealSingleTestAt ExpiresAt = %v, want %v", got.GetExpiresAt().AsTime(), now.Add(SingleTestTTL))
	}
	p.ExpiresAt = timestamppb.New(now.Add(SingleTestTTL))
	if !proto.Equal(got, p) {
		t.Fatalf("Open got %v, want %v", got, p)
	}

	// Replay MUST be rejected (accepted at most once).
	if _, err := opener.Open(sealed); !errors.Is(err, ErrNotOurs) {
		t.Errorf("replayed test error = %v, want ErrNotOurs", err)
	}

	// Clock skew: expired by 30s (within 1m skew) is accepted; expired by 61s is rejected.
	pSkewOK := newPayload()
	pSkewOK.ExpiresAt = timestamppb.New(now.Add(-30 * time.Second))
	sSkewOK, err := sealSingleTestRaw(pSkewOK, api, eyeCurPub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opener.Open(sSkewOK); err != nil {
		t.Errorf("within 1m clock skew rejected: %v", err)
	}

	// Domain separation: a sealed EyeConfig MUST NEVER open as a SingleTest, and vice versa.
	cfgSealed, err := SealConfig(eastConfig(9), api, eyeCurPub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opener.Open(cfgSealed.GetSealed()); !errors.Is(err, ErrNotOurs) {
		t.Errorf("sealed EyeConfig opened as SingleTest: err=%v", err)
	}
	cfgOpener := Opener{OrgID: "acme", EyeID: "east", Key: eyeCur, API: apiPublic}
	if _, err := cfgOpener.Open(&enrollv1.SealedEyeConfig{Version: 1, Sealed: sealed}); !errors.Is(err, ErrNotOurs) {
		t.Errorf("sealed SingleTest opened as EyeConfig: err=%v", err)
	}

	// Wrong inner label with valid outer label MUST be rejected.
	recipient, err := rawPublic(eyeCurPub)
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := proto.Marshal(newPayload())
	wrongInner, _ := box.SealAnonymous([]byte(singleTestOuterLabel), append([]byte(configLabel), plain...), recipient, rand.Reader)
	wrongInnerSealed, _ := api.Seal(wrongInner, eyeCurPub)

	// Old key MUST be rejected (only current key accepted).
	oldKeySealed, err := SealSingleTestAt(newPayload(), api, eyeOldPub, now)
	if err != nil {
		t.Fatal(err)
	}
	_ = eyeOld

	// Wrong org, wrong eye, wrong sender, wrong recipient, expired, far future.
	wrongOrg := newPayload()
	wrongOrg.OrgId = "other"
	wrongEye := newPayload()
	wrongEye.EyeId = "west"
	expired := newPayload()
	expired.ExpiresAt = timestamppb.New(now.Add(-61 * time.Second))
	farFuture := newPayload()
	farFuture.ExpiresAt = timestamppb.New(now.Add(SingleTestTTL + SingleTestClockSkew + time.Second))
	twoMinutes := newPayload()
	twoMinutes.ExpiresAt = timestamppb.New(now.Add(2 * time.Minute))

	sealMust := func(pl *eyev1.SingleDeviceTestPayload, from nkeys.KeyPair, to string) []byte {
		b, err := sealSingleTestRaw(pl, from, to)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	for name, blob := range map[string][]byte{
		"wrong api key":       sealMust(newPayload(), stranger, eyeCurPub),
		"other eye recipient": sealMust(newPayload(), api, otherEyePub),
		"old eye key":         oldKeySealed,
		"wrong org inside":    sealMust(wrongOrg, api, eyeCurPub),
		"wrong eye inside":    sealMust(wrongEye, api, eyeCurPub),
		"expired >1m skew":    sealMust(expired, api, eyeCurPub),
		"far future expiry":   sealMust(farFuture, api, eyeCurPub),
		"2m expiry too far":   sealMust(twoMinutes, api, eyeCurPub),
		"wrong inner label":   wrongInnerSealed,
	} {
		if _, err := opener.Open(blob); !errors.Is(err, ErrNotOurs) {
			t.Errorf("%s: got err=%v, want ErrNotOurs", name, err)
		}
	}
}
