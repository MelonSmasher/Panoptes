package enroll

import (
	"crypto/sha256"
	"testing"
	"time"
)

func TestTimeForAPicture(t *testing.T) {
	t.Parallel()
	if d := TimeFor(1 << 20); d < time.Minute || d > 70*time.Second {
		t.Errorf("a megabyte may take %v longer", d)
	}
}

func TestUploadSecrets(t *testing.T) {
	t.Parallel()
	a, hash := NewUploadSecret()
	b, _ := NewUploadSecret()
	if h := sha256.Sum256([]byte(a)); a == b || len(a) != UploadSecretLength || string(h[:]) != string(hash) {
		t.Errorf("the secrets are %q and %q", a, b)
	}
}
