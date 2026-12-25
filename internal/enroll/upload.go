package enroll

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"time"
)

// UploadPath is where the enrollment endpoint takes files from workers.
const UploadPath = "/uploads"

// slowestLine is what an eye's or a worker's line to the central services has to manage, in bytes a
// second: 128 kbit/s.
const slowestLine = 16_000

// TimeFor is how much longer something may take because it has so many bytes, besides what anything small
// gets.
func TimeFor(bytes int) time.Duration { return time.Duration(bytes) * time.Second / slowestLine }

// UploadSecretLength is how long the secret of an upload is.
const UploadSecretLength = 43

// NewUploadSecret makes the secret for one upload, and the hash that the database keeps of it.
func NewUploadSecret() (secret string, hash []byte) {
	var b [32]byte
	_, _ = rand.Read(b[:]) // it never fails
	secret = base64.RawURLEncoding.EncodeToString(b[:])
	h := sha256.Sum256([]byte(secret))
	return secret, h[:]
}
