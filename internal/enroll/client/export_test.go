package client

import (
	"os"
	"path/filepath"

	"github.com/melonsmasher/panoptes/internal/enroll"
)

// ForgetAnswer puts an eye's directory back to how it was before the answer to its enrollment
// arrived.
func ForgetAnswer(dir, tokenText string) error {
	id, err := loadIdentity(dir)
	if err != nil {
		return err
	}
	token, err := enroll.ParseToken(tokenText)
	if err != nil {
		return err
	}
	p := pending{Token: pendingHash(token), Keys: id.Keys}
	if err := writeJSON(filepath.Join(dir, pendingFile), p); err != nil {
		return err
	}
	return os.Remove(filepath.Join(dir, identityFile))
}
