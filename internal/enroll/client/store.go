// Package client is the eye's side of enrollment. It joins an installation with a token,
// keeps the eye's access to the message bus fresh for as long as it's allowed to, and
// receives its config.
//
//	id, err := client.Enroll(ctx, client.EnrollRequest{Dir: dir, Server: url, Token: token, Name: name})
//
// and from then on, whenever the eye runs:
//
//	eye, err := client.Open(dir, log)
//	go eye.Run(ctx) // returns ErrRevoked if the eye has been shut out
//	nc, err := eye.Connect()
//	go eye.WatchConfigs(ctx, nc, apply)
//
// Everything it has to remember is in one directory that only the eye can read.
package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const (
	identityFile = "identity.json"
	pendingFile  = "pending.json"
	configFile   = "config.sealed"
)

// ErrNotEnrolled means the directory has no identity in it.
var ErrNotEnrolled = errors.New("this eye hasn't enrolled yet")

// Identity is who the eye or worker is.
type Identity struct {
	OrgID  string `json:"org_id"`
	SiteID string `json:"site_id"`
	EyeID  string `json:"eye_id"`
	// WorkerID is set for a worker, which has no SiteID and EyeID, and AddressSpaceIDs are what
	// it's assigned to.
	WorkerID        string   `json:"worker_id,omitempty"`
	AddressSpaceIDs []string `json:"address_space_ids,omitempty"`
	// SiteIDs are the sites that a worker is only for. Without any, it's for all that isn't a site's own.
	SiteIDs []string `json:"site_ids,omitempty"`
	// Server is the URL of the enrollment endpoint, and CA the certificate of the only
	// authority that it, and the NATS servers, are trusted by, in PEM.
	Server string `json:"server"`
	CA     string `json:"ca"`
	// APICurveKey is the only sender whose configs are opened.
	APICurveKey string   `json:"api_curve_key"`
	NATSURLs    []string `json:"nats_urls"`
	JWT         string   `json:"jwt"`

	Keys keys `json:"keys"`
	// Before is what opens the stored config, if that's from before the eye enrolled again. The eye
	// goes by it until it gets the first one for its new keys.
	Before *before `json:"before,omitempty"`
}

// before is the curve key that an eye used to have, and the api's from then.
type before struct {
	Curve       string `json:"curve_seed"`
	APICurveKey string `json:"api_curve_key"`
}

// String keeps the key out of logs.
func (*before) String() string { return "(secret)" }

// GoString does too.
func (*before) GoString() string { return "(secret)" }

// keys are the seeds of the two keys that the eye made for itself.
type keys struct {
	User  string `json:"nkey_seed"`
	Curve string `json:"curve_seed"`
}

// String keeps them out of logs.
func (keys) String() string { return "(secret)" }

// GoString does too.
func (keys) GoString() string { return "(secret)" }

func loadIdentity(dir string) (Identity, error) {
	var id Identity
	err := readJSON(filepath.Join(dir, identityFile), &id)
	if errors.Is(err, fs.ErrNotExist) {
		return id, ErrNotEnrolled
	}
	return id, err
}

func (id Identity) save(dir string) error { return writeJSON(filepath.Join(dir, identityFile), id) }

func readJSON(path string, into any) error {
	b, err := os.ReadFile(path) //nolint:gosec // in the eye's own directory
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, into); err != nil {
		return fmt.Errorf("%s is damaged: %w", path, err)
	}
	return nil
}

func writeJSON(path string, value any) error {
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(b, '\n'))
}

// writeFile replaces a file in one step, so that a power cut leaves the old one or the new.
func writeFile(path string, content []byte) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".new-*") // 0600
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
	}()
	if _, err := f.Write(content); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir) //nolint:gosec // the eye's own directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
