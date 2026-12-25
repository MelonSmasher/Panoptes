//go:build integration

package client_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"image"
	"image/jpeg"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/blob"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
)

func picture(t *testing.T, w, h int) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := jpeg.Encode(&b, image.NewGray(image.Rect(0, 0, w, h)), nil); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestIntegrationUploading(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	_, token := i.Worker(t, "Scanner", "home")
	dir := filepath.Join(t.TempDir(), "worker")
	if _, err := client.EnrollWorker(t.Context(), client.WorkerRequest{Dir: dir, Server: i.URL, Token: token.Text()}); err != nil {
		t.Fatal(err)
	}
	w, err := client.OpenWorker(dir, quiet)
	if err != nil {
		t.Fatal(err)
	}
	allow := func(id string, limit int, until string) (secret string) {
		t.Helper()
		secret, hash := enroll.NewUploadSecret()
		if _, err := i.DB.App.Exec(t.Context(), `INSERT INTO enrichment_uploads (org_id, upload_id, job_id, secret_hash, max_bytes, expires_at)
			VALUES ('acme', $1, 'j', $2, $3, now() + $4::interval)`, id, hash, limit, until); err != nil {
			t.Fatal(err)
		}
		return secret
	}
	stored := func(id string) string {
		t.Helper()
		f, err := i.Inbox.Open(t.Context(), blob.Key{OrgID: "acme", ID: id})
		if errors.Is(err, blob.ErrNotFound) {
			return ""
		}
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		b, _ := io.ReadAll(f)
		return string(b)
	}
	const good, old, small = "01JHKZ0000000000000000AB01", "01JHKZ0000000000000000AB02", "01JHKZ0000000000000000AB03"
	secret, expired, little := allow(good, 1<<20, "1 hour"), allow(old, 1<<20, "-1 second"), allow(small, 100, "1 hour")
	// A job can be done twice, and the second picture is the newer one.
	for _, p := range [][]byte{picture(t, 1280, 800), picture(t, 1280, 801)} {
		if err := w.Upload(t.Context(), secret, p); err != nil || stored(good) != string(p) {
			t.Errorf("uploading a picture: %v", err)
		}
	}
	var noted bool
	if err := i.DB.App.QueryRow(t.Context(), `SELECT uploaded_at IS NOT NULL FROM enrichment_uploads WHERE upload_id = $1`, good).Scan(&noted); err != nil || !noted {
		t.Errorf("nobody noted that it arrived: %v", err)
	}
	before := stored(good)
	// Once it has been taken, nobody can put another one there.
	taken := allow("01JHKZ0000000000000000AB04", 1<<20, "1 hour")
	if _, err := i.DB.App.Exec(t.Context(), `UPDATE enrichment_uploads SET taken_at = now() WHERE upload_id = '01JHKZ0000000000000000AB04'`); err != nil {
		t.Fatal(err)
	}
	for what, tt := range map[string]struct {
		secret string
		file   []byte
	}{
		"an expired secret": {expired, picture(t, 10, 10)}, "one that was taken": {taken, picture(t, 10, 10)}, "somebody's guess": {strings.Repeat("A", enroll.UploadSecretLength), picture(t, 10, 10)},
		"no secret": {"", picture(t, 10, 10)}, "too much": {little, picture(t, 1280, 800)}, "HTML": {secret, []byte("<html><script>")},
		"too many pixels": {secret, picture(t, 5000, 10)}, "nothing": {secret, nil}, "too big": {secret, make([]byte, 2<<20)},
	} {
		if err := w.Upload(t.Context(), tt.secret, tt.file); !errors.Is(err, client.ErrUploadRefused) || tt.secret != "" && strings.Contains(err.Error(), tt.secret) {
			t.Errorf("%s: %v, want it refused", what, err)
		}
	}
	if stored(good) != before || stored(old) != "" || stored(small) != "" {
		t.Error("something was stored that was refused")
	}

	// One that's taken while another picture for it is coming in: that one is refused, and doesn't stay.
	const slow = "01JHKZ0000000000000000AB05"
	late := allow(slow, 1<<20, "1 hour")
	tx, err := i.DB.App.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
	if _, err := tx.Exec(t.Context(), `UPDATE enrichment_uploads SET taken_at = now() WHERE upload_id = $1`, slow); err != nil {
		t.Fatal(err)
	}
	refused := make(chan error, 1)
	go func() { refused <- w.Upload(t.Context(), late, picture(t, 10, 10)) }()
	for stored(slow) == "" {
		select {
		case err := <-refused:
			t.Fatalf("it didn't get as far as the inbox: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-refused; !errors.Is(err, client.ErrUploadRefused) || stored(slow) != "" {
		t.Errorf("a picture that came too late: %v, and it's still there: %v", err, stored(slow) != "")
	}

	// Whatever a stranger tries, there's no telling which secrets exist.
	roots := x509.NewCertPool()
	roots.AddCert(i.CA.Cert)
	stranger := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}}
	for what, tt := range map[string]struct {
		method, kind, auth string
		code               int
	}{
		"another kind":       {http.MethodPut, "text/html", "Bearer " + secret, http.StatusUnsupportedMediaType},
		"another method":     {http.MethodPost, "image/jpeg", "Bearer " + secret, http.StatusMethodNotAllowed},
		"reading it":         {http.MethodGet, "", "Bearer " + secret, http.StatusMethodNotAllowed},
		"half of one":        {http.MethodPut, "image/jpeg", "Bearer " + secret[:20], http.StatusUnauthorized},
		"another way to ask": {http.MethodPut, "image/jpeg", "Basic " + secret, http.StatusUnauthorized},
	} {
		req, err := http.NewRequestWithContext(t.Context(), tt.method, i.URL+enroll.UploadPath, bytes.NewReader(picture(t, 10, 10)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header["Content-Type"], req.Header["Authorization"] = []string{tt.kind}, []string{tt.auth}
		resp, err := stranger.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tt.code {
			t.Errorf("%s: %s, want %d", what, resp.Status, tt.code)
		}
	}
}

// slowly is a file that takes its time.
type slowly struct {
	left  []byte
	piece int
	every time.Duration
}

func (s *slowly) Read(b []byte) (int, error) {
	if len(s.left) == 0 {
		return 0, io.EOF
	}
	time.Sleep(s.every)
	n := copy(b, s.left[:min(s.piece, len(s.left))])
	s.left = s.left[n:]
	return n, nil
}

// Over a slow line, a picture takes longer than anything else may take here.
func TestIntegrationUploadingOverASlowLine(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	secret, hash := enroll.NewUploadSecret()
	if _, err := i.DB.App.Exec(t.Context(), `INSERT INTO enrichment_uploads (org_id, upload_id, job_id, secret_hash, max_bytes, expires_at)
		VALUES ('acme', '01JHKZ0000000000000000AB01', 'j', $1, $2, now() + interval '1 hour')`, hash, 1<<20); err != nil {
		t.Fatal(err)
	}
	// Nobody minds what follows a JPEG. At 128 kbit/s, this is 32 seconds, and it only takes 22.
	file := append(picture(t, 1280, 800), make([]byte, 500_000)...)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, i.URL+enroll.UploadPath, &slowly{left: file, piece: len(file)/22 + 1, every: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = int64(len(file))
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Content-Type", "image/jpeg")
	roots := x509.NewCertPool()
	roots.AddCert(i.CA.Cert)
	conns := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}, ForceAttemptHTTP2: true}
	defer conns.CloseIdleConnections()
	resp, err := (&http.Client{Transport: conns}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent {
		why, _ := io.ReadAll(resp.Body)
		t.Errorf("the endpoint says %s: %q", resp.Status, why)
	}
}
