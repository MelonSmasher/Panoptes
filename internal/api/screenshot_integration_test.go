//go:build integration

package api

import (
	"bytes"
	"image"
	"image/jpeg"
	"io"
	"net/http"
	"testing"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/blob"
	"github.com/melonsmasher/panoptes/internal/db"
)

func TestIntegrationScreenshots(t *testing.T) {
	t.Parallel()
	store, err := blob.NewDisk(t.TempDir(), 1)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, func(c *Config) { c.Blobs = store })
	f.networks()
	var picture bytes.Buffer
	if err := jpeg.Encode(&picture, image.NewGray(image.Rect(0, 0, 1280, 800)), nil); err != nil {
		t.Fatal(err)
	}
	const shown, lost, unused = "01JHKZ0000000000000000AB01", "01JHKZ0000000000000000AB02", "01JHKZ0000000000000000AB03"
	for _, id := range []string{shown, unused} {
		if _, err := store.Put(t.Context(), blob.Key{OrgID: "acme", ID: id}, bytes.NewReader(picture.Bytes()), 1<<20); err != nil {
			t.Fatal(err)
		}
	}
	f.device("acme", "nas", "active")
	for port, id := range map[int]string{80: shown, 81: lost} {
		f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, version, service, worker_id, first_seen, since, last_seen, screenshot_id)
			VALUES ('acme', 'lan', '192.0.2.10', 'tcp', $1, 1, 'nas', 'http', '', '', '', 'w1', $2, $2, $2, $3)`, port, noon, id)
	}
	get := func(b *browser, path string, header ...string) reply {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.web.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(header) > 0 {
			req.Header.Set(header[0], header[1])
		}
		resp, err := b.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return reply{resp.StatusCode, resp.Header, string(body)}
	}

	good := get(f.as("acme-member"), "/api/v1/screenshots/"+shown)
	if good.status != http.StatusOK || good.body != picture.String() {
		t.Fatalf("the picture: %d, %d bytes", good.status, len(good.body))
	}
	for name, want := range map[string]string{
		"Content-Type": "image/jpeg", "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; sandbox",
		"Cross-Origin-Resource-Policy": "same-origin", "Cache-Control": "private, no-cache", "ETag": `"` + shown + `"`, "Content-Disposition": `inline; filename="screenshot.jpg"`,
	} {
		if got := good.header.Get(name); got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}
	for _, again := range [][2]string{{"If-None-Match", good.header.Get("ETag")}, {"If-Modified-Since", good.header.Get("Last-Modified")}} {
		if got := get(f.as("acme-member"), "/api/v1/screenshots/"+shown, again[0], again[1]); got.status != http.StatusNotModified || got.body != "" || got.header.Get("Cache-Control") != "private, no-cache" {
			t.Errorf("asking for it again with %s: %d, with the cache %q", again[0], got.status, got.header.Get("Cache-Control"))
		}
	}
	// Whoever has it still has to be allowed to see it.
	leaving := f.as("acme-member")
	if _, err := leaving.session().SignOut(t.Context(), connect.NewRequest(&apiv1.SignOutRequest{})); err != nil {
		t.Fatal(err)
	}
	for what, tt := range map[string]struct {
		who  *browser
		code int
	}{"after signing out": {leaving, http.StatusUnauthorized}, "in another organization": {f.as("other-admin"), http.StatusNotFound}} {
		if got := get(tt.who, "/api/v1/screenshots/"+shown, "If-None-Match", good.header.Get("ETag")); got.status != tt.code || got.header.Get("Cache-Control") != "no-store" || got.header.Get("ETag") != "" {
			t.Errorf("a picture that's in the browser, %s: %d, %v", what, got.status, got.header)
		}
	}
	for what, tt := range map[string]struct {
		who  *browser
		path string
		code int
	}{
		"nobody":                          {f.browser(), shown, http.StatusUnauthorized},
		"another organization":            {f.as("other-admin"), shown, http.StatusNotFound},
		"one that no service shows":       {f.as("acme-member"), unused, http.StatusNotFound},
		"one whose file is gone":          {f.as("acme-member"), lost, http.StatusNotFound},
		"one that never was":              {f.as("acme-member"), "x", http.StatusNotFound},
		"a way out of the directory":      {f.as("acme-member"), "..%2F..%2Fetc%2Fpasswd", http.StatusNotFound},
		"somebody else's, by the path":    {f.as("other-admin"), "..%2Facme%2F01%2F" + shown, http.StatusNotFound},
		"something that isn't valid text": {f.as("acme-member"), "%00", http.StatusNotFound},
	} {
		if got := get(tt.who, "/api/v1/screenshots/"+tt.path); got.status != tt.code || got.body == good.body || got.header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d, with the cache %q", what, got.status, got.header.Get("Cache-Control"))
		}
	}

	f.exec(`INSERT INTO web_pages(org_id,address_space_id,ip,port,device_id,page,since,last_seen,before_shot_id)
		VALUES('acme','lan','192.0.2.10',80,'nas','{}',now(),now(),$1)`, unused)
	if got := get(f.as("acme-member"), "/api/v1/screenshots/"+unused); got.status != http.StatusOK || got.body != picture.String() {
		t.Errorf("previous picture: %d", got.status)
	}
	if _, err := store.Put(t.Context(), blob.Key{OrgID: "other", ID: unused}, bytes.NewReader(picture.Bytes()), 1<<20); err != nil {
		t.Fatal(err)
	}
	if got := get(f.as("other-admin"), "/api/v1/screenshots/"+unused); got.status != http.StatusNotFound {
		t.Errorf("previous picture in another organization: %d", got.status)
	}
}

func TestIntegrationRevokePictureURL(t *testing.T) {
	t.Parallel()
	store, err := blob.NewDisk(t.TempDir(), 1)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, func(c *Config) { c.Blobs = store })
	f.networks()
	f.device("acme", "nas", "active")
	admin := f.as("acme-admin")
	get := func(id string, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.web.URL+"/api/v1/screenshots/"+id, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := admin.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != want {
			t.Errorf("%s returned %d, want %d", id, resp.StatusCode, want)
		}
	}
	for _, protocol := range []string{"vnc", "rtsp"} {
		allow := func(yes bool) {
			if protocol == "vnc" {
				call(t, admin.scans().AllowVncPictures, &apiv1.AllowVncPicturesRequest{DeviceId: "nas", Allowed: yes})
			} else {
				call(t, admin.scans().AllowCameraPictures, &apiv1.AllowCameraPicturesRequest{DeviceId: "nas", Allowed: yes})
			}
		}
		port := 5900
		if protocol == "rtsp" {
			port = 554
		}
		allow(true)
		picture, page := db.NewID(), db.NewID()
		for _, id := range []string{picture, page} {
			if _, err := store.Put(t.Context(), blob.Key{OrgID: "acme", ID: id}, bytes.NewBufferString("picture"), 1<<20); err != nil {
				t.Fatal(err)
			}
		}
		f.exec(`INSERT INTO active_services(org_id,address_space_id,ip,transport,port,generation,device_id,protocol,service,screenshot_id,worker_id,first_seen,since,last_seen)
 VALUES('acme','lan','192.0.2.10','tcp',$1,1,'nas',$2,'',$4,'w1',$3,$3,$3)`, port, protocol, noon, picture)
		// A genuine HTTP page on this port, both before the protocol changed and at another IP.
		f.exec(`INSERT INTO web_pages(org_id,address_space_id,ip,port,device_id,page,since,last_seen,before_shot_id)
 SELECT 'acme','lan',ip::inet,$1,'nas','{}',$2,$2,$3 FROM unnest(ARRAY['192.0.2.10','192.0.2.11']) AS ip`, port, noon, page)
		get(picture, http.StatusOK)
		allow(false)
		get(picture, http.StatusNotFound)
		get(page, http.StatusOK)
		var kept int
		if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM web_pages WHERE port=$1 AND before_shot_id IS NOT NULL`, port).Scan(&kept); err != nil || kept != 2 {
			t.Errorf("kept %d web pictures, want 2: %v", kept, err)
		}
	}
}
