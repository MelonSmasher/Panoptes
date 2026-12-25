//go:build e2e

package e2e

import (
	"bytes"
	"errors"
	"fmt"
	"image/jpeg"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// screenshot checks that there's a picture of a host's page, that search shows it with the words in
// it, and that only somebody who's signed in gets to see it.
func (i *installation) screenshot(t *testing.T, host, words string) {
	t.Helper()
	var shot *apiv1.Screenshot
	asked := time.Now()
	eventually(t, "there's a screenshot", 2*time.Minute, func() error {
		hit, err := i.find(t, "ip:"+hosts[host].ip)
		if err != nil {
			return err
		}
		for _, s := range hit.GetServices() {
			if s.GetService().GetScreenshot() != nil {
				shot = s.GetService().GetScreenshot()
				return nil
			}
		}
		err = fmt.Errorf("the services are %v", hit.GetServices())
		// The first scan may have been over before the browser had started.
		if time.Since(asked) > 20*time.Second {
			asked = time.Now()
			_, again := i.scans.ScanNow(t.Context(), connect.NewRequest(&apiv1.ScanNowRequest{DeviceId: hit.GetDeviceId()}))
			err = errors.Join(err, again)
		}
		return err
	})
	if !strings.Contains(strings.ToLower(shot.GetOcrText()), words) || shot.GetTakenAt() == nil {
		t.Errorf("the screenshot is %v, want one that says %q", shot, words)
	}
	for _, query := range []string{"has_screenshot:true", `screenshot.ocr_text:"` + words + `"`, `source:active "` + words + `"`} {
		if hit, err := i.find(t, query); err != nil || !slices.ContainsFunc(hit.GetAddresses(), func(a *apiv1.HitAddress) bool { return a.GetIp() == hosts[host].ip }) {
			t.Errorf("%s: %v, %v; want the %s", query, hit, err, host)
		}
	}

	get := func(c *http.Client) (status int, header http.Header, body []byte) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, i.url+"/api/v1/screenshots/"+shot.GetId(), nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, resp.Header, b
	}
	status, h, b := get(i.http)
	if status != http.StatusOK || h.Get("Content-Type") != "image/jpeg" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("the picture: %d, %v, %.100q", status, h, b)
	}
	picture, err := jpeg.Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if size := picture.Bounds().Size(); size.X != 1280 || size.Y != 800 {
		t.Errorf("the picture has %v pixels", size)
	}
	stranger := *i.http
	stranger.Jar = nil
	if status, _, b := get(&stranger); status != http.StatusUnauthorized || bytes.HasPrefix(b, []byte{0xff, 0xd8}) {
		t.Errorf("without a session: %d, %.100q", status, b)
	}
}
