//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/webhook"
)

const alertKey = "a key for the tests' webhooks"

// receiver is where a channel's alerts arrive.
type receiver struct {
	url  string
	mu   sync.Mutex
	list []webhook.Body
}

// all returns what has arrived so far.
func (r *receiver) all() []webhook.Body {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.list)
}

func (r *receiver) titles() (list []string) {
	for _, a := range r.all() {
		list = append(list, a.Title)
	}
	return list
}

// about returns the first alert about an event whose details are like these. It waits for it.
func (r *receiver) about(t *testing.T, what string, details map[string]any) *webhook.Event {
	t.Helper()
	var found *webhook.Event
	eventually(t, what, 2*time.Minute, func() error {
	next:
		for _, a := range r.all() {
			if a.Event == nil {
				continue
			}
			for k, v := range details {
				if fmt.Sprint(a.Event.Details[k]) != fmt.Sprint(v) { // JSON makes every number a float
					continue next
				}
			}
			found = a.Event
			return nil
		}
		return fmt.Errorf("the alerts are %q", r.titles())
	})
	return found
}

// listen starts a receiver, which a channel's alerts can go to. It takes only those that are
// signed with alertKey.
func (i *installation) listen(t *testing.T) *receiver {
	t.Helper()
	// The address that the stack can reach this container at.
	conn, err := net.Dial("udp", strings.TrimPrefix(i.url, "https://")) //nolint:noctx // it sends nothing
	if err != nil {
		t.Fatal(err)
	}
	host := conn.LocalAddr().(*net.UDPAddr).IP.String()
	_ = conn.Close()
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0")) //nolint:noctx // it doesn't wait
	if err != nil {
		t.Fatal(err)
	}
	r := &receiver{url: "http://" + ln.Addr().String()}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var a webhook.Body
		body, err := io.ReadAll(req.Body)
		err = errors.Join(err, json.Unmarshal(body, &a))
		at, _ := strconv.ParseInt(req.Header.Get(webhook.TimestampHeader), 10, 64)
		if err != nil || req.Header.Get(webhook.SignatureHeader) != webhook.Sign(alertKey, time.Unix(at, 0), body) {
			t.Errorf("that isn't an alert, or somebody else signed it: %v", err)
		}
		t.Logf("alert: %s", a.Title)
		r.mu.Lock()
		defer r.mu.Unlock()
		if !slices.ContainsFunc(r.list, func(b webhook.Body) bool { return b.ID == a.ID }) { // they can come twice
			r.list = append(r.list, a)
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return r
}

// heard has who wants to hear of each trigger. Several tests can want the same one, and they can only be set
// all together.
var heard = struct {
	sync.Mutex
	by map[alert.Trigger][]*apiv1.Subscription
}{by: map[alert.Trigger][]*apiv1.Subscription{}}

// hear adds a channel that gets the alerts of a trigger at one site.
func (i *installation) hear(t *testing.T, trigger alert.Trigger, site string) *receiver {
	t.Helper()
	r := i.listen(t)
	heard.Lock()
	defer heard.Unlock()
	id := sure(t, i, i.alerts.CreateChannel, &apiv1.CreateChannelRequest{Secret: alertKey, Settings: &apiv1.ChannelSettings{
		Name: string(trigger) + " for " + t.Name(), Enabled: true, Kind: &apiv1.ChannelSettings_Webhook{Webhook: &apiv1.WebhookSettings{Url: r.url, AllowPlainHttp: true}},
	}}).GetChannel().GetChannelId()
	heard.by[trigger] = append(heard.by[trigger], &apiv1.Subscription{ChannelId: id, SiteIds: []string{site}})
	call(t, i.alerts.SetSubscriptions, &apiv1.SetSubscriptionsRequest{Trigger: string(trigger), Subscriptions: heard.by[trigger]})
	// This runs before the receiver closes, or whatever comes meanwhile would be a failure.
	t.Cleanup(func() {
		heard.Lock()
		defer heard.Unlock()
		heard.by[trigger] = slices.DeleteFunc(heard.by[trigger], func(s *apiv1.Subscription) bool { return s.GetChannelId() == id })
		if _, err := i.alerts.DeleteChannel(context.WithoutCancel(t.Context()), connect.NewRequest(&apiv1.DeleteChannelRequest{ChannelId: id})); err != nil {
			t.Logf("the channel stays: %v", err)
		}
	})
	return r
}

// An eye that can't be heard any more is worth an alert, and so is its return.
func TestEyeThatGoesSilent(t *testing.T) {
	t.Parallel()
	i := installed(t)
	if !slow {
		t.Skip("it takes two minutes until an eye counts as offline")
	}
	barn := call(t, i.settings.CreateSite, &apiv1.CreateSiteRequest{Name: "Barn"}).GetSite().GetSiteId()
	i.enroll(t, "barn", barn, "/var/lib/panoptes-barn")
	alerts := i.hear(t, alert.EyeOffline, barn)

	tell(t, "barn-control", "down")
	eventually(t, "there's an alert that the eye is offline", 4*time.Minute, func() error {
		if got := alerts.titles(); !slices.Equal(got, []string{"Eye offline: barn"}) {
			return fmt.Errorf("the alerts are %q", got)
		}
		return nil
	})
	tell(t, "barn-control", "up")
	eventually(t, "there's one that it's back", 2*time.Minute, func() error {
		if got := alerts.titles(); !slices.Equal(got, []string{"Eye offline: barn", "Eye back online: barn"}) {
			return fmt.Errorf("the alerts are %q", got)
		}
		return nil
	})
}

// When a dozen hosts leave at once, there are a few alerts and a summary of the rest.
func TestManyHostsLeave(t *testing.T) {
	t.Parallel()
	i := installed(t)
	if !slow {
		t.Skip("it takes two minutes until a host is stale")
	}
	again := time.Time{}
	sweep := func() {
		if time.Since(again) > 5*time.Second {
			i.collect(t)
			again = time.Now()
		}
	}
	crowd := map[string]string{} // the IP address of each MAC address
	for n := range 12 {
		crowd[fmt.Sprintf("00:11:d8:00:00:%02x", 0x20+n)] = fmt.Sprintf("192.0.2.%d", 32+n)
	}
	tell(t, "crowd", "up")
	eventually(t, "the crowd is found", 90*time.Second, func() error {
		sweep()
		// Those whose address isn't known yet when they leave are gone a minute before the others, and that's two
		// storms, with three alerts each.
		for mac, ip := range crowd {
			hit, err := i.find(t, fmt.Sprintf("status:active mac:%q ip:%s", mac, ip))
			if err != nil {
				return err
			}
			i.dontScan(t, hit.GetDeviceId()) // TestWorker needs the worker
		}
		return nil
	})
	alerts := i.hear(t, alert.DeviceGone, i.site)
	tell(t, "crowd", "down")

	single, summed := map[string]bool{}, map[string]bool{}
	eventually(t, "everybody was in an alert", 4*time.Minute, func() error {
		sweep()
		clear(single)
		clear(summed)
		for _, a := range alerts.all() {
			events, in := []webhook.Event{}, single
			if a.Event != nil {
				events = append(events, *a.Event)
			}
			if a.Digest != nil {
				if a.Digest.Reason != alert.Storm || !strings.HasSuffix(a.Digest.URL, "/monitor/events") {
					t.Fatalf("there's a digest for another reason: %+v", a)
				}
				events, in = a.Digest.Events, summed
			}
			for _, e := range events {
				if e.Device == nil || len(e.Device.MACs) == 0 {
					t.Fatalf("there's an alert about nothing: %+v", a)
				}
				mac := e.Device.MACs[0].MAC
				if single[mac] || summed[mac] {
					t.Fatalf("%s is there twice, in %q", mac, alerts.titles())
				}
				in[mac] = true
			}
		}
		for mac := range crowd {
			if !single[mac] && !summed[mac] {
				return fmt.Errorf("%s is missing from %q", mac, alerts.titles())
			}
		}
		return nil
	})
	// The camera left too, and can be in either.
	if len(single) != 3 || len(summed) < 9 {
		t.Errorf("%d devices had an alert of their own, and %d were summed up; want 3, and the rest: %q", len(single), len(summed), alerts.titles())
	}
}
