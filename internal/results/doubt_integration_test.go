//go:build integration

package results

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// If a worker finds ports closed on several devices at once, those closings wait for another look. That goes for the
// first ones too, and nobody hears of any before it's clear.
func TestIntegrationManyPortsCloseAtOnce(t *testing.T) {
	t.Parallel()
	everything, web := []uint16{22, 80}, []uint16{80}
	for name, c := range map[string]struct {
		between time.Duration // from one device to the next
		closed  []uint16
		// later is what's refused at the looks after that, one after 15 minutes and the others a day apart.
		later [][]uint16
		// open are the ports that all of them have after each of the looks, and closed how many events there are by then.
		open []string
		told []int
	}{
		"the worker is shut out for a while":       {time.Minute, everything, [][]uint16{everything, nil}, []string{"22 80", "22 80", "22 80"}, []int{0, 0, 0}},
		"and nobody ever lets it in again":         {time.Minute, everything, [][]uint16{everything, everything}, []string{"22 80", "22 80", ""}, []int{0, 0, 10}},
		"the service is gone everywhere":           {time.Minute, web, [][]uint16{web, web}, []string{"22 80", "22", "22"}, []int{0, 5, 5}},
		"one after the other, over a whole day":    {time.Hour, everything, [][]uint16{everything}, []string{"", ""}, []int{10, 10}},
		"it opens again, and a day later the same": {time.Minute, web, [][]uint16{nil, web}, []string{"22 80", "22 80", "22 80"}, []int{0, 0, 0}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			const devices = 5
			look := func(i int, refused []uint16) {
				open := ports{22: ssh("9.6"), 80: {Protocol: "http"}}
				for _, p := range refused {
					delete(open, p)
				}
				w.apply(w.found(w.ask(fmt.Sprintf("d%d", i), "lan"), 0, complete, open, refused, nil))
			}
			for i := range devices {
				w.newcomer(fmt.Sprintf("d%d", i), fmt.Sprintf("192.0.2.%d", i+1))
				look(i, nil)
			}
			w.step(day)
			check := func(what string, n int) {
				t.Helper()
				w.clean()
				for i := range devices {
					got := w.lines(fmt.Sprintf(`SELECT coalesce(string_agg(port::text, ' ' ORDER BY port), '') FROM active_services WHERE device_id = 'd%d'`, i))
					if !slices.Equal(got, []string{c.open[n]}) {
						t.Errorf("%s: device %d has %q open, want %q", what, i, got, c.open[n])
					}
				}
				told := 0
				for i := range devices {
					told += len(w.told(fmt.Sprintf("d%d", i), "service.closed"))
				}
				if told != c.told[n] {
					t.Errorf("%s: people have heard of %d ports that closed, want %d", what, told, c.told[n])
				}
			}
			for i := range devices {
				look(i, c.closed)
				w.step(c.between)
			}
			check("at first", 0)
			if c.open[0] != "" {
				w.want("all have another look soon", fmt.Sprintf(`SELECT count(*) FROM enrichment_schedule WHERE due_at <= '%s'`, w.now.Add(lookAgain).Format(time.RFC3339)), fmt.Sprint(devices))
			}
			w.step(lookAgain)
			for n, refused := range c.later {
				for i := range devices {
					look(i, refused)
				}
				check(fmt.Sprintf("look %d", n+2), n+1)
				w.step(day)
			}
		})
	}
}

// People hear of a port that has closed ten minutes later, since it could have been the first of several. If it's open again
// by then, they hear of nothing. What waits for another look and never gets one is open as far as anybody knows.
func TestIntegrationWhenPeopleHearOfAClosing(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.newcomer("d1", home)
	look := func(open ports, closed ...uint16) {
		w.t.Helper()
		w.apply(w.found(w.ask("d1", "lan"), 0, complete, open, closed, nil))
	}
	heard := `SELECT type, occurred_at FROM events WHERE NOT baseline AND type IN ('service.opened', 'service.closed') ORDER BY recorded_at`
	look(ports{22: ssh("9.6"), 80: {Protocol: "http"}})
	w.step(day)
	look(ports{22: ssh("9.6")}, 80)
	w.clean()
	w.want("right after it", heard)
	w.want("it's closed", `SELECT port FROM active_services`, "22")
	w.step(5 * time.Minute)
	look(ports{22: ssh("9.6"), 80: {Protocol: "http"}})
	w.step(sameTime)
	w.clean()
	w.want("it was only for a moment", heard)

	w.step(day)
	look(ports{22: ssh("9.6")}, 80)
	at := w.now
	w.step(sameTime)
	w.clean()
	w.want("after ten minutes", heard, fmt.Sprintf("service.closed %v", at.UTC()))
	w.step(day)
	w.clean()
	w.want("and only once", `SELECT count(*) FROM events WHERE type = 'service.closed'`, "1")

	w.exec(`INSERT INTO doubted_closings (org_id, address_space_id, ip, transport, port, device_id, worker_id, job_id, first_at, at, held, told) VALUES ('acme', 'lan', $1, 'tcp', 22, 'd1', 'w1', 'old', $2, $2, true, false)`, home, w.now)
	w.step(forgetDoubt + time.Minute)
	w.clean()
	w.want("nobody has looked again for days", `SELECT count(*), (SELECT count(*) FROM active_services WHERE port = 22) FROM doubted_closings`, "0 1")
}

// Another look a few minutes after the first doubt settles nothing, whoever has asked for it.
func TestIntegrationTheSecondLookIsNoSooner(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	look := func(device string, open ports, closed ...uint16) {
		w.t.Helper()
		w.apply(w.found(w.ask(device, "lan"), 0, complete, open, closed, nil))
	}
	for i := range 3 {
		id := fmt.Sprintf("d%d", i)
		w.newcomer(id, fmt.Sprintf("192.0.2.%d", i+1))
		look(id, ports{22: ssh("9.6"), 80: {Protocol: "http"}})
	}
	w.step(day)
	for i := range 3 {
		look(fmt.Sprintf("d%d", i), ports{22: ssh("9.6")}, 80)
	}
	const open = `SELECT count(*) FROM active_services WHERE device_id = 'd2' AND port = 80`
	w.step(lookAgain - time.Minute)
	look("d2", ports{22: ssh("9.6")}, 80)
	w.want("after 14 minutes", open, "1")
	w.step(time.Minute)
	look("d2", ports{22: ssh("9.6")}, 80)
	w.want("after 15", open, "0")
}

// While everything is refused, there's a look after 15 minutes, one more an hour after that, and then only the usual ones.
// Each try can make it longer that a security system shuts the worker out.
func TestIntegrationNoMoreThanTwoExtraLooks(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	look := func(open ports, closed ...uint16) {
		w.t.Helper()
		for i := range 3 {
			w.apply(w.found(w.ask(fmt.Sprintf("d%d", i), "lan"), 0, complete, open, closed, nil))
		}
		w.clean()
	}
	// within checks how many of the devices have their next look within some time.
	within := func(what string, d time.Duration, want string) {
		w.t.Helper()
		w.want(what, fmt.Sprintf(`SELECT count(*) FROM enrichment_schedule WHERE due_at <= '%s'`, w.now.Add(d).Format(time.RFC3339Nano)), want)
	}
	for i := range 3 {
		w.newcomer(fmt.Sprintf("d%d", i), fmt.Sprintf("192.0.2.%d", i+1))
	}
	look(ports{22: ssh("9.6"), 80: {Protocol: "http"}})
	w.step(day)
	look(nil, 22, 80)
	within("the first one", lookAgain, "3")
	w.step(lookAgain)
	look(nil, 22, 80)
	within("not after 15 minutes again", lookOnceMore-time.Minute, "0")
	within("one more after an hour", lookOnceMore, "3")
	w.step(lookOnceMore)
	look(nil, 22, 80)
	within("and then as usual", 20*time.Hour, "0")
	within("which is the next day", 27*time.Hour, "3")
	w.want("all that time, they count as open", `SELECT count(*) FROM active_services`, "6")
}

// Closings in doubt that are looked at again and again don't cast doubt on one of another device that comes later.
func TestIntegrationDoubtDoesntSpread(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	look := func(i int, open ports, closed ...uint16) {
		w.t.Helper()
		w.apply(w.found(w.ask(fmt.Sprintf("d%d", i), "lan"), 0, complete, open, closed, nil))
	}
	for i := range 4 {
		w.newcomer(fmt.Sprintf("d%d", i), fmt.Sprintf("192.0.2.%d", i+1))
		look(i, ports{22: ssh("9.6"), 80: {Protocol: "http"}})
	}
	w.step(day)
	for i := range 3 {
		look(i, nil, 22, 80)
	}
	w.clean()
	w.step(lookAgain)
	for i := range 3 { // everything is still refused, so it goes on waiting
		look(i, nil, 22, 80)
	}
	w.step(time.Minute)
	look(3, ports{22: ssh("9.6")}, 80)
	w.want("the other device's port", `SELECT port FROM active_services WHERE device_id = 'd3'`, "22")
	w.want("theirs", `SELECT count(*) FROM active_services WHERE device_id <> 'd3'`, "6")
}

// A port that comes back goes on having its certificate looked after. Only what people have heard of already is over.
func TestIntegrationCertificatesOfPortsThatComeBack(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{CertWarning: 14 * day})
	look := func(i int, open ports, closed ...uint16) {
		w.t.Helper()
		w.apply(w.found(w.ask(fmt.Sprintf("d%d", i), "lan"), 0, complete, open, closed, nil))
	}
	for i := range 3 {
		w.newcomer(fmt.Sprintf("d%d", i), fmt.Sprintf("192.0.2.%d", i+1))
		look(i, ports{443: secure(w, byte(i+1), 30*day)})
	}
	w.step(day)
	for i := range 3 {
		look(i, nil, 443)
	}
	w.clean()
	w.want("all are there", `SELECT count(*) FROM active_services`, "3")
	w.step(20 * day)
	w.clean()
	if n := len(w.told("d0", "service.cert_expiring")); n != 1 {
		t.Errorf("people hear %d times that the certificate of a port that came back is about to expire, want once", n)
	}
}
