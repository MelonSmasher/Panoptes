//go:build integration

package results

import (
	"context"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Many controllers take one connection at a time. While somebody else has it, they refuse everybody, and that looks as if the port were
// closed. So it takes a week in which it's refused at every look.
func TestIntegrationAMachinesPortIsBusy(t *testing.T) {
	t.Parallel()
	const refuses, answers, silent = "refuses", "answers", "silent"
	web := ports{80: {Protocol: "http"}}
	days := func(what string, n int) (list []string) {
		for range n {
			list = append(list, what)
		}
		return list
	}
	for name, c := range map[string]struct {
		port  uint16
		speak string
		looks []string // one a day
		alone bool     // it has no other port
		// open says whether it still counts as open after that, and told how often people have heard of it.
		open string
		told int
	}{
		"busy at each look for six days":       {port: 502, looks: days(refuses, 7), open: "1"},
		"and for a week":                       {port: 502, looks: days(refuses, 8), open: "0", told: 1},
		"free once in between":                 {port: 502, looks: append(append(days(refuses, 5), answers), days(refuses, 7)...), open: "1"},
		"silent once in between":               {port: 502, looks: append(append(days(refuses, 5), silent), days(refuses, 7)...), open: "1"},
		"its only port":                        {port: 502, looks: days(refuses, 7), alone: true, open: "1"},
		"an SSH server on a controller's port": {port: 2222, speak: "ssh", looks: days(refuses, 2), open: "0", told: 1},
		"any other port, as before":            {port: 8443, looks: days(refuses, 2), open: "0", told: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			w.newcomer("d1", home)
			look := func(what string) {
				open := ports{}
				if !c.alone {
					open[80] = web[80]
				}
				var closed, nothing []uint16
				switch what {
				case answers:
					open[c.port] = ssh("9.6")
					if c.speak == "" {
						open[c.port] = ports{0: {}}[0]
					}
				case refuses:
					closed = []uint16{c.port}
				case silent:
					nothing = []uint16{c.port}
				}
				w.apply(w.found(w.ask("d1", "lan"), 0, complete, open, closed, nothing))
				w.step(2 * sameTime)
				w.clean()
			}
			look(answers)
			for i, what := range c.looks {
				w.step(day - 2*sameTime)
				look(what)
				if soon := w.lines(`SELECT count(*) FROM enrichment_schedule WHERE due_at < finished_at + interval '2 hours'`); c.port == 502 && soon[0] != "0" {
					t.Errorf("look %d: it's looked at again soon, which can only be in somebody's way", i)
				}
			}
			if got := w.lines(`SELECT count(*) FROM active_services WHERE port <> 80`); got[0] != c.open {
				t.Errorf("open: %s, want %s", got[0], c.open)
			}
			if n := len(w.told("d1", "service.closed")); n != c.told {
				t.Errorf("people heard of it %d times, want %d", n, c.told)
			}
		})
	}
}

// The page says so meanwhile.
func TestIntegrationWhichPortsAreBusy(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.newcomer("d1", home)
	open := ports{80: {Protocol: "http"}, 443: {Protocol: "http"}, 502: {}}
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, open, nil, nil))
	busy := func() []BusyPort {
		t.Helper()
		list, err := BusyPorts(t.Context(), w.pool, "acme", "d1")
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	if got := busy(); len(got) != 0 {
		t.Errorf("before that: %v", got)
	}
	w.step(day)
	since := w.now
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, ports{80: {Protocol: "http"}}, []uint16{502}, nil))
	w.step(day)
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, ports{80: {Protocol: "http"}}, []uint16{502, 443}, nil))
	if got := busy(); len(got) != 1 || got[0].Port != 502 || got[0].IP.String() != home || !got[0].Since.Equal(since) || !got[0].Last.Equal(w.now) || got[0].SpaceName != "LAN" {
		t.Errorf("refused twice: %+v", got)
	}
	w.step(time.Hour)
	w.apply(w.found(w.ask("d1", "lan"), 0, complete, open, nil, nil))
	if got := busy(); len(got) != 0 {
		t.Errorf("open again: %v", got)
	}
}

// Somebody splits a controller with two addresses while the port at each is busy. Both go on saying why the port is still there, and the week
// doesn't begin anew for either.
func TestIntegrationBusyPortsAfterASplit(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.newcomer("d1", home, office)
	// look finds the same at each of its addresses.
	look := func(device string, open ports, closed ...uint16) {
		t.Helper()
		j := w.ask(device, "lan")
		res := w.found(j, 0, complete, open, closed, nil)
		for i := 1; i < len(j.GetTargets()); i++ {
			res.Targets = append(res.Targets, w.found(j, i, complete, open, closed, nil).GetTargets()...)
		}
		w.apply(res)
	}
	web := ports{80: {Protocol: "http"}}
	look("d1", ports{80: web[80], 502: {}})
	w.step(day)
	since := w.now
	look("d1", web, 502)
	w.want("the busy ports before", `SELECT count(*) FROM doubted_closings WHERE device_id = 'd1' AND held`, "2")

	w.step(time.Hour)
	w.device("part")
	w.exec(`UPDATE bindings SET device_id = 'part' WHERE ip = '` + office + `'`)
	if err := w.r.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		return Parted(ctx, tx, "acme", "d1", "part", nil)
	}); err != nil {
		t.Fatal(err)
	}
	for device, ip := range map[identity.DeviceID]string{"d1": home, "part": office} {
		got, err := BusyPorts(t.Context(), w.pool, "acme", device)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].IP.String() != ip || !got[0].Since.Equal(since) {
			t.Errorf("%s has the busy ports %+v, want the one at %s since %s", device, got, ip, since)
		}
	}
	w.step(busyFor)
	look("d1", web, 502)
	look("part", web, 502)
	w.want("the ports after a week", `SELECT count(*) FROM active_services WHERE port = 502`, "0")
}
