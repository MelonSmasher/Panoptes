package scan

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

// Programs such as fail2ban shut out whoever connects to an SSH server often and never signs in. So nobody asks one whether the device is
// still there if anything else can say so, and if nothing can, three times in ten minutes at most.
func TestASignOfLifeSparesSSH(t *testing.T) {
	t.Parallel()
	ssh := func(ports ...uint32) func(*enrichv1.Job) {
		return func(job *enrichv1.Job) {
			job.Block.Only, job.Profile.TcpPorts = true, nil
			for _, port := range ports {
				job.KnownPorts = append(job.KnownPorts, &enrichv1.KnownPort{Transport: tcp, Port: port, Protocol: map[bool]string{true: "http", false: "ssh"}[port == 443]})
			}
		}
	}
	after := func(ports ...uint32) func(*enrichv1.Job) { // with a first phase
		return func(job *enrichv1.Job) {
			job.Profile.TcpPorts = []*enrichv1.PortRange{{First: 1, Last: 1500}}
			for _, port := range ports {
				job.KnownPorts = append(job.KnownPorts, &enrichv1.KnownPort{Transport: tcp, Port: port, Protocol: "ssh"})
			}
		}
	}
	whole := func(job *enrichv1.Job) { job.Block.StartPort, job.Block.EndPort = 41000, 50361 }
	drops := func(ports ...uint16) func(time.Duration, uint16) error {
		return func(_ time.Duration, port uint16) error {
			if slices.Contains(ports, port) {
				return nil
			}
			return dial.ErrSilent
		}
	}
	const banned = 30 * time.Second
	for name, c := range map[string]struct {
		change []func(*enrichv1.Job)
		state  func(time.Duration, uint16) error
		// asks is how often SSH is asked at most in ten minutes, and least how many ports are covered.
		asks, least int
		stopped     bool
	}{
		"there's a web server, too":        {[]func(*enrichv1.Job){ssh(22, 443), whole}, openAre(22, 443), 0, 9362, false},
		"the web server is on after all":   {[]func(*enrichv1.Job){ssh(22), whole}, openAre(22, 41100), 3, 9362, false},
		"only SSH, and the rest refuses":   {[]func(*enrichv1.Job){ssh(22), whole}, openAre(22), 3, 9362, false},
		"SSH on another port":              {[]func(*enrichv1.Job){ssh(2200), whole}, openAre(2200), 3, 9362, false},
		"only SSH, and the rest is silent": {[]func(*enrichv1.Job){ssh(22), whole}, drops(22), 3, 2000, false},
		"after a first phase":              {[]func(*enrichv1.Job){after(22), whole}, openAre(22), 3, 9362, false},
		"it shuts the worker out in the middle": {[]func(*enrichv1.Job){ssh(22), whole}, func(at time.Duration, port uint16) error {
			if at > banned || port != 22 {
				return dial.ErrClosed
			}
			return nil
		}, 3, 0, true},
		"it hangs in the middle": {[]func(*enrichv1.Job){ssh(22), whole}, func(at time.Duration, port uint16) error {
			if at > banned {
				return dial.ErrSilent
			}
			return openAre(22)(at, port)
		}, 3, 0, true},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := &fragile{state: c.state}
				w := goes(t.Context(), t, h, orderJob(c.change...))
				var asked []time.Duration
				for _, a := range h.all() {
					if a.sign && (a.port == 22 || a.port == 2200) {
						asked = append(asked, a.at)
					}
				}
				for i, from := range asked {
					n := 0
					for _, at := range asked[i:] {
						if at-from < 10*time.Minute {
							n++
						}
					}
					if n > c.asks {
						t.Errorf("SSH is asked %d times in ten minutes, %d in all", n, len(asked))
						break
					}
				}
				covered := 0
				if to := int(w.end(t).GetBlockCoveredTo()); to > 0 {
					covered = to - 41000 + 1
				}
				if covered < c.least || c.stopped && covered > 9000 {
					t.Errorf("%d ports are covered, want %d at least", covered, c.least)
				}
				if w.stopped() != c.stopped {
					t.Errorf("it stopped answering: %v", w.stopped())
				}
				// What was refused by a security system in the device's name isn't covered.
				if c.stopped {
					attempted, _ := w.ports()
					for _, a := range h.since(banned) {
						if !a.sign && a.port >= 41000 && slices.Contains(attempted, a.port) {
							t.Errorf("port %d counts, and it was tried after that", a.port)
							break
						}
					}
				}
			})
		})
	}
}

// A usual scan asks after every 250 ports, too, and is over in half a minute.
func TestAUsualScanSparesSSH(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		state func(time.Duration, uint16) error
		most  int
	}{
		"only SSH": {openAre(22), 3},
		"only SSH, and the rest is silent": {func(_ time.Duration, port uint16) error {
			return map[bool]error{true: nil, false: dial.ErrSilent}[port == 22]
		}, 3},
		"and a web server": {openAre(22, 80), 0},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := &fragile{state: c.state}
				w := goes(t.Context(), t, h, orderJob(func(job *enrichv1.Job) {
					job.Block, job.Profile.TcpPorts = nil, []*enrichv1.PortRange{{First: 1, Last: 800}}
				}))
				n := 0
				for _, a := range h.all() {
					if a.sign && a.port == 22 {
						n++
					}
				}
				if n > c.most {
					t.Errorf("SSH is asked %d times", n)
				}
				if last := w.first[len(w.first)-1]; last.GetOutcome() != enrichv1.JobOutcome_JOB_OUTCOME_COMPLETE {
					t.Errorf("it ended with %v", last.GetOutcome())
				}
			})
		})
	}
}
