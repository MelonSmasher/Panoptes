package compose

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// After a full disk, only a restart gets NATS to store everything again. Its health check does that,
// but not while the disk is still full, and never for another reason. Here, NATS is a process that
// sleeps, and what the check asks are scripts.
func TestHealthCheckRestartsNATS(t *testing.T) {
	t.Parallel()
	const (
		well = `HTTP/1.0 200 OK\r\n\r\n{"status":"ok"}`
		full = `HTTP/1.0 503 Service Unavailable\r\n\r\n{"status":"unavailable","error":"JetStream stream 'A > OBS' write error: write /data/6.blk: no space left on device"}`
		lost = `HTTP/1.0 503 Service Unavailable\r\n\r\n{"status":"unavailable","error":"JetStream stream 'A > OBS' could not be recovered"}`
	)
	for name, tt := range map[string]struct {
		health    string
		free      int // KiB
		settled   string
		healthy   bool
		restarted bool
		says      string
	}{
		"well":                         {health: well, free: 0, settled: "0", healthy: true},
		"full":                         {health: full, free: 1<<20 - 1, settled: "0", says: "The disk is full. NATS is restarted once 1024 MB are free."},
		"room again":                   {health: full, free: 1 << 20, settled: "0", restarted: true, says: "Restarting NATS"},
		"room again, but just started": {health: full, free: 1 << 20, settled: "600"},
		"something else":               {health: lost, free: 1 << 30, settled: "0"},
		"it doesn't answer":            {free: 1 << 30, settled: "0"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			bin := t.TempDir()
			script := func(name, text string) {
				if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+text+"\n"), 0o700); err != nil { //nolint:gosec // it has to run
					t.Fatal(err)
				}
			}
			answer := filepath.Join(bin, "answer")
			if err := os.WriteFile(answer, []byte(tt.health), 0o600); err != nil {
				t.Fatal(err)
			}
			script("wget", "exit "+map[bool]string{true: "0", false: "1"}[tt.health == well])
			script("nc", "cat >/dev/null; cat '"+answer+"'")
			script("df", `[ "$*" = "-Pk /data" ] || exit 1
echo "Filesystem 1024-blocks Used Available Capacity Mounted on"
echo "/dev/sda1 9999999999 1 `+strconv.Itoa(tt.free)+` 99% /data"`)

			nats := exec.CommandContext(t.Context(), "sleep", "300")
			if err := nats.Start(); err != nil {
				t.Fatal(err)
			}
			ended := make(chan struct{})
			go func() { _ = nats.Wait(); close(ended) }()
			t.Cleanup(func() { _ = nats.Process.Kill(); <-ended })

			check := exec.CommandContext(t.Context(), "sh", "nats/healthcheck.sh", "", tt.settled, strconv.Itoa(nats.Process.Pid))
			check.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
			out, err := check.CombinedOutput()
			if (err == nil) != tt.healthy {
				t.Errorf("the check returned %v, want healthy %t:\n%s", err, tt.healthy, out)
			}
			if !strings.Contains(string(out), tt.says) || tt.says == "" && len(out) > 0 {
				t.Errorf("it says %q, want %q", out, tt.says)
			}
			wait := 200 * time.Millisecond
			if tt.restarted {
				wait = 10 * time.Second
			}
			select {
			case <-ended:
				if !tt.restarted {
					t.Error("it stopped NATS")
				}
			case <-time.After(wait):
				if tt.restarted {
					t.Error("it didn't stop NATS")
				}
			}
		})
	}
}

// Eyes and workers begin with TLS, so that an ingress can tell who a connection is for. If NATS doesn't expect that, they still get in on
// a port of its own, but not behind an ingress. The central services and older eyes wait for this long at each connection.
func TestNATSLetsClientsBeginWithTLS(t *testing.T) {
	t.Parallel()
	found := regexp.MustCompile(`(?m)^  handshake_first: "([0-9a-z]+)"$`).FindStringSubmatch(read(t, "nats/nats-server.conf"))
	if found == nil {
		t.Fatal("nats-server.conf doesn't have it")
	}
	if wait, err := time.ParseDuration(found[1]); err != nil || wait < 50*time.Millisecond || wait > 500*time.Millisecond {
		t.Errorf("it waits for %s, %v", found[1], err)
	}
}
