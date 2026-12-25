//go:build integration

package results

import (
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

// kind says what the rules take a device for, and how sure they are.
func (w *world) kind(device, kind string, confidence float32) {
	w.t.Helper()
	w.classified(device)
	w.exec(`UPDATE device_types SET type = $2, confidence = $3, reasons = jsonb_build_array(jsonb_build_object('rule', 'x', 'type', $2::text, 'strength', $3::real)) WHERE device_id = $1`, device, kind, confidence)
}

// further returns what may be asked on the ports of a device in a new job.
func (w *world) further(device string) string {
	w.t.Helper()
	w.exec(`DELETE FROM classify_queue`)
	j := w.undone(w.ask(device, "lan"))
	if err := contract.CheckJob(j); err != nil {
		w.t.Errorf("no worker takes the job: %v", err)
	}
	return questionsIn(j)
}

func questionsIn(j *enrichv1.Job) string {
	var list []string
	for _, k := range j.GetKnownPorts() {
		if len(k.GetQuestions()) == 0 {
			continue
		}
		var names []string
		for _, q := range k.GetQuestions() {
			names = append(names, strings.ToLower(strings.TrimPrefix(q.String(), "QUESTION_")))
		}
		where := ""
		for _, b := range k.GetAt() {
			ip, _ := contract.Addr(b)
			where += " at " + ip.String()
		}
		list = append(list, fmt.Sprintf("%d %s%s", k.GetPort(), strings.Join(names, "+"), where))
	}
	return strings.Join(list, ", ")
}

const allOfThem = "rtsp+smb+postgresql+redis+rdp"

// Only what's known to be a computer, a server or storage gets further questions, and only on silent ports, or where it
// answered one the last time.
func TestIntegrationWhichPortsAreAsked(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	open := map[uint16]*enrichv1.Service{
		22: ssh("9.6"), 80: {Protocol: "http"}, 700: {}, 910: {Protocol: "redis", Data: "x"}, 920: {Data: "WHAT?"}, 9100: {},
	}
	for i, tt := range []struct {
		device, kind string
		confidence   float32
		change       func(device string)
		want         string
	}{
		{"server", "general purpose", 0.95, nil, "700 " + allOfThem + ", 910 redis"},
		{"nas", "storage-misc", 0.95, nil, "700 " + allOfThem + ", 910 redis"},
		{"maybe", "general purpose", 0.6, nil, ""},
		{"phone", "phone", 0.95, nil, ""},
		{"chosen", "phone", 0.95, func(d string) {
			w.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
			w.exec(`INSERT INTO device_type_choices (org_id, device_id, type, chosen_by, chosen_at) VALUES ('acme', $1, 'general purpose', 'u1', $2)`, d, w.now)
		}, "700 " + allOfThem + ", 910 redis"},
		{"with-modbus", "general purpose", 0.95, func(d string) { w.announces(d, "lan", "_modbus._tcp", "a", 5020) }, ""},
		{"two-guesses", "general purpose", 0.95, func(d string) {
			w.exec(`UPDATE device_types SET reasons = '[{"rule": "a", "type": "general purpose", "strength": 0.7}, {"rule": "b", "type": "general purpose", "strength": 0.7}]' WHERE device_id = $1`, d)
		}, ""},
		// A printer that's shared from a computer prints whatever comes, on whatever port it announces.
		{"shares-a-printer", "general purpose", 0.95, func(d string) { w.announces(d, "lan", "_pdl-datastream._tcp", "a", 700) }, "910 redis"},
		// Its other address has never said that it's Redis.
		{"at-one-address", "general purpose", 0.95, func(d string) {
			w.bind(d, "lan", "192.0.2.98")
			w.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, service, worker_id, first_seen, since, last_seen)
				VALUES ('acme', 'lan', '192.0.2.98', 'tcp', 910, 1, $1, '', '', 'w1', $2, $2, $2)`, d, w.now)
		}, "700 " + allOfThem + ", 910 redis at 192.0.2.%d"},
		{"two-faces", "general purpose", 0.95, func(d string) {
			w.bind(d, "lan", "192.0.2.99")
			w.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, service, worker_id, first_seen, since, last_seen)
				VALUES ('acme', 'lan', '192.0.2.99', 'tcp', 700, 1, $1, 'ssh', '', 'w1', $2, $2, $2)`, d, w.now)
		}, "910 redis"},
	} {
		w.device(tt.device)
		w.bind(tt.device, "lan", fmt.Sprintf("192.0.2.%d", 10+i))
		w.apply(w.found(w.ask(tt.device, "lan"), 0, complete, open, nil, nil))
		w.kind(tt.device, tt.kind, tt.confidence)
		if tt.change != nil {
			tt.change(tt.device)
		}
		if strings.Contains(tt.want, "%d") {
			tt.want = fmt.Sprintf(tt.want, 10+i)
		}
		if got := w.further(tt.device); got != tt.want {
			t.Errorf("%s is asked %q, want %q", tt.device, got, tt.want)
		}
	}
}

// A silent port gets each question once a month, whoever wants a scan.
func TestIntegrationSilentPortsOnceAMonth(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.swept("192.0.2.0/24")
	w.device("server")
	w.bind("server", "lan", "192.0.2.10")
	w.apply(w.found(w.ask("server", "lan"), 0, complete, map[uint16]*enrichv1.Service{700: {}}, nil, nil))
	w.kind("server", "general purpose", 0.95)
	const redis, rdp = enrichv1.Question_QUESTION_REDIS, enrichv1.Question_QUESTION_RDP
	look := func(settled ...enrichv1.Question) {
		t.Helper()
		w.exec(`DELETE FROM classify_queue`)
		w.apply(w.found(w.ask("server", "lan"), 0, complete, map[uint16]*enrichv1.Service{700: {Settled: settled}}, nil, nil))
	}
	look()
	if got := w.further("server"); got != "700 "+allOfThem {
		t.Errorf("no worker asked, and now it's %q", got)
	}
	look(redis, rdp)
	w.step(29 * day)
	if got := w.further("server"); got != "700 rtsp+smb+postgresql" {
		t.Errorf("after the first two, it's asked %q", got)
	}
	w.step(2 * day)
	if got := w.further("server"); got != "700 "+allOfThem {
		t.Errorf("after a month, it's asked %q", got)
	}
	// Nothing of that is in what's stored about the service.
	var b []byte
	if err := w.pool.QueryRow(t.Context(), `SELECT service FROM active_services`).Scan(&b); err != nil {
		t.Fatal(err)
	}
	if s := (&enrichv1.Service{}); proto.Unmarshal(b, s) != nil || len(s.GetSettled()) > 0 {
		t.Errorf("it's stored as %v", s)
	}

	// What something else answered in its place says nothing about the device.
	w.exec(`INSERT INTO stand_ins (org_id, address_space_id, ip, transport, port, worker_id, answer, first_at, last_at) VALUES ('acme', 'lan', '192.0.2.10', 'tcp', 700, 'w1', $2, $1, $1)`, w.now, make([]byte, 32))
	look(redis)
	if got := w.further("server"); got != "700 "+allOfThem {
		t.Errorf("something else was asked, and now it's %q", got)
	}
}

// There's a limit for each scan, and whoever hasn't had a turn is the next.
func TestIntegrationManySilentPorts(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	w.device("server")
	w.bind("server", "lan", "192.0.2.10")
	open := map[uint16]*enrichv1.Service{}
	for p := range uint16(20) {
		open[300+p] = &enrichv1.Service{}
	}
	w.apply(w.found(w.ask("server", "lan"), 0, complete, open, nil, nil))
	w.kind("server", "general purpose", 0.95)
	first := w.ask("server", "lan")
	if n := strings.Count(questionsIn(first), allOfThem); n != maxAskedPorts {
		t.Fatalf("%d ports are asked: %s", n, questionsIn(first))
	}
	for _, k := range first.GetKnownPorts() {
		open[uint16(k.GetPort())] = &enrichv1.Service{Settled: k.GetQuestions()}
	}
	w.apply(w.found(first, 0, complete, open, nil, nil))
	if got, want := w.further("server"), fmt.Sprintf("316 %[1]s, 317 %[1]s, 318 %[1]s, 319 %[1]s", allOfThem); got != want {
		t.Errorf("the next time, it's %s", got)
	}
}
