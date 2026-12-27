//go:build integration

package keepaway

import (
	"encoding/json"
	"testing"
	"time"
)

// The same MAC is discovered twice, on either side of a restore to before it was known.
// Both discoveries end with scans off. In between, somebody had turned them on.
func TestIntegrationDenialFollowsRediscoveredDevice(t *testing.T) {
	t.Parallel()
	first, middle, latest := installed(t), installed(t), installed(t)
	before := latest.now()
	discover := func(i installation, id string) {
		t.Helper()
		i.do(newDevice(id, "mac"),
			`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:00:5e:00:53:ad', '`+id+`')`)
		i.says("device.scans_changed", id, `INSERT INTO enrichment_settings (org_id, device_id, off) VALUES ('acme', '`+id+`', true)`)
	}
	discover(first, "original")
	a := first.now()
	discover(middle, "original")
	middle.says("device.scans_changed", "original", `DELETE FROM enrichment_settings WHERE device_id = 'original'`)
	b := middle.now()

	latest.restore(File{Dir: t.TempDir()}, before)
	discover(latest, "rediscovered")
	f := File{Dir: t.TempDir()}
	latest.sync(f.next())
	first.restore(f, a)
	middle.restore(f, b)
	middle.check("newer denial under the original ID", `SELECT count(*)::text FROM enrichment_settings WHERE device_id = 'original' AND off`, "1")
}

func TestRediscoveredRestrictionDates(t *testing.T) {
	t.Parallel()
	backup := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	refused, later := backup.Add(time.Hour), backup.Add(2*time.Hour)
	no := json.RawMessage(`{"macs":["00:00:5e:00:53:ad"],"camera":{"allowed":false}}`)
	yes := json.RawMessage(`{"macs":["00:00:5e:00:53:ad"],"camera":{"allowed":true}}`)
	was := &section{Is: map[string]entry{
		"missing":    {At: refused, Is: no, Behind: true},
		"permission": {At: later, Is: yes},
		"newer":      {At: later, Is: no},
	}}
	now := map[string]json.RawMessage{
		"recipient": no, "newer": no, "approval": yes,
		"unrelated": json.RawMessage(`{"macs":["00:00:5e:00:53:ae"],"off":true}`),
	}
	got := singleDevices.merge(was, now, how{backup: backup})
	for id, want := range map[string]time.Time{"recipient": refused, "newer": later, "approval": backup, "unrelated": backup} {
		if e := got.Is[id]; !e.At.Equal(want) || e.Behind != (id == "recipient") {
			t.Errorf("%s dated %v (clock behind: %t), want %v", id, e.At, e.Behind, want)
		}
	}
}

// The first restore can't apply the new schedule while the device is gone.
// The second one has the device again, but predates the camera refusal.
func TestIntegrationWaitingCameraRefusalSurvivesTwoRestores(t *testing.T) {
	t.Parallel()
	older, waiting, live := installed(t), installed(t), installed(t)
	const mac = `INSERT INTO device_macs (org_id,mac,device_id) VALUES ('acme','00:00:5e:00:53:04','absent')`
	older.do(newDevice("absent", "mac"), mac,
		`INSERT INTO enrichment_settings (org_id,device_id,every) VALUES ('acme','absent','24 hours')`)
	a := older.now()
	waiting.do(`INSERT INTO waiting_choices (org_id, device_id, off, profile, camera, macs, places)
		VALUES ('acme','absent',false,'default','{"allowed":false,"by":"u","at":"2026-02-01T00:00:00Z"}','{00:00:5e:00:53:04}','[]')`)
	b := waiting.now()
	live.do(newDevice("absent", "mac"), mac)
	live.says("device.scans_changed", "absent", `INSERT INTO enrichment_settings (org_id,device_id,every) VALUES ('acme','absent','48 hours')`)
	f := File{Dir: t.TempDir()}
	live.sync(f)
	waiting.restore(f, b)
	waiting.check("still waiting", `SELECT count(*)::text FROM waiting_choices WHERE device_id='absent' AND camera->>'allowed'='false'`, "1")
	waiting.sync(f)
	older.restore(f, a)
	older.check("camera denied despite the installation default", `SELECT count(*)::text FROM picture_choices p JOIN picture_settings s USING (org_id,kind)
		WHERE p.device_id='absent' AND p.kind='camera' AND NOT p.allowed AND s.allowed`, "1")
	older.check("independent interval", `SELECT count(*)::text FROM enrichment_settings WHERE device_id='absent' AND every = interval '48 hours'`, "1")
}

func TestPartialReplayKeepsOnlyStricterDeviceChoices(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	before := json.RawMessage(`{"off":true,"hours":48,"full":false,"vnc":null,"camera":null,"macs":["00:00:5e:00:53:04"],"places":[]}`)
	restored := json.RawMessage(`{"off":false,"hours":24,"full":true,"vnc":{"allowed":true},"camera":{"allowed":false,"by":"u"},
		"macs":["00:00:5e:00:53:05"],"places":[{"space":"lan","ip":"192.0.2.20"}]}`)
	s := &section{Is: map[string]entry{"absent": {At: at, Behind: true, Is: before, As: restored, Words: 3}}}
	for range 2 {
		if err := s.keepDeviceRefusals(); err != nil {
			t.Fatal(err)
		}
		e := s.Is["absent"]
		var d decision
		if err := json.Unmarshal(e.Is, &d); err != nil {
			t.Fatal(err)
		}
		if !d.Off || d.Hours == nil || *d.Hours != 48 || d.Full || d.VNC != nil || d.Camera == nil || d.Camera.Allowed || d.Camera.By != "u" {
			t.Fatalf("expected the scan and camera refusals, the longer interval and no permissions, got %s", e.Is)
		}
		if len(d.MACs) != 2 || len(d.Places) != 1 || d.Places[0].IP != "192.0.2.20" || d.Places[0].Space != "lan" {
			t.Fatalf("missing evidence to identify the device: %s", e.Is)
		}
		if !e.At.Equal(at) || !e.Behind || e.Words != 3 || !sameAs(e.As, restored) {
			t.Fatal("the partial replay changed the date, change count or database snapshot")
		}
	}
}

func TestPartialReplayKeepsAddressOfAnUnchangedRefusal(t *testing.T) {
	t.Parallel()
	s := &section{Is: map[string]entry{"device": {
		Is: json.RawMessage(`{"off":true,"macs":["00:00:5e:00:53:04"],"places":[]}`),
		As: json.RawMessage(`{"off":true,"macs":["00:00:5e:00:53:04"],"places":[{"space":"lan","ip":"192.0.2.20"}]}`),
	}}}
	if err := s.keepDeviceRefusals(); err != nil {
		t.Fatal(err)
	}
	if e := s.Is["device"]; !sameAs(e.Is, e.As) {
		t.Fatalf("lost the previous address of an unbound device: %s", e.Is)
	}
}
