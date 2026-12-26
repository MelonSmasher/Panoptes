//go:build integration

package deletion

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func (f *fixture) boss() {
	f.Helper()
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'boss', 'boss', 'admin', '$argon2id$x')`)
	f.settle()
}

// A deletion waits for somebody, and meanwhile a backup is made, which still has the device. After a restore of that one, it's
// deleted again. So what counts is when the deletion was over, and not when it began.
func TestIntegrationABackupDuringADeletion(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.boss()
	f.device("acme", "phone", "active", false, 0, nil)
	why := f.meanwhile(`SELECT 1 FROM devices WHERE device_id = 'phone' FOR UPDATE`, Order{Org: "acme", Device: "phone", How: ByHand, By: "boss"},
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'the-backup', clock_timestamp()::text, 'lan')`) // to remember when
	if why != "" {
		t.Fatal(why)
	}
	j := Journal{Dir: t.TempDir()}
	if stays, err := j.Write(t.Context(), f.app, "acme", "phone"); err != nil || !stays {
		t.Fatalf("it stays deleted: %v (%v)", stays, err)
	}
	// The backup is back.
	f.super(`DELETE FROM deleted_devices`)
	f.device("acme", "phone", "active", false, 0, nil)
	f.super(`INSERT INTO restores (org_id, restored_at, backup_from) SELECT 'acme', clock_timestamp(), name::timestamptz FROM sites WHERE site_id = 'the-backup'`)
	orders, left, err := j.Again(t.Context(), f.app, "acme")
	if err != nil || len(orders) != 1 || len(left) != 0 {
		t.Fatalf("to be deleted again: %v, and left alone: %v (%v)", orders, left, err)
	}
	if why := f.delete(orders[0]); why != "" {
		t.Errorf("it stays: %s", why)
	}
}

// After the journal couldn't be written for a long time, there's much to catch up with. What somebody deletes now is noted
// down all the same before they hear that it stays deleted.
func TestIntegrationTheJournalIsBehind(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.boss()
	f.super(`INSERT INTO deleted_devices (org_id, device_id, version, how, deleted_at) SELECT 'acme', 'old' || n, 1, 'hand', now() - interval '1 day' FROM generate_series(1, 2500) n`)
	f.device("acme", "phone", "active", false, 0, nil)
	f.device("acme", "phone-part", "merged", false, 0, "phone")
	f.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'phone-part', 'phone', now())`)
	j := Journal{Dir: t.TempDir()}
	if _, err := j.Write(t.Context(), f.app, "acme", "phone"); err == nil {
		t.Error("one that's still there is noted down")
	}
	if why := f.delete(Order{Org: "acme", Device: "phone", How: ByHand, By: "boss"}); why != "" {
		t.Fatal(why)
	}
	if err := os.WriteFile(filepath.Join(j.Dir, "acme"), []byte("before 2026-01-02T03:04:05Z\nhalf 2026-0"), 0o600); err != nil { // the disk was full
		t.Fatal(err)
	}
	if stays, err := j.Write(t.Context(), f.app, "acme", "phone"); err != nil || !stays {
		t.Fatalf("it stays deleted: %v (%v)", stays, err)
	}
	has := func(want ...string) {
		t.Helper()
		at, err := j.read("acme")
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range want {
			if _, ok := at[id]; !ok {
				t.Errorf("%s isn't in the journal, which has %d", id, len(at))
			}
		}
		if len(at) != len(want) {
			t.Errorf("%d are in the journal, want %d", len(at), len(want))
		}
	}
	has("before", "phone", "phone-part")
	if err := j.CatchUp(t.Context(), f.app, "acme"); err != nil {
		t.Fatal(err)
	}
	want := []string{"before", "phone", "phone-part"}
	for n := range 2500 {
		want = append(want, fmt.Sprintf("old%d", n+1))
	}
	has(want...)
	text, err := os.ReadFile(filepath.Join(j.Dir, "acme"))
	if err != nil {
		t.Fatal(err)
	}
	if err := j.CatchUp(t.Context(), f.app, "acme"); err != nil {
		t.Fatal(err)
	}
	if again, err := os.ReadFile(filepath.Join(j.Dir, "acme")); err != nil || len(again) != len(text) {
		t.Errorf("the second time, something was written again (%v)", err)
	}
	if n := strings.Count(string(text), "phone "); n != 1 {
		t.Errorf("the phone is in there %d times", n)
	}
	if _, err := (Journal{}).Write(t.Context(), f.app, "acme", "phone"); err == nil {
		t.Error("without a directory, it says that it's noted down")
	}
}

// The first backup has A alone, the second A merged with B. The third
// catches the hand deletion before the journal has been acknowledged.
func TestIntegrationThreeBackupCancellation(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.boss()
	j := Journal{Dir: t.TempDir()}
	f.device("acme", "a", "active", false, 0, nil)
	o := Order{Org: "acme", Device: "a", How: ByHand, By: "boss"}
	if why := f.delete(o); why != "" {
		t.Fatal(why)
	}
	f.super("CREATE TABLE third AS TABLE deleted_devices")
	if _, err := j.Write(t.Context(), f.app, "acme", "a"); err != nil {
		t.Fatal(err)
	}
	f.super("DELETE FROM deleted_devices")
	f.device("acme", "a", "active", false, 0, nil)
	f.device("acme", "b", "merged", false, 0, "a")
	orders, left, err := j.Again(t.Context(), f.app, "acme")
	if err != nil || len(orders) != 0 || len(left) != 1 {
		t.Fatalf("merged: %v %v %v", orders, left, err)
	}
	if _, err := j.Forget(t.Context(), f.app, "acme", "a"); err != nil {
		t.Fatal(err)
	}
	if legacyHas(t, j, "a") {
		t.Error("previous release missed cancellation")
	}
	f.super("INSERT INTO deleted_devices SELECT * FROM third")
	if err := j.CatchUp(t.Context(), f.app, "acme"); err != nil {
		t.Fatal(err)
	}
	if legacyHas(t, j, "a") {
		t.Error("a repeated key cancelled the cancellation on the previous release")
	}
	f.super("DELETE FROM deleted_devices; DELETE FROM devices WHERE device_id='b'")
	if orders, _, err = j.Again(t.Context(), f.app, "acme"); err != nil || len(orders) != 0 {
		t.Fatalf("a cancelled deletion came back: %v %v", orders, err)
	}
	if why := f.delete(o); why != "" {
		t.Fatal(why)
	}
	if _, err := j.Write(t.Context(), f.app, "acme", "a"); err != nil {
		t.Fatal(err)
	}
	if !legacyHas(t, j, "a") {
		t.Error("previous release missed new deletion")
	}
	if notes, err := j.read("acme"); err != nil || notes["a"].IsZero() {
		t.Fatalf("new deletion missing: %v %v", notes, err)
	}
}

// As the last release reads it, with no knowledge of keys.
func legacyHas(t *testing.T, j Journal, id string) bool {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(j.Dir, "acme"))
	if err != nil {
		t.Fatal(err)
	}
	has := false
	for _, line := range strings.Split(string(data), "\n") {
		name, text, _ := strings.Cut(line, " ")
		if name != id {
			continue
		}
		if text == "-" {
			has = false
		} else if _, err := time.Parse(time.RFC3339Nano, text); err == nil {
			has = true
		}
	}
	return has
}

// Seed 16. The backup has a chain of merges and the journal has all but
// the final owner. One replay must cancel every descendant, even if the
// next backup has the devices separate again.
func TestIntegrationRestoreNestedParts(t *testing.T) {
	f := newFixture(t)
	j := Journal{Dir: t.TempDir()}
	f.device("acme", "whole", "active", false, 0, nil)
	parent := "whole"
	for _, id := range []string{"outer", "middle", "inner"} {
		f.device("acme", id, "merged", false, 0, parent)
		f.exec(`INSERT INTO device_aliases(org_id,old_device_id,new_device_id,merged_at) VALUES('acme',$1,'whole',now())`, id)
		if err := j.add("acme", id+" 2026-01-02T03:04:05Z\n"); err != nil {
			t.Fatal(err)
		}
		parent = id
	}
	orders, left, err := j.Again(t.Context(), f.app, "acme")
	if err != nil || len(orders) != 0 {
		t.Fatalf("unexpected replay %v %v", orders, err)
	}
	for _, kept := range left {
		if _, err := j.Forget(t.Context(), f.app, "acme", kept.Device); err != nil {
			t.Fatal(err)
		}
	}
	if remaining, err := j.read("acme"); err != nil || len(remaining) != 0 {
		t.Fatalf("would delete after undo: %v %v", remaining, err)
	}
}

// A deletion of several parts shares one group ID in the journal. If one part
// stays alive after a restore, every part of that deletion is forgotten together,
// even when the other parts are absent from the restored backup.
func TestIntegrationJournalGroupForgetsTogether(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.boss()
	j := Journal{Dir: t.TempDir()}
	f.device("acme", "whole", "active", false, 0, nil)
	for _, part := range []string{"part1", "part2"} {
		f.device("acme", part, "merged", false, 0, "whole")
		f.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', $1, 'whole', now())`, part)
	}
	o := Order{Org: "acme", Device: "whole", How: ByHand, By: "boss"}
	if why := f.delete(o); why != "" {
		t.Fatal(why)
	}
	f.super("CREATE TABLE unrecorded AS TABLE deleted_devices")
	if stays, err := j.Write(t.Context(), f.app, "acme", "whole"); err != nil || !stays {
		t.Fatalf("stays=%v err=%v", stays, err)
	}
	text, err := os.ReadFile(filepath.Join(j.Dir, "acme"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(text), "@group ") {
		t.Fatalf("expected @group in multi-part journal:\n%s", text)
	}
	for _, id := range []string{"whole", "part1", "part2"} {
		if !legacyHas(t, j, id) {
			t.Errorf("legacy reader missed %s after grouped write", id)
		}
	}
	// Restore a backup that only has part1 (whole and part2 absent).
	f.super("DELETE FROM deleted_devices")
	f.device("acme", "part1", "active", false, 0, nil)
	also, err := j.Forget(t.Context(), f.app, "acme", "part1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(also, ",") != "part2,whole" {
		t.Errorf("also forgotten = %v, want [part2 whole]", also)
	}
	if remaining, err := j.read("acme"); err != nil || len(remaining) != 0 {
		t.Fatalf("expected empty journal after group forget, got %v (%v)", remaining, err)
	}
	for _, id := range []string{"whole", "part1", "part2"} {
		if legacyHas(t, j, id) {
			t.Errorf("legacy reader still has %s after group forget", id)
		}
	}
	// An unacknowledged copy of deleted_devices from before Write must not resurrect any part.
	f.super("INSERT INTO deleted_devices SELECT * FROM unrecorded")
	if err := j.CatchUp(t.Context(), f.app, "acme"); err != nil {
		t.Fatal(err)
	}
	if remaining, err := j.read("acme"); err != nil || len(remaining) != 0 {
		t.Fatalf("CatchUp resurrected cancelled group: %v (%v)", remaining, err)
	}
	for _, id := range []string{"whole", "part1", "part2"} {
		if legacyHas(t, j, id) {
			t.Errorf("legacy reader saw %s resurrected by CatchUp", id)
		}
	}
	// Re-deleting the same group later records a fresh group.
	f.super("DELETE FROM deleted_devices; DELETE FROM devices")
	f.device("acme", "whole", "active", false, 0, nil)
	for _, part := range []string{"part1", "part2"} {
		f.device("acme", part, "merged", false, 0, "whole")
		f.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', $1, 'whole', now())`, part)
	}
	if why := f.delete(o); why != "" {
		t.Fatal(why)
	}
	if stays, err := j.Write(t.Context(), f.app, "acme", "whole"); err != nil || !stays {
		t.Fatalf("re-delete stays=%v err=%v", stays, err)
	}
	if notes, err := j.read("acme"); err != nil || len(notes) != 3 {
		t.Fatalf("expected 3 entries after re-delete, got %v (%v)", notes, err)
	}
}

// Old journals without @group lines (plain two-field lines or @key-only lines)
// continue to replay and forget individual entries exactly as before.
func TestIntegrationJournalLegacyWithoutGroup(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	j := Journal{Dir: t.TempDir()}
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	legacy := strings.Join([]string{
		"plain1 " + ts,
		"plain2 " + ts,
		"@key 00000000-0000-4000-8000-000000000001",
		"keyed1 " + ts,
		"@key 00000000-0000-4000-8000-000000000002",
		"keyed2 " + ts,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(j.Dir, "acme"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"plain1", "plain2", "keyed1", "keyed2"} {
		f.device("acme", id, "active", false, 0, nil)
	}
	orders, left, err := j.Again(t.Context(), f.app, "acme")
	if err != nil || len(orders) != 4 || len(left) != 0 {
		t.Fatalf("Again on legacy journal: orders=%d left=%d err=%v", len(orders), len(left), err)
	}
	if also, err := j.Forget(t.Context(), f.app, "acme", "plain1"); err != nil || len(also) != 0 {
		t.Fatalf("Forget(plain1): also=%v err=%v", also, err)
	}
	if also, err := j.Forget(t.Context(), f.app, "acme", "keyed1"); err != nil || len(also) != 0 {
		t.Fatalf("Forget(keyed1): also=%v err=%v", also, err)
	}
	remaining, err := j.read("acme")
	if err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 2 || remaining["plain2"].IsZero() || remaining["keyed2"].IsZero() {
		t.Fatalf("expected only plain2 and keyed2 remaining, got %v", remaining)
	}
}

// Whoever wrote a line may have ended before it was on the disk for sure, and before the journal was marked as one that has to be
// there. A deletion only counts as noted once all of that is done, also if the line is there already.
func TestIntegrationALineThatIsThereAlreadyIsMadeSure(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.boss()
	f.device("acme", "phone", "active", false, 0, nil)
	if why := f.delete(Order{Org: "acme", Device: "phone", How: ByHand, By: "boss"}); why != "" {
		t.Fatal(why)
	}
	j := Journal{Dir: t.TempDir()}
	if _, err := j.Write(t.Context(), f.app, "acme", "phone"); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(j.Dir, "acme")
	if err := os.Remove(name + ".required"); err != nil {
		t.Fatal(err)
	}
	f.super(`UPDATE deleted_devices SET recorded_at = NULL`)
	if err := j.CatchUp(t.Context(), f.app, "acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(name + ".required"); err != nil {
		t.Errorf("it counts as noted, and nothing says that the journal has to be there: %v", err)
	}
	text, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(text), "phone "); n != 1 {
		t.Errorf("the phone is in there %d times", n)
	}
}
