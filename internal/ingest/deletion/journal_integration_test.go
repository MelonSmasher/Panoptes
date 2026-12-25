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
	if err := j.Forget(t.Context(), f.app, "acme", "a"); err != nil {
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
		if err := j.Forget(t.Context(), f.app, "acme", kept.Device); err != nil {
			t.Fatal(err)
		}
	}
	if remaining, err := j.read("acme"); err != nil || len(remaining) != 0 {
		t.Fatalf("would delete after undo: %v %v", remaining, err)
	}
}
