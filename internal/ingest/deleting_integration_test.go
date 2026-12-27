//go:build integration

package ingest

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Old devices go by themselves once somebody has set how long they're kept, and not before.
func TestIntegrationOldDevicesGoByThemselves(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	i := w.ingest(t, Config{})
	for id, days := range map[string]int{"old": 731, "older": 900, "young": 700, "tagged": 900} {
		w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
			SELECT 'acme', $1, 1, 'mac', 'retired', at, false, at, at, at FROM (SELECT now() - $2::integer * interval '1 day' AS at) x`, id, days)
	}
	w.exec(t, `INSERT INTO device_tags (org_id, device_id, tag) VALUES ('acme', 'tagged', 'spare')`)
	w.exec(t, `INSERT INTO watched_days (org_id, site_id, day, hours) SELECT 'acme', 'hq', (now() AT TIME ZONE 'UTC')::date - n, 63 FROM generate_series(0, 1500) n`)
	w.exec(t, `UPDATE devices SET site_id='hq',site_at=last_seen WHERE org_id='acme' AND site_id IS NULL`)
	w.exec(t, `INSERT INTO network_watches(org_id,site_id,day,address_space_id,network)
 SELECT org_id,site_id,day,'lan','192.0.2.0/24' FROM watched_days ON CONFLICT DO NOTHING`)
	w.exec(t, `INSERT INTO bindings(org_id,binding_id,address_space_id,ip,device_id,generation,opened_at,closed_at,close_reason,last_observed,source_interval,relevant_until)
 SELECT org_id,'old-'||device_id,'lan','192.0.2.90',device_id,1,last_seen,last_seen,'absent',last_seen,'5 minutes',last_seen FROM devices WHERE org_id='acme'`)
	left := func(what string, want ...string) {
		t.Helper()
		if err := i.deleteOld(t.Context(), "acme", time.Now()); err != nil {
			t.Fatal(err)
		}
		w.want(t, what, `SELECT device_id AS a FROM devices ORDER BY 1`, want...)
	}
	// People were told a week ago, whatever is changed, and there was no run lately.
	told := func() {
		t.Helper()
		w.exec(t, `INSERT INTO deletion_state (org_id, announced_at) VALUES ('acme', now() - interval '8 days') ON CONFLICT (org_id) DO UPDATE SET announced_at = EXCLUDED.announced_at, ran_at = NULL`)
	}
	left("before it's set", "old", "older", "tagged", "young")
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, now())`)
	left("when only administrators can", "old", "older", "tagged", "young")
	w.exec(t, `UPDATE deletion_settings SET by_age = true, by_hand = false, kept_days = 800`)
	told()
	// A newer database can remain after the program goes back a version.
	owner := d.Owner(t)
	if _, err := owner.Exec(t.Context(), `INSERT INTO device_stores (table_name, fate, place, condition, changes)
		VALUES ('future_devices', 'goes', 0, 'true', '')`); err != nil {
		t.Fatal(err)
	}
	if err := i.tick(t.Context(), time.Now(), []step{i.deleteOld, i.sweepDeleted}); err != nil {
		t.Errorf("hourly work would repeat next tick: %v", err)
	}
	w.want(t, "nothing deleted", `SELECT device_id AS a FROM devices ORDER BY 1`, "old", "older", "tagged", "young")
	if _, err := i.delete(t.Context(), "acme", []deletion.Order{{Org: "acme", Device: "older", How: deletion.Again}}, nil); !errors.Is(err, deletion.ErrLists) {
		t.Errorf("restore continued with an unknown table: %v", err)
	}
	if _, err := owner.Exec(t.Context(), `DELETE FROM device_stores WHERE table_name = 'future_devices'`); err != nil {
		t.Fatal(err)
	}
	told()
	left("after 800 days", "old", "tagged", "young")
	w.exec(t, `UPDATE deletion_settings SET kept_days = 730`)
	told()
	left("after 2 years", "tagged", "young")
	w.want(t, "how", `SELECT how, deleted_by FROM deleted_devices GROUP BY 1, 2`, "age -")
}

// What people have deleted stays deleted, also after a restore of a backup from before that. Their IDs are in a directory that
// the restore doesn't touch.
func TestIntegrationARestoreBringsNobodyBack(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w, dir := newWorldOn(t, d), t.TempDir()
	i := w.ingest(t, Config{Deletions: dir})
	w.exec(t, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
	device := func(id string) {
		w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', $1, 1, 'mac', 'active', now(), false, now(), now(), now())`, id)
	}
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, now())`)
	device("bad")
	device("good")
	if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
		_, err := deletion.Delete(t.Context(), tx, deletion.Order{Org: "acme", Device: "bad", How: deletion.ByHand, By: "u1"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	look := func(what string, want ...string) {
		t.Helper()
		if err := i.deleteAgain(t.Context(), "acme", time.Now()); err != nil {
			t.Fatal(err)
		}
		w.want(t, what, `SELECT device_id AS a FROM devices ORDER BY 1`, want...)
	}
	look("on the day itself", "good")
	text, err := os.ReadFile(filepath.Join(dir, "acme"))
	if err != nil || strings.Count(string(text), "\n") != 3 || !strings.HasPrefix(string(text), "\n@key ") || !strings.Contains(string(text), "\nbad 20") {
		t.Fatalf("the journal says %q (%v)", text, err)
	}

	// A disk that was full can leave half a line, and that line says nothing.
	if err := os.WriteFile(filepath.Join(dir, "acme"), append(text, "good 20"...), 0o600); err != nil {
		t.Fatal(err)
	}
	// It doesn't matter for that whether administrators can still delete devices: this one was.
	w.exec(t, `DELETE FROM deletion_settings`)
	// The restore: the database is as it was before.
	owner := d.Owner(t)
	for _, sql := range []string{`DELETE FROM deleted_devices`, `DELETE FROM deleted_macs`, `INSERT INTO restores (org_id, restored_at, backup_from) VALUES ('acme', now() + interval '1 minute', now() - interval '1 day')`} {
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	device("bad")
	look("after the restore", "good")
	w.want(t, "how", `SELECT device_id, how FROM deleted_devices`, "again bad")
}

// A backup can be from when another device was a part of the deleted one. Somebody has undone that since, and nobody has ever
// deleted that other one. So after the restore, neither is deleted by itself, and the log says so, once.
func TestIntegrationARestoreWithAnotherPart(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		// merged are pairs of a part and its whole, as the backup has them.
		merged [][2]string
		// parted are pairs of which one had something that's the other's now, as the backup has them.
		parted [][2]string
		// journal has what was deleted.
		journal, want []string
		says          int
	}{
		{"it's the same", [][2]string{{"part", "whole"}}, nil, []string{"whole", "part"}, []string{"other"}, 0},
		{"the part was set free later", [][2]string{{"part", "whole"}}, nil, []string{"whole"}, []string{"other", "part", "whole"}, 1},
		{"it became a part later", nil, nil, []string{"whole", "part"}, []string{"other"}, 0},
		{"it was a part of another one", [][2]string{{"whole", "other"}}, nil, []string{"whole", "part"}, []string{"other", "whole"}, 1},
		// Somebody had restored an older backup, deleted the device there, and restores the newer one now.
		{"it had got something from another one", nil, [][2]string{{"whole", "other"}}, []string{"whole", "part"}, []string{"other", "whole"}, 1},
		{"it had got something from one that's deleted too", nil, [][2]string{{"whole", "part"}}, []string{"whole", "part"}, []string{"other"}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			d := dbtest.New(t)
			w, dir := newWorldOn(t, d), t.TempDir()
			i := w.ingest(t, Config{Deletions: dir})
			var log strings.Builder
			i.log = slog.New(slog.NewTextHandler(&log, nil))
			var lines strings.Builder
			for _, id := range c.journal {
				lines.WriteString(id + " " + time.Now().UTC().Format(time.RFC3339Nano) + "\n")
			}
			if err := os.WriteFile(filepath.Join(dir, "acme"), []byte(lines.String()), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"whole", "part", "other"} {
				w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', $1, 1, 'mac', 'active', now(), false, now(), now(), now())`, id)
			}
			for _, m := range c.merged {
				w.exec(t, `UPDATE devices SET status = 'merged', merged_into = $2 WHERE device_id = $1`, m[0], m[1])
				w.exec(t, `INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', $1, $2, now())`, m[0], m[1])
			}
			for _, m := range c.parted {
				w.exec(t, `INSERT INTO parted_devices (org_id, device_id, other_device_id) VALUES ('acme', $1, $2), ('acme', $2, $1)`, m[0], m[1])
			}
			if _, err := d.Owner(t).Exec(t.Context(), `INSERT INTO restores (org_id, restored_at, backup_from) VALUES ('acme', now() + interval '1 minute', now() - interval '1 day')`); err != nil {
				t.Fatal(err)
			}
			for range 3 {
				if err := i.deleteAgain(t.Context(), "acme", time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			w.want(t, "who's left", `SELECT device_id AS a FROM devices ORDER BY 1`, c.want...)
			if n := strings.Count(log.String(), "a restore has brought back"); n != c.says {
				t.Errorf("the log says it %d times, want %d:\n%s", n, c.says, log.String())
			}
			// People have been told that it stays, so it also does once what kept it is over.
			w.exec(t, `DELETE FROM device_aliases`)
			w.exec(t, `UPDATE devices SET status = 'active', merged_into = NULL`)
			if err := i.deleteAgain(t.Context(), "acme", time.Now()); err != nil {
				t.Fatal(err)
			}
			w.want(t, "who's left once nobody is a part of anybody", `SELECT device_id AS a FROM devices ORDER BY 1`, c.want...)
		})
	}
}

// Each hour in which all eyes at a site are heard of is noted down for that site. One that was revoked doesn't matter any more.
func TestIntegrationWhoWasWatching(t *testing.T) {
	t.Parallel()
	w := newWorldOn(t, dbtest.New(t))
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'barn', 'Barn', 'lan')`)
	w.exec(t, `INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'north', 'barn', 'North', 'lan')`)
	at := time.Date(2026, 12, 1, 3, 30, 0, 0, time.UTC)
	heard := func(eye string, until time.Time) {
		w.exec(t, `INSERT INTO eye_reception (org_id, eye_id, last_received, heard_since, heard_until) VALUES ('acme', $1, $2, $2, $2) ON CONFLICT (org_id, eye_id) DO UPDATE SET heard_until = $2`, eye, until)
	}
	note := func(at time.Time) {
		t.Helper()
		if err := i.noteWatched(t.Context(), "acme", at); err != nil {
			t.Fatal(err)
		}
	}
	key := func(eye, letter string, revoked any) {
		w.exec(t, `INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at, revoked_at) VALUES ('acme', $1, 'U' || repeat($2, 55), 'X' || repeat($2, 55), $3, $4)`, eye, letter, at.AddDate(0, 0, -9), revoked)
	}
	key("east", "A", nil)
	key("west", "B", at.AddDate(0, 0, -1)) // it's at the same site
	key("north", "C", nil)
	heard("east", at.Add(-time.Minute))
	heard("north", at.Add(-2*time.Hour)) // it's offline
	note(at)
	note(at.Add(time.Minute)) // twice in an hour is once
	heard("east", at.Add(5*time.Hour))
	note(at.Add(5 * time.Hour))
	// A second eye there is broken. It can have had a network that the first one doesn't see.
	w.exec(t, `UPDATE eye_keys SET revoked_at = NULL WHERE eye_id = 'west'`)
	heard("east", at.Add(7*time.Hour))
	heard("west", at.Add(5*time.Hour))
	note(at.Add(7 * time.Hour))
	w.want(t, "the hours", `SELECT site_id AS a, day::text AS b, hours::bit(24)::text AS c FROM watched_days`, "hq 2026-12-01 "+strings.Repeat("0", 15)+"100001000")
}

// If the clock was ahead at an earlier restore, this one is the newest all the same. Otherwise, nobody would see that there was one.
func TestIntegrationARestoreIsTheNewestOne(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	newWorldOn(t, d)
	owner, dir := d.Owner(t), t.TempDir()
	if _, err := owner.Exec(t.Context(), `INSERT INTO restores (org_id, restored_at, backup_from) VALUES ('acme', now() + interval '1 day', now())`); err != nil {
		t.Fatal(err)
	}
	const id = "00000000-0000-4000-9000-000000000009"
	if err := Restore(t.Context(), owner, dir, time.Now().Add(-time.Hour), id, time.Time{}, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	var newest string
	if err := owner.QueryRow(t.Context(), `SELECT coalesce(replay_id::text, '') FROM restores ORDER BY restored_at DESC LIMIT 1`).Scan(&newest); err != nil || newest != id {
		t.Errorf("the newest one is %q (%v)", newest, err)
	}
}

func TestIntegrationMaintenanceReplay(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	owner := d.Owner(t)
	ctx := t.Context()
	dir := t.TempDir()
	log := slog.Default()
	run := func() error {
		return Restore(ctx, owner, dir, time.Now().Add(-24*time.Hour), "00000000-0000-4000-9000-000000000001", time.Time{}, log)
	}
	root := func(sql string) {
		t.Helper()
		if _, err := owner.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	root(`CREATE FUNCTION skip_marker() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;
 CREATE TRIGGER skip_marker BEFORE INSERT ON restores FOR EACH ROW EXECUTE FUNCTION skip_marker()`)
	if err := run(); err == nil {
		t.Fatal("missing restore marker was accepted")
	}
	root("DROP TRIGGER skip_marker ON restores")
	w.exec(t, `INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen)
 VALUES('acme','a',1,'mac','active',now(),false,now(),now(),now())`)
	name := filepath.Join(dir, "acme")
	if err := os.WriteFile(name+".required", []byte("journal"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(); err == nil {
		t.Fatal("missing journal was accepted")
	}
	w.want(t, "failed replay", `SELECT count(*) FROM restores WHERE replayed_at IS NOT NULL`, "0")
	if err := os.WriteFile(name, []byte("a "+time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root(`CREATE FUNCTION block_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'forced failure'; END $$;
 CREATE TRIGGER block_delete BEFORE DELETE ON devices FOR EACH ROW EXECUTE FUNCTION block_delete()`)
	if err := run(); err == nil {
		t.Fatal("failed deletion accepted")
	}
	root("DROP TRIGGER block_delete ON devices")
	if err := run(); err != nil {
		t.Fatal(err)
	}
	w.want(t, "one completed replay", `SELECT count(*) FROM restores WHERE replayed_at IS NOT NULL`, "1")
	w.want(t, "gone before admission", `SELECT count(*) FROM devices`, "0")
}

// The clock of the server was a year ahead for an hour. The eye was heard of then, so what's noted of it is from a year that hasn't
// come. If it breaks after that, nobody is watching, and those days mustn't count.
func TestIntegrationABrokenEyeAfterTheClockJumped(t *testing.T) {
	t.Parallel()
	w := newWorldOn(t, dbtest.New(t))
	i := w.ingest(t, Config{})
	at := time.Date(2026, 12, 1, 3, 30, 0, 0, time.UTC)
	w.exec(t, `INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at) VALUES ('acme', 'east', 'U' || repeat('A', 55), 'X' || repeat('A', 55), $1)`, at.AddDate(0, 0, -9))
	hear := func(at time.Time) {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
			return recordReception(t.Context(), tx, origin{org: "acme", site: "hq", eye: "east"}, at, at, 0)
		}); err != nil {
			t.Fatal(err)
		}
	}
	note := func(at time.Time) {
		t.Helper()
		if err := i.noteWatched(t.Context(), "acme", at); err != nil {
			t.Fatal(err)
		}
	}
	const days = `SELECT day::text AS a FROM watched_days ORDER BY 1`
	hear(at.Add(30 * time.Second)) // the bus's clock can be a little ahead of this one
	note(at)
	w.want(t, "before", days, "2026-12-01")
	hear(at.AddDate(1, 0, 0))
	for n := range 30 { // the clock is right again, and the eye is broken
		note(at.AddDate(0, 0, 1+n))
	}
	w.want(t, "after", days, "2026-12-01")
}

func TestIntegrationRestoreKeepsOutOfInterval(t *testing.T) {
	h := newHistory(t, 18)
	h.exec(t, `INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen)
 VALUES('acme','held',1,'mac','active',now(),false,now(),now(),now())`)
	if err := os.WriteFile(filepath.Join(h.dir, "acme"), []byte("held 2001-01-01T00:00:00Z\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Restore(t.Context(), h.super, h.dir, time.Now().Add(-time.Hour), "00000000-0000-4000-9000-000000000003", time.Time{}, h.ingest.log); err != nil {
		t.Fatal(err)
	}
	h.want(t, "kept", `SELECT device_id FROM devices`, "held")
	if !strings.Contains(h.log.String(), "acme/held") {
		t.Fatalf("restore summary: %s", h.log.String())
	}
}

func TestIntegrationRestoreMissingJournalCount(t *testing.T) {
	h := newHistory(t, 19)
	h.root(t, `INSERT INTO deleted_devices(org_id,device_id,version,seen_from,seen_until,was_gear,how,deleted_at,recorded_at,returns,parted)
		SELECT 'acme','old-'||n,1,now(),now(),false,'hand',now(),now(),false,false FROM generate_series(1,2) n`)
	if err := Restore(t.Context(), h.super, h.dir, time.Now().Add(-time.Hour), "00000000-0000-4000-9000-000000000004", time.Time{}, h.ingest.log); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.log.String(), "recorded_deletions=2") {
		t.Fatalf("no count for missing journal: %s", h.log.String())
	}
}

func TestIntegrationRestoreEmptyVolumeBeforeDeletion(t *testing.T) {
	h := newHistory(t, 20)
	if err := Restore(t.Context(), h.super, h.dir, time.Now().Add(-time.Hour), "00000000-0000-4000-9000-000000000005", time.Time{}, h.ingest.log); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.log.String(), "check the deletions volume") || !strings.Contains(h.log.String(), "recorded_deletions=0") {
		t.Fatalf("no warning for an empty volume: %s", h.log.String())
	}
}

// People are told a week before the first ones go, and once a day how many went. Whoever turns it on anew or has devices go sooner has a week
// again, and so do all after a month in which none went.
func TestIntegrationPeopleAreToldBeforeOldDevicesGo(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w, owner := newWorldOn(t, d), d.Owner(t)
	i := w.ingest(t, Config{})
	device := func(id string, unseen int) {
		w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
			SELECT 'acme', $1, 1, 'mac', 'retired', at, false, 'hq', at, at, at, at FROM (SELECT now() - $2::integer * interval '1 day' AS at) x`, id, unseen)
		w.wasThere(t, id)
	}
	w.watched(t, 1500)
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_age, kept_days, set_at) VALUES ('acme', true, 730, now())`)
	run := func() {
		t.Helper()
		if err := i.deleteOld(t.Context(), "acme", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	// later has everything that was noted down happen so much earlier.
	later := func(by string) {
		t.Helper()
		for _, sql := range []string{`UPDATE deletion_state SET announced_at = announced_at - $1::text::interval, ran_at = ran_at - $1::text::interval`, `UPDATE deleted_devices SET deleted_at = deleted_at - $1::text::interval`} {
			if _, err := owner.Exec(t.Context(), sql, by); err != nil {
				t.Fatal(err)
			}
		}
	}
	const devices, told = `SELECT device_id AS a FROM devices ORDER BY 1`, `SELECT type AS a FROM events ORDER BY occurred_at, event_id`

	run()
	w.want(t, "told while there's nothing to delete", told)
	device("old", 800)
	device("next-week", 725)
	device("later", 600)
	run()
	w.want(t, "nobody would get the notice", told)
	w.want(t, "so the week hasn't begun", `SELECT count(*) AS n FROM deletion_state WHERE announced_at IS NOT NULL`, "0")
	w.hears(t)
	w.exec(t, `UPDATE notification_subscriptions SET all_sites = false`)
	run()
	w.want(t, "a channel that only hears of some sites", told)
	w.exec(t, `UPDATE notification_subscriptions SET all_sites = true`)
	run()
	run()
	w.want(t, "told once", told, "deletion.announced")
	if a := w.lastEvent(t, "deletion.announced").GetDeletionAnnounced(); a.GetDevices() != 2 || a.GetKeptDays() != 730 || time.Until(a.GetFrom().AsTime()) < 6*24*time.Hour {
		t.Errorf("people were told %v", a)
	}
	later("6 days 23 hours")
	run()
	w.want(t, "before the week is over", devices, "later", "next-week", "old")
	later("2 hours")
	run()
	w.want(t, "after it", devices, "later", "next-week")
	w.want(t, "the run", `SELECT ran_deleted AS n FROM deletion_state`, "1")
	w.want(t, "told while the day isn't over", told, "deletion.announced")

	// Within the hour, there's no other run.
	device("old-too", 800)
	run()
	w.want(t, "right after a run", devices, "later", "next-week", "old-too")
	later("1 day")
	run()
	run()
	w.want(t, "a day later", devices, "later", "next-week")
	w.want(t, "told of the first day", told, "deletion.announced", "deletion.done")
	if done := w.lastEvent(t, "deletion.done").GetDeletionDone(); done.GetDevices() != 1 {
		t.Errorf("people were told %v", done)
	}

	// Devices go sooner now, and people get another week.
	w.exec(t, `UPDATE deletion_settings SET kept_days = 500`)
	run()
	w.want(t, "right after there are fewer days", devices, "later", "next-week")
	w.want(t, "told again", `SELECT count(*) AS n FROM events WHERE type = 'deletion.announced'`, "2")
	w.exec(t, `UPDATE deletion_settings SET kept_days = 700`)
	w.want(t, "more days change nothing about that", `SELECT count(*) AS n FROM deletion_state WHERE announced_at IS NOT NULL`, "1")
	// A daily message waits while deletion is off, even if the day ends in the meantime.
	w.exec(t, `UPDATE deletion_settings SET by_age = false`)
	later("1 day")
	w.exec(t, `UPDATE deletion_state SET told_until = told_until - 1`)
	run()
	const reports = `SELECT count(*) AS n FROM events WHERE type = 'deletion.done'`
	w.want(t, "no message while off", reports, "1")
	w.exec(t, `UPDATE deletion_settings SET by_age = true`)
	w.want(t, "turned off and on again", `SELECT count(*) AS n FROM deletion_state WHERE announced_at IS NOT NULL`, "0")

	run()
	w.want(t, "the outstanding day", reports, "2")

	// After a month without any, nobody thinks of it any more.
	later("50 days")
	run()
	w.want(t, "after a month", devices, "later", "next-week")
	w.want(t, "told after a month", `SELECT count(*) AS n FROM events WHERE type = 'deletion.announced'`, "4")
	// A clock that was ahead says nothing either.
	w.exec(t, `UPDATE deletion_state SET announced_at = now() + interval '300 days'`)
	run()
	w.want(t, "after a clock that was ahead", `SELECT count(*) AS n FROM events WHERE type = 'deletion.announced'`, "5")
	w.want(t, "after all of that", devices, "later", "next-week")
}

// If Panoptes was away for twelve days, a notice made today mustn't be dated twelve days ago.
func TestIntegrationOldDevicesWaitForTheClock(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	i := w.ingest(t, Config{trusted: inventory.Trusted})
	w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'old', 1, 'mac', 'retired', at, false, 'hq', at, at, at, at FROM (SELECT now() - interval '900 days' AS at) x`)
	w.wasThere(t, "old")
	w.watched(t, 1000)
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_age, set_at) VALUES ('acme', true, now())`)
	w.hears(t)
	if _, err := d.Owner(t).Exec(t.Context(), `UPDATE clock_state SET trusted = (now() AT TIME ZONE 'UTC')::date - 12, watched = 1, skipped = 11`); err != nil {
		t.Fatal(err)
	}
	run := func(at time.Time) {
		t.Helper()
		if err := i.deleteOld(t.Context(), "acme", at); err != nil {
			t.Fatal(err)
		}
	}
	run(time.Now())
	w.want(t, "while the date is doubtful", `SELECT type AS a FROM events`)
	w.exec(t, `SELECT confirm_clock((now() AT TIME ZONE 'UTC')::date)`)
	confirmed := time.Now()
	run(confirmed)
	run(confirmed) // the next run can still have an earlier time than the notice
	w.want(t, "after confirming the date", `SELECT device_id AS a FROM devices`, "old")
	w.want(t, "only one notice", `SELECT type AS a FROM events`, "deletion.announced")
	if from := w.lastEvent(t, "deletion.announced").GetDeletionAnnounced().GetFrom().AsTime(); from.Before(confirmed.Add(deletion.Notice)) {
		t.Errorf("the week ends too soon at %s", from)
	}
}

// A list prepared before somebody changed the settings cannot use the previous week's notice.
func TestIntegrationOldDevicesNeedTheSameNotice(t *testing.T) {
	t.Parallel()
	w := newWorldOn(t, dbtest.New(t))
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'old', 1, 'mac', 'retired', at, false, 'hq', at, at, at, at FROM (SELECT now() - interval '900 days' AS at) x`)
	w.wasThere(t, "old")
	w.watched(t, 1000)
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_age, set_at) VALUES ('acme', true, now())`)
	w.hears(t)
	w.exec(t, `INSERT INTO deletion_state (org_id, announced_at) VALUES ('acme', now() - interval '8 days')`)
	state, err := deletion.StateOf(t.Context(), w.pool, "acme")
	if err != nil || !state.Due(time.Now()) {
		t.Fatal(state, err)
	}
	orders, err := deletion.Old(t.Context(), w.pool, "acme", time.Now(), 1)
	if err != nil || len(orders) != 1 {
		t.Fatal(orders, err)
	}
	w.exec(t, `UPDATE deletion_settings SET by_age = false`)
	w.exec(t, `UPDATE deletion_settings SET by_age = true`)
	if err := i.deleteOld(t.Context(), "acme", time.Now()); err != nil {
		t.Fatal(err)
	}
	w.want(t, "a new notice", `SELECT type AS a FROM events`, "deletion.announced")
	if n, err := i.delete(t.Context(), "acme", orders, state.Announced); err != nil || n != 0 {
		t.Fatalf("an old list deleted %d devices after a new notice: %v", n, err)
	}
	w.want(t, "still here", `SELECT device_id AS a FROM devices`, "old")
}

// Even if a run begins too early, nothing goes before people have had their week. That's for the database to say, whichever of its functions a
// run calls, because the version before doesn't know of the week.
func TestIntegrationTheWeekHoldsForOldDevicesInARun(t *testing.T) {
	t.Parallel()
	w := newWorldOn(t, dbtest.New(t))
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'old', 1, 'mac', 'retired', at, false, 'hq', at, at, at, at FROM (SELECT now() - interval '900 days' AS at) x`)
	w.wasThere(t, "old")
	w.watched(t, 1000)
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_age, set_at) VALUES ('acme', true, now())`)
	w.exec(t, `INSERT INTO deletion_state (org_id, announced_at) VALUES ('acme', now() - interval '6 days')`)
	run := func(want int) {
		t.Helper()
		if n, err := i.delete(t.Context(), "acme", []deletion.Order{{Org: "acme", Device: "old", How: deletion.ByAge}}, w.announced(t)); err != nil || n != want {
			t.Errorf("%d went, want %d (%v)", n, want, err)
		}
	}
	run(0)
	w.want(t, "six days after the notice", `SELECT device_id AS a FROM devices`, "old")
	w.exec(t, `UPDATE deletion_state SET announced_at = now() - interval '8 days'`)
	run(1)
}

// A run ends after its time, and the next one goes on.
func TestIntegrationARunEnds(t *testing.T) {
	t.Parallel()
	w := newWorldOn(t, dbtest.New(t))
	i := w.ingest(t, Config{deleteFor: time.Nanosecond})
	w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'd' || n, 1, 'mac', 'retired', at, false, 'hq', at, at, at, at FROM generate_series(1, 5) n, LATERAL (SELECT now() - interval '900 days' AS at) x`)
	w.wasThere(t, "d1", "d2", "d3", "d4", "d5")
	w.watched(t, 1500)
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_age, set_at) VALUES ('acme', true, now())`)
	w.exec(t, `INSERT INTO deletion_state (org_id, announced_at) VALUES ('acme', now() - interval '8 days')`)
	left := func(what string, want string) {
		t.Helper()
		if err := i.deleteOld(t.Context(), "acme", time.Now()); err != nil {
			t.Fatal(err)
		}
		w.want(t, what, `SELECT count(*) AS n FROM devices`, want)
		w.exec(t, `UPDATE deletion_state SET ran_at = ran_at - interval '1 hour'`)
	}
	left("without any time", "5")
	i.cfg.deleteFor = time.Minute
	left("with a minute", "0")
}

// An eye that isn't heard may have seen a device that came back, and nobody knows yet. So nothing goes at its site. People are told of what
// goes elsewhere, and that others wait. Those have a week of their own once somebody looks there again.
func TestIntegrationASilentEyeHoldsUpItsSite(t *testing.T) {
	t.Parallel()
	w := newWorldOn(t, dbtest.New(t))
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'barn', 'Barn', 'lan')`)
	w.exec(t, `INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'north', 'barn', 'North', 'lan')`)
	w.exec(t, `INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at) VALUES ('acme', 'east', 'U' || repeat('A', 55), 'X' || repeat('A', 55), now()), ('acme', 'north', 'U' || repeat('B', 55), 'X' || repeat('B', 55), now())`)
	heard := func(eye, ago string) {
		w.exec(t, `INSERT INTO eye_reception (org_id, eye_id, last_received, heard_since, heard_until) SELECT 'acme', $1, at, now() - interval '1 day', at FROM (SELECT now() - $2::text::interval AS at) x ON CONFLICT (org_id, eye_id) DO UPDATE SET heard_until = EXCLUDED.heard_until`, eye, ago)
	}
	device := func(id, site string) {
		w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
			SELECT 'acme', $1, 1, 'mac', 'retired', at, false, $2, at, at, at, at FROM (SELECT now() - interval '900 days' AS at) x`, id, site)
		w.wasThere(t, id)
	}
	device("in-the-barn", "barn")
	w.exec(t, `INSERT INTO watched_days (org_id, site_id, day, hours) SELECT 'acme', s, (now() AT TIME ZONE 'UTC')::date - n, 63 FROM unnest('{hq,barn}'::text[]) s, generate_series(0, 1000) n`)
	w.exec(t, `INSERT INTO network_watches (org_id, site_id, day, address_space_id, network) SELECT org_id, site_id, day, 'lan', '192.0.2.0/24' FROM watched_days`)
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_age, set_at) VALUES ('acme', true, now())`)
	w.hears(t)
	run := func() {
		t.Helper()
		if err := i.deleteOld(t.Context(), "acme", time.Now()); err != nil {
			t.Fatal(err)
		}
		w.exec(t, `UPDATE deletion_state SET ran_at = NULL`)
	}
	const devices, told = `SELECT device_id AS a FROM devices ORDER BY 1`, `SELECT type AS a FROM events ORDER BY occurred_at, event_id`
	heard("east", "1 minute")
	heard("north", "2 hours")
	run()
	w.want(t, "no notice about devices that won't go", told)
	device("at-hq", "hq")
	run()
	w.want(t, "a notice about the other", told, "deletion.announced")
	counts := func(devices, waiting uint64) {
		t.Helper()
		if a := w.lastEvent(t, "deletion.announced").GetDeletionAnnounced(); a.GetDevices() != devices || a.GetWaiting() != waiting {
			t.Errorf("people were told of %d devices, and that %d wait, want %d and %d", a.GetDevices(), a.GetWaiting(), devices, waiting)
		}
	}
	counts(1, 1)
	w.exec(t, `UPDATE deletion_state SET announced_at = now() - interval '8 days'`)
	run()
	w.want(t, "while the barn's eye is silent", devices, "in-the-barn")
	// The version before doesn't leave it out by itself.
	refused := func(what string) {
		t.Helper()
		if n, err := i.delete(t.Context(), "acme", []deletion.Order{{Org: "acme", Device: "in-the-barn", How: deletion.ByAge}}, w.announced(t)); err != nil || n != 0 {
			t.Errorf("%s, %d went (%v)", what, n, err)
		}
		w.want(t, what, devices, "in-the-barn")
	}
	refused("while the eye was silent")
	heard("north", "-1 year")
	run()
	refused("heard by a clock that was ahead")

	// Once it's back, or was revoked, people are told of those that waited, and have a week.
	w.exec(t, `UPDATE eye_keys SET revoked_at = now() WHERE eye_id = 'north'`)
	w.exec(t, `DELETE FROM watched_days WHERE site_id = 'barn' AND day > (now() AT TIME ZONE 'UTC')::date - 2`)
	run()
	refused("after the eye was revoked, and nobody looks")
	w.want(t, "no notice while nobody looks", told, "deletion.announced")
	w.exec(t, `UPDATE eye_keys SET revoked_at = NULL WHERE eye_id = 'north'`)
	heard("north", "1 minute")
	w.exec(t, `INSERT INTO watched_days (org_id, site_id, day, hours) VALUES ('acme', 'barn', (now() AT TIME ZONE 'UTC')::date, 63)`)
	refused("before anybody was told")
	run()
	run()
	w.want(t, "one notice of its own", told, "deletion.announced", "deletion.announced")
	counts(1, 0)
	refused("right after its notice")
	w.exec(t, `UPDATE deletion_held SET told_at = now() - interval '6 days 23 hours'`)
	run()
	refused("before its week is over")
	w.exec(t, `UPDATE deletion_held SET told_at = now() - interval '7 days 1 hour'`)
	run()
	w.want(t, "after its week", devices)
	w.want(t, "nobody waits", `SELECT device_id AS a FROM deletion_held`)
}

// A DHCP server and a sign-in still know two old devices that nobody sees. Once that's over, by itself or because somebody deletes the server,
// people are told of them, and have a week.
func TestIntegrationOldDevicesWhoseSignsOfLifeEnd(t *testing.T) {
	t.Parallel()
	w := newWorldOn(t, dbtest.New(t))
	i := w.ingest(t, Config{})
	device := func(id, mac string) {
		w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
			SELECT 'acme', $1, 1, 'mac', 'retired', at, false, 'hq', at, at, at, at FROM (SELECT now() - interval '900 days' AS at) x`, id)
		w.exec(t, `INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, mac, id)
		w.wasThere(t, id)
	}
	lease := func(ip, mac string) {
		w.exec(t, `INSERT INTO dhcp_leases (org_id, server_id, ip, mac, state, confirmed_at) VALUES ('acme', 'dhcp', $1::text::inet, $2::text::macaddr, 'active', now())`, ip, mac)
	}
	w.exec(t, `INSERT INTO lease_servers (org_id, server_id, name, address_space_id) VALUES ('acme', 'dhcp', 'DHCP', 'lan')`)
	w.exec(t, `INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'nps', 'NPS', 'x')`)
	device("old", "00:00:5e:00:53:01")
	device("laptop", "00:00:5e:00:53:02")
	device("phone", "00:00:5e:00:53:03")
	w.exec(t, `INSERT INTO signin_seen (org_id, server_id, mac, kind, identity_key, account, first_at, last_at, whole, policies) VALUES ('acme', 'nps', '00:00:5e:00:53:02', 'computer', 'k', 'laptop$', now(), now(), true, '{}')`)
	lease("192.0.2.103", "00:00:5e:00:53:03")
	w.watched(t, 1000)
	w.hears(t)
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_age, set_at) VALUES ('acme', true, now())`)
	run := func() {
		t.Helper()
		if err := i.deleteOld(t.Context(), "acme", time.Now()); err != nil {
			t.Fatal(err)
		}
		w.exec(t, `UPDATE deletion_state SET ran_at = NULL`)
	}
	const devices, waits, told = `SELECT device_id AS a FROM devices ORDER BY 1`, `SELECT device_id AS a FROM deletion_held WHERE told_at IS NULL ORDER BY 1`, `SELECT count(*) AS n FROM events WHERE type = 'deletion.announced'`
	run()
	if a := w.lastEvent(t, "deletion.announced").GetDeletionAnnounced(); a.GetDevices() != 1 || a.GetWaiting() != 0 {
		t.Errorf("people were told %v, and somebody looks at all of their networks", a)
	}
	w.want(t, "whom the notice didn't count", waits, "laptop", "phone")
	device("tablet", "00:00:5e:00:53:04") // it only gets this old after the notice
	lease("192.0.2.104", "00:00:5e:00:53:04")
	w.exec(t, `UPDATE deletion_state SET announced_at = now() - interval '8 days'`)
	run()
	w.want(t, "after the week", devices, "laptop", "phone", "tablet")
	w.want(t, "who waits then", waits, "laptop", "phone", "tablet")

	w.exec(t, `DELETE FROM signin_servers`)
	run()
	w.want(t, "right after somebody deleted the server", devices, "laptop", "phone", "tablet")
	w.want(t, "a notice about that one", told, "2")
	w.exec(t, `UPDATE dhcp_leases SET confirmed_at = now() - interval '31 days'`)
	run()
	w.want(t, "a month after the last lease", devices, "laptop", "phone", "tablet")
	w.want(t, "a notice about those two", told, "3")
	if a := w.lastEvent(t, "deletion.announced").GetDeletionAnnounced(); a.GetDevices() != 2 {
		t.Errorf("people were told %v, want 2 devices", a)
	}
	w.exec(t, `UPDATE deletion_held SET told_at = now() - interval '8 days'`)
	run()
	w.want(t, "a week after those", devices)
	w.want(t, "no other notice", told, "3")
}

// An old device stays for a month because of an alert. Once that's over, people are told of it, and it has a week. That's so whether the alert was there
// when the notice went out, or came later.
func TestIntegrationOldDevicesWhoseAlertsEnd(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	i := w.ingest(t, Config{})
	alert := func(id string) {
		w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
			SELECT 'acme', $1, 1, 'mac', 'retired', at, false, 'hq', at, at, at, at FROM (SELECT now() - interval '900 days' AS at) x`, id)
		w.wasThere(t, id)
		w.exec(t, `INSERT INTO alerts (org_id, alert_id, type, created_at, content, trigger) VALUES ('acme', $1, 'alert', now(), json_build_object('event', json_build_object('device', json_build_object('id', $1::text))), 'new_device')`, id)
	}
	alert("before")
	alert("old")
	owner := d.Owner(t)
	if _, err := owner.Exec(t.Context(), `DELETE FROM alerts WHERE alert_id = 'old'`); err != nil {
		t.Fatal(err)
	}
	w.watched(t, 1000)
	w.hears(t)
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_age, set_at) VALUES ('acme', true, now())`)
	run := func() {
		t.Helper()
		if err := i.deleteOld(t.Context(), "acme", time.Now()); err != nil {
			t.Fatal(err)
		}
		w.exec(t, `UPDATE deletion_state SET ran_at = NULL`)
	}
	const devices, told = `SELECT device_id AS a FROM devices ORDER BY 1`, `SELECT count(*) AS n FROM events WHERE type = 'deletion.announced'`
	run()
	if a := w.lastEvent(t, "deletion.announced").GetDeletionAnnounced(); a.GetDevices() != 1 || a.GetWaiting() != 0 {
		t.Errorf("people were told %v, want 1 device", a)
	}
	alert("later")
	w.exec(t, `UPDATE deletion_state SET announced_at = now() - interval '8 days'`)
	run()
	w.want(t, "after the week", devices, "before", "later")
	if _, err := owner.Exec(t.Context(), `UPDATE alerts SET created_at = now() - interval '31 days'`); err != nil {
		t.Fatal(err)
	}
	run()
	w.want(t, "a month after the alerts", devices, "before", "later")
	w.want(t, "a notice of their own", told, "2")
	if a := w.lastEvent(t, "deletion.announced").GetDeletionAnnounced(); a.GetDevices() != 2 {
		t.Errorf("people were told %v, want 2 devices", a)
	}
	w.exec(t, `UPDATE deletion_held SET told_at = now() - interval '8 days'`)
	run()
	w.want(t, "a week after that", devices)
}

// A site's days only count if all eyes that look at it were heard, whichever site they're at. One without an eye of its own counts too.
func TestIntegrationWatchingAnotherSite(t *testing.T) {
	t.Parallel()
	w := newWorldOn(t, dbtest.New(t))
	i := w.ingest(t, Config{})
	at := time.Date(2026, 12, 1, 3, 30, 0, 0, time.UTC)
	w.exec(t, `INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'barn', 'Barn', 'lan'), ('acme', 'shed', 'Shed', 'lan'), ('acme', 'mast', 'Mast', 'lan')`)
	w.exec(t, `INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'north', 'barn', 'North', 'lan')`)
	w.exec(t, `INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at) VALUES ('acme', 'east', 'U' || repeat('A', 55), 'X' || repeat('A', 55), $1), ('acme', 'north', 'U' || repeat('B', 55), 'X' || repeat('B', 55), $1)`, at.AddDate(0, 0, -9))
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'to-barn', 'barn', 'lan', 'east', 'attached', '203.0.113.0/25', 'vlan40'), ('acme', 'to-shed', 'shed', 'lan', 'east', 'attached', '203.0.113.128/25', 'vlan50')`)
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES ('acme', 'sw', 'sw', '203.0.113.130', 'mast', 'lan', 'north')`)
	note := func(at time.Time, eyes ...string) {
		t.Helper()
		for _, eye := range eyes {
			w.exec(t, `INSERT INTO eye_reception (org_id, eye_id, last_received, heard_since, heard_until) VALUES ('acme', $1, $2, $2, $2) ON CONFLICT (org_id, eye_id) DO UPDATE SET heard_until = $2`, eye, at)
		}
		if err := i.noteWatched(t.Context(), "acme", at); err != nil {
			t.Fatal(err)
		}
	}
	note(at, "east", "north")
	note(at.AddDate(0, 0, 1), "north") // east is silent, and looks at the barn too
	note(at.AddDate(0, 0, 2), "east")
	w.want(t, "the days", `SELECT site_id AS a, string_agg(day::text, ' ' ORDER BY day) AS b FROM watched_days GROUP BY 1 ORDER BY 1`,
		"barn 2026-12-01", "hq 2026-12-01 2026-12-03", "mast 2026-12-01 2026-12-02", "shed 2026-12-01 2026-12-03")
}

// announced is when people had the notice that holds now.
func (w *world) announced(t testing.TB) *time.Time {
	t.Helper()
	state, err := deletion.StateOf(t.Context(), w.pool, "acme")
	if err != nil {
		t.Fatal(err)
	}
	return state.Announced
}

// Three devices can't be deleted, whatever the reason, and they're the oldest ones. The others still go: at the latest in the next run,
// which leaves those three alone for a day.
func TestIntegrationDevicesThatCantBeDeletedStopNobody(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', x.id, 1, 'mac', 'retired', at, false, 'hq', at, at, at, at FROM (VALUES ('stuck-1', 950), ('fine-1', 949), ('stuck-2', 940), ('stuck-3', 930), ('stuck-4', 920), ('fine-2', 900)) x (id, days), LATERAL (SELECT now() - x.days * interval '1 day' AS at) y`)
	w.wasThere(t, "stuck-1", "stuck-2", "stuck-3", "stuck-4", "fine-1", "fine-2")
	w.watched(t, 1000)
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_age, set_at) VALUES ('acme', true, now())`)
	w.exec(t, `INSERT INTO deletion_state (org_id, announced_at) VALUES ('acme', now() - interval '8 days')`)
	if _, err := d.Owner(t).Exec(t.Context(), `CREATE FUNCTION stuck() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION '% is stuck', OLD.device_id; END $$;
		CREATE TRIGGER stuck BEFORE DELETE ON devices FOR EACH ROW WHEN (OLD.device_id LIKE 'stuck%') EXECUTE FUNCTION stuck()`); err != nil {
		t.Fatal(err)
	}
	const devices = `SELECT device_id AS a FROM devices ORDER BY 1`
	run := func(fails string) {
		t.Helper()
		if err := i.deleteOld(t.Context(), "acme", time.Now()); fails == "" && err != nil || fails != "" && (err == nil || !strings.Contains(err.Error(), fails)) {
			t.Fatalf("the run says %v, want something with %q", err, fails)
		}
		w.exec(t, `UPDATE deletion_state SET ran_at = ran_at - interval '1 hour'`)
	}
	run("stuck-4 is stuck") // one that went in between says that it isn't the same for all
	w.want(t, "after the first run", devices, "fine-2", "stuck-1", "stuck-2", "stuck-3", "stuck-4")
	run("")
	w.want(t, "after the second one", devices, "stuck-1", "stuck-2", "stuck-3", "stuck-4")
	for id := range i.failed["acme"] {
		i.failed["acme"][id] = time.Now().Add(-25 * time.Hour)
	}
	if _, err := d.Owner(t).Exec(t.Context(), `DROP TRIGGER stuck ON devices`); err != nil {
		t.Fatal(err)
	}
	run("")
	w.want(t, "they're tried again a day later", devices)
}

// Devices went by age before anybody was told of it. The first report isn't one for each day since.
func TestIntegrationNoReportsOfLongAgo(t *testing.T) {
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	sqlDB := stdlib.OpenDBFromPool(d.Owner(t))
	defer func() { _ = sqlDB.Close() }()
	list, err := fs.Glob(db.Migrations(), "*_ingest_notice_enforced.sql")
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	version, err := goose.NumericComponent(list[0])
	if err != nil {
		t.Fatal(err)
	}
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.DownTo(t.Context(), version-1); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Owner(t).Exec(t.Context(), `INSERT INTO deleted_devices (org_id, device_id, version, seen_from, seen_until, was_gear, how, deleted_at, returns, parted)
		SELECT 'acme', 'old-' || n, 1, now(), now(), false, 'age', now() - n * interval '1 day', false, false FROM generate_series(1, 40) n`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_age, set_at) VALUES ('acme', true, now())`)
	if err := w.ingest(t, Config{}).deleteOld(t.Context(), "acme", time.Now()); err != nil {
		t.Fatal(err)
	}
	w.want(t, "reports", `SELECT type AS a FROM events`)
}

// hears has a channel get the notices.
func (w *world) hears(t testing.TB) {
	t.Helper()
	w.exec(t, `INSERT INTO notification_channels (org_id, channel_id, name, kind, config) VALUES ('acme', 'hook', 'Hook', 'webhook', '{}')`)
	w.exec(t, `INSERT INTO notification_subscriptions (org_id, trigger, channel_id, all_sites) VALUES ('acme', 'eye_offline', 'hook', true)`)
}

// wasThere gives devices the address that they had when they were last seen. Without one, nobody knows whether anybody was watching them.
func (w *world) wasThere(t testing.TB, ids ...string) {
	t.Helper()
	w.exec(t, `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, closed_at, close_reason, last_observed, source_interval, relevant_until)
		SELECT org_id, 'was-' || device_id, 'lan', '192.0.2.90', device_id, 1, last_seen, last_seen, 'absent', last_seen, '5 minutes', last_seen FROM devices WHERE device_id = ANY ($1)`, ids)
}

// watched says that eyes were watching at hq on so many days until today, and looked at 192.0.2.0/24.
func (w *world) watched(t testing.TB, days int) {
	t.Helper()
	w.exec(t, `INSERT INTO watched_days (org_id, site_id, day, hours) SELECT 'acme', 'hq', (now() AT TIME ZONE 'UTC')::date - n, 63 FROM generate_series(0, $1::integer) n`, days)
	w.exec(t, `INSERT INTO network_watches (org_id, site_id, day, address_space_id, network) SELECT org_id, site_id, day, 'lan', '192.0.2.0/24' FROM watched_days ON CONFLICT DO NOTHING`)
}

// What was deleted together goes together, or stays together, whichever of them is asked about first. The same goes for two devices
// of which one has had something of the other. Everything else that somebody had deleted still goes.
func TestIntegrationARestoreKeepsAllOrNone(t *testing.T) {
	h := newHistory(t, 21)
	devices := []string{"a1", "a2", "b1", "b2", "c", "d1", "d2"}
	for _, id := range devices {
		h.exec(t, `INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen)
			VALUES('acme',$1,1,'mac','active',now(),false,now(),now(),now())`, id)
	}
	// The first device would lose its choice and its open try if the second one's refusal only undid the deletion itself.
	h.exec(t, `INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:00:5e:00:53:01', 'a1')`)
	h.exec(t, `INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id) VALUES ('acme', 'gear', 'lan', '192.0.2.0/24', 'hq')`)
	h.exec(t, `INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'l', 'Gear', 'x', 'v3', 'reader', 'sha256', 'aes128')`)
	h.exec(t, `INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, wanted, chosen_at, chosen_by)
		VALUES ('acme', 'gear', '00:00:5e:00:53:01', '192.0.2.1', '00:00:5e:00:53:01', 'read', now(), 'admin')`)
	h.exec(t, `INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, mac, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at)
		VALUES ('acme', 'try-a1', 'gear', 'lan', '192.0.2.1', '00:00:5e:00:53:01', 'east', 'l', now(), 'engine', true, 'trying', now())`)
	// Somebody has set up a2, b1 and d2 to be read since. So those three have to stay.
	for n, id := range []string{"a2", "b1", "d2"} {
		h.exec(t, `INSERT INTO infrastructure_devices(org_id,infrastructure_device_id,name,address,site_id,address_space_id,poller_eye_id,device_id)
			VALUES('acme',$1,$1,$2::inet,'hq','lan','east',$1)`, id, fmt.Sprintf("192.0.2.%d", 60+n))
	}
	h.exec(t, `INSERT INTO parted_devices(org_id,device_id,other_device_id) VALUES('acme','d1','d2'),('acme','d2','d1')`)
	at := time.Now().Add(-30 * time.Minute).UTC().Format(time.RFC3339Nano)
	var journal strings.Builder
	for n, id := range devices {
		if group := map[byte]int{'a': 1, 'b': 2}[id[0]]; group != 0 {
			fmt.Fprintf(&journal, "@group 00000000-0000-4000-8000-0000000001%02d\n", group)
		}
		fmt.Fprintf(&journal, "@key 00000000-0000-4000-8000-0000000002%02d\n%s %s\n", n, id, at)
	}
	if err := os.WriteFile(filepath.Join(h.dir, "acme"), []byte(journal.String()), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Restore(t.Context(), h.super, h.dir, time.Now().Add(-time.Hour), "00000000-0000-4000-9000-000000000006", time.Time{}, h.ingest.log); err != nil {
		t.Fatal(err)
	}
	h.want(t, "who's there", `SELECT device_id FROM devices ORDER BY 1`, "a1", "a2", "b1", "b2", "d1", "d2")
	h.want(t, "its try", `SELECT state FROM gear_tries WHERE try_id = 'try-a1'`, "trying")
	h.want(t, "its choice", `SELECT wanted FROM gear_choices WHERE about = '00:00:5e:00:53:01'`, "read")
	h.want(t, "no deletion", `SELECT count(*) FROM deleted_gear`, "0")
	if ids := h.journalIDs(t); len(ids) != 1 || !ids["c"] {
		t.Errorf("the journal has %v, want only c", ids)
	}
	for _, says := range []string{"deleted together with a2, which stays", "deleted together with b1, which stays"} {
		if !strings.Contains(h.log.String(), says) {
			t.Errorf("nobody says %q:\n%s", says, h.log.String())
		}
	}
	if strings.Contains(h.log.String(), "not in this backup") {
		t.Errorf("all of them are in this backup, and it says that some aren't:\n%s", h.log.String())
	}
}

// Once one of a deletion is forgotten, all of it is, even if the journal only says so of the one. The others mustn't go with the next
// restore, and take along what they had in common with it.
func TestIntegrationARestoreAfterHalfOfADeletionWasForgotten(t *testing.T) {
	at := time.Now().Add(-30 * time.Minute).UTC().Format(time.RFC3339Nano)
	const group = "@group 00000000-0000-4000-8000-000000000101\n"
	key := func(n int) string { return fmt.Sprintf("@key 00000000-0000-4000-8000-00000000020%d\n", n) }
	noted := group + key(1) + "a " + at + "\n" + group + key(2) + "b " + at + "\n" + group + key(3) + "c " + at + "\n" + key(4) + "alone " + at + "\n"
	for name, forgotten := range map[string]string{
		"by the version before, which only knows of the one": key(3) + "c -\n",
		"and then the disk was full":                         "\n" + key(3) + "c -\n" + key(1) + "a",
	} {
		t.Run(name, func(t *testing.T) {
			h := newHistory(t, 22)
			// A backup from before c was split off b. a is a part of b.
			for _, x := range [][2]any{{"b", nil}, {"a", "b"}, {"alone", nil}} {
				h.exec(t, `INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen,merged_into)
					VALUES('acme',$1,1,'mac',CASE WHEN $2::text IS NULL THEN 'active' ELSE 'merged' END,now(),false,now(),now(),now(),$2)`, x[0], x[1])
			}
			h.exec(t, `INSERT INTO device_aliases(org_id,old_device_id,new_device_id,merged_at) VALUES('acme','a','b',now())`)
			if err := os.WriteFile(filepath.Join(h.dir, "acme"), []byte(noted+forgotten), 0600); err != nil {
				t.Fatal(err)
			}
			for n, replay := range []string{"00000000-0000-4000-9000-000000000007", "00000000-0000-4000-9000-000000000008"} { // also if it's repeated
				if err := Restore(t.Context(), h.super, h.dir, time.Now().Add(-time.Hour), replay, time.Time{}, h.ingest.log); err != nil {
					t.Fatal(err)
				}
				h.want(t, fmt.Sprintf("restore %d", n+1), `SELECT device_id FROM devices ORDER BY 1`, "a", "b")
			}
		})
	}
}

// A backup can contain a deleted entry, or predate the first registration entirely.
// Only an explicit choice can undo a deletion, regardless of the clocks of the file and the database.
func TestIntegrationARestoreLeavesDeletedGearAlone(t *testing.T) {
	t.Parallel()
	const delReason = "it looks like one that somebody has deleted"
	setup := func(t *testing.T) (*dbtest.DB, *world, string, *Ingest) {
		t.Helper()
		d := dbtest.New(t)
		w, dir := newWorldOn(t, d), t.TempDir()
		i := w.ingest(t, Config{Deletions: dir})
		w.exec(t, `INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at, approved) VALUES ('acme', 'east', 'U' || repeat('A', 55), 'X' || repeat('A', 55), now(), true)`)
		w.exec(t, `INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, reads_since) VALUES ('acme', 'gear', 'lan', '192.0.2.0/24', 'hq', now())`)
		w.exec(t, `INSERT INTO snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol) VALUES ('acme', 'l', 'Gear', 'x', 'v3', 'reader', 'sha256', 'aes128')`)
		w.exec(t, `INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) VALUES ('acme', 'gear', 'l', 0)`)
		w.exec(t, `INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'gear', 'east')`)
		return d, w, dir, i
	}
	addSwitch := func(w *world, id, swID, ip, mac string, inSettings bool) {
		w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', $1, 1, 'mac', 'active', now(), false, now(), now(), now())`, id)
		w.exec(t, `INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1, $2)`, mac, id)
		w.exec(t, `INSERT INTO addresses (org_id, address_space_id, ip) VALUES ('acme', 'lan', $1)`, ip)
		w.exec(t, `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval, sources)
			VALUES ('acme', $1, 'lan', $2, $3, $1, 1, now(), now(), now(), '30 minutes', '[{"method":"arp_sweep"}]')`, id, ip, mac)
		w.exec(t, `INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, mac, eye_id, login_id, login_entered_at, engine_id, pressed, state, made_at, system_name, serial_numbers, port_macs, own_addresses, why)
			VALUES ('acme', $1, 'gear', 'lan', $2, $3, 'east', 'l', now(), $4, true, 'trying', now(), 'sw-name', '{SN-1}', ARRAY[$3::macaddr], ARRAY[$2::inet], 'trying')`, "try-"+id, ip, mac, []byte("\x80\x00\x7e\xd9\x04"+id))
		if inSettings {
			w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id, poller_eye_id, by_network) VALUES ('acme', $1, $1, $2, 'hq', 'lan', $3, 'east', true)`, swID, ip, id)
			w.exec(t, `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, login_id, credentials, login_copy, version, username, auth_protocol, priv_protocol) VALUES ('acme', $1, 'l', 'x', 'x', 'v3', 'reader', 'sha256', 'aes128')`, swID)
			w.exec(t, `INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES ('acme', $1, 'eth0', 1, 6, true, $2)`, swID, mac)
		}
	}
	checkFactsDeleted := func(t *testing.T, w *world, swID string, want bool) {
		t.Helper()
		facts, err := mayuse.Facts(t.Context(), w.pool, "acme", "east")
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range facts {
			if f.ID == swID {
				if f.Deleted != want {
					t.Errorf("%s: mayuse.Facts Deleted=%t, want %t (May=%q)", swID, f.Deleted, want, mayuse.May(f.Asked))
				}
				return
			}
		}
		t.Fatalf("%s not found in mayuse.Facts", swID)
	}

	t.Run("deleted in the settings or on the device page", func(t *testing.T) {
		t.Parallel()
		d, w, dir, i := setup(t)
		// Backup state: swA, swC, and gone (not in settings). swB was first seen after the backup so isn't in the backup DB.
		addSwitch(w, "devA", "swA", "192.0.2.1", "00:00:5e:00:53:01", true)
		addSwitch(w, "devC", "swC", "192.0.2.3", "00:00:5e:00:53:03", true)
		addSwitch(w, "gone", "", "192.0.2.4", "00:00:5e:00:53:04", false)

		// Simulate deletions that happened after the backup: record deleted_gear for A, B, C into <org>.gear (via SyncGear), then restore backup DB.
		w.exec(t, `INSERT INTO deleted_gear (org_id, deleted_gear_id, macs, engine_ids, serial_numbers, addresses, records, deleted_at, deleted_by) VALUES
			('acme', 'dg-a', '{00:00:5e:00:53:01}', ARRAY['\x80007ed90464657641'::bytea], '{SN-A}', '{}', '{swA}', now(), 'admin'),
			('acme', 'dg-b', '{00:00:5e:00:53:02}', ARRAY['\x80007ed90464657642'::bytea], '{SN-B}', '{}', '{}', now(), 'admin'),
			('acme', 'dg-c', '{00:00:5e:00:53:03}', ARRAY['\x80007ed90464657643'::bytea], '{SN-C}', '{}', '{swC}', now(), 'admin')`)
		// One entry was set by hand. The file also records an explicit choice after the backup.
		w.exec(t, `UPDATE infrastructure_devices SET by_network = false WHERE infrastructure_device_id = 'swC'`)
		w.exec(t, `INSERT INTO gear_chosen_again VALUES ('acme', 'dg-ticked')`)
		// An earlier entry of the third one was silent for so long that it was taken out of service by itself.
		w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, created_at, out_of_service_at, retired_after)
			SELECT org_id, 'swD', 'swD', '192.0.2.9', site_id, address_space_id, created_at, now() - interval '5 days', 40 FROM infrastructure_devices WHERE infrastructure_device_id = 'swC'`)
		w.exec(t, `UPDATE deleted_gear SET records = '{swC,swD}' WHERE deleted_gear_id = 'dg-c'`)
		// No eye sees who's behind a router.
		w.exec(t, `UPDATE bindings SET mac = NULL WHERE device_id = 'devC'`)
		if err := (deletion.Journal{Dir: dir}).SyncGear(t.Context(), w.pool, "acme"); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(filepath.Join(dir, "acme.gear"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("acme.gear mode = %o, want 0600", info.Mode().Perm())
		}
		written := func() string {
			t.Helper()
			text, err := os.ReadFile(filepath.Join(dir, "acme.gear")) //nolint:gosec // it's this test's own
			if err != nil {
				t.Fatal(err)
			}
			return string(text)
		}
		was := written()
		if err := (deletion.Journal{Dir: dir}).SyncGear(t.Context(), w.pool, "acme"); err != nil || written() != was {
			t.Errorf("it's written again although nothing has changed (%v)", err)
		}
		// Wipe deleted_gear to represent the restored backup database (taken before A, B, C, gone were deleted).
		if _, err := d.Owner(t).Exec(t.Context(), `DELETE FROM gear_chosen_again`); err != nil {
			t.Fatal(err)
		}
		w.exec(t, `DELETE FROM deleted_gear`)
		// The backup knows of one that this host's file doesn't have yet. Another one in it was ticked by the time the file was written.
		w.exec(t, `INSERT INTO deleted_gear (org_id, deleted_gear_id, macs, engine_ids, addresses, deleted_at, deleted_by) VALUES
			('acme', 'dg-later', '{00:00:5e:00:53:05}', '{}', '{}', now() - interval '2 days', 'admin'),
			('acme', 'dg-ticked', '{00:00:5e:00:53:06}', '{}', '{}', now() - interval '1 day', 'admin')`)
		// Device journal has devA and gone, but devC was deleted only in settings.
		nowStr := time.Now().UTC().Format(time.RFC3339Nano)
		if err := os.WriteFile(filepath.Join(dir, "acme"), []byte("devA "+nowStr+"\ngone "+nowStr+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := Restore(t.Context(), d.Owner(t), dir, time.Now().Add(-time.Hour), "00000000-0000-4000-9000-000000000006", time.Time{}, i.log); err != nil {
			t.Fatal(err)
		}
		// gone is deleted again; devA & devC stay in settings, but all four (A, B, C, gone) are in deleted_gear.
		w.want(t, "who's left", `SELECT device_id AS a FROM devices ORDER BY 1`, "devA", "devC")
		w.want(t, "deleted_gear restored", `SELECT macs[1]::text AS a FROM deleted_gear ORDER BY 1`, "00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:03", "00:00:5e:00:53:04", "00:00:5e:00:53:05")
		w.want(t, "all open tries dropped", `SELECT try_id AS a, state AS b, put_away AS c FROM gear_tries ORDER BY 1`,
			"try-devA dropped false", "try-devC dropped false", "try-gone dropped false")
		w.want(t, "try-gone scrubbed", `SELECT system_name || cardinality(serial_numbers) || cardinality(port_macs) || cardinality(own_addresses) || length(engine_id) || why AS a FROM gear_tries WHERE try_id = 'try-gone'`, "0000")
		w.want(t, "why the tries ended", `SELECT DISTINCT why AS a FROM gear_tries WHERE try_id IN ('try-devA', 'try-devC')`, delReason)
		w.want(t, "what was set by hand or was silent is out of service, and doesn't come back by itself", `SELECT infrastructure_device_id AS a FROM infrastructure_devices
			WHERE out_of_service_at IS NOT NULL AND retired_after IS NULL AND poller_eye_id IS NULL ORDER BY 1`, "swC", "swD")
		checkFactsDeleted(t, w, "swA", true) // what its network reads can be ticked, and gets no login before
		w.want(t, "a switch first seen after the backup", `SELECT count(*)::text AS a FROM gear_deleted('acme', 'lan', '192.0.2.2', '00:00:5e:00:53:02', NULL, '{}', '{}')`, "1")
		// mayuse.Tries also blocks any re-opened try on deleted gear.
		w.exec(t, `UPDATE gear_tries SET state = 'trying', ended_at = NULL WHERE try_id = 'try-devA'`)
		tries, err := mayuse.Tries(t.Context(), w.pool, "acme", "east")
		if err != nil || len(tries) != 1 || !tries[0].Deleted || mayuse.MayTry(tries[0]) != mayuse.Deleted {
			t.Errorf("mayuse.Tries after restore: %+v (%v)", tries, err)
		}
		// Late answer for gone is still refused.
		late := w.run("east", w.at(1), envelopev1.Method_METHOD_SNMP_SYSTEM, gearTarget("try-gone"), func(x *envelopev1.SnapshotChunk) {
			signedBy(x, "gone", 3, 600)
			x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{}}
		})
		if got := w.deliver(t, i, late)[0].refused; reasonOf(got) != ReasonUnassigned {
			t.Errorf("an answer that was still on its way: %v", got)
		}
	})

	t.Run("delete, tick, restore of backup from before deletion: it's read", func(t *testing.T) {
		t.Parallel()
		d, w, dir, i := setup(t)
		addSwitch(w, "devA", "swA", "192.0.2.1", "00:00:5e:00:53:01", true)
		// The choice itself goes into the file.
		w.exec(t, `INSERT INTO deleted_gear (org_id, deleted_gear_id, macs, engine_ids, serial_numbers, addresses, deleted_at, deleted_by)
			VALUES ('acme', 'dg-a', '{00:00:5e:00:53:01}', '{}', '{}', '{}', now(), 'admin')`)
		if err := (deletion.Journal{Dir: dir}).SyncGear(t.Context(), w.pool, "acme"); err != nil {
			t.Fatal(err)
		}
		w.exec(t, `WITH chosen AS (DELETE FROM deleted_gear WHERE org_id = 'acme' AND deleted_gear_id = 'dg-a' RETURNING org_id, deleted_gear_id)
			INSERT INTO gear_chosen_again SELECT * FROM chosen`)
		if err := (deletion.Journal{Dir: dir}).SyncGear(t.Context(), w.pool, "acme"); err != nil {
			t.Fatal(err)
		}
		// Restore a backup from after the deletion, and before the tick.
		if _, err := d.Owner(t).Exec(t.Context(), `DELETE FROM gear_chosen_again`); err != nil {
			t.Fatal(err)
		}
		w.exec(t, `INSERT INTO deleted_gear (org_id, deleted_gear_id, macs, engine_ids, addresses, records, deleted_at, deleted_by) VALUES ('acme', 'dg-a', '{00:00:5e:00:53:01}', '{}', '{}', '{swA}', now() - interval '1 hour', 'admin')`)
		if err := Restore(t.Context(), d.Owner(t), dir, time.Now().Add(-time.Hour), "00000000-0000-4000-9000-000000000007", time.Time{}, i.log); err != nil {
			t.Fatal(err)
		}
		w.want(t, "deleted_gear stays empty", `SELECT count(*)::text AS a FROM deleted_gear`, "0")
		checkFactsDeleted(t, w, "swA", false)
	})
}
