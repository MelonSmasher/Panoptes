//go:build integration

package ingest

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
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

func TestIntegrationMaintenanceReplay(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	owner := d.Owner(t)
	ctx := t.Context()
	dir := t.TempDir()
	log := slog.Default()
	run := func() error {
		return Restore(ctx, owner, dir, time.Now().Add(-24*time.Hour), "00000000-0000-4000-9000-000000000001", log)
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
	if err := Restore(t.Context(), h.super, h.dir, time.Now().Add(-time.Hour), "00000000-0000-4000-9000-000000000003", h.ingest.log); err != nil {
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
	if err := Restore(t.Context(), h.super, h.dir, time.Now().Add(-time.Hour), "00000000-0000-4000-9000-000000000004", h.ingest.log); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.log.String(), "recorded_deletions=2") {
		t.Fatalf("no count for missing journal: %s", h.log.String())
	}
}

func TestIntegrationRestoreEmptyVolumeBeforeDeletion(t *testing.T) {
	h := newHistory(t, 20)
	if err := Restore(t.Context(), h.super, h.dir, time.Now().Add(-time.Hour), "00000000-0000-4000-9000-000000000005", h.ingest.log); err != nil {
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
	if err := Restore(t.Context(), h.super, h.dir, time.Now().Add(-time.Hour), "00000000-0000-4000-9000-000000000006", h.ingest.log); err != nil {
		t.Fatal(err)
	}
	h.want(t, "who's there", `SELECT device_id FROM devices ORDER BY 1`, "a1", "a2", "b1", "b2", "d1", "d2")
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
				if err := Restore(t.Context(), h.super, h.dir, time.Now().Add(-time.Hour), replay, h.ingest.log); err != nil {
					t.Fatal(err)
				}
				h.want(t, fmt.Sprintf("restore %d", n+1), `SELECT device_id FROM devices ORDER BY 1`, "a", "b")
			}
		})
	}
}
