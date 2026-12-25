# Migrations

Files are named `YYYYMMDDHHMMSS_<lane>_<slug>.sql`, in UTC, with goose annotations
(`-- +goose Up` and `-- +goose Down`).

The timestamp is only a placeholder for ordering. When a train merges a new migration,
it re-stamps the file to sort after every migration already on `main` (the watermark), so
migrations from several lanes come out in promotion order. Never edit a migration that
is on `main`; add a new one.

**Whoever replaces a function, view, trigger, policy or constraint starts from its newest version**, and says which one that was:

```sql
-- Starts from: function:is_kept 0123456789ab
```

Otherwise, two features that were built at the same time each replace the version from before both, and the second one undoes the first
without a word: the trains only give them other numbers. `TestAReplacementStartsFromTheNewest` prints the line that's needed. If it
fails after a merge, somebody else was first. Take over what they have added, also in the way down, and only then change the line.

**The version before has to be able to live with a migration.** `upgrade.sh --back` returns to it, and
leaves the database as it is. A new column with a default is fine. Taking away or renaming a column or a
table, another type, or `NOT NULL` for what it leaves out aren't, and neither is a function that returns
something else than before. So stop using something first, and take it away in a later version. Then say
why that's fine now, in a line of the migration that starts with `-- The version before`.

If that's not possible, add a number to `deploy/compose/data-format`, and the line `-- data-format: 6`
with that number to the migration. Then the way back is the backup, and `upgrade.sh` says so beforehand.

Functions are private: `panoptes migrate` takes away the right to call them that Postgres gives to
everybody. Grant each one to the roles that call it. One behind a trigger needs no grant, but it runs
with the rights of whoever changed the row, so what it calls does.

**A table with something about devices goes with them when they're deleted.** Everything with a device's ID, a MAC address or an
IP address in it has a line in `internal/ingest/deletion/stores.go`, and its tests fail without one. If that says that rows go or
change (`goes`, `changes`), the database has to know it too, or it deletes nothing at all. So the migration that makes the table
also has this, with the condition that the test prints:

```sql
-- +goose StatementBegin
DO $do$ BEGIN
    IF to_regclass('public.device_stores') IS NOT NULL THEN
        INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES
            ('web_pages', 'goes', 0, $q$t.device_id IN (SELECT device_id FROM parts)$q$, $q$$q$) ON CONFLICT DO NOTHING;
    END IF;
END $do$;
-- +goose StatementEnd
```

The way down takes the line out again (`DELETE FROM device_stores WHERE table_name = 'web_pages'`), or nothing can be deleted after it.

To change such a condition later, or another table's, use `ON CONFLICT (table_name, fate) DO UPDATE` as the test prints it. Whoever
writes to such a table from elsewhere than ingest holds the device meanwhile (`FOR KEY SHARE`), or finds that it's gone and
writes nothing.
