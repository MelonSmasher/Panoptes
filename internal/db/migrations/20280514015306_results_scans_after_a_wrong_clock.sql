-- +goose Up

-- Starts from: function:clock_seen 78cfb6a8a517

-- How often the clock has gone back by more than a day. Then what was written before has times that are still to come.
ALTER TABLE clock_state ADD COLUMN went_back integer NOT NULL DEFAULT 0;

-- Up to which of those times the scans' own times have been put right. There's one row.
CREATE TABLE results_clock (
    one       boolean PRIMARY KEY DEFAULT true CHECK (one),
    corrected integer NOT NULL DEFAULT 0
);
INSERT INTO results_clock DEFAULT VALUES;
GRANT SELECT, UPDATE ON results_clock TO panoptes_app;
-- Until now, the application could only add these times.
GRANT UPDATE (since, last_seen, ended_at) ON active_service_history TO panoptes_app;
GRANT UPDATE (expires_at) ON enrichment_uploads TO panoptes_app;
GRANT UPDATE (said_at) ON own_ports TO panoptes_app;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION clock_seen(p_now timestamptz) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp SET timezone = 'UTC'
AS $$
DECLARE
    today date := p_now::date;
    s     public.clock_state;
    gap   integer;
BEGIN
    IF EXISTS (SELECT 1 FROM public.clock_state c WHERE c.last IN (today, today + 1)) THEN
        RETURN;
    END IF;
    SELECT * INTO STRICT s FROM public.clock_state FOR UPDATE;
    IF s.last IN (today, today + 1) THEN
        RETURN;
    END IF;
    IF s.last > today AND s.trusted IS NOT NULL THEN
        -- It went back. If it was ahead, this can be right again. So what was seen since doesn't count, and it's compared with what was trusted.
        UPDATE public.clock_state SET went_back = went_back + 1;
        s.watched := NULL;
        s.skipped := 0;
        s.person := today < s.trusted - 1;
        s.last := s.trusted;
    ELSIF s.last > today THEN
        s.watched := NULL; -- it begins anew
        s.skipped := 0;
    END IF;
    gap := greatest(coalesce(today - s.last - 1, 0), 0);
    IF s.watched IS NULL AND s.trusted IS NOT NULL AND NOT s.person THEN
        -- Small jumps add up.
        s.skipped := gap + (SELECT coalesce(sum(g.missed), 0) FROM public.clock_gaps g WHERE g.day > today - 30);
        IF s.skipped <= 2 THEN
            INSERT INTO public.clock_gaps (day, missed) SELECT today, gap WHERE gap > 0 ON CONFLICT DO NOTHING;
            UPDATE public.clock_state SET trusted = greatest(trusted, today), last = greatest(trusted, today), watched = NULL, skipped = 0, person = false, told_at = NULL;
            RETURN;
        END IF;
    ELSE
        s.skipped := s.skipped + gap;
    END IF;
    s.watched := coalesce(s.watched, 0) + 1;
    s.person := s.person OR s.skipped > 60;
    IF s.watched >= 8 AND NOT s.person THEN
        PERFORM public.clock_right(today);
    ELSE
        UPDATE public.clock_state SET last = today, watched = s.watched, skipped = s.skipped, person = s.person, told_at = CASE WHEN person THEN told_at END;
    END IF;
END
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION clock_seen(p_now timestamptz) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp SET timezone = 'UTC'
AS $$
DECLARE
    today date := p_now::date;
    s     public.clock_state;
    gap   integer;
BEGIN
    IF EXISTS (SELECT 1 FROM public.clock_state c WHERE c.last IN (today, today + 1)) THEN
        RETURN;
    END IF;
    SELECT * INTO STRICT s FROM public.clock_state FOR UPDATE;
    IF s.last IN (today, today + 1) THEN
        RETURN;
    END IF;
    IF s.last > today AND s.trusted IS NOT NULL THEN
        -- It went back. If it was ahead, this can be right again. So what was seen since doesn't count, and it's compared with what was trusted.
        s.watched := NULL;
        s.skipped := 0;
        s.person := today < s.trusted - 1;
        s.last := s.trusted;
    ELSIF s.last > today THEN
        s.watched := NULL; -- it begins anew
        s.skipped := 0;
    END IF;
    gap := greatest(coalesce(today - s.last - 1, 0), 0);
    IF s.watched IS NULL AND s.trusted IS NOT NULL AND NOT s.person THEN
        -- Small jumps add up.
        s.skipped := gap + (SELECT coalesce(sum(g.missed), 0) FROM public.clock_gaps g WHERE g.day > today - 30);
        IF s.skipped <= 2 THEN
            INSERT INTO public.clock_gaps (day, missed) SELECT today, gap WHERE gap > 0 ON CONFLICT DO NOTHING;
            UPDATE public.clock_state SET trusted = greatest(trusted, today), last = greatest(trusted, today), watched = NULL, skipped = 0, person = false, told_at = NULL;
            RETURN;
        END IF;
    ELSE
        s.skipped := s.skipped + gap;
    END IF;
    s.watched := coalesce(s.watched, 0) + 1;
    s.person := s.person OR s.skipped > 60;
    IF s.watched >= 8 AND NOT s.person THEN
        PERFORM public.clock_right(today);
    ELSE
        UPDATE public.clock_state SET last = today, watched = s.watched, skipped = s.skipped, person = s.person, told_at = CASE WHEN person THEN told_at END;
    END IF;
END
$$;
-- +goose StatementEnd

REVOKE UPDATE (said_at) ON own_ports FROM panoptes_app;
REVOKE UPDATE (expires_at) ON enrichment_uploads FROM panoptes_app;
REVOKE UPDATE (since, last_seen, ended_at) ON active_service_history FROM panoptes_app;
DROP TABLE results_clock;
ALTER TABLE clock_state DROP COLUMN went_back;
