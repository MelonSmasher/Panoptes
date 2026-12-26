-- +goose Up
SET LOCAL lock_timeout = '3s';

-- Gear that shows no sign for two weeks goes out of service by itself, for everybody. Until now that
-- was off, because nothing came back by itself yet. Nobody could choose the setting, so 0 is nobody's decision.
ALTER TABLE public.organizations ALTER COLUMN gear_silent_weeks SET DEFAULT 2;
WITH now_on AS (UPDATE public.organizations SET gear_silent_weeks = 2 WHERE gear_silent_weeks = 0 RETURNING org_id)
INSERT INTO public.audit_log (org_id, entry_id, at, actor_kind, action, object_kind, object_id, object_name)
SELECT org_id, '0' || upper(substr(md5(random()::text || org_id), 1, 25)), now(), 'nobody', 'gear.goes_out_by_itself', 'gear', org_id, 'network gear' FROM now_on;

-- +goose Down
-- Without the migration before this one, nothing comes back by itself.
ALTER TABLE public.organizations ALTER COLUMN gear_silent_weeks SET DEFAULT 0;
UPDATE public.organizations SET gear_silent_weeks = 0;
