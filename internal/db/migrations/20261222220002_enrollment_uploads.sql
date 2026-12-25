-- +goose Up

-- What the process that eyes and workers enroll with may do about uploads. Like everything else that
-- it may do, these are functions that check for themselves. A secret is good until it expires, or
-- until the file has been taken from where this process puts it.
--
-- open_upload finds what a secret is good for right now. It takes no locks. note_upload writes down
-- that the file has arrived, and locks nothing unless the secret is good.
-- +goose StatementBegin
CREATE FUNCTION open_upload(p_secret_hash bytea) RETURNS TABLE (org_id text, upload_id text, max_bytes integer)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT u.org_id, u.upload_id, u.max_bytes FROM public.enrichment_uploads u
    WHERE u.secret_hash = p_secret_hash AND u.expires_at > clock_timestamp() AND u.taken_at IS NULL
$$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE FUNCTION note_upload(p_secret_hash bytea) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    WITH noted AS (
        UPDATE public.enrichment_uploads u SET uploaded_at = clock_timestamp()
        WHERE u.secret_hash = p_secret_hash AND u.expires_at > clock_timestamp() AND u.taken_at IS NULL RETURNING true
    )
    SELECT EXISTS (SELECT FROM noted)
$$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION open_upload, note_upload FROM PUBLIC;
GRANT EXECUTE ON FUNCTION open_upload, note_upload TO panoptes_enrollment, panoptes_app;

-- +goose Down
DROP FUNCTION note_upload, open_upload;
