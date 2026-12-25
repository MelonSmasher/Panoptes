-- The login that eyes and workers enroll with can set its own timeouts, and so could somebody who has
-- taken it. This is what holds them to a limit all the same: another process calls it every few
-- seconds, over a connection of its own.

-- +goose Up

-- end_long_enrollments ends the sessions of the enrollment logins that have had a transaction open for
-- longer than anything they're for, in this database, and returns how many those were. They could be holding a lock that
-- others wait for. EnsureEnrollmentLogin lets the owner of this function do that.
-- +goose StatementBegin
CREATE FUNCTION end_long_enrollments() RETURNS integer
LANGUAGE sql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT (count(*) FILTER (WHERE pg_terminate_backend(a.pid)))::integer
    FROM pg_stat_activity a
    WHERE a.datname = current_database() AND a.xact_start < clock_timestamp() - interval '15 seconds' AND a.usesysid IN (
        SELECT m.member FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid WHERE g.rolname = 'panoptes_enrollment')
$$;
-- +goose StatementEnd
REVOKE EXECUTE ON FUNCTION end_long_enrollments FROM PUBLIC;
GRANT EXECUTE ON FUNCTION end_long_enrollments TO panoptes_app;

-- +goose Down
DROP FUNCTION end_long_enrollments;
