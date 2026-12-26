-- +goose Up
-- What a directory says can count for a device: see inDirectory in internal/classify/devices. So a device is looked at again when a computer is
-- found there or isn't any more, and when the directory has something else about it.
-- +goose StatementBegin
CREATE FUNCTION classify_computer_placed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM public.classify_again(coalesce(NEW.org_id, OLD.org_id), ARRAY(SELECT m.device_id FROM public.device_macs m
        WHERE m.org_id = coalesce(NEW.org_id, OLD.org_id) AND m.mac = coalesce(NEW.mac, OLD.mac)));
    RETURN NULL;
END
$$;
CREATE FUNCTION classify_computer_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM public.classify_again(OLD.org_id, ARRAY(SELECT m.device_id FROM public.directory_computer_places p JOIN public.device_macs m ON m.org_id = p.org_id AND m.mac = p.mac
        WHERE p.org_id = OLD.org_id AND p.object_id = OLD.object_id AND p.ended_at IS NULL));
    RETURN NULL;
END
$$;
-- +goose StatementEnd
-- It's written down again every few hours that a computer is still there, and that's nothing new.
CREATE TRIGGER classify_computer_placed AFTER INSERT OR DELETE ON directory_computer_places FOR EACH ROW EXECUTE FUNCTION classify_computer_placed();
CREATE TRIGGER classify_computer_ended AFTER UPDATE ON directory_computer_places FOR EACH ROW
    WHEN (OLD.ended_at IS DISTINCT FROM NEW.ended_at) EXECUTE FUNCTION classify_computer_placed();
CREATE TRIGGER classify_computer_changed AFTER UPDATE ON directory_computers FOR EACH ROW
    WHEN ((OLD.os, OLD.os_version, OLD.dns_host_name, OLD.disabled, OLD.gone_at) IS DISTINCT FROM (NEW.os, NEW.os_version, NEW.dns_host_name, NEW.disabled, NEW.gone_at))
    EXECUTE FUNCTION classify_computer_changed();
CREATE TRIGGER classify_computer_deleted AFTER DELETE ON directory_computers FOR EACH ROW EXECUTE FUNCTION classify_computer_changed();

-- A directory says the edition, too: Server 2016 Standard. They all end on the same day.
-- Starts from: function:windows_server_support dd70f6ccac2a
CREATE OR REPLACE FUNCTION windows_server_support(v text) RETURNS date
LANGUAGE sql IMMUTABLE STRICT AS $$
    SELECT t.ends FROM (VALUES
        ('Server 2008',    date '2020-01-14'), -- https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2008
        ('Server 2008 R2', date '2020-01-14'), -- https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2008-r2
        ('Server 2012',    date '2023-10-10'), -- https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2012
        ('Server 2012 R2', date '2023-10-10'), -- https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2012-r2
        ('Server 2016',    date '2027-01-12'), -- https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2016
        ('Server 2019',    date '2029-01-09'), -- https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2019
        ('Server 2022',    date '2031-10-14'), -- https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2022
        ('Server 2025',    date '2034-11-14')  -- https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2025
    ) AS t(version, ends) WHERE t.version = v OR starts_with(v, t.version || ' ') ORDER BY length(t.version) DESC LIMIT 1
$$;

-- +goose Down
DROP TRIGGER classify_computer_deleted ON directory_computers;
DROP TRIGGER classify_computer_changed ON directory_computers;
DROP TRIGGER classify_computer_ended ON directory_computer_places;
DROP TRIGGER classify_computer_placed ON directory_computer_places;
DROP FUNCTION classify_computer_changed();
DROP FUNCTION classify_computer_placed();
CREATE OR REPLACE FUNCTION windows_server_support(v text) RETURNS date
LANGUAGE sql IMMUTABLE STRICT AS $$
    SELECT t.ends FROM (VALUES
        ('Server 2008',    date '2020-01-14'), -- https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2008
        ('Server 2008 R2', date '2020-01-14'), -- https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2008-r2
        ('Server 2012',    date '2023-10-10'), -- https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2012
        ('Server 2012 R2', date '2023-10-10'), -- https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2012-r2
        ('Server 2016',    date '2027-01-12'), -- https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2016
        ('Server 2019',    date '2029-01-09'), -- https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2019
        ('Server 2022',    date '2031-10-14'), -- https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2022
        ('Server 2025',    date '2034-11-14')  -- https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2025
    ) AS t(version, ends) WHERE t.version = v
$$;
