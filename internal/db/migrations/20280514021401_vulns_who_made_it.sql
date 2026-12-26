-- What's on a switch or a camera is repaired by its maker, and by no distribution. So whoever has made a device counts when its
-- software is compared with CVEs, and that's often known only after the scan. Whoever finds it out needn't know about vulnerabilities,
-- and it's no news about the device. Without software on any port, now or when it was last scanned, there's nothing to compare. That doesn't
-- go by vuln_device_products: whoever compares can be at work right now, and nobody sees yet what they write.

-- +goose Up
SET LOCAL lock_timeout = '3s';

-- +goose StatementBegin
CREATE FUNCTION vuln_maker_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    INSERT INTO public.vuln_queue (org_id, device_id, rematch, baseline)
        SELECT d.org_id, d.device_id, true, true FROM public.devices d
        WHERE d.org_id = coalesce(NEW.org_id, OLD.org_id) AND d.device_id = coalesce(NEW.device_id, OLD.device_id) AND d.status IN ('active', 'stale')
            AND (EXISTS (SELECT 1 FROM public.service_holders h JOIN public.active_services s USING (org_id, address_space_id, ip, generation)
                    WHERE h.org_id = d.org_id AND h.device_id = d.device_id AND s.cpes <> '{}')
                OR EXISTS (SELECT 1 FROM public.device_last_services_now l WHERE l.org_id = d.org_id AND l.device_id = d.device_id AND l.cpes <> '{}'))
    ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = true, baseline = true, stamp = EXCLUDED.stamp;
    RETURN NULL;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER vuln_maker_known AFTER INSERT ON device_facts FOR EACH ROW
    WHEN (NEW.fact = 'maker' AND NOT NEW.probably) EXECUTE FUNCTION vuln_maker_changed();
CREATE TRIGGER vuln_maker_changed AFTER UPDATE OF value, probably ON device_facts FOR EACH ROW
    WHEN (NEW.fact = 'maker' AND (NEW.value, NEW.probably) IS DISTINCT FROM (OLD.value, OLD.probably)) EXECUTE FUNCTION vuln_maker_changed();
CREATE TRIGGER vuln_maker_gone AFTER DELETE ON device_facts FOR EACH ROW
    WHEN (OLD.fact = 'maker' AND NOT OLD.probably) EXECUTE FUNCTION vuln_maker_changed();

-- +goose Down
SET LOCAL lock_timeout = '3s';
DROP TRIGGER vuln_maker_gone ON device_facts;
DROP TRIGGER vuln_maker_changed ON device_facts;
DROP TRIGGER vuln_maker_known ON device_facts;
DROP FUNCTION vuln_maker_changed();
