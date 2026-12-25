-- Since 20271231000311, a port also has an access point that announces itself by the address where it's managed. But when
-- such a device turned out to be an access point, or not to be one, those behind it weren't indexed again.

-- +goose Up
-- The same as before, but for who announces one of the device's addresses.
-- Starts from: function:connected_through 1e30ad41ddc9
CREATE OR REPLACE FUNCTION connected_through(p_org text, p_device text) RETURNS SETOF text
LANGUAGE sql STABLE
AS $$
    WITH ap AS (SELECT i.infrastructure_device_id AS id FROM infrastructure_devices i WHERE i.org_id = p_org AND i.device_id = p_device),
    ports AS (
        SELECT n.infrastructure_device_id AS switch, n.port FROM infrastructure_neighbors n
            WHERE n.org_id = p_org AND n.current AND (n.remote_device_id IN (SELECT id FROM ap) OR n.mac IN (SELECT m.mac FROM device_macs m WHERE m.org_id = p_org AND m.device_id = p_device))
        UNION SELECT n.infrastructure_device_id, n.port FROM bindings b JOIN infrastructure_devices w ON w.org_id = p_org AND w.address_space_id = b.address_space_id
            JOIN infrastructure_neighbors n ON n.org_id = p_org AND n.infrastructure_device_id = w.infrastructure_device_id AND n.current AND b.ip = ANY (n.addresses)
            WHERE b.org_id = p_org AND b.device_id = p_device AND b.closed_at IS NULL AND NOT b.contested
        UNION SELECT s.infrastructure_device_id, p.port FROM ap JOIN infrastructure_state s ON s.org_id = p_org AND s.carries ? ap.id
            CROSS JOIN LATERAL jsonb_array_elements_text(s.carries -> ap.id) p (port)),
    places AS (
        SELECT switch, port FROM ports
        UNION SELECT p.switch, i.lag FROM ports p JOIN infrastructure_interfaces i ON i.org_id = p_org AND i.infrastructure_device_id = p.switch AND i.name = p.port AND i.lag IS NOT NULL)
    SELECT m.device_id FROM places p JOIN locations l ON l.org_id = p_org AND l.infrastructure_device_id = p.switch AND l.port = p.port
        JOIN device_macs m ON m.org_id = p_org AND m.mac = l.mac
    UNION SELECT m.device_id FROM ap JOIN locations l ON l.org_id = p_org AND l.infrastructure_device_id = ap.id JOIN device_macs m ON m.org_id = p_org AND m.mac = l.mac
$$;

-- +goose Down
CREATE OR REPLACE FUNCTION connected_through(p_org text, p_device text) RETURNS SETOF text
LANGUAGE sql STABLE
AS $$
    WITH ap AS (SELECT i.infrastructure_device_id AS id FROM infrastructure_devices i WHERE i.org_id = p_org AND i.device_id = p_device),
    ports AS (
        SELECT n.infrastructure_device_id AS switch, n.port FROM infrastructure_neighbors n
            WHERE n.org_id = p_org AND n.current AND (n.remote_device_id IN (SELECT id FROM ap) OR n.mac IN (SELECT m.mac FROM device_macs m WHERE m.org_id = p_org AND m.device_id = p_device))
        UNION SELECT s.infrastructure_device_id, p.port FROM ap JOIN infrastructure_state s ON s.org_id = p_org AND s.carries ? ap.id
            CROSS JOIN LATERAL jsonb_array_elements_text(s.carries -> ap.id) p (port)),
    places AS (
        SELECT switch, port FROM ports
        UNION SELECT p.switch, i.lag FROM ports p JOIN infrastructure_interfaces i ON i.org_id = p_org AND i.infrastructure_device_id = p.switch AND i.name = p.port AND i.lag IS NOT NULL)
    SELECT m.device_id FROM places p JOIN locations l ON l.org_id = p_org AND l.infrastructure_device_id = p.switch AND l.port = p.port
        JOIN device_macs m ON m.org_id = p_org AND m.mac = l.mac
    UNION SELECT m.device_id FROM ap JOIN locations l ON l.org_id = p_org AND l.infrastructure_device_id = ap.id JOIN device_macs m ON m.org_id = p_org AND m.mac = l.mac
$$;
