-- +goose Up
-- The last day on which Microsoft repairs a release of Windows Server for everybody who has it: the end of extended support on its own
-- pages, by the date in Redmond. The updates that somebody can buy after that don't count. Read on 2026-12-26.
CREATE FUNCTION windows_server_support(v text) RETURNS date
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
GRANT EXECUTE ON FUNCTION windows_server_support(text) TO panoptes_app;

-- Starts from: view:device_support 27ae3b9cc517
CREATE OR REPLACE VIEW device_support WITH (security_invoker=true) AS
SELECT k.org_id,k.device_id,k.probable,cardinality(k.cycles)>1 AS shared,
    CASE WHEN cardinality(k.cycles)=1 THEN max((s.data->>'EOL')::date) END AS regular,
    max(coalesce(s.data->>'Extended',s.data->>'EOL')::date) AS ends
FROM device_support_keys k JOIN vuln_support s ON s.product=k.product AND s.cycle=ANY(k.cycles)
WHERE s.data->>'EOL' IS NOT NULL AND (s.data->>'Extended' IS NOT NULL OR
    (NOT k.needs_extension AND s.data->>'IsExtendedOver' IS NULL))
GROUP BY k.org_id,k.device_id,k.probable,k.cycles
HAVING count(*)=cardinality(k.cycles)
UNION ALL
SELECT f.org_id,f.device_id,f.probably,false,windows_server_support(f.version),windows_server_support(f.version)
FROM device_facts_now f
WHERE f.fact='os' AND f.value='windows' AND cardinality(f.several)=0 AND windows_server_support(f.version) IS NOT NULL
    AND NOT (f.clue='user' AND EXISTS (SELECT 1 FROM device_facts original
        WHERE original.org_id=f.org_id AND original.device_id=f.device_id
            AND original.fact='os' AND original.probably));

-- Search has the date in its documents, and nothing else changes for a server whose release was known before.
INSERT INTO vuln_queue (org_id, device_id, rematch, reindex, baseline)
SELECT s.org_id, s.device_id, false, true, false FROM device_support s
JOIN device_facts_now f ON f.org_id = s.org_id AND f.device_id = s.device_id AND f.fact = 'os' AND windows_server_support(f.version) IS NOT NULL
JOIN devices d ON d.org_id = s.org_id AND d.device_id = s.device_id AND d.status NOT IN ('merged', 'retired')
WHERE NOT s.probable ORDER BY 1, 2
ON CONFLICT (org_id, device_id) DO UPDATE SET reindex = true, stamp = excluded.stamp;

-- +goose Down
CREATE OR REPLACE VIEW device_support WITH (security_invoker=true) AS
SELECT k.org_id,k.device_id,k.probable,cardinality(k.cycles)>1 AS shared,
    CASE WHEN cardinality(k.cycles)=1 THEN max((s.data->>'EOL')::date) END AS regular,
    max(coalesce(s.data->>'Extended',s.data->>'EOL')::date) AS ends
FROM device_support_keys k JOIN vuln_support s ON s.product=k.product AND s.cycle=ANY(k.cycles)
WHERE s.data->>'EOL' IS NOT NULL AND (s.data->>'Extended' IS NOT NULL OR
    (NOT k.needs_extension AND s.data->>'IsExtendedOver' IS NULL))
GROUP BY k.org_id,k.device_id,k.probable,k.cycles
HAVING count(*)=cardinality(k.cycles);
DROP FUNCTION windows_server_support(text);
