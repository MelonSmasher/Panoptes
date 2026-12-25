-- +goose Up
-- Choosing a system used to copy even a guessed version into a certain fact.
-- The choice names only the system. Rebuild the version from current evidence.
WITH cleared AS (
    UPDATE device_facts SET version = ''
    WHERE fact = 'os' AND clue = 'user' AND version <> ''
    RETURNING org_id, device_id
)
INSERT INTO classify_queue (org_id, device_id, baseline, user_edit)
SELECT org_id, device_id, true, true FROM cleared ORDER BY 1, 2
ON CONFLICT (org_id, device_id) DO UPDATE SET stamp = EXCLUDED.stamp, user_edit = true;

ALTER TABLE vuln_sources DROP CONSTRAINT vuln_sources_source_check;
ALTER TABLE vuln_sources ADD CHECK (source IN ('nvd','kev','epss','endoflife'));
INSERT INTO vuln_sources(source) VALUES ('endoflife');

-- Keep undated releases too. The publisher distinguishes unknown from ongoing.
CREATE TABLE vuln_support (
    product text NOT NULL,
    cycle text NOT NULL,
    data jsonb NOT NULL,
    PRIMARY KEY(product,cycle)
);
GRANT SELECT ON vuln_support TO panoptes_app;
GRANT INSERT, UPDATE, DELETE ON vuln_support TO panoptes_vulndata;

-- Only the system itself, never its ancestors or a package banner. New Windows
-- builds need a review for Server, LTSC and IoT editions before inclusion.
CREATE FUNCTION support_cycles(os text, v text)
RETURNS TABLE(product text, cycles text[], needs_extension boolean)
LANGUAGE sql IMMUTABLE STRICT AS $$
    SELECT t.product,t.cycles,t.needs_extension FROM (VALUES
        ('windows', ARRAY[replace(lower(v),' ','-')||'-w', replace(lower(v),' ','-')||'-e'], false, os='windows' AND v ~ '^11 (21|22|23|25)H2$'),
        ('windows', ARRAY['10-22h2'], true, os='windows' AND v='10 22H2'),
        ('cisco-ios-xe', ARRAY[substring(v from '^[0-9]+[.][0-9]+')], false, os='ios-xe' AND v ~ '^17[.][0-9]+[.][0-9]+[a-z]?$')
    ) AS t(product, cycles, needs_extension, matches) WHERE matches
$$;

GRANT EXECUTE ON FUNCTION support_cycles(text,text) TO panoptes_app;

CREATE VIEW device_support_keys WITH (security_invoker=true) AS
SELECT f.org_id,f.device_id,k.*,f.probably OR coalesce(fw.probably,false) AS probable
FROM device_facts_now f
LEFT JOIN device_facts_now fw ON f.value='ios-xe' AND f.version='' AND fw.org_id=f.org_id
    AND fw.device_id=f.device_id AND fw.fact='firmware' AND fw.rule=f.rule AND f.rule<>''
    AND cardinality(fw.several)=0
CROSS JOIN LATERAL support_cycles(f.value,coalesce(fw.value,f.version)) k
WHERE f.fact='os' AND cardinality(f.several)=0
    AND NOT (f.clue='user' AND EXISTS (SELECT 1 FROM device_facts original
        WHERE original.org_id=f.org_id AND original.device_id=f.device_id
            AND original.fact='os' AND original.probably));

CREATE VIEW device_support WITH (security_invoker=true) AS
SELECT k.org_id,k.device_id,k.probable,cardinality(k.cycles)>1 AS shared,
    CASE WHEN cardinality(k.cycles)=1 THEN max((s.data->>'EOL')::date) END AS regular,
    max(coalesce(s.data->>'Extended',s.data->>'EOL')::date) AS ends
FROM device_support_keys k JOIN vuln_support s ON s.product=k.product AND s.cycle=ANY(k.cycles)
WHERE s.data->>'EOL' IS NOT NULL AND (s.data->>'Extended' IS NOT NULL OR
    (NOT k.needs_extension AND s.data->>'IsExtendedOver' IS NULL))
GROUP BY k.org_id,k.device_id,k.probable,k.cycles
HAVING count(*)=cardinality(k.cycles);
GRANT SELECT ON device_support_keys,device_support TO panoptes_app;

-- +goose Down
DROP VIEW device_support,device_support_keys;
DROP FUNCTION support_cycles(text,text);
DROP TABLE vuln_support;
DELETE FROM vuln_sources WHERE source='endoflife';
ALTER TABLE vuln_sources DROP CONSTRAINT vuln_sources_source_check;
ALTER TABLE vuln_sources ADD CHECK (source IN ('nvd','kev','epss'));
