-- +goose Up

-- Whoever becomes an eye's default gateway, or isn't one any more, is looked at again.
-- +goose StatementBegin
CREATE FUNCTION classify_gateway_changed() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.device_id IS NOT DISTINCT FROM OLD.device_id THEN
        RETURN NULL;
    END IF;
    PERFORM classify_again(coalesce(NEW.org_id, OLD.org_id), ARRAY[NEW.device_id, OLD.device_id]);
    RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER classify_gateway_changed AFTER INSERT OR UPDATE OR DELETE ON eye_gateways FOR EACH ROW EXECUTE FUNCTION classify_gateway_changed();

-- +goose Down
DROP TRIGGER classify_gateway_changed ON eye_gateways;
DROP FUNCTION classify_gateway_changed();
