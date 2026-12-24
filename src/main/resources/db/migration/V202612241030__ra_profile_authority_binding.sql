ALTER TABLE ra_profile ADD COLUMN authority_bound_since TIMESTAMP;

-- Historical edits did not record the binding start. The last edit bounds it conservatively.
UPDATE ra_profile
SET authority_bound_since = i_upd
WHERE authority_instance_ref_uuid IS NOT NULL;

CREATE FUNCTION record_ra_profile_authority_binding() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' OR OLD.authority_instance_ref_uuid IS DISTINCT FROM NEW.authority_instance_ref_uuid THEN
        -- Match the zone used to store the legacy audit timestamps, independently of a session override.
        NEW.authority_bound_since := CASE WHEN NEW.authority_instance_ref_uuid IS NOT NULL THEN
            clock_timestamp() AT TIME ZONE (SELECT reset_val FROM pg_catalog.pg_settings WHERE name = 'TimeZone')
        END;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER ra_profile_authority_binding
    BEFORE INSERT OR UPDATE OF authority_instance_ref_uuid ON ra_profile
    FOR EACH ROW EXECUTE FUNCTION record_ra_profile_authority_binding();
