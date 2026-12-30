-- How long the entries of the security record are kept (docs/domain-rules.md, "Security record"):
-- 12 months unless an Administrator changes it, never under 6 nor over 120, whoever writes it. Its
-- row, the installation's settings, is never deleted.
ALTER TABLE installation_settings
    ADD COLUMN security_record_retention_months integer NOT NULL DEFAULT 12
        CONSTRAINT installation_settings_security_record_retention
        CHECK (security_record_retention_months BETWEEN 6 AND 120);

-- Whether the retention time of an entry of the instant `at` has passed at `as_of`: on the same day
-- and hour, so many months later, or on the last day of a month that has no such day. The months are
-- those of UTC, so that the answer is the same whatever the time zone of who asks.
--
-- The first condition says less than the second: a month's end moves an entry's by three days at most.
-- It is there for the index on `at`, as the core asks this of the whole record.
CREATE FUNCTION security_record_retention_passed(
    at timestamptz, months integer, as_of timestamptz
) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
    SELECT at <= (as_of AT TIME ZONE 'UTC' - make_interval(months => months)
                  + interval '3 days') AT TIME ZONE 'UTC'
       AND (at AT TIME ZONE 'UTC' + make_interval(months => months)) AT TIME ZONE 'UTC' <= as_of
$$;

-- An entry is written once, whole, and is deleted only once its retention time has passed. The
-- database judges that by its own clock and by the time in the settings: a DELETE has nowhere to say
-- what time it is, so that no mistake of the core, nor a clock of it that runs ahead, removes an entry
-- early. The core asks for those whose time has passed by its clock too, the one that dated them.
-- (The tests put the core's clock in the past, and need no way around this.)
CREATE OR REPLACE FUNCTION security_record_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND security_record_retention_passed(
        OLD.at, (SELECT security_record_retention_months FROM installation_settings), now()
    ) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'an entry of the security record is never changed, nor deleted before its retention time has passed'
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$;

-- A change of the retention time has its entry: it concerns the record itself, and says the time
-- before and after.
ALTER TABLE security_record
    DROP CONSTRAINT security_record_kind_check,
    ADD CONSTRAINT security_record_kind_check CHECK (kind IN (
        'agent.signed_in', 'agent.sign_in_failed', 'agent.sign_in_refused', 'agent.signed_out',
        'security_record.retention_changed')),
    DROP CONSTRAINT security_record_concerns_check,
    ADD CONSTRAINT security_record_concerns_check CHECK (concerns IN (
        'agent', 'unknown_account', 'security_record')),
    ADD CONSTRAINT security_record_itself CHECK (concerns <> 'security_record'
        OR (concerns_id IS NULL AND concerns_name IS NULL)),
    ADD CONSTRAINT security_record_retention_change CHECK (kind <> 'security_record.retention_changed'
        OR (concerns = 'security_record' AND before IS NOT NULL AND after IS NOT NULL));
