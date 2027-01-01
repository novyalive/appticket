-- A password set by someone else is replaced at the first sign-in with it (docs/domain-rules.md,
-- "Signing in"): a right password with something left to do opens a sign-in under way, not a session.

-- Whether the agent's local password was given to them, by another agent or from the command line, and
-- they have not chosen one of their own since. The passwords there at the upgrade count as chosen.
ALTER TABLE agents ADD COLUMN password_to_replace boolean NOT NULL DEFAULT false;

-- A sign-in whose password was right and that has steps left. How long it lasts is the core's to say, by
-- its clock.
CREATE TABLE agent_sign_ins_under_way (
    -- SHA-256 of the token in the browser's cookie, as of a session's.
    token_hash  bytea PRIMARY KEY,
    agent_id    uuid NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    -- When the password was given, which every step counts from.
    began_at    timestamptz NOT NULL
);
CREATE INDEX agent_sign_ins_under_way_agent_id ON agent_sign_ins_under_way (agent_id);

-- How many times the steps of an agent's sign-ins under way were tried since the first try that counts,
-- over all of them, so that beginning another gives no more.
CREATE TABLE agent_sign_in_tries (
    agent_id  uuid PRIMARY KEY REFERENCES agents (id) ON DELETE CASCADE,
    since     timestamptz NOT NULL,
    tries     integer NOT NULL
);

-- It rests on the password it began with and on the agent being active: it ends with either. So do the tries
-- there were: whoever had the password before does not hold back whoever has the new one.
CREATE FUNCTION agent_sign_ins_under_way_end() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM agent_sign_ins_under_way WHERE agent_id = NEW.id;
    DELETE FROM agent_sign_in_tries WHERE agent_id = NEW.id;
    RETURN NULL;
END;
$$;

CREATE TRIGGER agents_changed_end_sign_ins_under_way
    AFTER UPDATE OF password_hash, deactivated_at ON agents
    FOR EACH ROW WHEN (OLD.password_hash IS DISTINCT FROM NEW.password_hash
                       OR NEW.deactivated_at IS NOT NULL)
    EXECUTE FUNCTION agent_sign_ins_under_way_end();

-- Switching local sign-in off ends them all, as it ends the sessions opened with a local password. They go
-- before those, as when an agent's password changes: triggers fire in the order of their names.
CREATE FUNCTION local_sign_in_off_ends_those_under_way() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM agent_sign_ins_under_way;
    RETURN NULL;
END;
$$;

CREATE TRIGGER local_sign_in_off_before_sessions_sign_ins_under_way
    AFTER UPDATE OF local_sign_in ON installation_settings
    FOR EACH ROW WHEN (NOT NEW.local_sign_in)
    EXECUTE FUNCTION local_sign_in_off_ends_those_under_way();

-- None begins while it is off: the setting is read under a share lock, as for a session, so that a
-- sign-in and the switch at the same moment take turns.
CREATE FUNCTION sign_ins_under_way_only_with_local_sign_in() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    IF NOT (SELECT local_sign_in FROM installation_settings FOR SHARE) THEN
        RAISE EXCEPTION 'local sign-in is off'
            USING ERRCODE = 'check_violation', CONSTRAINT = 'local_sign_in_on';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER agent_sign_ins_under_way_only_with_local_sign_in
    BEFORE INSERT ON agent_sign_ins_under_way
    FOR EACH ROW EXECUTE FUNCTION sign_ins_under_way_only_with_local_sign_in();
