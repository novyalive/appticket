-- A browser an agent has signed in with has its own count of their failed sign-ins (docs/domain-rules.md,
-- "Signing in"): mistakes made elsewhere with their e-mail address do not hold them back there.

-- The browsers each agent has signed in from with a local password. How long one is known, and how many an
-- agent has, is the core's to say, by its clock.
CREATE TABLE agent_known_browsers (
    -- Stays while the browser is known, though its mark changes at every sign-in: failures are counted by it.
    id            uuid PRIMARY KEY,
    agent_id      uuid NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    -- SHA-256 of the mark in the browser's cookie, as of a session's token.
    mark_hash     bytea NOT NULL UNIQUE,
    -- When the agent last signed in there.
    signed_in_at  timestamptz NOT NULL,
    -- Whether they have come back to it after the first time: when an agent has too many, the others go first.
    signed_in_again  boolean NOT NULL
);
CREATE INDEX agent_known_browsers_agent_id ON agent_known_browsers (agent_id);

-- They rest on the password they were made known with and on the agent being active, and end with either.
-- The one where the agent changed the password is put back by the core with another mark, in the same
-- transaction.
CREATE FUNCTION agent_known_browsers_end() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM agent_known_browsers WHERE agent_id = NEW.id;
    RETURN NULL;
END;
$$;

CREATE TRIGGER agents_changed_end_known_browsers
    AFTER UPDATE OF password_hash, deactivated_at ON agents
    FOR EACH ROW WHEN (OLD.password_hash IS DISTINCT FROM NEW.password_hash
                       OR NEW.deactivated_at IS NOT NULL)
    EXECUTE FUNCTION agent_known_browsers_end();

-- Which count of its account a failure is in: that of a known browser, or, when null, the one of all other
-- browsers, where those there at the upgrade stay and those a core of the previous version counts go. It
-- refers to nothing: a failure outlives the browser that is known no more, and counts for the address still.
ALTER TABLE sign_in_failures ADD COLUMN known_browser uuid;

-- Whether the first attempt refused came from a known browser of the account's agent; null in the entries
-- written before, which did not say, and in all others.
ALTER TABLE security_record
    ADD COLUMN known_browser boolean,
    ADD CONSTRAINT security_record_known_browser
        CHECK (known_browser IS NULL OR kind = 'agent.sign_in_refused') NOT VALID;
