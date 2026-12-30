-- The security record (docs/domain-rules.md, "Security record"): who signed in, or tried to, and
-- later who changed what others may do. It starts empty: nothing from before the upgrade is in it.

-- No role is changed: the roles there before the upgrade, the default one included, do not get the
-- permission to read it, while the Administrator, which stores none, allows it as it allows every
-- other.
ALTER TABLE roles
    DROP CONSTRAINT roles_permissions_check,
    ADD CONSTRAINT roles_permissions_check CHECK (permissions <@ ARRAY[
        'tickets.work', 'tickets.reply', 'tickets.open', 'tickets.assign', 'tickets.move',
        'inbox.triage', 'customers.manage', 'catalog.manage', 'topics.manage', 'slas.manage',
        'agents.manage', 'roles.manage', 'addons.manage', 'mail.view', 'assets.remote_control',
        'agents.view_figures', 'security_record.view'
    ]::text[]);

-- One row per entry, written in the transaction of what it tells of. It refers to no other row: a
-- name is kept as it was then, whatever becomes of who has it, and writing an entry waits for
-- nobody, so that a failed sign-in takes as long for an agent's account as for one nobody has.
CREATE TABLE security_record (
    id             uuid PRIMARY KEY,
    -- By the core's clock.
    at             timestamptz NOT NULL,
    -- What happened. The names are part of the API.
    kind           text NOT NULL CHECK (kind IN (
        'agent.signed_in', 'agent.sign_in_failed', 'agent.sign_in_refused', 'agent.signed_out')),
    -- Who did it: an agent, an `hd` command, the core by itself, or nobody known.
    by_whom        text NOT NULL CHECK (by_whom IN ('agent', 'command_line', 'core', 'nobody')),
    by_agent_id    uuid,
    by_name        text,
    -- The address the request came from, without its port; none for what no request asked for.
    address        text CHECK (address <> ''),
    -- What it concerns, with its name then. An account no agent has is named nowhere: what was
    -- typed for it may be a password.
    concerns       text NOT NULL CHECK (concerns IN ('agent', 'unknown_account')),
    concerns_id    uuid,
    concerns_name  text,
    -- How the sign-in was made, or tried.
    sign_in_method text CHECK (sign_in_method IN ('password', 'openid_connect')),
    -- Which sign-in limits began to refuse attempts: the account's, the address's or both.
    refused_for    text[] CHECK (refused_for <@ ARRAY['account', 'address']
                                 AND cardinality(refused_for) > 0),
    -- The values before and after a change, by name. Never a password, a token or a secret.
    before         jsonb,
    after          jsonb,
    CHECK ((by_whom = 'agent') = (by_agent_id IS NOT NULL)),
    CHECK ((by_agent_id IS NULL) = (by_name IS NULL)),
    CHECK (concerns <> 'agent' OR (concerns_id IS NOT NULL AND concerns_name IS NOT NULL)),
    CHECK (concerns <> 'unknown_account' OR (concerns_id IS NULL AND concerns_name IS NULL)),
    CHECK ((kind IN ('agent.signed_in', 'agent.sign_in_failed', 'agent.sign_in_refused'))
           = (sign_in_method IS NOT NULL)),
    CHECK ((kind = 'agent.sign_in_refused') = (refused_for IS NOT NULL))
);

CREATE INDEX security_record_newest ON security_record (at DESC, id DESC);

-- Nobody changes or deletes the record: an entry is written once, whole.
CREATE FUNCTION security_record_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'the security record is never changed nor deleted'
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$;

CREATE TRIGGER security_record_append_only BEFORE UPDATE OR DELETE ON security_record
    FOR EACH ROW EXECUTE FUNCTION security_record_append_only();
CREATE TRIGGER security_record_not_truncated BEFORE TRUNCATE ON security_record
    FOR EACH STATEMENT EXECUTE FUNCTION security_record_append_only();

-- Refused attempts add one entry when the refusals begin. They rest on the last failure, after
-- which none is counted until they end: that failure says whether the entry was written, for its
-- account and for its address apart.
ALTER TABLE sign_in_failures
    ADD COLUMN account_refusal_recorded boolean NOT NULL DEFAULT false,
    ADD COLUMN address_refusal_recorded boolean NOT NULL DEFAULT false;
