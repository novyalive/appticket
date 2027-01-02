-- An agent who has forgotten their password chooses another with a link sent by e-mail (docs/domain-rules.md,
-- "Signing in").

-- The links sent, at most one for each agent: a new one takes the place of the one before. How long one works is
-- the core's to say, by its clock. One that is used is deleted.
CREATE TABLE agent_password_links (
    -- SHA-256 of the token in the link, as of a session's.
    token_hash  bytea PRIMARY KEY,
    agent_id    uuid NOT NULL UNIQUE REFERENCES agents (id) ON DELETE CASCADE,
    created_at  timestamptz NOT NULL,
    ends_at     timestamptz NOT NULL,
    -- How many passwords were tried with it, refused by the rule.
    tries       integer NOT NULL DEFAULT 0
);
CREATE INDEX agent_password_links_end ON agent_password_links (ends_at);

-- The e-mail that carries a link, as portal_sign_in_mail has those of the portal: its text holds the token in
-- clear, so it is deleted once sent, and with its link when that ends unsent.
CREATE TABLE agent_password_mail (
    link_token_hash  bytea PRIMARY KEY
                     REFERENCES agent_password_links (token_hash) ON DELETE CASCADE,
    from_address     text NOT NULL,
    from_name        text,
    to_address       text NOT NULL,
    subject          text NOT NULL,
    body_text        text NOT NULL,
    created_at       timestamptz NOT NULL,
    send_attempts    integer NOT NULL DEFAULT 0,
    last_error       text,
    -- When a failed e-mail is tried again; empty means as soon as possible.
    next_attempt_at  timestamptz
);

-- A link rests on the password it takes the place of, on the agent being active and on the address it was sent to:
-- it ends with any of them, whoever changes it and however.
CREATE FUNCTION agent_password_links_end() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM agent_password_links WHERE agent_id = NEW.id;
    RETURN NULL;
END;
$$;

CREATE TRIGGER agents_changed_end_password_links
    AFTER UPDATE OF password_hash, deactivated_at, email ON agents
    FOR EACH ROW WHEN (OLD.password_hash IS DISTINCT FROM NEW.password_hash
                       OR NEW.deactivated_at IS NOT NULL
                       OR OLD.email IS DISTINCT FROM NEW.email)
    EXECUTE FUNCTION agent_password_links_end();

-- Switching local sign-in off ends them all. The core sends none while it is off, which it reads under a share lock.
CREATE FUNCTION local_sign_in_off_ends_password_links() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM agent_password_links;
    RETURN NULL;
END;
$$;

CREATE TRIGGER local_sign_in_off_before_sessions_password_links
    AFTER UPDATE OF local_sign_in ON installation_settings
    FOR EACH ROW WHEN (NOT NEW.local_sign_in)
    EXECUTE FUNCTION local_sign_in_off_ends_password_links();

-- The mailbox that mail to an address goes to: whatever its case, and without what follows a `+` before its `@`,
-- as mail servers deliver helpdesk+ada@example.com where helpdesk@example.com goes.
CREATE FUNCTION mailbox_of(address text) RETURNS text
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    RETURN regexp_replace(lower(address), '\+[^@]*@', '@');

-- No link goes to an address the help desk ever wrote from: each request for an agent's looks there.
CREATE INDEX messages_written_from ON messages (mailbox_of(from_address)) WHERE direction = 'outbound';

-- Requests for these links are counted apart from those for the portal's and from failed sign-ins.
ALTER TABLE sign_in_failures
    DROP CONSTRAINT sign_in_failures_counted_as_check,
    ADD CONSTRAINT sign_in_failures_counted_as_check
        CHECK (counted_as IN ('password', 'link_request', 'password_link_request')),
    -- Whose code of two-step sign-in it was, given after the right password, in place of the account: it counts for
    -- the agent whichever e-mail address they have, and a password chosen with a link, which says nothing of the
    -- app, leaves it counted. The codes there at the upgrade stay with the address, for as long as they count. No
    -- reference, as for the browser: whoever is counted waits for nobody who changes the agent.
    ADD COLUMN agent_id uuid;
CREATE INDEX sign_in_failures_agent ON sign_in_failures (agent_id, failed_at) WHERE agent_id IS NOT NULL;

-- The entries of a link sent and of the password chosen with it are of security. As in 0099, the entries there
-- are neither read nor written, and the check only widens the one before.
ALTER TABLE security_record
    DROP CONSTRAINT security_record_kind_check,
    ADD CONSTRAINT security_record_kind_check CHECK (CASE category
        WHEN 'security' THEN kind IN (
            'agent.signed_in', 'agent.sign_in_failed', 'agent.sign_in_refused', 'agent.signed_out',
            'agent.added', 'agent.edited', 'agent.role_changed', 'agent.customer_access_changed',
            'agent.password_changed', 'agent.password_reset', 'agent.password_removed',
            'agent.password_link_sent', 'agent.password_chosen_with_link',
            'agent.two_step_set_up', 'agent.sign_in_code_failed', 'agent.recovery_code_used',
            'agent.two_step_app_changed', 'agent.recovery_codes_made', 'agent.two_step_removed',
            'agent.two_step_reset',
            'agent.identity_linked', 'agent.identity_unlinked', 'agent.deactivated',
            'agent.reactivated', 'role.created', 'role.renamed', 'role.permissions_changed',
            'role.made_default', 'role.removed', 'new_agents.customer_access_changed',
            'addon.registered', 'addon.switched_on', 'addon.switched_off', 'addon.url_changed',
            'addon.secrets_issued', 'addon.token_ended',
            'local_sign_in.switched_on', 'local_sign_in.switched_off',
            'local_sign_in.sessions_ended', 'portal_email_link.switched_on',
            'portal_email_link.switched_off', 'portal_email_link.sessions_ended',
            'figures_per_agent.turned_on', 'figures_per_agent.turned_off',
            'ticket_work_recording.turned_on', 'ticket_work_recording.turned_off',
            'security_record.retention_changed', 'security_record.exported', 'statistics.exported',
            'syslog_server.set_up', 'syslog_server.changed', 'syslog_server.removed',
            'ticket.passage_removed', 'requester.anonymised', 'requester.exported',
            'customer.anonymising_began', 'customer.anonymised',
            'personal_data.retention_changed', 'personal_data.anonymised',
            'installation_key.replaced', 'personal_data.upgrade_step_confirmed')
        WHEN 'configuration' THEN kind IN (
            'sla.created', 'sla.renamed', 'sla.edited', 'sla.made_default', 'sla.retired',
            'sla_settings.changed', 'inbox_time_limit.changed', 'new_ticket_limit.changed',
            'topic.created', 'topic.renamed', 'topic.moved', 'topic.visibility_changed', 'topic.retired',
            'topic.brought_back',
            'asset_kind.created', 'asset_kind.edited', 'addon.display_name_changed',
            'live_details_order.changed',
            'customer.created', 'customer.edited', 'customer.domain_added', 'customer.domain_removed',
            'customer.reference_added', 'customer.reference_removed', 'customer.offboarded',
            'customer.brought_back', 'requester.created', 'requester.edited',
            'requester.address_added', 'requester.address_removed', 'requester.made_key_requester',
            'requester.no_longer_key_requester', 'requester.merged', 'requester.moved',
            'requester.departed', 'requester.brought_back', 'site.created', 'site.edited',
            'site.retired', 'asset.created', 'asset.edited', 'asset.retired', 'asset.linked_into',
            'asset.addon_linked', 'asset.link_proposal_discarded', 'service.created', 'service.edited',
            'service.retired', 'service.customer_added', 'service.customer_removed',
            'service.asset_added', 'service.asset_removed', 'import.applied', 'addon.assets_changed')
        WHEN 'tickets' THEN kind IN (
            'ticket.opened', 'ticket.state_changed', 'ticket.waiting_reason_changed',
            'ticket.priority_changed', 'ticket.topic_changed', 'ticket.assignee_changed',
            'ticket.customer_changed', 'ticket.reply_sent', 'ticket.note_added')
        WHEN 'operation' THEN kind IN (
            'core.started', 'core.stopped', 'core.stopped_unexpectedly', 'core.upgraded',
            'database.fault_began', 'database.fault_ended',
            'mail_reading.fault_began', 'mail_reading.fault_ended',
            'mail_sending.fault_began', 'mail_sending.fault_ended',
            'addon.fault_began', 'addon.fault_ended', 'addon.events_undelivered',
            'syslog_server.fault_began', 'syslog_server.fault_ended',
            'security_record.entries_removed', 'setting.missing', 'setting.given',
            'installation_key.mismatch_began', 'installation_key.mismatch_ended')
        ELSE false END) NOT VALID;
