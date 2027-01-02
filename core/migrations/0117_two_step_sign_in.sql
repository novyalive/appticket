-- An agent signs in with a password and a second step (docs/domain-rules.md, "Signing in"; ADR 0024).

-- What an agent proves who they are with at a sign-in, beside the password. An authenticator app is the only
-- method there is, one for each agent; another, such as a passkey, is a row with columns of its own.
CREATE TABLE agent_sign_in_methods (
    id          uuid PRIMARY KEY,
    agent_id    uuid NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    method      text NOT NULL CONSTRAINT agent_sign_in_methods_method CHECK (method IN ('authenticator_app')),
    set_up_at   timestamptz NOT NULL,
    -- The app's key, encrypted with the installation's (docs/domain-rules.md, "The installation's key").
    app_key     bytea,
    -- The 30 seconds of the last code taken, counted from 1970: none of them or before is taken again.
    last_step   bigint,
    CONSTRAINT agent_sign_in_methods_app
        CHECK ((method = 'authenticator_app') = (app_key IS NOT NULL AND last_step IS NOT NULL))
);
CREATE INDEX agent_sign_in_methods_agent_id ON agent_sign_in_methods (agent_id);
CREATE UNIQUE INDEX agent_sign_in_methods_one_app ON agent_sign_in_methods (agent_id)
    WHERE method = 'authenticator_app';

-- The recovery codes an agent has left: one that is used is deleted.
CREATE TABLE agent_recovery_codes (
    agent_id   uuid NOT NULL REFERENCES agents (id) ON DELETE CASCADE,
    -- SHA-256 of the code, which is random, as of a session's token.
    code_hash  bytea NOT NULL,
    PRIMARY KEY (agent_id, code_hash)
);

-- An app being set up, which counts for nothing until the agent confirms that they have the recovery codes. It
-- is of the session it is made in, and ends with it. How long it lasts is the core's to say, by its clock.
CREATE TABLE agent_app_setups (
    session_token_hash   bytea PRIMARY KEY REFERENCES agent_sessions (token_hash) ON DELETE CASCADE,
    -- Another one each time it begins, so that a page left open never goes on with the one of another.
    id                   uuid NOT NULL,
    app_key              bytea NOT NULL,
    began_at             timestamptz NOT NULL,
    -- Of the code that proved the app, and of the recovery codes shown then.
    last_step            bigint,
    recovery_code_hashes bytea[],
    CONSTRAINT agent_app_setups_proven CHECK ((last_step IS NULL) = (recovery_code_hashes IS NULL))
);

-- Whether the code was given already, in a sign-in under way with another step left.
ALTER TABLE agent_sign_ins_under_way ADD COLUMN code_given boolean NOT NULL DEFAULT false;

-- The entries of two-step sign-in are of security. As in 0099, the entries there are neither read nor written,
-- and the check only widens the one before.
ALTER TABLE security_record
    DROP CONSTRAINT security_record_kind_check,
    ADD CONSTRAINT security_record_kind_check CHECK (CASE category
        WHEN 'security' THEN kind IN (
            'agent.signed_in', 'agent.sign_in_failed', 'agent.sign_in_refused', 'agent.signed_out',
            'agent.added', 'agent.edited', 'agent.role_changed', 'agent.customer_access_changed',
            'agent.password_changed', 'agent.password_reset', 'agent.password_removed',
            'agent.two_step_set_up', 'agent.sign_in_code_failed', 'agent.recovery_code_used',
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
            'sla_settings.changed', 'inbox_time_limit.changed', 'topic.created', 'topic.renamed',
            'topic.moved', 'topic.visibility_changed', 'topic.retired', 'topic.brought_back',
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
