-- An agent moves to another authenticator app, makes new recovery codes or removes two-step sign-in, and whoever
-- manages agents resets a colleague's (docs/domain-rules.md, "Signing in").

-- Whether the app being set up takes the place of the one that the agent has, once it is proved.
ALTER TABLE agent_app_setups
    ADD COLUMN in_place boolean NOT NULL DEFAULT false,
    -- The recovery code that the change was asked for with, as in agent_recovery_codes: it is used up when the
    -- change is made, so that one left half-way leaves it to the agent. None when it was a code of the app.
    ADD COLUMN given_code_hash bytea;

-- Recovery codes just made, which count for nothing until the agent says that they keep them: until then those
-- they had before hold. They are of the session they are made in, and end with it. How long they last is the core's
-- to say, by its clock.
CREATE TABLE agent_new_recovery_codes (
    session_token_hash  bytea PRIMARY KEY REFERENCES agent_sessions (token_hash) ON DELETE CASCADE,
    -- Another one each time, so that a page left open never keeps those of another.
    id                  uuid NOT NULL,
    -- SHA-256 of each, as in agent_recovery_codes.
    code_hashes         bytea[] NOT NULL,
    given_code_hash     bytea,
    made_at             timestamptz NOT NULL
);

-- What is done to two-step sign-in has entries of security. As in 0099, the entries there are neither read nor
-- written, and the check only widens the one before.
ALTER TABLE security_record
    DROP CONSTRAINT security_record_kind_check,
    ADD CONSTRAINT security_record_kind_check CHECK (CASE category
        WHEN 'security' THEN kind IN (
            'agent.signed_in', 'agent.sign_in_failed', 'agent.sign_in_refused', 'agent.signed_out',
            'agent.added', 'agent.edited', 'agent.role_changed', 'agent.customer_access_changed',
            'agent.password_changed', 'agent.password_reset', 'agent.password_removed',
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
