-- How many new tickets one address opens by e-mail within an hour: past that, its messages that would open one
-- are held back in the inbox (docs/domain-rules.md, "Incoming messages").

ALTER TABLE installation_settings
    ADD COLUMN new_tickets_per_address integer NOT NULL DEFAULT 20
        CONSTRAINT installation_settings_new_tickets_per_address CHECK (new_tickets_per_address BETWEEN 1 AND 1000);

ALTER TABLE messages
    -- Whether the message opened the ticket it is on as it was read, and not an agent from the inbox. Of those
    -- there at the upgrade none is marked: the limit counts from then on.
    ADD COLUMN opened_ticket_by_itself boolean NOT NULL DEFAULT false,
    -- The customer whose ticket the message would have opened, had its address not been at the limit: kept as
    -- it was when the message was read, like the customer of a ticket, and changed as that is when the
    -- requester is moved. Null on every other message.
    ADD COLUMN held_for_customer_id uuid REFERENCES customers (id),
    ADD CONSTRAINT messages_opened_ticket_by_itself
        CHECK (NOT opened_ticket_by_itself OR (ticket_id IS NOT NULL AND sorted_at IS NULL)),
    ADD CONSTRAINT messages_held_back CHECK (
        held_for_customer_id IS NULL
        OR (direction = 'inbound' AND NOT written_in_portal AND (ticket_id IS NULL OR sorted_at IS NOT NULL)));

-- The tickets an address opened within the last hour. One that opened a ticket is no longer than e-mail allows, and
-- fits the index.
CREATE INDEX messages_opened_ticket ON messages (from_address, created_at) WHERE opened_ticket_by_itself;

-- The entry of a change of the limit, of configuration, which concerns the limit, of which there is one. As in
-- 0099, the entries there are neither read nor written, and the checks only widen those before.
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
        ELSE false END) NOT VALID,
    DROP CONSTRAINT security_record_concerns_check,
    ADD CONSTRAINT security_record_concerns_check CHECK (concerns IN (
        'agent', 'unknown_account', 'role', 'new_agents', 'addon', 'local_sign_in',
        'portal_email_link', 'figures_per_agent', 'ticket_work_recording', 'security_record',
        'statistics', 'syslog_server', 'sla', 'sla_settings', 'inbox_time_limit', 'new_ticket_limit',
        'topic', 'asset_kind', 'live_details_order', 'core', 'database', 'mail_reading', 'mail_sending',
        'setting', 'ticket', 'customer', 'requester', 'site', 'asset', 'service', 'import',
        'personal_data')) NOT VALID,
    ADD CONSTRAINT security_record_new_ticket_limit CHECK (concerns <> 'new_ticket_limit'
        OR (concerns_id IS NULL AND concerns_name IS NULL)) NOT VALID;
