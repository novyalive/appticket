-- The record also tells of the work on tickets, when the help desk decides so (docs/domain-rules.md,
-- "Security record"): who opened a ticket, changed it, sent a reply on it or added a note, and when.

-- Since when it does, by the core's clock; none while it does not, as in every installation until an
-- Administrator turns it on, this one after the upgrade included.
ALTER TABLE installation_settings ADD COLUMN ticket_work_recorded_since timestamptz;

-- As in 0099, the entries there are neither read nor written: each check is NOT VALID, which holds for every
-- entry from now on, and only widens the one before.
ALTER TABLE security_record
    DROP CONSTRAINT security_record_kind_check,
    ADD CONSTRAINT security_record_kind_check CHECK (CASE category
        WHEN 'security' THEN kind IN (
            'agent.signed_in', 'agent.sign_in_failed', 'agent.sign_in_refused', 'agent.signed_out',
            'agent.added', 'agent.edited', 'agent.role_changed', 'agent.customer_access_changed',
            'agent.password_changed', 'agent.password_reset', 'agent.password_removed',
            'agent.identity_linked', 'agent.identity_unlinked', 'agent.deactivated',
            'agent.reactivated', 'role.created', 'role.renamed', 'role.permissions_changed',
            'role.made_default', 'role.removed', 'new_agents.customer_access_changed',
            'addon.registered', 'addon.switched_on', 'addon.switched_off', 'addon.url_changed',
            'addon.secrets_issued', 'local_sign_in.switched_on', 'local_sign_in.switched_off',
            'local_sign_in.sessions_ended', 'portal_email_link.switched_on',
            'portal_email_link.switched_off', 'portal_email_link.sessions_ended',
            'figures_per_agent.turned_on', 'figures_per_agent.turned_off',
            'ticket_work_recording.turned_on', 'ticket_work_recording.turned_off',
            'security_record.retention_changed', 'security_record.exported', 'statistics.exported',
            'syslog_server.set_up', 'syslog_server.changed', 'syslog_server.removed',
            'ticket.passage_removed')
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
            'security_record.entries_removed', 'setting.missing', 'setting.given')
        ELSE false END) NOT VALID,
    DROP CONSTRAINT security_record_concerns_check,
    ADD CONSTRAINT security_record_concerns_check CHECK (concerns IN (
        'agent', 'unknown_account', 'role', 'new_agents', 'addon', 'local_sign_in',
        'portal_email_link', 'figures_per_agent', 'ticket_work_recording', 'security_record',
        'statistics', 'syslog_server', 'sla', 'sla_settings', 'inbox_time_limit', 'topic',
        'asset_kind', 'live_details_order', 'core', 'database', 'mail_reading', 'mail_sending',
        'setting', 'ticket', 'customer', 'requester', 'site', 'asset', 'service', 'import')) NOT VALID,
    ADD CONSTRAINT security_record_ticket_work_recording CHECK (concerns <> 'ticket_work_recording'
        OR (concerns_id IS NULL AND concerns_name IS NULL)) NOT VALID,
    -- A received message opens a ticket or reopens one. From whom it came is in no entry.
    DROP CONSTRAINT security_record_by_whom_check,
    ADD CONSTRAINT security_record_by_whom_check CHECK (by_whom IN (
        'agent', 'command_line', 'core', 'nobody', 'addon', 'message')) NOT VALID,
    -- The one before, which gave a name to agents only: an add-on that works on a ticket has the one it is
    -- registered with, while one that changes itself is named as what the entry concerns.
    DROP CONSTRAINT security_record_check1,
    ADD CONSTRAINT security_record_by_name CHECK (CASE by_whom
        WHEN 'agent' THEN by_name IS NOT NULL
        WHEN 'addon' THEN (by_name IS NOT NULL) = (concerns <> 'addon')
        ELSE by_name IS NULL END) NOT VALID;
