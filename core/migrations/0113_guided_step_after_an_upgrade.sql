-- A discarded message is anonymised by itself once a time of its own has passed, and an installation that is upgraded
-- removes nothing until whoever manages personal data has gone through a guided step (docs/domain-rules.md,
-- "Anonymising"; ADR 0022). Both are in the row of 0110, which whoever anonymises a batch holds until it ends.
ALTER TABLE personal_data_retention
    -- The switch and the time of the discarded messages, as `anonymises` and `months` are of the tickets, in days
    -- of 24 hours. `discarded_default_since` is as `default_since`.
    ADD COLUMN anonymises_discarded boolean NOT NULL DEFAULT false,
    ADD COLUMN discarded_days integer NOT NULL DEFAULT 30
        CONSTRAINT personal_data_retention_discarded_days CHECK (discarded_days BETWEEN 1 AND 365),
    ADD COLUMN discarded_default_since timestamptz
        CONSTRAINT personal_data_retention_discarded_default_is_on
            CHECK (discarded_default_since IS NULL OR anonymises_discarded),
    -- Whether the guided step is still to be confirmed. It is in every database that has something before this
    -- migration, also where the tickets are anonymised by themselves already: nothing more is until then.
    ADD COLUMN upgrade_step_due boolean NOT NULL DEFAULT true,
    -- Whether the originals of e-mails still stored are being removed: from when the step is confirmed until none is
    -- left, and then when that was.
    ADD COLUMN removes_originals boolean NOT NULL DEFAULT false
        CONSTRAINT personal_data_retention_originals_after_the_step
            CHECK (NOT (removes_originals AND upgrade_step_due)),
    ADD COLUMN originals_removed_at timestamptz,
    -- As `tickets_untold`.
    ADD COLUMN discarded_untold bigint NOT NULL DEFAULT 0 CHECK (discarded_untold >= 0),
    ADD COLUMN originals_untold bigint NOT NULL DEFAULT 0 CHECK (originals_untold >= 0);

-- A database with nobody in it is a new one that is being made, and has nothing to choose about, also when the
-- start that makes it stops before its end.
UPDATE personal_data_retention SET upgrade_step_due = false
WHERE NOT (EXISTS (SELECT 1 FROM agents) OR EXISTS (SELECT 1 FROM requesters)
           OR EXISTS (SELECT 1 FROM tickets) OR EXISTS (SELECT 1 FROM messages));

-- The discarded messages with their texts, which the core looks through every minute, and the originals still
-- stored, which it counts, measures and removes. Making each reads the messages once, but not the originals
-- themselves, with the table locked.
CREATE INDEX messages_discarded ON messages (discarded_at)
    WHERE discarded_at IS NOT NULL AND anonymised_at IS NULL;
CREATE INDEX messages_with_original ON messages (id) WHERE raw IS NOT NULL;

-- The entry of the guided step is of security. As in 0110, the entries there are neither read nor written, and the
-- check only widens the one before.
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
            'ticket.passage_removed', 'requester.anonymised', 'customer.anonymising_began', 'customer.anonymised',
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
