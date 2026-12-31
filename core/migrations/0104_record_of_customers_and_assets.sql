-- The activity record tells of the changes to customers, requesters, sites, assets and services
-- (docs/domain-rules.md, "Security record").

-- What an add-on is changing of the assets it supplies, until its entry is written: a run is what it
-- sends without a pause. The core writes the entry, one for each run, and removes the row.
CREATE TABLE addon_runs (
    addon_id uuid PRIMARY KEY REFERENCES addons,
    -- The first change.
    began_at timestamptz NOT NULL,
    -- The last change, or the last asset sent since, also as it was.
    last_seen_at timestamptz NOT NULL,
    -- Where the last change came from.
    address text,
    -- How many assets it created, edited, brought back, retired and unlinked itself from.
    created bigint NOT NULL DEFAULT 0,
    edited bigint NOT NULL DEFAULT 0,
    brought_back bigint NOT NULL DEFAULT 0,
    retired bigint NOT NULL DEFAULT 0,
    unlinked bigint NOT NULL DEFAULT 0
);

-- The entries of these changes, of configuration. As in migration 0099, the checks hold for the entries
-- written from now on, and those there are not read.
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
        'portal_email_link', 'figures_per_agent', 'security_record', 'statistics',
        'syslog_server', 'sla', 'sla_settings', 'inbox_time_limit', 'topic', 'asset_kind',
        'live_details_order', 'core', 'database', 'mail_reading', 'mail_sending', 'setting', 'ticket',
        'customer', 'requester', 'site', 'asset', 'service', 'import')) NOT VALID,
    -- Who or what these are is looked up as the entry is read: the record holds the identifier alone.
    ADD CONSTRAINT security_record_without_names CHECK (CASE
        WHEN concerns IN ('customer', 'requester', 'site', 'asset', 'service')
            THEN concerns_id IS NOT NULL AND concerns_name IS NULL
        WHEN concerns = 'import' THEN concerns_id IS NULL AND concerns_name IS NULL
        ELSE true END) NOT VALID;
