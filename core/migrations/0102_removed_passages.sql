-- Whoever manages personal data removes a passage from a message or a note
-- (docs/domain-rules.md, "Removing a passage"; ADR 0022).

-- Where a passage was removed, the text has the character U+FFFC, and `removed_passages` its place, in
-- characters from 0: a mark is what is at one of those places, never the character alone, which anybody
-- can write. A draft and a draft reply that an add-on proposes have marks too. The texts there are have none:
-- a column added with a default leaves the rows as they are.
ALTER TABLE messages ADD COLUMN removed_passages integer[] NOT NULL DEFAULT '{}';
ALTER TABLE notes ADD COLUMN removed_passages integer[] NOT NULL DEFAULT '{}';
ALTER TABLE drafts ADD COLUMN removed_passages integer[] NOT NULL DEFAULT '{}';
ALTER TABLE proposals ADD COLUMN removed_passages integer[] NOT NULL DEFAULT '{}';

-- How many times passages were removed from what is written on the ticket, or on one of its conversation.
-- It only grows: a text begun before a removal says a lower number, and is refused, as it may have the
-- passage still.
ALTER TABLE tickets ADD COLUMN removals integer NOT NULL DEFAULT 0;

-- No role there before the upgrade gets the permission, while the Administrator, which stores none,
-- allows it as it allows every other.
ALTER TABLE roles
    DROP CONSTRAINT roles_permissions_check,
    ADD CONSTRAINT roles_permissions_check CHECK (permissions <@ ARRAY[
        'tickets.work', 'tickets.reply', 'tickets.open', 'tickets.assign', 'tickets.move',
        'inbox.triage', 'customers.manage', 'catalog.manage', 'topics.manage', 'slas.manage',
        'agents.manage', 'roles.manage', 'addons.manage', 'mail.view', 'assets.remote_control',
        'agents.view_figures', 'security_record.view', 'personal_data.manage'
    ]::text[]);

-- Where a role has this name already, in whatever case, it stays as it is and none is made.
INSERT INTO roles (id, name, permissions) VALUES (gen_random_uuid(), 'Privacy and security',
    ARRAY['security_record.view', 'personal_data.manage'])
ON CONFLICT (lower(name)) DO NOTHING;

-- The entry of a passage removed, of security, which concerns the ticket by its number. As in migration
-- 0099, the checks hold for the entries written from now on, and those there are not read.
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
            'live_details_order.changed')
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
        'live_details_order', 'core', 'database', 'mail_reading', 'mail_sending', 'setting', 'ticket')) NOT VALID,
    ADD CONSTRAINT security_record_ticket CHECK (concerns <> 'ticket'
        OR (concerns_id IS NOT NULL AND concerns_name IS NOT NULL)) NOT VALID;
