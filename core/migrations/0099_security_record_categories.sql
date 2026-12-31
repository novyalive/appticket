-- Every entry of the record has a category (docs/domain-rules.md, "Security record"): those there are
-- security, and the changes to the installation's settings are configuration from now on.
--
-- The entries there are neither read nor written, however many they are: a column added with a default
-- keeps it apart from the rows, and each check is NOT VALID, which holds for every entry written from now
-- on. Those from before were held to a narrower list of kinds, all of them of security.
--
-- The defaults stay: a core of the version before, still at work while this one takes its place, names
-- neither the category of an entry nor those of a server. Its entries are of security.
ALTER TABLE security_record ADD COLUMN category text NOT NULL DEFAULT 'security';
ALTER TABLE security_record
    -- A kind is of one category, so that no mistake gives an entry of security the retention time of the
    -- others. No kind is of tickets or operation yet.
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
            'syslog_server.set_up', 'syslog_server.changed', 'syslog_server.removed')
        WHEN 'configuration' THEN kind IN (
            'sla.created', 'sla.renamed', 'sla.edited', 'sla.made_default', 'sla.retired',
            'sla_settings.changed', 'inbox_time_limit.changed', 'topic.created', 'topic.renamed',
            'topic.moved', 'topic.visibility_changed', 'topic.retired', 'topic.brought_back',
            'asset_kind.created', 'asset_kind.edited', 'addon.display_name_changed',
            'live_details_order.changed')
        ELSE false END) NOT VALID,
    DROP CONSTRAINT security_record_concerns_check,
    ADD CONSTRAINT security_record_concerns_check CHECK (concerns IN (
        'agent', 'unknown_account', 'role', 'new_agents', 'addon', 'local_sign_in',
        'portal_email_link', 'figures_per_agent', 'security_record', 'statistics',
        'syslog_server', 'sla', 'sla_settings', 'inbox_time_limit', 'topic', 'asset_kind',
        'live_details_order')) NOT VALID,
    ADD CONSTRAINT security_record_configuration_concerned CHECK (CASE
        WHEN concerns IN ('sla', 'topic', 'asset_kind')
            THEN concerns_id IS NOT NULL AND concerns_name IS NOT NULL
        WHEN concerns IN ('sla_settings', 'inbox_time_limit', 'live_details_order')
            THEN concerns_id IS NULL AND concerns_name IS NULL
        ELSE true END) NOT VALID,
    -- An add-on gives its display name with its own token: the entry concerns the add-on that did it.
    DROP CONSTRAINT security_record_by_whom_check,
    ADD CONSTRAINT security_record_by_whom_check CHECK (by_whom IN (
        'agent', 'command_line', 'core', 'nobody', 'addon')) NOT VALID;

-- The entries of the other categories share a retention time of their own.
ALTER TABLE installation_settings
    ADD COLUMN other_entries_retention_months integer NOT NULL DEFAULT 3
        CONSTRAINT installation_settings_other_entries_retention
        CHECK (other_entries_retention_months BETWEEN 1 AND 24);

-- As it was for the entries of security, and by the other time for all others.
CREATE OR REPLACE FUNCTION security_record_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND security_record_retention_passed(
        OLD.at,
        (SELECT CASE WHEN OLD.category IN ('configuration', 'tickets', 'operation')
                     THEN other_entries_retention_months ELSE security_record_retention_months END
         FROM installation_settings),
        now()
    ) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'an entry of the security record is never changed, nor deleted before its retention time has passed'
        USING ERRCODE = 'integrity_constraint_violation';
END;
$$;

-- Which categories a syslog server is sent: also one set up before is sent the configuration from now on.
-- What waits for it is of security, and is still sent.
ALTER TABLE syslog_server
    ADD COLUMN categories text[] NOT NULL DEFAULT '{security,configuration,operation}',
    ADD CONSTRAINT syslog_server_categories CHECK (cardinality(categories) > 0
        AND array_position(categories, NULL) IS NULL
        AND categories <@ ARRAY['security', 'configuration', 'tickets', 'operation']);
