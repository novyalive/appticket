-- The security record also tells of changes to add-ons, to whether local sign-in, the portal's e-mail
-- link and figures per agent are on, and of the sessions that end because one of the first two is off
-- (docs/domain-rules.md, "Security record"). The entries there stay as they are.
ALTER TABLE security_record
    DROP CONSTRAINT security_record_kind_check,
    ADD CONSTRAINT security_record_kind_check CHECK (kind IN (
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
        'syslog_server.set_up', 'syslog_server.changed', 'syslog_server.removed')),
    DROP CONSTRAINT security_record_concerns_check,
    ADD CONSTRAINT security_record_concerns_check CHECK (concerns IN (
        'agent', 'unknown_account', 'role', 'new_agents', 'addon', 'local_sign_in',
        'portal_email_link', 'figures_per_agent', 'security_record', 'statistics',
        'syslog_server')),
    ADD CONSTRAINT security_record_addon CHECK (concerns <> 'addon'
        OR (concerns_id IS NOT NULL AND concerns_name IS NOT NULL)),
    ADD CONSTRAINT security_record_settings CHECK (
        concerns NOT IN ('local_sign_in', 'portal_email_link', 'figures_per_agent')
        OR (concerns_id IS NULL AND concerns_name IS NULL));
