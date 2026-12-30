-- The security record also tells of changes to agents, roles and customer access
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
        'security_record.retention_changed')),
    DROP CONSTRAINT security_record_concerns_check,
    ADD CONSTRAINT security_record_concerns_check CHECK (concerns IN (
        'agent', 'unknown_account', 'role', 'new_agents', 'security_record')),
    ADD CONSTRAINT security_record_role CHECK (concerns <> 'role'
        OR (concerns_id IS NOT NULL AND concerns_name IS NOT NULL)),
    ADD CONSTRAINT security_record_new_agents CHECK (concerns <> 'new_agents'
        OR (concerns_id IS NULL AND concerns_name IS NULL));
