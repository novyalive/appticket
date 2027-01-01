-- Closed tickets and departed requesters are anonymised by themselves once their retention time has passed
-- (docs/domain-rules.md, "Anonymising"; ADR 0022). One row, always there. It is apart from the installation's
-- settings, which sign-ins read: whoever anonymises a batch holds it until the batch ends, so that a switch
-- turned off, or a longer time, comes before all of the batch or after it.
--
-- Off, as it cannot be undone: an installation that upgrades loses nothing until somebody who manages personal
-- data turns it on. Only a new database is given it on, by the command that makes it (`migrations::apply`); one
-- where that did not get to its end stays off. That is a default and nobody's choice: what is older than it was
-- put there from elsewhere, and is not anonymised until somebody confirms it.
CREATE TABLE personal_data_retention (
    only_one          boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    anonymises        boolean NOT NULL DEFAULT false,
    months            integer NOT NULL DEFAULT 12
        CONSTRAINT personal_data_retention_months CHECK (months BETWEEN 1 AND 120),
    -- Since when it is on by default; NULL once whoever manages personal data turned it on or off.
    default_since     timestamptz
        CONSTRAINT personal_data_retention_default_is_on CHECK (default_since IS NULL OR anonymises),
    -- How many were anonymised since an entry of the activity record told of it, and when that was: written with
    -- each batch, so that an interrupted run is told of whole and once.
    tickets_untold    bigint NOT NULL DEFAULT 0 CHECK (tickets_untold >= 0),
    requesters_untold bigint NOT NULL DEFAULT 0 CHECK (requesters_untold >= 0),
    told_at           timestamptz
);
INSERT INTO personal_data_retention DEFAULT VALUES;

-- Whether a retention time has passed is now asked of tickets and requesters too: it is the same answer as of the
-- entries of the activity record (0092), under a name that is not theirs alone.
ALTER FUNCTION security_record_retention_passed(timestamptz, integer, timestamptz) RENAME TO retention_passed;
CREATE OR REPLACE FUNCTION security_record_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND retention_passed(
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

-- The closed tickets with their texts, which the core looks through every minute for those past their time, and
-- the resolved ones, which Administration counts and the ticket list can be narrowed to. Making it reads the
-- tickets once, with the table locked.
CREATE INDEX tickets_ended ON tickets (state, turn_since)
    WHERE state IN ('resolved', 'closed') AND anonymised_at IS NULL;
CREATE INDEX requesters_departed ON requesters (departed_at)
    WHERE departed_at IS NOT NULL AND anonymised_at IS NULL;

-- The entries of the switch and the time being changed, and of how many were anonymised, are of security. As in
-- 0099, the entries there are neither read nor written, and the checks only widen the ones before.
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
            'ticket.passage_removed', 'requester.anonymised',
            'personal_data.retention_changed', 'personal_data.anonymised')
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
        'setting', 'ticket', 'customer', 'requester', 'site', 'asset', 'service', 'import',
        'personal_data')) NOT VALID,
    ADD CONSTRAINT security_record_personal_data CHECK (concerns <> 'personal_data'
        OR (concerns_id IS NULL AND concerns_name IS NULL)) NOT VALID;
