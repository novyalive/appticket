-- The record also tells how the product runs (docs/domain-rules.md, "Security record"): the core's starts,
-- stops and versions, the faults that begin and end, what is removed at the end of its time, and the
-- settings that are missing.
--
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
            'security_record.retention_changed', 'security_record.exported', 'statistics.exported',
            'syslog_server.set_up', 'syslog_server.changed', 'syslog_server.removed')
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
        'live_details_order', 'core', 'database', 'mail_reading', 'mail_sending', 'setting')) NOT VALID,
    ADD CONSTRAINT security_record_operation_concerned CHECK (
        concerns NOT IN ('core', 'database', 'mail_reading', 'mail_sending', 'setting')
        OR (concerns_id IS NULL AND concerns_name IS NULL)) NOT VALID;

-- What fails now: a row from the first failed attempt until one works, so that a restart of the core
-- neither forgets a fault nor tells it twice. It is written for the first three failed attempts in a row and
-- when the fault begins, not for those after.
--
-- The settings that are missing are kept here too, from the first start without one to the start that has it
-- or no longer needs it: they are no Fault as the glossary has it, but are told once in the same way.
CREATE TABLE faults (
    -- The kind of thing that fails, and which one: the id of an add-on, the name of a setting, or nothing
    -- for what there is one of. The syslog server keeps its own in its row.
    of              text NOT NULL CHECK (of IN ('mail_reading', 'mail_sending', 'addon', 'setting')),
    which           text NOT NULL,
    -- The way it was tried, where there are two that fail and work apart: they have a row each and one fault,
    -- which ends when no way has it any more.
    way             text NOT NULL DEFAULT '' CHECK (CASE of
        WHEN 'mail_sending' THEN way IN ('server', 'messages')
        WHEN 'addon' THEN way IN ('events', 'reads')
        ELSE way = '' END),
    -- The first failed attempt, by the core's clock; once it is a fault, that of the fault.
    failing_since   timestamptz NOT NULL,
    failed_attempts integer NOT NULL CHECK (failed_attempts BETWEEN 1 AND 3),
    -- When it became a fault, or part of the one there was; none while it is too short to be one.
    began_at        timestamptz,
    -- Why the last of the attempts written here failed: a word of a fixed list. None for a setting.
    reason          text,
    PRIMARY KEY (of, which, way)
);

ALTER TABLE syslog_server
    -- Whether the entry of the fault there is now was written. It says nothing without `failing_since`,
    -- which a core of the version before may end while this one takes its place.
    ADD COLUMN fault_recorded boolean NOT NULL DEFAULT false;

-- The cores at work: a row from a core's start to its stop. One that is still there and was not seen for
-- a while is of a core that ended without stopping.
CREATE TABLE core_runs (
    id           uuid PRIMARY KEY,
    version      text NOT NULL,
    -- By the database's clock, which all cores share.
    last_seen_at timestamptz NOT NULL,
    -- Whether an entry told that it ended without stopping: that is told once, also of one that goes on.
    told_as_lost boolean NOT NULL DEFAULT false
);

-- The version of the core that ran last and the last migration that an entry told of: none is known yet of
-- the version before this one.
CREATE TABLE installed_version (
    only_one       boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    version        text,
    last_migration bigint NOT NULL
);
INSERT INTO installed_version (last_migration)
SELECT coalesce(max(version), 0) FROM _sqlx_migrations;

-- How many entries of the record were removed at the end of their retention time since an entry told of it,
-- by category, and when that was.
CREATE TABLE entries_removed (
    category text PRIMARY KEY CHECK (category IN ('security', 'configuration', 'tickets', 'operation')),
    entries  bigint NOT NULL CHECK (entries >= 0),
    told_at  timestamptz
);

-- How many of the events that ended undelivered an entry told of, and when that was. Those of before the
-- upgrade are told of already.
ALTER TABLE addons
    ADD COLUMN ended_undelivered_told bigint NOT NULL DEFAULT 0,
    ADD COLUMN ended_undelivered_told_at timestamptz;
UPDATE addons SET ended_undelivered_told = ended_undelivered WHERE ended_undelivered > 0;
