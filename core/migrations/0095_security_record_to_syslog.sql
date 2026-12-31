-- The syslog server the entries of the security record are sent to (docs/domain-rules.md, "Security
-- record"): one row while an Administrator has one set up, none otherwise.
CREATE TABLE syslog_server (
    only_one              boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    -- Which setting up it is: another one each time a server is set up where there was none, and the
    -- same while it is changed.
    setup_id              uuid NOT NULL,
    host                  text NOT NULL CHECK (host <> '' AND length(host) <= 253),
    port                  integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
    -- The certificates of the authorities its own is checked against, in PEM; none for the public ones.
    certificate_authority text CHECK (certificate_authority LIKE '-----BEGIN CERTIFICATE-----%'
                                      AND certificate_authority NOT LIKE '%PRIVATE KEY%'),
    -- The lowest severity sent, by its number in RFC 5424: 2 critical, 3 error, 4 warning, 5 notice,
    -- 6 informational. A higher number is a lower severity.
    lowest_severity       smallint NOT NULL CHECK (lowest_severity BETWEEN 2 AND 6),
    -- The core that is sending entries now and until when it has the turn, by the core's clock.
    sending_core          uuid,
    sending_until         timestamptz,
    CHECK ((sending_core IS NULL) = (sending_until IS NULL))
);

-- The entries still to be sent: one row for each, written in the entry's own transaction by whoever
-- writes it and deleted once it was sent. It is how the core remembers what it has sent. A mark on the
-- last entry sent would not do: transactions commit in another order than their entries' times, and an
-- entry committed after the mark had passed its time would never be sent. Here it is there from the
-- moment it can be seen, whatever its time.
--
-- It refers to its entry and to its setting up without a foreign key, so that whoever signs in or
-- changes something waits for nobody here. A row whose entry is gone, removed at the end of its
-- retention time, or whose setting up is over is never sent, and is deleted once it is among the first.
CREATE TABLE security_record_to_send (
    at       timestamptz NOT NULL,
    entry_id uuid NOT NULL,
    setup_id uuid NOT NULL,
    -- The order of the record, in which they are sent.
    PRIMARY KEY (at, entry_id)
);

-- Setting up, changing and removing the server have their entries.
ALTER TABLE security_record
    DROP CONSTRAINT security_record_kind_check,
    ADD CONSTRAINT security_record_kind_check CHECK (kind IN (
        'agent.signed_in', 'agent.sign_in_failed', 'agent.sign_in_refused', 'agent.signed_out',
        'agent.added', 'agent.edited', 'agent.role_changed', 'agent.customer_access_changed',
        'agent.password_changed', 'agent.password_reset', 'agent.password_removed',
        'agent.identity_linked', 'agent.identity_unlinked', 'agent.deactivated',
        'agent.reactivated', 'role.created', 'role.renamed', 'role.permissions_changed',
        'role.made_default', 'role.removed', 'new_agents.customer_access_changed',
        'security_record.retention_changed', 'security_record.exported', 'statistics.exported',
        'syslog_server.set_up', 'syslog_server.changed', 'syslog_server.removed')),
    DROP CONSTRAINT security_record_concerns_check,
    ADD CONSTRAINT security_record_concerns_check CHECK (concerns IN (
        'agent', 'unknown_account', 'role', 'new_agents', 'security_record', 'statistics',
        'syslog_server')),
    ADD CONSTRAINT security_record_syslog_server CHECK (concerns <> 'syslog_server'
        OR (concerns_id IS NULL AND concerns_name IS NULL));
