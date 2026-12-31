-- The syslog server (docs/domain-rules.md, "Security record") can be connected to without encryption,
-- the core keeps whether entries are not arriving and how many ended before they could be sent, and the
-- server used until then is told of its own change before another takes over. A server set up before
-- stays encrypted.
ALTER TABLE syslog_server
    ADD COLUMN encrypted boolean NOT NULL DEFAULT true,
    -- The entries of this setting up whose retention time ended before they could be sent.
    ADD COLUMN ended_unsent bigint NOT NULL DEFAULT 0 CHECK (ended_unsent >= 0),
    -- The attempts to send that failed since the last time that nothing waited, when the first of them
    -- was, and why the last attempt failed: none once one succeeds, though others still wait.
    ADD COLUMN failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    ADD COLUMN failing_since timestamptz,
    ADD COLUMN failing_for text CHECK (failing_for IN (
        'name_not_found', 'refused', 'no_answer', 'no_tls', 'certificate_of_another_authority',
        'certificate_for_another_name', 'certificate_out_of_date', 'certificate_not_accepted',
        'certificate_asked_for', 'closed', 'never_closed')),
    -- The change being made, while the server until now is told of it, and until when it has the server,
    -- by the core's clock.
    ADD COLUMN changing uuid,
    ADD COLUMN changing_until timestamptz,
    -- Without encryption there is no certificate to check.
    ADD CONSTRAINT syslog_server_authority_with_encryption
        CHECK (encrypted OR certificate_authority IS NULL),
    ADD CONSTRAINT syslog_server_failing CHECK (
        (failed_attempts > 0) = (failing_since IS NOT NULL)
        AND (failing_for IS NULL OR failing_since IS NOT NULL)),
    ADD CONSTRAINT syslog_server_changing CHECK ((changing IS NULL) = (changing_until IS NULL));
