-- Anonymising a requester with their tickets (docs/domain-rules.md, "Anonymising"; ADR 0022): what tells who
-- they were and every text on those tickets goes for good, and the rows stay for what the statistics count.
-- `anonymised_at` says since when. What a row reads from then on is written here, in English, so that whatever
-- reads it finds that and never an empty text; agents and requesters are told in their language.

-- The rows there are have no such instant, and are not read: each check is NOT VALID, which holds for whatever
-- is written from now on.
ALTER TABLE tickets
    ADD COLUMN anonymised_at timestamptz,
    ADD CONSTRAINT tickets_anonymised_say_nothing CHECK (anonymised_at IS NULL
        OR (state = 'closed' AND title = 'Anonymised ticket')) NOT VALID;

ALTER TABLE requesters
    ADD COLUMN anonymised_at timestamptz,
    ADD CONSTRAINT requesters_anonymised_say_nothing CHECK (anonymised_at IS NULL
        OR (departed_at IS NOT NULL AND name IS NOT DISTINCT FROM 'Anonymised requester'
            AND phone_numbers = '{}' AND job_title IS NULL AND notes = '' AND site_id IS NULL
            AND portal_language IS NULL AND portal_signed_in_at IS NULL)) NOT VALID;

ALTER TABLE notes
    ADD COLUMN anonymised_at timestamptz,
    ADD CONSTRAINT notes_anonymised_say_nothing CHECK (anonymised_at IS NULL
        OR (body = '[anonymised]' AND removed_passages = '{}')) NOT VALID;

ALTER TABLE messages
    ADD COLUMN anonymised_at timestamptz,
    -- Only who a message was sent to is anonymised: a reply on the ticket of somebody else, whose text is
    -- the agent's.
    ADD COLUMN to_anonymised_at timestamptz,
    -- The customer of whoever had the address the message lost, or still has while nobody has it any more, by
    -- which agents limited to some customers and key requesters are shown it or not, as before. None when it
    -- was nobody's. It refers to no row:
    -- customers are never deleted, and anonymising would wait for those of everyone who wrote on a ticket.
    ADD COLUMN anonymised_customer_id uuid,
    ADD CONSTRAINT messages_anonymised_say_nothing CHECK (anonymised_at IS NULL
        OR (subject = 'Anonymised message' AND body_text = '[anonymised]' AND removed_passages = '{}'
            AND raw IS NULL AND text_not_kept IS NULL AND rfc_message_id IS NULL
            AND in_reply_to IS NULL AND "references" = '{}' AND last_error IS NULL
            AND (direction = 'outbound' OR (from_address = '(anonymised)' AND from_name IS NULL))
            AND coalesce(to_address LIKE '(anonymised%', true))) NOT VALID,
    ADD CONSTRAINT messages_to_an_anonymised_say_nothing CHECK (to_anonymised_at IS NULL
        OR (to_address IS NOT DISTINCT FROM '(anonymised)' AND last_error IS NULL)) NOT VALID;

ALTER TABLE announcement_recipients
    ADD COLUMN anonymised_at timestamptz,
    ADD CONSTRAINT announcement_recipients_anonymised_say_nothing CHECK (anonymised_at IS NULL
        OR (name IS NULL AND address = '(anonymised ' || requester_id || ')')) NOT VALID;

-- A recipient and the message that went to them lose the address together, in two statements.
ALTER TABLE messages
    ALTER CONSTRAINT messages_to_an_announcement_recipient DEFERRABLE INITIALLY IMMEDIATE;

-- The one exception to an announcement staying as it was sent: a recipient who is anonymised, or was merged
-- into who is, loses the name and the address, once and with nothing else changed.
CREATE FUNCTION announcement_recipients_stay_as_sent() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.anonymised_at IS NULL AND NEW.anonymised_at IS NOT NULL
       AND (NEW.announcement_id, NEW.requester_id, NEW.customer_id)
           = (OLD.announcement_id, OLD.requester_id, OLD.customer_id)
       AND EXISTS (SELECT 1 FROM requesters
                   WHERE anonymised_at IS NOT NULL
                     AND id = coalesce((SELECT kept_id FROM requester_merges
                                        WHERE merged_id = OLD.requester_id), OLD.requester_id)) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'an announcement stays as it was sent, with its recipients'
        USING ERRCODE = 'check_violation';
END;
$$;
DROP TRIGGER announcement_recipients_stay_as_sent ON announcement_recipients;
CREATE TRIGGER announcement_recipients_stay_as_sent BEFORE UPDATE OR DELETE ON announcement_recipients
    FOR EACH ROW EXECUTE FUNCTION announcement_recipients_stay_as_sent();

-- Nobody makes an anonymised row one that is not.
CREATE FUNCTION anonymised_for_good() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'what is anonymised stays so' USING ERRCODE = 'check_violation';
END;
$$;
CREATE TRIGGER tickets_anonymised_for_good BEFORE UPDATE ON tickets FOR EACH ROW
    WHEN (OLD.anonymised_at IS NOT NULL AND NEW.anonymised_at IS DISTINCT FROM OLD.anonymised_at)
    EXECUTE FUNCTION anonymised_for_good();
CREATE TRIGGER requesters_anonymised_for_good BEFORE UPDATE ON requesters FOR EACH ROW
    WHEN (OLD.anonymised_at IS NOT NULL AND NEW.anonymised_at IS DISTINCT FROM OLD.anonymised_at)
    EXECUTE FUNCTION anonymised_for_good();
CREATE TRIGGER messages_anonymised_for_good BEFORE UPDATE ON messages FOR EACH ROW
    WHEN ((OLD.anonymised_at IS NOT NULL AND NEW.anonymised_at IS DISTINCT FROM OLD.anonymised_at)
          OR (OLD.to_anonymised_at IS NOT NULL
              AND NEW.to_anonymised_at IS DISTINCT FROM OLD.to_anonymised_at))
    EXECUTE FUNCTION anonymised_for_good();
CREATE TRIGGER notes_anonymised_for_good BEFORE UPDATE ON notes FOR EACH ROW
    WHEN (OLD.anonymised_at IS NOT NULL AND NEW.anonymised_at IS DISTINCT FROM OLD.anonymised_at)
    EXECUTE FUNCTION anonymised_for_good();

-- Nothing is added to an anonymised ticket, whatever asks for it. The ticket is held, so that what is written
-- while it is being anonymised waits, and is refused then.
CREATE FUNCTION nothing_is_added_to_anonymised_tickets() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    since timestamptz;
BEGIN
    SELECT anonymised_at INTO since FROM tickets WHERE id = NEW.ticket_id FOR KEY SHARE;
    IF since IS NOT NULL THEN
        RAISE EXCEPTION 'the ticket is anonymised: nothing can be added to it'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER messages_not_on_anonymised_tickets BEFORE INSERT OR UPDATE OF ticket_id ON messages
    FOR EACH ROW WHEN (NEW.ticket_id IS NOT NULL) EXECUTE FUNCTION nothing_is_added_to_anonymised_tickets();
CREATE TRIGGER notes_not_on_anonymised_tickets BEFORE INSERT ON notes
    FOR EACH ROW EXECUTE FUNCTION nothing_is_added_to_anonymised_tickets();
CREATE TRIGGER drafts_not_on_anonymised_tickets BEFORE INSERT ON drafts
    FOR EACH ROW EXECUTE FUNCTION nothing_is_added_to_anonymised_tickets();
CREATE TRIGGER proposals_not_on_anonymised_tickets BEFORE INSERT ON proposals
    FOR EACH ROW WHEN (NEW.ticket_id IS NOT NULL) EXECUTE FUNCTION nothing_is_added_to_anonymised_tickets();
CREATE TRIGGER announcements_not_from_anonymised_tickets BEFORE INSERT ON announcements
    FOR EACH ROW EXECUTE FUNCTION nothing_is_added_to_anonymised_tickets();
CREATE TRIGGER remote_sessions_not_from_anonymised_tickets BEFORE INSERT ON remote_sessions
    FOR EACH ROW WHEN (NEW.ticket_id IS NOT NULL) EXECUTE FUNCTION nothing_is_added_to_anonymised_tickets();

-- An address is what leads to a requester: an anonymised one gets none.
CREATE FUNCTION anonymised_requesters_have_no_address() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM requesters
               WHERE id = NEW.requester_id AND anonymised_at IS NOT NULL) THEN
        RAISE EXCEPTION 'the requester is anonymised: nothing of theirs can be changed'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER anonymised_requesters_have_no_address BEFORE INSERT OR UPDATE OF requester_id
    ON requester_addresses FOR EACH ROW EXECUTE FUNCTION anonymised_requesters_have_no_address();

-- Whose an address was, and when. Anonymising cannot be undone, so a message from or to an address is emptied
-- only when it is known to be of the requester (`had_address` below). Kept by the database, so that no way of
-- giving, passing on or removing an address forgets it.
CREATE TABLE requester_address_periods (
    address      text NOT NULL,
    since        timestamptz NOT NULL,
    -- None while they still have it.
    until        timestamptz,
    -- None once they are anonymised: somebody had it, which is kept while a message from or to it stays.
    requester_id uuid REFERENCES requesters ON DELETE CASCADE,
    PRIMARY KEY (address, since),
    CONSTRAINT requester_address_periods_last CHECK (until > since),
    CONSTRAINT requester_address_periods_of_nobody_ended CHECK (requester_id IS NOT NULL OR until IS NOT NULL)
);
CREATE INDEX requester_address_periods_requester ON requester_address_periods (requester_id);

-- Since when they are kept: of a time before, nobody can say who else had an address.
ALTER TABLE installation_settings
    ADD COLUMN address_periods_kept_since timestamptz NOT NULL DEFAULT now();

-- Whoever has an address now had it since it was registered. A merge may have dated that later than now.
INSERT INTO requester_address_periods (address, requester_id, since)
SELECT address, requester_id, least(created_at, now()) FROM requester_addresses;

-- That somebody else had it before is known from the messages that opened their tickets and from the replies sent
-- to them, for the instant of the first one alone: enough to tell that what else came from there may be theirs,
-- and to take nothing for theirs. One sorted by hand before 0082 does not say what it did, and tells nothing.
INSERT INTO requester_address_periods (address, requester_id, since, until)
SELECT DISTINCT ON (told.address, told.requester_id)
       told.address, told.requester_id, told.at, told.at + interval '1 microsecond'
FROM (SELECT m.from_address AS address, t.requester_id, m.created_at AS at
      FROM messages m JOIN tickets t ON t.id = m.ticket_id
      WHERE m.direction = 'inbound'
        AND (m.sorted_as = 'opened' OR (m.sorted_as IS NULL AND m.created_at = t.created_at))
      UNION ALL
      SELECT m.to_address, t.requester_id, m.created_at
      FROM messages m JOIN tickets t ON t.id = m.ticket_id
      WHERE m.direction = 'outbound' AND m.announcement_id IS NULL) told
LEFT JOIN requester_addresses now_of ON now_of.address = told.address
WHERE told.requester_id IS NOT NULL AND told.address LIKE '%_@_%'
  AND (now_of.address IS NULL
       OR (now_of.requester_id <> told.requester_id AND told.at < least(now_of.created_at, now())))
ORDER BY told.address, told.requester_id, told.at
ON CONFLICT DO NOTHING;

-- The messages from or to an address. By hash, which holds an address of any length, as a sender can write one.
-- Building it reads every message once, with the table locked, as in 0087.
CREATE INDEX messages_address ON messages
    USING hash ((CASE direction WHEN 'inbound' THEN from_address ELSE to_address END));

-- The requester that a message from or to `wanted` at `instant` is known to be of: whoever had the address then.
-- When nobody did, the one who got it afterwards, as a sender becomes a requester after their first message, but
-- only if nobody else ever had it. Of an address with messages from before the periods were kept that is not
-- known, nor of those messages. None when it is not known.
CREATE FUNCTION had_address(wanted text, instant timestamptz) RETURNS uuid LANGUAGE sql STABLE AS $$
    SELECT CASE
        WHEN bool_or(had_then) THEN (array_agg(requester_id) FILTER (WHERE had_then))[1]
        WHEN bool_or(since > instant)
             AND count(requester_id) = count(*) AND count(DISTINCT requester_id) = 1
             AND instant > (SELECT address_periods_kept_since FROM installation_settings)
             AND NOT EXISTS (
                 SELECT 1 FROM messages m, installation_settings
                 WHERE CASE m.direction WHEN 'inbound' THEN m.from_address ELSE m.to_address END = wanted
                   AND m.created_at <= address_periods_kept_since)
        THEN (array_agg(requester_id))[1] END
    FROM (SELECT requester_id, since, since <= instant AND (until IS NULL OR until > instant) AS had_then
          FROM requester_address_periods WHERE address = wanted) periods
$$;

-- An address that passes on was of the one who departed until they did: from then until it passes nobody knows
-- who writes from it. A merge moves the periods with all the rest, below.
CREATE FUNCTION requester_address_periods_are_kept() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    ended timestamptz := now();
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.requester_id = OLD.requester_id
           OR EXISTS (SELECT 1 FROM requester_merges
                      WHERE merged_id = OLD.requester_id AND kept_id = NEW.requester_id) THEN
            RETURN NULL;
        END IF;
        ended := least(ended, (SELECT departed_at FROM requesters WHERE id = OLD.requester_id));
    END IF;
    -- However short it was, that they had it stays known.
    IF TG_OP <> 'INSERT' THEN
        UPDATE requester_address_periods SET until = greatest(ended, since + interval '1 microsecond')
            WHERE address = OLD.address AND until IS NULL;
    END IF;
    IF TG_OP <> 'DELETE' THEN
        INSERT INTO requester_address_periods (address, requester_id, since)
            SELECT NEW.address, NEW.requester_id, greatest(now(), max(until))
            FROM requester_address_periods WHERE address = NEW.address;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER requester_address_periods_are_kept
    AFTER INSERT OR DELETE OR UPDATE OF requester_id ON requester_addresses
    FOR EACH ROW EXECUTE FUNCTION requester_address_periods_are_kept();

CREATE FUNCTION requester_address_periods_merge() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE requester_address_periods SET requester_id = NEW.kept_id WHERE requester_id = NEW.merged_id;
    RETURN NULL;
END;
$$;
CREATE TRIGGER requester_address_periods_merge AFTER INSERT ON requester_merges
    FOR EACH ROW EXECUTE FUNCTION requester_address_periods_merge();

-- The entry of a requester anonymised is of security. As in 0099, the entries there are neither read nor
-- written, and the check only widens the one before.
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
            'ticket.passage_removed', 'requester.anonymised')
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
        ELSE false END) NOT VALID;
