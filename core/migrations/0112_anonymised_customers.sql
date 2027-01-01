-- Anonymising an offboarded customer with its requesters and tickets (docs/domain-rules.md, "Anonymising"; ADR
-- 0022). It takes several steps: `anonymising_since` says since when it is under way, and `anonymised_at` since
-- when nothing is left to do. In between nothing can be added to the customer, and it cannot come back.
ALTER TABLE customers
    ADD COLUMN anonymising_since timestamptz,
    ADD COLUMN anonymised_at timestamptz,
    -- While it is under way, the external references and mail domains it had: they go as it begins, and an add-on
    -- may still report a conflict that names one before it ends.
    ADD COLUMN anonymising_words text[],
    -- What tells one anonymised customer from another, in its name too: nothing else of it does.
    ADD COLUMN anonymised_number integer,
    ADD CONSTRAINT customers_anonymised_number UNIQUE (anonymised_number),
    ADD CONSTRAINT customers_anonymising_offboarded CHECK (anonymising_since IS NULL
        OR (offboarded_at IS NOT NULL AND NOT is_help_desk)),
    ADD CONSTRAINT customers_anonymised_say_nothing CHECK (
        (anonymised_at IS NULL) = (anonymised_number IS NULL)
        AND (anonymising_words IS NULL) = (anonymising_since IS NULL OR anonymised_at IS NOT NULL)
        AND (anonymised_at IS NULL
             OR (anonymising_since IS NOT NULL
                 AND name = 'Anonymised customer ' || anonymised_number
                 AND num_nonnulls(legal_name, tax_id, tax_country, address, phone, website) = 0
                 AND notes = '')));
CREATE INDEX customers_being_anonymised ON customers (anonymising_since)
    WHERE anonymising_since IS NOT NULL AND anonymised_at IS NULL;

CREATE TRIGGER customers_anonymised_for_good BEFORE UPDATE ON customers FOR EACH ROW
    WHEN (OLD.anonymised_at IS NOT NULL
          OR (OLD.anonymising_since IS NOT NULL
              AND (NEW.anonymising_since IS DISTINCT FROM OLD.anonymising_since
                   OR NEW.offboarded_at IS DISTINCT FROM OLD.offboarded_at)))
    EXECUTE FUNCTION anonymised_for_good();

-- Nothing is added to a customer from when its anonymising began, whatever asks for it. The customer is held, so
-- that what is written while it begins waits, and is refused then.
CREATE FUNCTION nothing_is_added_to_anonymised_customers() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    since timestamptz;
BEGIN
    SELECT anonymising_since INTO since FROM customers WHERE id = NEW.customer_id FOR KEY SHARE;
    IF since IS NOT NULL THEN
        RAISE EXCEPTION 'the customer is anonymised, or is being anonymised: nothing can be added to it'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER requesters_not_to_anonymised_customers BEFORE INSERT OR UPDATE OF customer_id ON requesters
    FOR EACH ROW EXECUTE FUNCTION nothing_is_added_to_anonymised_customers();
CREATE TRIGGER tickets_not_to_anonymised_customers BEFORE INSERT OR UPDATE OF customer_id ON tickets
    FOR EACH ROW EXECUTE FUNCTION nothing_is_added_to_anonymised_customers();
CREATE TRIGGER sites_not_to_anonymised_customers BEFORE INSERT OR UPDATE OF customer_id ON sites
    FOR EACH ROW EXECUTE FUNCTION nothing_is_added_to_anonymised_customers();
CREATE TRIGGER assets_not_to_anonymised_customers BEFORE INSERT OR UPDATE OF customer_id ON assets
    FOR EACH ROW EXECUTE FUNCTION nothing_is_added_to_anonymised_customers();
CREATE TRIGGER domains_not_to_anonymised_customers BEFORE INSERT OR UPDATE OF customer_id ON customer_domains
    FOR EACH ROW EXECUTE FUNCTION nothing_is_added_to_anonymised_customers();
CREATE TRIGGER references_not_to_anonymised_customers BEFORE INSERT OR UPDATE OF customer_id ON external_references
    FOR EACH ROW EXECUTE FUNCTION nothing_is_added_to_anonymised_customers();
CREATE TRIGGER services_not_to_anonymised_customers BEFORE INSERT OR UPDATE OF customer_id ON customer_services
    FOR EACH ROW EXECUTE FUNCTION nothing_is_added_to_anonymised_customers();
CREATE TRIGGER link_proposals_not_to_anonymised_customers BEFORE INSERT OR UPDATE OF customer_id
    ON asset_link_proposals
    FOR EACH ROW EXECUTE FUNCTION nothing_is_added_to_anonymised_customers();

-- What an agent or an add-on writes on a ticket of such a customer is refused too, before the ticket has its turn.
CREATE OR REPLACE FUNCTION nothing_is_added_to_anonymised_tickets() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    since timestamptz;
BEGIN
    SELECT coalesce(t.anonymised_at, c.anonymising_since) INTO since
    FROM tickets t JOIN customers c ON c.id = t.customer_id
    WHERE t.id = NEW.ticket_id FOR KEY SHARE OF t;
    IF since IS NOT NULL THEN
        RAISE EXCEPTION 'the ticket is anonymised: nothing can be added to it'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

-- The sites and the assets of an anonymised customer stay as they were left.
CREATE FUNCTION of_anonymised_customers_for_good() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM customers WHERE id = OLD.customer_id AND anonymised_at IS NOT NULL) THEN
        RAISE EXCEPTION 'what is anonymised stays so' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER sites_of_anonymised_customers_for_good BEFORE UPDATE ON sites
    FOR EACH ROW EXECUTE FUNCTION of_anonymised_customers_for_good();
CREATE TRIGGER assets_of_anonymised_customers_for_good BEFORE UPDATE ON assets
    FOR EACH ROW EXECUTE FUNCTION of_anonymised_customers_for_good();

-- The one exception to an asset keeping its source, its reference and what it was linked into: while its customer
-- is being anonymised it loses them all at once.
CREATE OR REPLACE FUNCTION assets_keep_their_source() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF num_nonnulls(NEW.source_addon, NEW.source_ref, NEW.linked_into, NEW.linked_by) = 0
       AND EXISTS (SELECT 1 FROM customers
                   WHERE id = NEW.customer_id AND anonymising_since IS NOT NULL AND anonymised_at IS NULL) THEN
        RETURN NULL;
    END IF;
    IF OLD.source_addon IS NOT NULL
       AND (NEW.source_addon IS DISTINCT FROM OLD.source_addon
            OR (NEW.source_ref IS DISTINCT FROM OLD.source_ref
                AND NOT (NEW.source_ref IS NULL AND OLD.linked_into IS NULL
                         AND NEW.linked_into IS NOT NULL))) THEN
        RAISE EXCEPTION 'an asset keeps its source and the reference its source knows it by'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.linked_into IS NOT NULL
       AND (NEW.linked_into IS DISTINCT FROM OLD.linked_into
            OR NEW.linked_by IS DISTINCT FROM OLD.linked_by) THEN
        RAISE EXCEPTION 'an asset linked into another stays so'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NULL;
END;
$$;

-- A customer counts as anonymised only once nothing of it is left, whatever the core believes.
CREATE FUNCTION anonymised_customers_keep_nothing() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM tickets WHERE customer_id = NEW.id AND anonymised_at IS NULL)
       OR EXISTS (SELECT 1 FROM requesters WHERE customer_id = NEW.id AND anonymised_at IS NULL)
       OR EXISTS (SELECT 1 FROM customer_domains WHERE customer_id = NEW.id)
       OR EXISTS (SELECT 1 FROM external_references WHERE customer_id = NEW.id)
       OR EXISTS (SELECT 1 FROM asset_link_proposals WHERE customer_id = NEW.id)
       OR EXISTS (SELECT 1 FROM sites WHERE customer_id = NEW.id
                  AND NOT (name ~ '^Anonymised site \d+$' AND address = '(anonymised)'))
       OR EXISTS (SELECT 1 FROM assets WHERE customer_id = NEW.id
                  AND NOT (name ~ '^Anonymised asset \d+$'
                           AND num_nonnulls(serial_number, hardware_uuid, source_addon, source_ref,
                                            linked_into, linked_by, holder_id) = 0))
       OR EXISTS (SELECT 1 FROM asset_linked_addons l JOIN assets a ON a.id = l.asset_id
                  WHERE a.customer_id = NEW.id) THEN
        RAISE EXCEPTION 'a customer is anonymised once nothing of it is left'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER anonymised_customers_keep_nothing AFTER UPDATE OF anonymised_at ON customers FOR EACH ROW
    WHEN (OLD.anonymised_at IS NULL AND NEW.anonymised_at IS NOT NULL)
    EXECUTE FUNCTION anonymised_customers_keep_nothing();

-- The entries of a customer's anonymising, when it is asked for and when nothing is left to do, are of security. As
-- in 0099, the entries there are neither read nor written, and the check only widens the one before.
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
            'ticket.passage_removed', 'requester.anonymised', 'customer.anonymising_began', 'customer.anonymised',
            'personal_data.retention_changed', 'personal_data.anonymised',
            'installation_key.replaced')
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
            'security_record.entries_removed', 'setting.missing', 'setting.given',
            'installation_key.mismatch_began', 'installation_key.mismatch_ended')
        ELSE false END) NOT VALID;
