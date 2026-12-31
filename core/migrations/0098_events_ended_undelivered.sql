-- Events are stored only for the add-ons that receive their kind, and removed once delivered to all of
-- them or 30 days after they were made (docs/domain-rules.md, "Add-ons"). The core removes them, those
-- from before this version included, a few at a time while it runs: nothing is removed here, where a
-- large table would hold up its start.
--
-- How many events ended undelivered for each add-on, and since when: the instant the first of them was
-- removed. The count outlives the events, and holds nothing of them.
ALTER TABLE addons
    ADD COLUMN ended_undelivered bigint NOT NULL DEFAULT 0,
    ADD COLUMN ended_undelivered_since timestamptz,
    ADD CONSTRAINT addons_ended_undelivered CHECK (
        ended_undelivered >= 0
        AND (ended_undelivered = 0) = (ended_undelivered_since IS NULL)
    );
