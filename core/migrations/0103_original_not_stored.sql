-- The original of an e-mail is no longer stored (docs/domain-rules.md, "Incoming messages"). Those stored
-- until now stay in `messages.raw`, which a message received from now on leaves empty.

-- Why the text of an e-mail was not kept, to be told in the reader's language: `too_large`, with its `size` in
-- bytes, `not_given` by the mail server or `unreadable`. `body_text` says it in English.
ALTER TABLE messages ADD COLUMN text_not_kept jsonb
    CHECK (text_not_kept IS NULL
           OR (text_not_kept->>'why' IN ('too_large', 'not_given', 'unreadable')
               AND (text_not_kept->>'why' = 'too_large') = (text_not_kept ? 'size')) IS TRUE);

-- The messages kept without their text until now, which only said so in English or, without a usable sender,
-- said nothing. The length is looked at first, so that no long text is read.
UPDATE messages SET text_not_kept = CASE
    WHEN body_text LIKE '[This message was too large%' THEN jsonb_build_object('why', 'too_large', 'size', round(
        substring(body_text FROM '\(([0-9.]+) ')::numeric
        * CASE substring(body_text FROM ' (bytes|KiB|MiB)\)')
            WHEN 'MiB' THEN 1048576 WHEN 'KiB' THEN 1024 ELSE 1 END)::bigint)
    WHEN body_text = '' THEN '{"why": "unreadable"}'
    ELSE '{"why": "not_given"}' END
WHERE direction = 'inbound' AND NOT written_in_portal AND octet_length(body_text) < 200
  AND (body_text ~ '^\[This message (was too large to read \([0-9]{1,9}(\.[0-9])? (bytes|KiB|MiB)\)|could not be read: the mail server did not give it)\.( Only its headers were kept\.)?\]$'
       OR (body_text = '' AND from_address = '(unreadable)'));

-- What tells the messages read before from the others once the mail server numbers a mailbox anew, also when
-- their identifiers are no longer here (docs/domain-rules.md, "Incoming messages"). It says nothing of who
-- wrote.
ALTER TABLE mailbox_cursors
    -- When the latest message read arrived, as the mail server says. Those that arrived before it were read.
    ADD COLUMN latest_arrival timestamptz,
    -- The latest of a reading that was interrupted; `latest_arrival` moves on to it once all is read.
    ADD COLUMN arrival_so_far timestamptz,
    -- The user name of the account whose mailbox it is, as another's has other messages; null until the
    -- server is asked for that instant, as for a mailbox read before the upgrade.
    ADD COLUMN account text,
    -- The last message the mailbox had when it was found numbered anew: up to it, some were read before.
    ADD COLUMN numbered_anew_to bigint NOT NULL DEFAULT 0,
    -- Since when the server does not say when those arrived: the mail waits for it for a limited time.
    ADD COLUMN arrivals_awaited_since timestamptz;
