-- After a backup is restored, whoever runs the help desk anonymises again who was anonymised since it was made, and
-- closes the tickets that were still open then (docs/domain-rules.md, "Anonymising"): from the command line, by no
-- agent. The history of a ticket has it as it has an agent deactivated from there: made by nobody it knows.
ALTER TABLE ticket_history
    DROP CONSTRAINT ticket_history_one_maker,
    ADD CONSTRAINT ticket_history_one_maker CHECK (
        num_nonnulls(agent_id, message_id, addon_id) = 1
        OR (num_nonnulls(agent_id, message_id, addon_id) = 0
            AND (unassigned_because IS NOT DISTINCT FROM 'agent_deactivated'
                 OR new_state IS NOT DISTINCT FROM 'closed'))
    );
