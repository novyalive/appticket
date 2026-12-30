-- Whether the shortcuts of the UI that are a single key are on for an agent (docs/domain-rules.md,
-- "Agents, roles and permissions"): on, as they were for everyone, until the agent switches them off.
ALTER TABLE agents
    ADD COLUMN single_key_shortcuts boolean NOT NULL DEFAULT true;
