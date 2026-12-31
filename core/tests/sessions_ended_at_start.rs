//! What the core records as it starts with a way to sign in off: that it ended itself the sessions still
//! open that were opened that way (docs/domain-rules.md, "Security record").

#[allow(dead_code, reason = "not every helper is used here")]
mod common;

use common::{OwnDatabase, block_on, dir, hd, started};
use sqlx::{Connection, PgConnection};

/// An agent's session opened with a password that outlived the switch, as in a restored database, and a
/// requester's opened with an e-mail link while no identity provider for requesters was configured.
const SESSIONS: &str = "
    INSERT INTO agents (id, email, name, role_id)
        SELECT gen_random_uuid(), 'ada@northgate.test', 'Ada', id FROM roles LIMIT 1;
    INSERT INTO customers (id, name) VALUES (gen_random_uuid(), 'Brightfield');
    INSERT INTO requesters (id, customer_id) SELECT gen_random_uuid(), id FROM customers;
    INSERT INTO requester_addresses (address, requester_id)
        SELECT 'bo@brightfield.test', id FROM requesters;
    ALTER TABLE agent_sessions DISABLE TRIGGER USER;
    UPDATE installation_settings SET local_sign_in = false, portal_email_link = false;
    INSERT INTO agent_sessions (token_hash, agent_id, opened_with, last_active_at)
        SELECT '\\x01', id, 'password', now() FROM agents;
    INSERT INTO requester_sessions (token_hash, requester_id, address, created_at, last_active_at)
        SELECT '\\x02', id, 'bo@brightfield.test', now(), now() FROM requesters;
    ALTER TABLE agent_sessions ENABLE TRIGGER USER;";

#[test]
fn the_core_records_the_sessions_it_ends_as_it_starts() {
    let database = OwnDatabase::create("sessions_at_start");
    let url = database.url();
    let dir = dir();
    let migrated = hd(&dir, &["migrate"], &[("HD_DATABASE_URL", &url)]);
    assert!(migrated.status.success());
    block_on(async {
        let mut db = PgConnection::connect(&url).await.unwrap();
        sqlx::raw_sql(SESSIONS).execute(&mut db).await.unwrap();
    });
    let vars = [
        ("HD_DATABASE_URL", url.as_str()),
        ("HD_PUBLIC_URL", "https://helpdesk.example.com"),
        (
            "HD_PORTAL_OIDC_ISSUER",
            "https://login.example.com/realms/customers",
        ),
        ("HD_PORTAL_OIDC_CLIENT_ID", "helpdesk-portal"),
        ("HD_PORTAL_OIDC_CLIENT_SECRET", "invented-secret"),
    ];

    let first = started(&dir, &vars);
    let second = started(&dir, &vars);

    std::fs::remove_dir_all(dir).unwrap();
    // A start writes entries of operation too, which are not what this is about.
    let of_security = |log: &str| -> Vec<String> {
        let entries = log.lines().filter(|line| {
            line.contains("security record") && line.contains(r#"category="security""#)
        });
        entries.map(str::to_owned).collect()
    };
    let entries = of_security(&first);
    assert_eq!(entries.len(), 2, "{first}");
    for (entry, kind) in entries.iter().zip([
        "local_sign_in.sessions_ended",
        "portal_email_link.sessions_ended",
    ]) {
        assert!(entry.contains(kind), "{first}");
        assert!(entry.contains(r#"by_whom="core""#), "{first}");
        assert!(
            entry.contains(r#"after="{\"sessions_ended\":1}""#),
            "{first}"
        );
    }
    assert_eq!(of_security(&second), Vec::<String>::new(), "{second}");
    // The two did write their entries, in the words looked for above.
    for log in [&first, &second] {
        assert!(log.contains(r#"category="operation""#), "{log}");
    }
}
