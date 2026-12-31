//! The permission to manage personal data, and the ready-made role that holds it with that to read the
//! activity record (docs/domain-rules.md, "Agents, roles and permissions"; ADR 0022).

use axum::http::StatusCode;
use serde_json::json;
use sqlx::PgPool;

use super::supervisor_role::{AGENT, PRIVACY, SUPERVISOR, role, roles};
use super::{Client, before_the_upgrade};

const NAME: &str = "Privacy and security";
const MANAGE_PERSONAL_DATA: &str = "personal_data.manage";

#[sqlx::test]
async fn a_new_help_desk_has_the_role_and_the_administrator_the_permission(db: PgPool) {
    let admin = Client::new(&db).await;
    assert_eq!(
        roles(&admin).await,
        [
            role("Administrator", false, &[]),
            role("Agent", true, &AGENT),
            role(NAME, false, &PRIVACY),
            role("Supervisor", false, &SUPERVISOR),
        ]
    );
    let me = admin.get("/api/session").await;
    let permission = json!(MANAGE_PERSONAL_DATA);
    assert!(me["permissions"].as_array().unwrap().contains(&permission));
}

/// The roles there before keep what they held and no more, one that held every permission of then
/// included.
#[sqlx::test(migrations = false)]
async fn the_upgrade_makes_the_role_and_gives_the_permission_to_no_other(db: PgPool) {
    let migrator = before_the_upgrade(&db, "removed passages").await;
    let mut everything: Vec<&str> = crate::roles::Permission::ALL
        .iter()
        .map(|permission| permission.as_str())
        .collect();
    everything.retain(|&permission| permission != MANAGE_PERSONAL_DATA);
    sqlx::query(
        "INSERT INTO roles (id, name, permissions) VALUES (gen_random_uuid(), 'Everything', $1)",
    )
    .bind(&everything)
    .execute(&db)
    .await
    .unwrap();
    migrator.run(&db).await.unwrap();

    let admin = Client::new(&db).await;
    assert_eq!(
        roles(&admin).await,
        [
            role("Administrator", false, &[]),
            role("Agent", true, &AGENT),
            role("Everything", false, &everything),
            role(NAME, false, &PRIVACY),
            role("Supervisor", false, &SUPERVISOR),
        ]
    );
}

/// Two names that differ only in case are the same name, as everywhere for roles.
#[sqlx::test(migrations = false)]
async fn the_upgrade_leaves_a_role_of_that_name_as_it_is(db: PgPool) {
    let migrator = before_the_upgrade(&db, "removed passages").await;
    sqlx::query(
        "INSERT INTO roles (id, name, permissions)
         VALUES (gen_random_uuid(), 'PRIVACY and Security', '{customers.manage,mail.view}')",
    )
    .execute(&db)
    .await
    .unwrap();
    migrator.run(&db).await.unwrap();

    let admin = Client::new(&db).await;
    assert_eq!(
        roles(&admin).await,
        [
            role("Administrator", false, &[]),
            role("Agent", true, &AGENT),
            role(
                "PRIVACY and Security",
                false,
                &["customers.manage", "mail.view"]
            ),
            role("Supervisor", false, &SUPERVISOR),
        ]
    );
}

#[sqlx::test(migrations = false)]
async fn the_role_once_removed_is_not_made_again(db: PgPool) {
    crate::migrations::apply(&db).await.unwrap();
    let admin = Client::new(&db).await;
    let listed = admin.get("/api/admin/roles").await;
    let mut listed = listed.as_array().unwrap().iter();
    let made = listed.find(|role| role["name"] == NAME).unwrap();
    let uri = format!("/api/admin/roles/{}", made["id"].as_str().unwrap());
    let (status, body) = admin.call("DELETE", &uri, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    crate::migrations::apply(&db).await.unwrap();
    let left = roles(&admin).await;
    assert!(left.iter().all(|(name, ..)| name != NAME), "{left:?}");
}
