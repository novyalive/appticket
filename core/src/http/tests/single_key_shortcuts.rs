//! Whether the shortcuts that are a single key are on for an agent: the agent's own choice, which
//! the core keeps with them (docs/domain-rules.md, "Agents, roles and permissions").

use axum::http::StatusCode;
use serde_json::json;
use sqlx::PgPool;

use super::{Client, agent_with, before_the_upgrade};
use crate::auth;
use crate::customer_access::CustomerAccess;
use crate::testing;

const CHOICE: &str = "/api/session/single-key-shortcuts";
const ADA: &str = "ada@northgate.test";

/// Whether they are on for the agent of `client`, as their session says.
async fn on(client: &Client) -> bool {
    client.get("/api/session").await["single_key_shortcuts"]
        .as_bool()
        .expect("the session says whether they are on")
}

async fn switch(client: &Client, on: bool) {
    client
        .does("PUT", CHOICE, json!({"on": on}), StatusCode::NO_CONTENT)
        .await;
}

/// They are on until the agent switches them off, which needs no permission of their role and no
/// customer access; another agent's stay as they are.
#[sqlx::test]
async fn an_agent_switches_their_own_and_nobody_else_s(db: PgPool) {
    let ada = agent_with(&db, ADA, &[], &CustomerAccess::Only(vec![])).await;
    let omar = agent_with(&db, "omar@northgate.test", &[], &CustomerAccess::All).await;
    assert!(on(&ada).await);
    assert!(on(&omar).await);

    switch(&ada, false).await;
    assert!(!on(&ada).await);
    assert!(on(&omar).await);

    // As they are already: nothing to refuse.
    switch(&ada, false).await;
    assert!(!on(&ada).await);
    switch(&ada, true).await;
    assert!(on(&ada).await);
}

/// The agents there were at the upgrade keep them on.
#[sqlx::test(migrations = false)]
async fn they_are_on_for_the_agents_there_were(db: PgPool) {
    let migrator = before_the_upgrade(&db, "single key shortcuts").await;
    let ada = agent_with(&db, ADA, &[], &CustomerAccess::All).await;
    migrator.run(&db).await.unwrap();
    assert!(on(&ada).await);
}

/// The choice is the agent's, not the browser's: a session opened after it has it, and a change
/// made there holds in the first one.
#[sqlx::test]
async fn the_choice_holds_in_every_session_of_the_agent(db: PgPool) {
    let ada = agent_with(&db, ADA, &[], &CustomerAccess::All).await;
    switch(&ada, false).await;

    let token = auth::tests::sign_in(&db, ADA, "pw", auth::tests::now())
        .await
        .unwrap()
        .expect("Ada signs in");
    let cookie = format!("{}={token}", auth::SESSION_COOKIE);
    let elsewhere = Client::with_cookie(ada.state.clone(), &cookie);
    assert!(!on(&elsewhere).await);

    switch(&elsewhere, true).await;
    assert!(on(&ada).await);
}

/// An agent who signs in through the identity provider only has them, and the choice, too.
#[sqlx::test]
async fn an_agent_without_a_local_password_switches_them_too(db: PgPool) {
    let desk = Client::new(&db).await;
    let vera = auth::tests::agent_without_local_password(&db, "vera.lind@example.com").await;
    let opened_with = auth::OpenedWith::OpenIdConnect;
    let token = auth::tests::open_session(&db, vera, opened_with, auth::tests::now())
        .await
        .unwrap();
    let cookie = format!("{}={token}", auth::SESSION_COOKIE);
    let vera = Client::with_cookie(desk.state.clone(), &cookie);
    assert!(on(&vera).await);
    switch(&vera, false).await;
    assert!(!on(&vera).await);
}

/// Without an agent's session it is refused, a requester's of the portal included. So is a body of
/// an agent's that does not say on or off, which leaves their choice as it was.
#[sqlx::test]
async fn it_takes_an_agent_s_session_and_a_choice(db: PgPool) {
    let ada = agent_with(&db, ADA, &[], &CustomerAccess::All).await;
    let brightfield = testing::customer(&db, "Brightfield").await;
    testing::requester(&db, brightfield, "mia@brightfield.example.com").await;
    let mia = Client::requester(&db, "mia@brightfield.example.com").await;
    for nobody in [Client::anonymous(ada.state.clone()), mia] {
        let (status, body) = nobody.call("PUT", CHOICE, Some(json!({"on": false}))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }
    for body in [json!({}), json!({"on": null}), json!({"on": "no"})] {
        let (status, answer) = ada.call("PUT", CHOICE, Some(body.clone())).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {answer}");
    }
    assert!(on(&ada).await);
}
