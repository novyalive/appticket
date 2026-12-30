//! Who acts on a request and from where, as the changes of access are told it.

use std::net::{IpAddr, SocketAddr};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use axum::routing::get;
use sqlx::PgPool;
use tower::ServiceExt;

use super::Client;
use crate::actor::Who;
use crate::http::acting_agent::ActingAgent;
use crate::http::parse_proxies;

/// Who acts and from where, on a request with the session of `client` that comes from the proxy
/// 192.0.2.10 and says it forwards it for `forwarded_for`. The router has the core's state and a
/// handler that only looks at the value.
async fn acting(client: &Client, forwarded_for: &str) -> (Who, Option<IpAddr>) {
    let (tell, told) = std::sync::mpsc::channel();
    let look = move |ActingAgent { actor, .. }: ActingAgent| async move {
        tell.send((actor.who(), actor.address())).unwrap();
    };
    let request = Request::get("/")
        .header(header::COOKIE, &client.cookie)
        .header("x-forwarded-for", forwarded_for)
        .extension(ConnectInfo(SocketAddr::from(([192, 0, 2, 10], 50000))))
        .body(Body::empty())
        .unwrap();
    let answer = Router::new()
        .route("/", get(look))
        .with_state(client.state.clone())
        .oneshot(request)
        .await
        .unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    told.try_recv().unwrap()
}

#[sqlx::test]
async fn behind_a_trusted_proxy_the_agent_acts_from_the_forwarded_address(db: PgPool) {
    let mut client = Client::new(&db).await;
    let agent = Who::Agent(client.agent);
    // The leftmost entry is whatever the client wrote.
    let forwarded_for = "203.0.113.8, 203.0.113.7";
    assert_eq!(
        acting(&client, forwarded_for).await,
        (agent, Some(IpAddr::from([192, 0, 2, 10]))),
        "no proxy is trusted"
    );

    client.state.trusted_proxies = parse_proxies("192.0.2.0/24").unwrap();
    assert_eq!(
        acting(&client, forwarded_for).await,
        (agent, Some(IpAddr::from([203, 0, 113, 7])))
    );
}
