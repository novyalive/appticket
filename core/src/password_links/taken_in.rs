//! A link that comes into the help desk's mail, as by an alias of its mailbox, by a mailbox forwarded to it or in
//! what answers the e-mail it was in: every agent would find it in the inbox, so that it ends as it is taken in.

use std::collections::HashSet;

use mail_parser::{Encoding, MessageParser, PartKind, html_to_text};
use sqlx::{Connection, PgConnection, Postgres, Transaction};
use uuid::Uuid;

use super::PAGE;
use crate::auth::token_hash;

/// How long a link that somebody holds is waited for, less than it takes the database to look for changes that
/// wait for one another: whoever holds it may wait for what the message took.
const WAIT: &str = "SET LOCAL lock_timeout = '500ms'";

/// The characters of a token ([`crate::secret::random`]).
const TOKEN: usize = 64;

/// The `/` before a token, as it is written in an address: of all these only the letters and the digits are
/// looked at, as in `%2F`, `%252F`, `&#x2F;` and `&#47;`.
const SLASHES: [&str; 5] = ["", "2f", "252f", "x2f", "47"];

/// The links that are in the e-mail `raw`, which `tx` is about to take in, by the hash of their tokens. Asked
/// before anything is held for the e-mail, and never in its way: a failure is only logged, and leaves `tx` as it
/// was.
pub(crate) async fn links_in(tx: &mut Transaction<'_, Postgres>, raw: &[u8]) -> Vec<Vec<u8>> {
    match that_work(tx).await {
        Ok(links) if links.is_empty() => Vec::new(),
        Ok(mut links) => {
            let mut found = Vec::new();
            look_through(raw, |text| {
                each_token(text, |token| found.extend(links.take(&token_hash(token))));
            });
            found
        }
        Err(error) => {
            tracing::warn!(%error, "reading the links to choose a new password failed");
            Vec::new()
        }
    }
}

/// Ends `links`, those of [`links_in`], once `tx` has taken the e-mail in, and as [`links_in`] does when it fails.
pub(crate) async fn end(tx: &mut Transaction<'_, Postgres>, links: &[Vec<u8>]) {
    if links.is_empty() {
        return;
    }
    match delete(tx, links).await {
        Ok(agents) => {
            for agent in agents {
                tracing::warn!(
                    %agent,
                    "a link to choose a new password came into the help desk's mail, and does not work any more: \
                     the agent's address leads there"
                );
            }
        }
        Err(error) => {
            tracing::warn!(%error, "ending the links to choose a new password in an e-mail failed");
        }
    }
}

/// The hash of every link there is, of an agent each.
async fn that_work(tx: &mut PgConnection) -> sqlx::Result<HashSet<Vec<u8>>> {
    // What fails in it does not end `tx`; so below.
    let mut tx = tx.begin().await?;
    let links: Vec<Vec<u8>> = sqlx::query_scalar("SELECT token_hash FROM agent_password_links")
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(links.into_iter().collect())
}

/// The agents whose links it deleted.
async fn delete(tx: &mut PgConnection, links: &[Vec<u8>]) -> sqlx::Result<Vec<Uuid>> {
    let mut tx = tx.begin().await?;
    sqlx::query(WAIT).execute(&mut *tx).await?;
    let agents = sqlx::query_scalar(
        "DELETE FROM agent_password_links WHERE token_hash = ANY($1) RETURNING agent_id",
    )
    .bind(links)
    .fetch_all(&mut *tx)
    .await?;
    sqlx::query("SET LOCAL lock_timeout TO DEFAULT")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(agents)
}

/// Has `look` see the e-mail `raw` as it is written, and then as each of its parts reads, those of the e-mails
/// attached to it among them. Each byte a few times at most, however many parts there are one in the other.
fn look_through(raw: &[u8], mut look: impl FnMut(&[u8])) {
    look(raw);
    let Some(message) = MessageParser::default().parse(raw) else {
        return;
    };
    for part in message.parts() {
        match part.kind() {
            // What holds others has been seen with what it is in, unless it is encoded, which a few are at most.
            PartKind::Multipart | PartKind::Message(_) if part.encoding() == Encoding::None => {}
            // In its own character set.
            PartKind::Text | PartKind::Html => {
                let text = part.text().unwrap_or_default();
                look(text.as_bytes());
                // Without the tags that may come in the middle.
                if matches!(part.kind(), PartKind::Html) {
                    look(html_to_text(&text).as_bytes());
                }
            }
            _ => look(&part.decoded()),
        }
    }
}

/// What may be tokens of links in `text`, of which only the letters and the digits are looked at: lines may be
/// broken, quoted or written as quoted-printable there.
fn each_token(text: &[u8], mut token: impl FnMut(&str)) {
    let bare: String = (text.iter())
        .filter(|byte| byte.is_ascii_alphanumeric() || **byte == b'-')
        .map(|byte| char::from(byte.to_ascii_lowercase()))
        .collect();
    for (at, _) in bare.match_indices(PAGE) {
        let after = &bare[at + PAGE.len()..];
        SLASHES
            .iter()
            .filter_map(|slash| after.strip_prefix(slash)?.get(..TOKEN))
            .filter(|may_be| may_be.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .for_each(&mut token);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: &str = "https://helpdesk.example.com/#/new-password/";

    fn token() -> String {
        "0123456789abcdef".repeat(4)
    }

    /// What was looked at in `raw`: how many bytes, and what may be tokens there.
    fn looked_at(raw: &str) -> (usize, Vec<String>) {
        let (mut bytes, mut tokens) = (0, Vec::new());
        look_through(raw.as_bytes(), |text| {
            bytes += text.len();
            each_token(text, |token| tokens.push(token.to_owned()));
        });
        (bytes, tokens)
    }

    /// E-mails one in the other, as many as `levels`, half of them with parts, and `inmost` in the last.
    fn nested(levels: usize, inmost: &str) -> String {
        (0..levels).fold(inmost.to_owned(), |inner, level| match level % 2 {
            0 => format!("Content-Type: message/rfc822\r\n\r\n{inner}"),
            _ => format!(
                "Content-Type: multipart/mixed; boundary=b{level}\r\n\r\n\
                 --b{level}\r\n{inner}\r\n--b{level}--\r\n"
            ),
        })
    }

    #[test]
    fn e_mails_one_in_the_other_are_looked_at_a_few_times_in_all() {
        // The one that holds it is in base64, so that only the part as it reads has the token.
        let filling = "All work and no play. ".repeat(400);
        let html = format!("{filling}<a href=\"{LINK}{}\">this</a>", token());
        let encoded = lettre::message::Body::new_with_encoding(
            html,
            lettre::message::header::ContentTransferEncoding::Base64,
        );
        let encoded = String::from_utf8(encoded.unwrap().into_vec()).unwrap();
        let part = format!(
            "Content-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n\r\n{encoded}\r\n"
        );
        let raw = nested(50, &part);
        let (bytes, tokens) = looked_at(&raw);
        assert!(tokens.contains(&token()));
        assert!(bytes < 4 * raw.len(), "{bytes} of {}", raw.len());

        // Deeper than they are taken apart.
        let raw = nested(500, &format!("\r\n{filling}{LINK}{}\r\n", token()));
        let (bytes, tokens) = looked_at(&raw);
        assert!(tokens.contains(&token()));
        assert!(bytes < 4 * raw.len(), "{bytes} of {}", raw.len());
    }

    #[test]
    fn what_looks_like_a_link_hides_none_and_counts_for_little() {
        let many = 10_000;
        let others: String = (0..many).map(|n| format!("{LINK}2F{n:064x}\r\n")).collect();
        let raw = format!(
            "Content-Type: text/plain\r\n\r\n{others}{LINK}{}\r\n",
            token()
        );
        let (_, tokens) = looked_at(&raw);
        assert!(tokens.contains(&token()));
        // As the e-mail is written and as its part reads: with a slash and without, each.
        assert!(tokens.len() <= 4 * (many + 1), "{}", tokens.len());
    }

    #[test]
    fn the_slash_before_a_token_is_known_however_it_is_written() {
        for slash in ["/", "%2F", "%2f", "%252F", "&#x2F;", "&#47;", "=2F"] {
            let text = format!("new-password{slash}{}", token());
            let mut found = false;
            each_token(text.as_bytes(), |may_be| found |= may_be == token());
            assert!(found, "{slash}");
        }
    }
}
