//! Anonymising again, after a backup is restored, the requesters and the customers that were anonymised by hand since
//! it was made (docs/domain-rules.md, "Anonymising"): by the internal identifiers that the entries of the activity
//! record have, as `hd personal-data anonymise-again` is given them. What the core anonymises by itself it does again
//! by itself.
//!
//! The backup has each as they were then. Someone who was still there, a customer that was active, and their tickets
//! not closed are left as they are unless whoever asks says to end that too; then it is ended in an order that lets
//! nothing new in meanwhile, each step whole, so that what stops it midway leaves it to be run again.

use std::fmt;

use sqlx::PgPool;
use uuid::Uuid;

use super::customers::{self, Begun};
use super::{Confirmed, Done, Extent, by_number, counted};
use crate::error::{Error, Result};
use crate::security_record::Recording;

/// Whom an identifier is of. They are told apart by who gives them, never guessed: what one is given for that is the
/// other's is not anonymised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Whom {
    /// Before the requesters, as its own go with it.
    Customer(Uuid),
    Requester(Uuid),
}

impl fmt::Display for Whom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Whom::Customer(id) => write!(f, "customer {id}"),
            Whom::Requester(id) => write!(f, "requester {id}"),
        }
    }
}

/// Those that `text` lists, one a line, as [`Whom`] is written; a line that is empty, or a comment after `#`, is
/// passed over. Any other line makes it all refused, with the numbers of those lines: part of a list that is not
/// what whoever gives it thinks could leave somebody out.
pub fn listed(text: &str) -> std::result::Result<Vec<Whom>, Vec<usize>> {
    let mut all = Vec::new();
    let mut wrong = Vec::new();
    // As some editors and shells begin a file.
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    for (number, line) in (1..).zip(text.lines()) {
        let words: Vec<&str> = line.split_whitespace().collect();
        let one = match words[..] {
            [] => continue,
            [first, ..] if first.starts_with('#') => continue,
            ["requester", id] => id.parse().ok().map(Whom::Requester),
            ["customer", id] => id.parse().ok().map(Whom::Customer),
            _ => None,
        };
        match one {
            Some(one) => all.push(one),
            None => wrong.push(number),
        }
    }
    if wrong.is_empty() {
        Ok(all)
    } else {
        Err(wrong)
    }
}

/// What came of one of them.
#[derive(Debug)]
pub enum Outcome {
    Anonymised,
    /// They were already, and nothing changed.
    Already,
    /// The database has nobody with the identifier, as a backup made before them.
    Unknown,
    /// The identifier is the other's: that of a customer given for a requester, or the other way round.
    OfTheOther,
    /// Nothing changed, as they are not ready: what there is still to end, which whoever asks did not say to end.
    NotReady(Vec<String>),
    /// It is refused, or failed, for this. What was ended before stays so, and it can be asked for again.
    Refused(String),
    /// A customer's anonymising began, and something of it is left, as the log says.
    UnderWay,
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Anonymised => f.write_str("anonymised"),
            Outcome::Already => f.write_str("already anonymised: nothing was changed"),
            Outcome::Unknown => f.write_str(
                "skipped: nobody has this identifier in the database, as in a backup made before they were added",
            ),
            Outcome::OfTheOther => f.write_str(
                "not anonymised, as the identifier is not of that: a requester was given for a customer, or a customer \
                 for a requester; nothing was changed",
            ),
            Outcome::NotReady(why) => {
                write!(f, "not anonymised: {}; nothing was changed", why.join(", and "))
            }
            Outcome::Refused(why) => write!(f, "not anonymised: {why}"),
            Outcome::UnderWay => f.write_str(
                "under way: something of it is left, as the log says; the core goes on by itself, and so does this \
                 command when it is run again",
            ),
        }
    }
}

/// Anonymises `whom` again, as [`super::requester`] and [`customers::begin`] do. With `ends` it first ends what the
/// backup shows still there: marks the requester as departed, or offboards the customer, and closes their tickets,
/// with no e-mail to anybody and no event to the add-ons. Fails only when the database cannot be asked.
pub async fn anonymise(
    db: &PgPool,
    recording: Recording<'_>,
    whom: Whom,
    ends: bool,
) -> Result<Outcome> {
    let done = match whom {
        Whom::Customer(id) => customer(db, recording, id, ends).await,
        Whom::Requester(id) => requester(db, recording, id, ends).await,
    };
    match done {
        Err(Error::NotFound(_)) => Ok(if is_of_the_other(db, whom).await? {
            Outcome::OfTheOther
        } else {
            Outcome::Unknown
        }),
        // One the database refuses does not stop the others; one it does not answer would stop them all.
        Err(Error::Internal(error)) if !is_refused(&error) => Err(Error::Internal(error)),
        Err(error) => Ok(Outcome::Refused(error.to_string())),
        done => done,
    }
}

fn is_refused(error: &anyhow::Error) -> bool {
    let database = error.downcast_ref::<sqlx::Error>();
    database.is_some_and(|error| error.as_database_error().is_some())
}

async fn is_of_the_other(db: &PgPool, whom: Whom) -> Result<bool> {
    let (query, id) = match whom {
        Whom::Customer(id) => ("SELECT EXISTS (SELECT 1 FROM requesters WHERE id = $1)", id),
        Whom::Requester(id) => ("SELECT EXISTS (SELECT 1 FROM customers WHERE id = $1)", id),
    };
    Ok(sqlx::query_scalar(query).bind(id).fetch_one(db).await?)
}

/// What there is still to end: whether they are `there`, in those words, and their tickets `not_closed`.
fn to_end(there: Option<&str>, not_closed: &[i64]) -> Vec<String> {
    let mut why: Vec<String> = there.map(str::to_owned).into_iter().collect();
    if !not_closed.is_empty() {
        let many = not_closed.len() as i64;
        let tickets = counted(many, "ticket is not closed", "tickets are not closed");
        why.push(format!("{tickets} ({})", by_number(not_closed)));
    }
    why
}

async fn requester(db: &PgPool, recording: Recording<'_>, id: Uuid, ends: bool) -> Result<Outcome> {
    let now = super::extent(db, id).await?;
    if now.anonymised_at.is_some() {
        return Ok(Outcome::Already);
    }
    let there = (!now.departed()).then_some("they have not departed");
    let why = to_end(there, &now.not_closed);
    if !why.is_empty() {
        if !ends {
            return Ok(Outcome::NotReady(why));
        }
        end_requester(db, recording, id, now).await?;
    }
    Ok(
        match super::requester(db, recording, id, Confirmed::Before, None).await? {
            Done::Anonymised => Outcome::Anonymised,
            Done::Already => Outcome::Already,
        },
    )
}

/// Marks the requester as departed, if they are not, and closes their tickets: in this order, as no ticket is opened
/// for who has departed.
async fn end_requester(db: &PgPool, recording: Recording<'_>, id: Uuid, now: Extent) -> Result<()> {
    let mut not_closed = now.not_closed.clone();
    if !now.departed() {
        let departed = crate::requesters::depart_again(db, recording, id).await;
        // With the tickets opened until then.
        let now = super::extent(db, id).await?;
        // Somebody else marked them meanwhile, if it was refused and they have.
        if !now.departed() {
            departed?;
        }
        not_closed = now.not_closed;
    }
    close(db, recording, &not_closed).await
}

async fn customer(db: &PgPool, recording: Recording<'_>, id: Uuid, ends: bool) -> Result<Outcome> {
    let now = customers::extent(db, id).await?;
    if now.anonymised_at.is_some() {
        return Ok(Outcome::Already);
    }
    // One under way as the backup was made only goes on.
    if now.anonymising_since.is_none() {
        // Before anything of it is ended, which would be for nothing.
        now.require_possible()?;
        let why = to_end(
            (!now.offboarded()).then_some("it is active"),
            now.not_closed(),
        );
        if !why.is_empty() {
            if !ends {
                return Ok(Outcome::NotReady(why));
            }
            end_customer(db, recording, id, now).await?;
        }
        match customers::begin(db, recording, id, Confirmed::Before, None).await? {
            Begun::Now | Begun::UnderWay => {}
            Begun::Already => return Ok(Outcome::Already),
        }
    }
    let done = customers::finish_or_tell(db, recording.clock, id, &mut Default::default()).await;
    Ok(if done {
        Outcome::Anonymised
    } else {
        Outcome::UnderWay
    })
}

/// Offboards the customer, if it is active, and closes its tickets: in this order, as an offboarded customer gets none.
async fn end_customer(
    db: &PgPool,
    recording: Recording<'_>,
    id: Uuid,
    now: customers::Extent,
) -> Result<()> {
    let mut now = now;
    if !now.offboarded() {
        let offboarded = crate::customers::offboard(db, recording, id).await;
        now = customers::extent(db, id).await?;
        if !now.offboarded() {
            offboarded?;
        }
    }
    close(db, recording, now.not_closed()).await
}

async fn close(db: &PgPool, recording: Recording<'_>, tickets: &[i64]) -> Result<()> {
    for &number in tickets {
        crate::tickets::close_again(db, recording.clock, number).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = "0f6c1a52-7b0e-4b51-9c39-6a5d0f7e2c11";
    const OTHER: &str = "5d1f3c6e-2a94-4a0b-8f57-3f0f7d1f9b20";

    #[test]
    fn a_list_has_one_a_line_whoever_wrote_it() {
        let text = format!(
            "\u{FEFF}# of March\r\n\r\nrequester {ONE}\r\n  customer\t{OTHER}  \n#customer {ONE}\nrequester {ONE}"
        );
        let (one, other) = (ONE.parse().unwrap(), OTHER.parse().unwrap());
        assert_eq!(
            listed(&text),
            Ok(vec![
                Whom::Requester(one),
                Whom::Customer(other),
                Whom::Requester(one)
            ])
        );
        assert_eq!(listed(""), Ok(vec![]));
    }

    #[test]
    fn a_line_that_is_no_identifier_refuses_the_list_and_is_told_by_number() {
        let text = format!(
            "requester {ONE}\n{ONE}\nrequester ada@brightfield.test\nsite {ONE}\nrequester {ONE} {OTHER}\n\
             Requester {ONE}\ncustomer"
        );
        assert_eq!(listed(&text), Err(vec![2, 3, 4, 5, 6, 7]));
    }
}
