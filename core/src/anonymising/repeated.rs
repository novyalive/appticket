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

use super::by_time::Refusal;
pub use super::by_time::told;
use super::customers::{self, Begun};
use super::{Confirmed, Done, Extent, Missing, by_number, counted, of_others};
use crate::error::{Error, Result, crossed_another_change};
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

/// What came of one of them. None has the name of whom it was, or the words of the database: what stays has those of an
/// SLA and of services, as whoever anonymises has to see them to change them.
#[derive(Debug)]
pub enum Outcome {
    /// With what stays and may say who it was, a line each.
    Anonymised(Vec<String>),
    /// They were already, and nothing changed.
    Already,
    /// The database has nobody with the identifier, as a backup made before them.
    Unknown,
    /// The identifier is the other's: that of a customer given for a requester, or the other way round.
    OfTheOther,
    /// Nothing changed, as they are not ready.
    NotReady {
        /// What there is still to end, which whoever asks did not say to end.
        why: Vec<String>,
        /// Of a customer, what goes with it.
        with_it: Option<String>,
        stays: Vec<String>,
    },
    /// It is refused, or failed, for this. What was ended before stays so, and it can be asked for again.
    Refused(String),
    /// A customer's anonymising began, and something of it is left, as the log says.
    UnderWay,
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut staying: &[String] = &[];
        match self {
            Outcome::Anonymised(stays) => {
                f.write_str("anonymised")?;
                staying = stays;
            }
            Outcome::Already => f.write_str("already anonymised: nothing was changed")?,
            Outcome::Unknown => f.write_str(
                "skipped: nobody has this identifier in the database, as in a backup made before they were added",
            )?,
            Outcome::OfTheOther => f.write_str(
                "not anonymised, as the identifier is not of that: a requester was given for a customer, or a customer \
                 for a requester; nothing was changed",
            )?,
            Outcome::NotReady {
                why,
                with_it,
                stays,
            } => {
                write!(f, "not anonymised: {}", why.join(", and "))?;
                if let Some(with_it) = with_it {
                    write!(f, "; with it would go {with_it}")?;
                }
                f.write_str("; nothing was changed")?;
                staying = stays;
            }
            Outcome::Refused(why) => write!(f, "not anonymised: {why}")?,
            Outcome::UnderWay => f.write_str(
                "under way: something of it is left, as the log says; the core goes on by itself, and so does this \
                 command when it is run again",
            )?,
        }
        if !staying.is_empty() {
            f.write_str("\n  What stays, and may say who it was:")?;
        }
        for line in staying {
            write!(f, "\n  - {line}")?;
        }
        Ok(())
    }
}

/// Anonymises `whom` again, as [`super::requester`] and [`customers::begin`] do. With `ends` it first ends what the
/// backup shows still there: marks the requester as departed, or offboards the customer, and closes their tickets,
/// with no e-mail to anybody and no event to the add-ons. Fails when it is no fault of this one, as with a database
/// that does not answer or has no room: the others would go the same way.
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
        Err(error) => refused(error).map(Outcome::Refused),
        done => done,
    }
}

/// Why this one was refused, without what it or the database calls anything; `error` when it is not about this one.
fn refused(error: Error) -> Result<String> {
    if let Some(refusal) = Refusal::of(&error) {
        return Ok(format!("the database refused it ({refusal})"));
    }
    let crossed = match &error {
        Error::Internal(error) => error
            .downcast_ref::<sqlx::Error>()
            .and_then(sqlx::Error::as_database_error)
            .is_some_and(crossed_another_change),
        // What is missing was said before: something of it is another way since.
        _ => true,
    };
    if crossed {
        return Ok("something of it changed meanwhile: run the command again".to_owned());
    }
    Err(error)
}

async fn is_of_the_other(db: &PgPool, whom: Whom) -> Result<bool> {
    let (query, id) = match whom {
        Whom::Customer(id) => ("SELECT EXISTS (SELECT 1 FROM requesters WHERE id = $1)", id),
        Whom::Requester(id) => ("SELECT EXISTS (SELECT 1 FROM customers WHERE id = $1)", id),
    };
    Ok(sqlx::query_scalar(query).bind(id).fetch_one(db).await?)
}

/// What is `missing`, in words: first what keeps them from being anonymised in any case, then what there is still to
/// end, which this can do.
fn in_words(missing: &[Missing<'_>]) -> (Vec<String>, Vec<String>) {
    let (mut in_any_case, mut to_end) = (Vec::new(), Vec::new());
    for one in missing {
        match one {
            Missing::IsTheHelpDesk => {
                in_any_case.push("the help desk's own organization cannot be anonymised".to_owned());
            }
            // Not which: it is a name of the customer.
            Missing::Nested(_) => in_any_case.push(
                "an add-on lists an external reference of it nested in a name of an active customer, for which it \
                 would import what is in it: `hd customer anonymise` says which; take it out of there in the add-on's \
                 system first, and wait until the add-on has sent its names again"
                    .to_owned(),
            ),
            Missing::NotDeparted => to_end.push("they have not departed".to_owned()),
            Missing::Active => to_end.push("it is active".to_owned()),
            Missing::NotClosed(tickets) => {
                let many = tickets.len() as i64;
                let not_closed = counted(many, "ticket is not closed", "tickets are not closed");
                to_end.push(format!("{not_closed} ({})", by_number(tickets)));
            }
        }
    }
    (in_any_case, to_end)
}

async fn requester(db: &PgPool, recording: Recording<'_>, id: Uuid, ends: bool) -> Result<Outcome> {
    let now = super::extent(db, id).await?;
    if now.anonymised_at.is_some() {
        return Ok(Outcome::Already);
    }
    let stays = now
        .concerns
        .stays(&of_others(&now.concerns.on_tickets_of_others));
    let (in_any_case, why) = in_words(&now.missing());
    if !in_any_case.is_empty() {
        return Ok(Outcome::Refused(in_any_case.join(", and ")));
    }
    if !why.is_empty() {
        if !ends {
            return Ok(Outcome::NotReady {
                why,
                with_it: None,
                stays,
            });
        }
        end_requester(db, recording, id, now).await?;
    }
    Ok(
        match super::requester(db, recording, id, Confirmed::Repeated, None).await? {
            Done::Anonymised => Outcome::Anonymised(stays),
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
    let of = &now.concerns.of_requesters;
    let mut stays = of.stays(&of_others(&of.on_tickets_of_others));
    stays.extend(now.stays("to change"));
    // One under way as the backup was made only goes on.
    if now.anonymising_since.is_none() {
        let (in_any_case, why) = in_words(&now.missing());
        // Before anything of it is ended, which would be for nothing.
        if !in_any_case.is_empty() {
            return Ok(Outcome::Refused(in_any_case.join(", and ")));
        }
        if !why.is_empty() {
            if !ends {
                let with_it = Some(now.with_it());
                return Ok(Outcome::NotReady {
                    why,
                    with_it,
                    stays,
                });
            }
            end_customer(db, recording, id, now).await?;
        }
        match customers::begin(db, recording, id, Confirmed::Repeated, None).await? {
            Begun::Now | Begun::UnderWay => {}
            Begun::Already => return Ok(Outcome::Already),
        }
    }
    let done = customers::finish_or_tell(db, recording.clock, id, &mut Default::default()).await;
    Ok(if done {
        Outcome::Anonymised(stays)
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
