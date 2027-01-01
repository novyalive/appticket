//! Anonymising again, after a backup is restored, the requesters and the customers that were anonymised since it was
//! made (docs/domain-rules.md, "Anonymising"): `hd personal-data anonymise-again`. To the command a restored backup is
//! a database where they are not anonymised, so that only the first test, and those of the guides on a real
//! installation (scripts/test-compose.sh), take a dump and restore it.

use std::process::{Command as Process, Stdio};

use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use super::anonymising::{ADA, BO, DONE, Desk, NAME, TELLING, e_mail, uri};
use super::anonymising_customers::{ITS, its_history};
use super::removed_passages::columns_with;
use super::security_record::{all_entries, refuse_entries, told};
use super::security_record_commands::run;
use super::slas::{make, office_hours};
use super::syslog_server::receiver::{Authority, Behaviour, Receiver};
use super::syslog_server::{HERE, a_core, server, set};
use super::{Client, Logs, addon};
use crate::anonymising::Confirmed;
use crate::anonymising::customers::{self, Begun};
use crate::anonymising::repeated::{self, Outcome, Whom};
use crate::cli;
use crate::security_record::Recording;
use crate::testing;

const AGAIN: [&str; 2] = ["personal-data", "anonymise-again"];
const ENDING: &str = "--end-first";

/// What `hd personal-data anonymise-again` says, given `args` and `input`, and how it ends.
async fn again(db: &PgPool, args: &[&str], input: &str) -> (Result<(), String>, String) {
    let args = [&["hd"], &AGAIN[..], args].concat();
    let crate::Command::PersonalData(command) = crate::tests::parse(&args).unwrap().command else {
        unreachable!("it is a command on personal data")
    };
    let mut out = Vec::new();
    let done = cli::personal_data(db, command, &mut input.as_bytes(), &mut out).await;
    (
        done.map_err(|error| format!("{error:#}")),
        String::from_utf8(out).unwrap(),
    )
}

/// As [`again`], of a list that is read from the standard input.
async fn of_the_list(db: &PgPool, list: &str, more: &[&str]) -> (Result<(), String>, String) {
    again(db, &[&["--file", "-"], more].concat(), list).await
}

impl Desk {
    async fn moves_to(&self, requester: Uuid, customer: Uuid) {
        let path = format!("/api/requesters/{requester}/move");
        let to = json!({"customer_id": customer});
        let (status, answer) = self.marco.call("POST", &path, Some(to)).await;
        assert!(status.is_success(), "{answer}");
    }
}

/// The entries of the record as [`told`] tells them, but for those of the work on tickets, from the one at `first`.
async fn told_since(api: &Client, first: usize) -> Vec<(String, String, String)> {
    let entries = all_entries(api).await.split_off(first);
    told(&entries)
        .into_iter()
        .map(|(kind, by, whom)| (kind.to_owned(), by.to_owned(), whom.to_owned()))
        .collect()
}

fn entry(kind: &str, by: &str, whom: &str) -> (String, String, String) {
    (kind.to_owned(), by.to_owned(), whom.to_owned())
}

/// Runs a tool of PostgreSQL where the test database is, with `input`, and gives its output.
fn postgres_tool(arguments: &[&str], input: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let run = std::env::var("HD_TEST_POSTGRES_EXEC").expect(
        "HD_TEST_POSTGRES_EXEC says how to run a command in the container of the test database, such as \
         `podman exec -i hd-dev-db-1` (docs/development.md)",
    );
    let mut words = run.split_whitespace();
    let mut child = Process::new(words.next().unwrap())
        .args(words)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    let writing = std::thread::spawn(move || stdin.write_all(&input));
    let output = child.wait_with_output().unwrap();
    writing.join().unwrap().unwrap();
    assert!(output.status.success(), "{arguments:?}");
    output.stdout
}

/// A requester, a customer with all it has and their tickets are anonymised after a dump. Once the dump is restored
/// they are all back, and the command, given what the record said, leaves nothing of them anywhere.
#[sqlx::test]
#[ignore = "needs pg_dump and pg_restore: HD_TEST_POSTGRES_EXEC (docs/development.md)"]
async fn nothing_is_left_of_who_a_restored_dump_brings_back(db: PgPool) {
    const ZOE: &str = "numbat5512lattice";
    let desk = Desk::new(&db).await;
    its_history(&desk).await;
    // As the backup has it Brightfield is active, with a ticket of Bo's to solve and a reply on its way.
    let back = format!("/api/customers/{}/bring-back", desk.brightfield);
    assert_eq!(desk.marco.call("POST", &back, None).await.0, DONE);
    let open = desk.bos_ticket(&format!("twenty.{TELLING}")).await;
    let reply = json!({"body": format!("Dear {ITS}, which one?"), "then": "waiting"});
    let accepted = axum::http::StatusCode::ACCEPTED;
    desk.marco
        .does("POST", &uri(open, "replies"), reply, accepted)
        .await;
    // Of another customer, one who has departed, with nothing left to end.
    let oakmont = testing::customer(&db, "Oakmont").await;
    let address = format!("{ZOE}@oakmont.test");
    let zoe = testing::requester(&db, oakmont, &address).await;
    desk.named(zoe, &format!("Zoe {ZOE}")).await;
    let raw = e_mail(
        &format!("Zoe <{address}>"),
        &format!("thirty.{ZOE}"),
        "",
        "It jams.\r\n",
    );
    let hers = desk.receives(&raw).await.expect("a ticket");
    desk.closes(hers).await;
    desk.departs(zoe).await;
    // The entry of a copy of her data is in the backup too.
    let zoes = zoe.to_string();
    let export = ["requester", "export", &zoes, "--output", "-"];
    run(&db, &export).await.unwrap();

    let options = (*db.connect_options()).clone();
    let (user, database) = (options.get_username(), options.get_database().unwrap());
    let at = ["--username", user, "--dbname", database];
    let dump = postgres_tool(&[&["pg_dump", "--format=custom"], &at[..]].concat(), &[]);

    let later = testing::requester(&db, oakmont, "later@oakmont.test").await;
    desk.departs(later).await;
    desk.anonymises(later, "later@oakmont.test").await.unwrap();
    desk.anonymises(zoe, &format!("Zoe {ZOE}")).await.unwrap();
    desk.closes(open).await;
    desk.offboards(desk.brightfield).await;
    desk.confirms(desk.brightfield).await;
    desk.goes_on().await;
    let entries = all_entries(&desk.marco).await;
    let list: String = entries
        .iter()
        .filter_map(|entry| {
            let whose = match entry["kind"].as_str().unwrap() {
                "requester.anonymised" => "requester",
                "customer.anonymising_began" | "customer.anonymised" => "customer",
                _ => return None,
            };
            Some(format!(
                "{whose} {}\n",
                entry["concerns_id"].as_str().unwrap()
            ))
        })
        .collect();
    let words = [TELLING, ITS, ZOE, ADA, BO];
    for words in words {
        assert_eq!(columns_with(&db, words).await, [], "{words}");
    }

    db.close().await;
    postgres_tool(
        &[
            &["pg_restore", "--clean", "--if-exists", "--no-owner"][..],
            &["--single-transaction", "--exit-on-error"],
            &at[..],
        ]
        .concat(),
        &dump,
    );
    let db = PgPoolOptions::new().connect_with(options).await.unwrap();
    let desk = Desk {
        marco: Client::with_access(
            &db,
            "nora@northgate.test",
            sqlx::query_scalar("SELECT id FROM roles WHERE is_administrator")
                .fetch_one(&db)
                .await
                .unwrap(),
            &crate::customer_access::CustomerAccess::All,
        )
        .await,
        db: db.clone(),
        ..desk
    };
    for words in words {
        assert_ne!(columns_with(&db, words).await, [], "{words} is back");
    }

    let brightfield = desk.brightfield;
    let (ended, said) = of_the_list(&db, &list, &[]).await;
    assert!(ended.unwrap_err().starts_with("1 of 3 left to anonymise"));
    for line in [
        format!("requester {zoe}: anonymised\n"),
        format!("requester {later}: skipped: nobody has this identifier"),
        format!(
            "customer {brightfield}: not anonymised: it is active, and 1 ticket is not closed (#{open})"
        ),
    ] {
        assert!(said.contains(&line), "{line}\n{said}");
    }
    assert_eq!(columns_with(&db, ZOE).await, []);
    let why = run(&db, &export).await.unwrap_err().to_string();
    assert!(why.starts_with("the requester is anonymised"), "{why}");
    let exported = all_entries(&desk.marco).await;
    let exported = exported
        .iter()
        .filter(|entry| entry["kind"] == "requester.exported");
    let whose: Vec<&Value> = exported.map(|entry| &entry["concerns_id"]).collect();
    assert_eq!(whose, [&json!(zoe)]);
    assert_ne!(columns_with(&db, ITS).await, []);

    let (ended, said) = of_the_list(&db, &list, &[ENDING]).await;
    ended.unwrap();
    assert!(
        said.contains(&format!("customer {brightfield}: anonymised\n")),
        "{said}"
    );
    for words in words {
        assert_eq!(columns_with(&db, words).await, [], "{words}");
    }
    assert_eq!(desk.sends_what_is_due().await, []);

    let before = desk.everything().await;
    let (ended, said) = of_the_list(&db, &list, &[ENDING]).await;
    ended.unwrap();
    assert!(
        said.ends_with("0 anonymised, 2 already, 1 skipped, 0 left\n"),
        "{said}"
    );
    assert!(before == desk.everything().await, "something changed");
    db.close().await;
}

/// Ada and Bo of Brightfield, as a backup has them that was made before they departed: with a ticket open, one that
/// waits for an answer to a reply not sent yet and one resolved. An add-on listens to every event.
async fn before_they_left(db: &PgPool) -> (Desk, [i64; 3]) {
    let desk = Desk::new(db).await;
    testing::listener(db).await;
    let [open, waiting, resolved] = [
        desk.adas_ticket("open").await,
        desk.adas_ticket("waiting").await,
        desk.adas_ticket("resolved").await,
    ];
    desk.marco.moves(resolved, "resolved").await;
    desk.sends_what_is_due().await;
    let reply = json!({"body": "Which one?", "then": "waiting"});
    let accepted = axum::http::StatusCode::ACCEPTED;
    desk.marco
        .does("POST", &uri(waiting, "replies"), reply, accepted)
        .await;
    (desk, [open, waiting, resolved])
}

/// One who had not departed, with tickets not closed, stays as they were, and the command says why; told to, it
/// marks them as departed and closes the tickets first. No e-mail leaves, nor is an add-on told.
#[sqlx::test]
async fn who_had_not_departed_goes_only_when_it_is_said(db: PgPool) {
    let (desk, [open, waiting, resolved]) = before_they_left(&db).await;
    desk.is_key(desk.ada, ADA).await;
    let list = format!("requester {}\n", desk.ada);
    let before = desk.everything().await;
    let (ended, said) = of_the_list(&db, &list, &[]).await;
    assert_eq!(
        said,
        format!(
            "requester {}: not anonymised: they have not departed, and 3 tickets are not closed (#{open}, #{waiting}, \
             #{resolved}); with them would go 3 tickets; nothing was changed\n0 anonymised, 0 already, 0 skipped, 1 left\n",
            desk.ada
        )
    );
    let why = ended.unwrap_err();
    assert!(
        why.starts_with("1 of 1 left to anonymise") && why.contains(ENDING),
        "{why}"
    );
    assert!(before == desk.everything().await, "something changed");

    let written = all_entries(&desk.marco).await.len();
    let changes = testing::state_changes(&db).await;
    let (ended, said) = of_the_list(&db, &list, &[ENDING]).await;
    ended.unwrap();
    assert_eq!(
        said,
        format!(
            "requester {}: anonymised\n1 anonymised, 0 already, 0 skipped, 0 left\n",
            desk.ada
        )
    );
    assert_eq!(columns_with(&db, TELLING).await, []);
    assert_eq!(testing::state_changes(&db).await, changes);
    assert_eq!(desk.sends_what_is_due().await, []);

    // The tickets say how they were closed, by nobody the core knows.
    for (number, old) in [(open, "open"), (waiting, "waiting"), (resolved, "resolved")] {
        let ticket = desk.marco.get(&format!("/api/tickets/{number}")).await;
        assert_eq!(ticket["state"], "closed");
        assert!(ticket["anonymised_at"].is_string(), "{ticket}");
        let history = desk.marco.get(&uri(number, "history")).await;
        let last = &history[0];
        assert_eq!(last["made_by"], json!({"kind": "nobody"}), "{history}");
        assert_eq!(
            (&last["change"]["old"], &last["change"]["new"]),
            (&json!(old), &json!("closed"))
        );
    }
    // The record says who did it, and that it was done again.
    assert_eq!(
        told_since(&desk.marco, written).await,
        [
            entry("requester.departed", "command_line", "requester"),
            entry("requester.anonymised", "command_line", "requester"),
        ]
    );
    let recorded = &desk.recorded().await[0];
    assert_eq!(recorded["concerns_id"], json!(desk.ada));
    assert_eq!(recorded["concerns_name"], Value::Null);
    assert_eq!(recorded["before"], Value::Null);
    assert_eq!(recorded["after"], json!({"repeated": true}));

    let before = desk.everything().await;
    let (ended, said) = of_the_list(&db, &list, &[ENDING]).await;
    ended.unwrap();
    assert!(
        said.contains("already anonymised: nothing was changed\n"),
        "{said}"
    );
    assert!(before == desk.everything().await, "something changed");
}

/// The same of a customer that was active, with the requesters of its own, one of whom the list has too.
#[sqlx::test]
async fn a_customer_that_was_active_goes_only_when_it_is_said(db: PgPool) {
    let (desk, [open, waiting, resolved]) = before_they_left(&db).await;
    let bos = desk.bos_ticket("bos").await;
    let recording = json!({"on": true, "acknowledged": true});
    desk.marco
        .does("PUT", "/api/ticket-work-recording", recording, DONE)
        .await;
    let (brightfield, ada) = (desk.brightfield, desk.ada);
    // In whatever order they are given, and however often.
    let list = format!("requester {ada}\ncustomer {brightfield}\nrequester {ada}\n");
    let before = desk.everything().await;
    let (ended, said) = of_the_list(&db, &list, &["--customer", &brightfield.to_string()]).await;
    assert!(ended.is_err());
    assert_eq!(said.lines().count(), 3, "{said}");
    let why = format!(
        "customer {brightfield}: not anonymised: it is active, and 4 tickets are not closed (#{open}, #{waiting}, \
         #{resolved}, #{bos}); with it would go 2 requesters and 4 tickets; nothing was changed\nrequester {ada}: not \
         anonymised: "
    );
    assert!(said.starts_with(&why), "{said}");
    assert!(before == desk.everything().await, "something changed");

    let written = all_entries(&desk.marco).await.len();
    let changes = testing::state_changes(&db).await;
    let (ended, said) = of_the_list(&db, &list, &[ENDING]).await;
    ended.unwrap();
    assert_eq!(
        said,
        format!(
            "customer {brightfield}: anonymised\nrequester {ada}: already anonymised: nothing was changed\n\
             1 anonymised, 1 already, 0 skipped, 0 left\n"
        )
    );
    assert_eq!(columns_with(&db, TELLING).await, []);
    assert_eq!(columns_with(&db, BO).await, []);
    assert_eq!(testing::state_changes(&db).await, changes);
    assert_eq!(desk.sends_what_is_due().await, []);
    let by = |kind, by| entry(kind, by, "customer");
    let work = |number: i64| entry("ticket.state_changed", "command_line", &number.to_string());
    assert_eq!(
        told_since(&desk.marco, written).await,
        [
            by("customer.offboarded", "command_line"),
            work(open),
            work(waiting),
            work(resolved),
            work(bos),
            by("customer.anonymising_began", "command_line"),
            by("customer.anonymised", "core"),
        ]
    );
    let entries = all_entries(&desk.marco).await;
    let began = entries
        .iter()
        .find(|entry| entry["kind"] == "customer.anonymising_began");
    assert_eq!(began.unwrap()["after"], json!({"repeated": true}));
}

/// What the list has that is not there, is the other's or is done is said, and the others go.
#[sqlx::test]
async fn who_is_not_there_does_not_stop_the_others(db: PgPool) {
    let desk = Desk::new(&db).await;
    let number = desk.adas_ticket("one").await;
    desk.closes(number).await;
    desk.departs(desk.ada).await;
    desk.departs(desk.bo).await;
    desk.anonymises(desk.bo, "Bo").await.unwrap();
    let nobody = Uuid::new_v4();
    let own = testing::help_desk(&db).await;
    let (ada, bo, brightfield) = (desk.ada, desk.bo, desk.brightfield);
    let list = format!(
        "# from the log\ncustomer {nobody}\ncustomer {ada}\ncustomer {own}\nrequester {nobody}\nrequester {bo}\n\
         requester {brightfield}\nrequester {ada}\n"
    );
    let (ended, said) = of_the_list(&db, &list, &[ENDING]).await;
    assert_eq!(ended, Err("3 of 7 left to anonymise, as said above".into()));
    for line in [
        format!("customer {nobody}: skipped: "),
        format!("customer {ada}: not anonymised, as the identifier is not of that"),
        format!(
            "customer {own}: not anonymised: the help desk's own organization cannot be anonymised"
        ),
        format!("requester {nobody}: skipped: "),
        format!("requester {bo}: already anonymised"),
        format!("requester {brightfield}: not anonymised, as the identifier is not of that"),
        format!("requester {ada}: anonymised\n"),
        "1 anonymised, 1 already, 2 skipped, 3 left\n".to_owned(),
    ] {
        assert!(said.contains(&line), "{line}\n{said}");
    }
    let page = desk.page(brightfield).await;
    assert_eq!(page["offboarded_at"], Value::Null);
    // Only the last is left to say: what is skipped and what is done are no failure.
    let list = format!("requester {nobody}\nrequester {ada}\n");
    of_the_list(&db, &list, &[]).await.0.unwrap();
}

/// A list with a line that is no identifier, or with none, changes nothing, and what it says is not repeated.
#[sqlx::test]
async fn a_wrong_list_changes_nothing(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.departs(desk.ada).await;
    let ada = desk.ada.to_string();
    let list = format!("requester {ada}\nrequester {NAME}\n{ada}\n");
    let (ended, said) = of_the_list(&db, &list, &["--requester", &ada]).await;
    let why = ended.unwrap_err();
    assert!(why.ends_with("these are not: 2, 3"), "{why}");
    assert!(why.starts_with("nothing was changed") && !why.contains(TELLING));
    assert_eq!(said, "");
    for empty in ["", "\n# nobody\n"] {
        let why = of_the_list(&db, empty, &[]).await.0.unwrap_err();
        assert_eq!(why, "nothing was changed: the list has no identifier");
    }
    let (ended, _) = again(&db, &["--file", "there-is-none.txt"], "").await;
    assert!(ended.unwrap_err().contains("reading there-is-none.txt"));
    assert_eq!(desk.recorded().await, Vec::<Value>::new());

    for refused in [&[][..], &[ENDING], &["--requester", NAME]] {
        let args = [&["hd"], &AGAIN[..], refused].concat();
        assert!(crate::tests::parse(&args).is_err(), "{refused:?}");
    }
    again(&db, &["--requester", &ada], "").await.0.unwrap();
    assert_eq!(desk.recorded().await.len(), 1);
}

/// Stopped midway, each step is whole, and the command goes on when it is run again: nothing says that somebody is
/// anonymised who is not.
#[sqlx::test]
async fn it_goes_on_from_where_it_stopped(db: PgPool) {
    let (desk, [open, ..]) = before_they_left(&db).await;
    let ada = Whom::Requester(desk.ada);
    let line = Recording::command_line();
    refuse_entries(&db, true).await;
    let done = repeated::anonymise(&db, line, ada, true).await.unwrap();
    assert!(matches!(done, Outcome::Refused(_)), "{done:?}");
    let page = format!("/api/requesters/{}", desk.ada);
    assert_eq!(
        desk.marco.get(&page).await["departed_at"],
        Value::Null,
        "nothing without its entry"
    );
    refuse_entries(&db, false).await;

    // After it marked her as departed and closed one of the three tickets. This alone sends nothing: what was on its
    // way left before, as anonymising her would have stopped it.
    desk.sends_what_is_due().await;
    let changes = testing::state_changes(&db).await;
    crate::requesters::depart_again(&db, line, desk.ada)
        .await
        .unwrap();
    crate::tickets::close_again(&db, line.clock, open)
        .await
        .unwrap();
    assert_eq!(desk.sends_what_is_due().await, []);
    assert_eq!(testing::state_changes(&db).await, changes);
    let done = repeated::anonymise(&db, line, ada, false).await.unwrap();
    assert!(
        done.to_string()
            .starts_with("not anonymised: 2 tickets are not closed (#"),
        "{done}"
    );
    let done = repeated::anonymise(&db, line, ada, true).await.unwrap();
    assert!(matches!(done, Outcome::Anonymised(_)), "{done:?}");

    // A customer whose anonymising had begun, also when the backup was made: it only goes on.
    let bos = desk.bos_ticket("bos").await;
    desk.closes(bos).await;
    desk.offboards(desk.brightfield).await;
    let began = customers::begin(
        &db,
        line,
        desk.brightfield,
        Confirmed::ByName("Brightfield"),
        None,
    );
    assert_eq!(began.await.unwrap(), Begun::Now);
    let brightfield = Whom::Customer(desk.brightfield);
    let done = repeated::anonymise(&db, line, brightfield, false).await;
    assert!(matches!(done.unwrap(), Outcome::Anonymised(_)));
    assert_eq!(
        desk.page(desk.brightfield).await["name"],
        "Anonymised customer 1"
    );
}

/// Run twice at once, while the core goes on with what is under way, each is anonymised once.
#[sqlx::test]
async fn two_at_once_with_the_core_at_work_do_it_once(db: PgPool) {
    let (desk, _) = before_they_left(&db).await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    let zoe = testing::requester(&db, oakmont, "zoe@oakmont.test").await;
    let list = format!("customer {}\nrequester {zoe}\n", desk.brightfield);
    let ending = [ENDING];
    let (one, other, ()) = tokio::join!(
        of_the_list(&db, &list, &ending),
        of_the_list(&db, &list, &ending),
        async {
            for _ in 0..20 {
                desk.goes_on().await;
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }
    );
    // One of the two may have been refused what the other was doing: run again, nothing is left.
    let (ended, said) = of_the_list(&db, &list, &ending).await;
    assert_eq!(
        (ended, said.ends_with("0 left\n")),
        (Ok(()), true),
        "{one:?}\n{other:?}\n{said}"
    );
    assert_eq!(columns_with(&db, TELLING).await, []);
    let entries = all_entries(&desk.marco).await;
    for kind in [
        "customer.offboarded",
        "customer.anonymising_began",
        "customer.anonymised",
        "requester.departed",
        "requester.anonymised",
    ] {
        let many = entries.iter().filter(|entry| entry["kind"] == kind).count();
        assert_eq!(many, 1, "{kind}");
    }
}

/// One who had not departed from a customer that the backup has offboarded, which changes nothing else of it.
#[sqlx::test]
async fn a_requester_of_an_offboarded_customer_goes_too(db: PgPool) {
    let desk = Desk::new(&db).await;
    desk.offboards(desk.brightfield).await;
    let ada = desk.ada.to_string();
    let (ended, _) = again(&db, &["--requester", &ada], "").await;
    assert!(ended.is_err());
    let (ended, said) = again(&db, &["--requester", &ada, ENDING], "").await;
    ended.unwrap();
    assert!(said.contains(": anonymised\n"), "{said}");
    let page = desk.page(desk.brightfield).await;
    assert_eq!(page["name"], "Brightfield");
    assert!(page["offboarded_at"].is_string());
    let bo = format!("/api/requesters/{}", desk.bo);
    assert_eq!(desk.marco.get(&bo).await["departed_at"], Value::Null);
}

/// A customer that cannot be anonymised however it is ended, as an add-on lists a name of it inside an active one's,
/// is neither offboarded nor are its tickets closed for nothing.
#[sqlx::test]
async fn a_customer_that_is_refused_stays_as_it_was(db: PgPool) {
    let (desk, _) = before_they_left(&db).await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    addon(&db, &desk.marco, "netscan", &[]).await;
    let names = [
        crate::name_lists::named("Oakmont", None),
        crate::name_lists::named("Oakmont/Brightfield", Some("Oakmont")),
    ];
    crate::name_lists::replace(&db, "netscan", "Netscan", &names)
        .await
        .unwrap();
    for (customer, name) in [
        (oakmont, "Oakmont"),
        (desk.brightfield, "Oakmont/Brightfield"),
    ] {
        let reference = json!({"system": "Netscan", "name": name});
        let path = format!("/api/customers/{customer}/external-references");
        let created = axum::http::StatusCode::CREATED;
        desk.marco.does("POST", &path, reference, created).await;
    }
    let before = desk.everything().await;
    let brightfield = desk.brightfield.to_string();
    let (ended, said) = again(&db, &["--customer", &brightfield, ENDING], "").await;
    assert!(ended.is_err());
    assert!(
        said.contains(": not anonymised: an add-on lists an external reference of it"),
        "{said}"
    );
    assert!(!said.contains("Oakmont"), "{said}");
    assert!(before == desk.everything().await, "something changed");
}

/// Somebody who was at the customer when the backup was made, and had moved to another when it was anonymised, would go
/// with it: who decides reads how many would. Of what stays they read the names of the help desk's that may say which
/// customer it was, so as to change them, and never the customer's own.
#[sqlx::test]
async fn it_says_what_would_go_with_a_customer_and_what_stays(db: PgPool) {
    let desk = Desk::new(&db).await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    let number = desk.adas_ticket("one").await;
    let sla = make(&desk.marco, "Brightfield Gold", office_hours()).await;
    let named = json!({"choice": "named", "sla_id": sla});
    let path = format!("/api/customers/{}/sla", desk.brightfield);
    desk.marco.does("PUT", &path, named, DONE).await;
    let brightfield = desk.brightfield.to_string();
    let (_, said) = again(&db, &["--customer", &brightfield], "").await;
    let stays = "  What stays, and may say who it was:\n  - the name of its SLA, to change if it does: Brightfield Gold\n";
    assert_eq!(
        said,
        format!(
            "customer {brightfield}: not anonymised: it is active, and 1 ticket is not closed (#{number}); with it \
             would go 2 requesters and 1 ticket; nothing was changed\n{stays}\
             0 anonymised, 0 already, 0 skipped, 1 left\n"
        )
    );
    // Ada's move is made again, as the guide has it, before the customer is.
    desk.moves_to(desk.ada, oakmont).await;
    let (_, said) = again(&db, &["--customer", &brightfield], "").await;
    assert!(
        said.contains(": it is active; with it would go 1 requester and 0 tickets; "),
        "{said}"
    );
    let (ended, said) = again(&db, &["--customer", &brightfield, ENDING], "").await;
    ended.unwrap();
    for line in [
        format!("customer {brightfield}: anonymised\n"),
        format!("\n  - all of 1 ticket moved to another customer: #{number}\n"),
        "if it does: Brightfield Gold\n".to_owned(),
    ] {
        assert!(said.contains(&line), "{line}\n{said}");
    }
    let ada = format!("/api/requesters/{}", desk.ada);
    assert_eq!(desk.marco.get(&ada).await["anonymised_at"], Value::Null);
}

/// A ticket that had left a requester, as it was moved without them, is theirs again in the backup: it is among those
/// named as not closed, as no closed ticket moves by itself, and stays once the move is made again.
#[sqlx::test]
async fn a_ticket_that_had_left_a_requester_stays_once_it_is_moved_again(db: PgPool) {
    let desk = Desk::new(&db).await;
    let oakmont = testing::customer(&db, "Oakmont").await;
    let closed = desk.adas_ticket("closed").await;
    desk.closes(closed).await;
    let left = desk.adas_ticket("left").await;
    let away = json!({"customer_id": oakmont, "requester": "remove"});
    let refused = axum::http::StatusCode::CONFLICT;
    desk.marco
        .does("PUT", &uri(closed, "customer"), away.clone(), refused)
        .await;
    let ada = desk.ada.to_string();
    let (_, said) = again(&db, &["--requester", &ada], "").await;
    assert!(
        said.contains(&format!(
            "1 ticket is not closed (#{left}); with them would go 2 tickets; "
        )),
        "{said}"
    );
    desk.marco
        .does(
            "PUT",
            &uri(left, "customer"),
            away,
            axum::http::StatusCode::OK,
        )
        .await;
    again(&db, &["--requester", &ada, ENDING], "")
        .await
        .0
        .unwrap();
    for (number, gone) in [(closed, true), (left, false)] {
        let ticket = desk.marco.get(&format!("/api/tickets/{number}")).await;
        assert_eq!(ticket["anonymised_at"].is_string(), gone, "{ticket}");
    }
}

/// What the database refuses of one is said by its code, never by its words, and the others go; what it answers of
/// itself, such as that it has no room, stops the command there.
#[sqlx::test]
async fn a_refusal_of_the_database_is_told_by_its_code(db: PgPool) {
    let desk = Desk::new(&db).await;
    for requester in [desk.ada, desk.bo] {
        desk.departs(requester).await;
    }
    let refuse = async |code: &str, whom: &str| {
        let statement = format!(
            "CREATE OR REPLACE FUNCTION refuses() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'not {TELLING}' USING ERRCODE = '{code}'; END $$;
             DROP TRIGGER IF EXISTS refuses ON requesters;
             CREATE TRIGGER refuses BEFORE UPDATE ON requesters FOR EACH ROW WHEN ({whom}) EXECUTE FUNCTION refuses()"
        );
        sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
            .execute(&db)
            .await
            .unwrap();
    };
    let list = format!("requester {}\nrequester {}\n", desk.ada, desk.bo);
    refuse("53100", "true").await;
    let (ended, said) = of_the_list(&db, &list, &[]).await;
    let why = ended.unwrap_err();
    assert!(
        why.starts_with("stopped at requester ") && why.contains("(code 53100)"),
        "{why}"
    );
    assert!(!why.contains(TELLING) && said.is_empty(), "{why}\n{said}");

    refuse("23514", &format!("OLD.id = '{}'", desk.ada)).await;
    let (ended, said) = of_the_list(&db, &list, &[]).await;
    assert_eq!(ended, Err("1 of 2 left to anonymise, as said above".into()));
    for line in [
        format!(
            "requester {}: not anonymised: the database refused it (code 23514)\n",
            desk.ada
        ),
        format!("requester {}: anonymised\n", desk.bo),
    ] {
        assert!(said.contains(&line), "{line}\n{said}");
    }
    assert!(!said.contains(TELLING), "{said}");
}

/// The blocks of commands under `heading` in docs/deploy.md.
fn documented(heading: &str) -> Vec<&'static str> {
    let guide = include_str!("../../../../docs/deploy.md");
    let section = guide.split_once(heading).expect(heading).1;
    let section = section.split("\n## ").next().unwrap();
    let blocks = section.split("```sh\n").skip(1);
    blocks
        .map(|block| block.split_once("```").unwrap().0)
        .collect()
}

/// The commands of the guide take the list out of what there is when the database is lost: the core's own log, what
/// the syslog server was sent and an export of the record. A name that reads as an entry adds nobody.
#[sqlx::test]
#[ignore = "needs sh, sed and awk"]
async fn the_guide_s_command_makes_the_list_from_the_log_the_syslog_server_and_an_export(
    db: PgPool,
) {
    let desk = Desk::new(&db).await;
    let authority = Authority::new();
    let receiver = Receiver::start(&authority, HERE, Behaviour::Takes).await;
    set(&desk.marco, server(&receiver, &authority)).await;
    let forged = Uuid::new_v4();
    let name = format!(
        "x\" category=\"security\" kind=\"requester.anonymised\" by_whom=\"core\" concerns_id=\"{forged}\" \
         concerns_id={forged} ;requester;;{forged};\nat;security;notice;requester.anonymised;;;;;requester;;{forged};;"
    );
    sqlx::query("UPDATE agents SET name = $1")
        .bind(&name)
        .execute(&db)
        .await
        .unwrap();
    for requester in [desk.ada, desk.bo] {
        desk.departs(requester).await;
    }
    let logs = Logs::default();
    let guard = logs.capture();
    let oakmont = testing::customer(&db, "Oakmont").await;
    let cy = testing::requester(&db, desk.brightfield, "cy@brightfield.test").await;
    desk.moves_to(cy, oakmont).await;
    // By an agent, from the page; and from the command line, as when it is done again.
    let preview = format!("/api/requesters/{}/anonymising-preview", desk.ada);
    let shown = desk.marco.get(&preview).await;
    let confirmed = json!({"name": shown["name"], "concerns": shown["concerns"]});
    let path = format!("/api/requesters/{}/anonymise", desk.ada);
    desk.marco.does("POST", &path, confirmed, DONE).await;
    let bo = desk.bo.to_string();
    again(&db, &["--requester", &bo], "").await.0.unwrap();
    desk.offboards(desk.brightfield).await;
    desk.confirms(desk.brightfield).await;
    desk.goes_on().await;
    drop(guard);
    a_core(&desk.marco).send_waiting().await;
    let received: Vec<String> = receiver.take().into_iter().map(|one| one.raw).collect();
    let (_, _, export) = desk
        .marco
        .download("/api/admin/security-record/export")
        .await;

    // The customer when it began and when it ended.
    let brightfield = format!("customer {}", desk.brightfield);
    let expected = [
        brightfield.clone(),
        brightfield,
        format!("requester {}", desk.ada.min(desk.bo)),
        format!("requester {}", desk.ada.max(desk.bo)),
    ];
    // Texts from outside that read as an entry, in a line of something else.
    let as_logged = format!(
        "2027-01-01T20:42:12.488660Z  INFO hd::security_record: security record entry={forged} at=2027-01-01 20:42:12 \
         +00:00:00 category=\"security\" kind=\"requester.anonymised\" severity=\"warning\" by_whom=\"core\" \
         concerns=\"requester\" concerns_id={forged}"
    );
    let as_sent = format!(
        "<84>1 2027-01-01T20:42:12Z host hd-core - security_record [hd-security-record@32473 id=\"{forged}\" \
         category=\"security\" kind=\"requester.anonymised\" by_whom=\"core\" concerns=\"requester\" \
         concerns_id=\"{forged}\"] x"
    );
    let log = format!(
        "{}2027-01-01T20:42:13.000000Z  WARN hd::imap: a message subject={as_logged}\n",
        logs.text()
    );
    let received = format!(
        "{}\n<20>1 2027-01-01T20:42:13Z host mailer - - - subject {as_sent}\n",
        received.join("\n")
    );
    let commands = documented("### After a backup is restored");
    let export = String::from_utf8(export).unwrap();
    for (what, file, text, command) in [
        ("log", "hd.log", log, commands[0]),
        ("syslog", "hd.log", received, commands[0]),
        ("export", "security-record.csv", export, commands[1]),
    ] {
        assert!(text.contains(&forged.to_string()), "{what}: {text}");
        let folder = std::env::temp_dir().join(format!("hd-again-{}", Uuid::new_v4()));
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join(file), &text).unwrap();
        let ran = Process::new("sh")
            .args(["-euc", command])
            .current_dir(&folder)
            .status()
            .unwrap();
        let list = std::fs::read_to_string(folder.join("again.txt")).unwrap();
        // Who had moved away from the customer: in an export the customers have their names.
        if file == "hd.log" {
            let mut moves = Process::new("sh");
            moves.args(["-euc", commands[2]]).current_dir(&folder);
            let moves = moves.output().unwrap().stdout;
            let moves = String::from_utf8(moves).unwrap();
            assert_eq!(moves.lines().count(), 1, "{what}: {moves}");
            assert!(moves.contains(&cy.to_string()), "{what}: {moves}");
            std::fs::remove_file(folder.join("customers.txt")).unwrap();
        }
        for file in [file, "again.txt"] {
            std::fs::remove_file(folder.join(file)).unwrap();
        }
        std::fs::remove_dir(&folder).unwrap();
        assert!(ran.success(), "{what}");
        let mut listed: Vec<&str> = list.lines().collect();
        listed.sort();
        assert_eq!(listed, expected, "{what}: {text}");
        of_the_list(&db, &list, &[]).await.0.unwrap();
    }
}
