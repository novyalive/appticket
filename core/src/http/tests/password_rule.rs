//! What an agent's password may be, and how passwords are worked out beside the other requests
//! (docs/domain-rules.md, "Signing in").

use std::time::Duration;

use axum::http::StatusCode;
use futures_util::future::join_all;
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use super::own_password::{ADA, ADAS_PASSWORD, MARCO, add_ada, another_session, change};
use super::{Client, sign_in_from};
use crate::cli::{AgentCommand, HelpDeskName};
use crate::passwords::Passwords;
use crate::secret::AgentPassword;
use crate::security_record::Recording;
use crate::testing;

const ZOE: &str = "z.lindqvist+desk7@northgate.test";
const ZOES_PASSWORD: &str = "nine quiet boats at dawn";

/// Zoë, an agent of the help desk of Northgate Studio, signed in.
async fn zoe(db: &PgPool) -> Client {
    sqlx::query(
        "INSERT INTO customers (id, name, is_help_desk)
         VALUES (gen_random_uuid(), 'Northgate Studio', true)",
    )
    .execute(db)
    .await
    .unwrap();
    let api = Client::new(db).await;
    crate::agents::add(
        db,
        &Passwords::for_tests(),
        Recording::command_line(),
        ZOE,
        "Zoë Søren-Marr",
        None,
        Some(ZOES_PASSWORD),
    )
    .await
    .unwrap();
    another_session(&api, ZOE, ZOES_PASSWORD).await
}

/// The code a new password is refused with; none when it is taken.
async fn refused(api: &Client, current: &str, new: &str) -> Option<String> {
    let (status, _, body) = change(api, current, new).await;
    if status == StatusCode::NO_CONTENT {
        return None;
    }
    assert_eq!(status, StatusCode::CONFLICT, "{new}: {body}");
    assert!(!body.to_string().contains(new), "{body}");
    Some(body["code"].as_str().expect("a code").to_owned())
}

/// Common passwords, and what is usually made of them, are refused, and change nothing.
#[sqlx::test]
async fn common_passwords_and_their_usual_variations_are_refused(db: PgPool) {
    let zoe = zoe(&db).await;
    for common in [
        "password1234",
        "PASSWORD1234",
        "P@$$w0rd2026!",
        "Password2026!!",
        "pàsswörd2026",
        "ｐａｓｓｗｏｒｄ１２３４",
        "drowssap4321",
        "123456789012",
        "qwertyuiopasdf",
        "!@#$%^&*()_+",
        "1q2w3e4r5t6y",
        "iloveyouiloveyou",
        "Welcome2026!",
        "Summer2026!!",
        "changeme2026!",
        "Admin@123456",
        "aaaaaaaaaaaa",
        "abcdefghijkl",
        "05/11/198405/11/1984",
        "dev-password",
        // As a phrase of one word.
        "password password",
        // Nothing but what goes on other letters.
        "\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}",
    ] {
        let why = refused(&zoe, ZOES_PASSWORD, common).await;
        assert_eq!(why.as_deref(), Some("password_easily_guessed"), "{common}");
    }
    let still = sign_in_from(&zoe.state, "198.51.100.4", &[], ZOE, ZOES_PASSWORD).await;
    assert_eq!(still.status, StatusCode::NO_CONTENT);
}

/// The names that whoever guesses tries first are refused in a password, whatever the capitals, the
/// accents and the signs between the words.
#[sqlx::test]
async fn a_password_with_a_name_in_it_is_refused(db: PgPool) {
    let zoe = zoe(&db).await;
    for (new, code) in [
        ("four lamps for Zoë Søren-Marr", "password_has_name"),
        ("zoesorenmarr by the river", "password_has_name"),
        ("the lamp SOREN bought", "password_has_name"),
        ("the lamp Søren bought", "password_has_name"),
        ("xk2marrq9 lantern", "password_has_name"),
        ("green LINDQVIST kettle", "password_has_email"),
        ("z.lindqvist+desk7 river", "password_has_email"),
        ("a tidy desk by the river", "password_has_email"),
        ("river of northgate studio", "password_has_help_desk_name"),
        ("river of NorthgateStudio", "password_has_help_desk_name"),
        ("river of the Help-Desk", "password_has_email"),
        // Too little is left when what goes with a name is not counted.
        ("Northgate2026!", "password_easily_guessed"),
    ] {
        let why = refused(&zoe, ZOES_PASSWORD, new).await;
        assert_eq!(why.as_deref(), Some(code), "{new}");
    }

    let marco = another_session(&zoe, MARCO, "pw").await;
    // Marco's address says nothing of a desk: the name the help desk writes with is what is left.
    let why = refused(&marco, "pw", "river of the Help-Desk").await;
    assert_eq!(why.as_deref(), Some("password_has_help_desk_name"));

    // A name of three letters is one as a word of its own, not inside another.
    add_ada(&db).await;
    let ada = another_session(&zoe, ADA, ADAS_PASSWORD).await;
    for new in [
        "quiet lamps for ada",
        "ADA1984 quiet lamps",
        "àda's quiet lamps",
    ] {
        let why = refused(&ada, ADAS_PASSWORD, new).await;
        assert_eq!(why.as_deref(), Some("password_has_name"), "{new}");
    }
    assert_eq!(
        refused(&ada, ADAS_PASSWORD, "quiet lamps in canada").await,
        None
    );
}

/// Long phrases of ordinary words are taken, without a capital, a number or a sign, and with words that
/// hold a short name or a part of the help desk's.
#[sqlx::test]
async fn a_long_phrase_of_ordinary_words_is_taken(db: PgPool) {
    let zoe = zoe(&db).await;
    let mut current = ZOES_PASSWORD;
    for phrase in [
        "correct horse battery staple",
        "four tall lamps by the river",
        "la nonna cucina il risotto",
        "il caffè è già freddo",
        "gdzie jest moja parasolka",
        "a mezoed platter for two",
        "no help from the studio cat",
        // The longest there is.
        &"four tall lamps by the river, ".repeat(5)[..128],
    ] {
        let phrase: &'static str = phrase.to_owned().leak();
        assert_eq!(refused(&zoe, current, phrase).await, None, "{phrase}");
        current = phrase;
    }
}

/// What is too short or too long says so, by the characters and not the bytes.
#[sqlx::test]
async fn a_password_has_12_to_128_characters(db: PgPool) {
    let zoe = zoe(&db).await;
    let long = "four tall lamps by the river, ".repeat(5);
    for (new, code) in [
        ("è é ò ù ì à", "password_too_short"),
        (&long[..129], "password_too_long"),
        (&"four lamps ".repeat(5_000), "password_too_long"),
    ] {
        let why = refused(&zoe, ZOES_PASSWORD, new).await;
        assert_eq!(why.as_deref(), Some(code));
    }
}

/// The rule is for passwords set from now on: one it would refuse, common or longer than the longest,
/// signs in, and is given to change it.
#[sqlx::test]
async fn an_existing_password_the_rule_would_refuse_still_signs_in(db: PgPool) {
    let api = Client::new(&db).await;
    let ada = add_ada(&db).await;
    let long = "x".repeat(20_000);
    for existing in ["password", "Ada", &long] {
        sqlx::query("UPDATE agents SET password_hash = $2 WHERE id = $1")
            .bind(ada)
            .bind(crate::passwords::hash_of(existing))
            .execute(&db)
            .await
            .unwrap();
        let session = another_session(&api, ADA, existing).await;
        assert_eq!(refused(&session, existing, ADAS_PASSWORD).await, None);
    }
}

/// The command line refuses by the same rule, saying why in words, and takes what the rule takes.
#[sqlx::test]
async fn the_command_line_refuses_by_the_same_rule(db: PgPool) {
    let add = |password: &str| AgentCommand::Add {
        email: ADA.to_owned(),
        name: "Ada Moreau".to_owned(),
        role: None,
        password: AgentPassword::given(password),
        help_desk: HelpDeskName {
            mail_from_name: "Lantern Support".to_owned(),
        },
    };
    let set = |password: &str| AgentCommand::SetPassword {
        email: ADA.to_owned(),
        password: AgentPassword::given(password),
        help_desk: HelpDeskName::for_tests(),
    };
    let said = async |command| {
        let refused = crate::cli::agent(&db, command).await;
        refused.map_err(|why| why.to_string())
    };
    let easily_guessed = Err(
        "this password is easily guessed: it is a common one or close to it, \
        or made of few words, repetitions, sequences or dates. Choose another, such as a phrase of \
        four or more words that do not usually go together"
            .to_owned(),
    );
    assert_eq!(said(add("password1234")).await, easily_guessed);
    assert_eq!(
        said(add("LANTERN support, 7 lamps")).await,
        Err("this password contains the help desk's name: choose one without".to_owned())
    );
    assert_eq!(said(add(ADAS_PASSWORD)).await, Ok(()));

    assert_eq!(said(set("Password2026!")).await, easily_guessed);
    assert_eq!(
        said(set("moreau and nine boats")).await,
        Err(
            "this password contains the agent's name, or a part of it: choose one without"
                .to_owned()
        )
    );
    assert_eq!(
        said(set("eleven char")).await,
        Err("a password needs at least 12 characters".to_owned())
    );
    assert_eq!(
        said(set(&"nine boats ".repeat(12))).await,
        Err("a password has at most 128 characters".to_owned())
    );
    assert_eq!(said(set("seven red bricks by the wall")).await, Ok(()));
}

/// While as many passwords as can be are being worked out, more than there are connections to the
/// database wait for their turn, of accounts there are and there are not; the other requests are
/// answered, and then so is each that waited.
#[sqlx::test]
async fn passwords_over_the_limit_wait_and_hold_back_no_other_request(db: PgPool) {
    let api = Client::new(&db).await;
    let state = &api.state;
    let ada = add_ada(&db).await;
    let session = another_session(&api, ADA, ADAS_PASSWORD).await;
    let busy = state.passwords.keep_busy().await;

    let waiting = db.options().get_max_connections() as usize + 3;
    let sign_ins = join_all((0..2 * waiting).map(|n| {
        let state = state.clone();
        tokio::spawn(async move {
            let from = format!("198.51.100.{n}");
            let nobody = format!("nobody{n}@northgate.test");
            let (email, password) = match n % 2 {
                0 => (MARCO, "pw"),
                _ => (nobody.as_str(), "guess"),
            };
            sign_in_from(&state, &from, &[], email, password)
                .await
                .status
        })
    }));
    tokio::pin!(sign_ins);
    let changed = change(&session, ADAS_PASSWORD, "seven red bricks by the wall");
    tokio::pin!(changed);
    let adas_role = format!("/api/admin/agents/{ada}/role");
    let role: Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE is_default")
        .fetch_one(&db)
        .await
        .unwrap();
    let requests = async {
        for _ in 0..20 {
            assert_eq!(api.get("/api/health").await["status"], "ok");
            assert_eq!(api.get("/api/session").await["email"], MARCO);
            let role = serde_json::json!({"role_id": role});
            let changed = api.call("PUT", &adas_role, Some(role)).await;
            assert_eq!(changed, (StatusCode::NO_CONTENT, Value::Null));
        }
    };
    tokio::select! {
        biased;
        _ = &mut sign_ins => panic!("a password was worked out without a turn"),
        _ = &mut changed => panic!("a password was worked out without a turn"),
        answered = tokio::time::timeout(Duration::from_secs(60), requests) => {
            answered.expect("the other requests are answered");
        }
    }

    drop(busy);
    let ended = tokio::time::timeout(Duration::from_secs(120), async {
        tokio::join!(sign_ins, changed)
    });
    let (sign_ins, changed) = ended.await.expect("each had its turn");
    assert_eq!(changed.0, StatusCode::NO_CONTENT);
    for (n, status) in sign_ins.into_iter().enumerate() {
        let expected = match n % 2 {
            0 => StatusCode::NO_CONTENT,
            _ => StatusCode::UNAUTHORIZED,
        };
        assert_eq!(status.unwrap(), expected, "{n}");
    }
}

/// A password too long is refused before it waits for a turn.
#[sqlx::test]
async fn a_very_long_password_is_refused_without_waiting(db: PgPool) {
    let passwords = Passwords::for_tests();
    let _busy = passwords.keep_busy().await;
    let long = "four lamps ".repeat(100_000);
    let added = crate::agents::add(
        &db,
        &passwords,
        Recording::command_line(),
        ADA,
        "Ada",
        None,
        Some(&long),
    );
    let added = tokio::time::timeout(Duration::from_secs(60), added).await;
    let refused = added.expect("refused without a turn").err().unwrap();
    assert_eq!(refused.to_string(), "a password has at most 128 characters");
}

/// A password reset between the check of a sign-in and its session opens none: the agent had been
/// signed out everywhere.
#[sqlx::test]
async fn a_password_changed_while_it_is_checked_opens_no_session(db: PgPool) {
    let api = Client::new(&db).await;
    let ada = add_ada(&db).await;
    let mut reset = db.begin().await.unwrap();
    sqlx::query("UPDATE agents SET password_hash = $2 WHERE id = $1")
        .bind(ada)
        .bind(crate::passwords::hash_of("the new one"))
        .execute(&mut *reset)
        .await
        .unwrap();
    let commit = async {
        assert!(testing::some_statement_waits_for_a_lock(&db).await);
        reset.commit().await.unwrap();
    };
    let sign_in = sign_in_from(&api.state, "198.51.100.4", &[], ADA, ADAS_PASSWORD);
    let (sign_in, ()) = tokio::join!(sign_in, commit);
    assert_eq!(sign_in.status, StatusCode::UNAUTHORIZED);
    let new = sign_in_from(&api.state, "198.51.100.4", &[], ADA, "the new one").await;
    assert_eq!(new.status, StatusCode::NO_CONTENT);
}

/// Of two changes sent from one session at once, the second finds the password the first set.
#[sqlx::test]
async fn of_two_changes_from_one_session_the_second_gives_the_wrong_password(db: PgPool) {
    let api = Client::new(&db).await;
    let busy = api.state.passwords.keep_busy().await;
    let changes = async {
        tokio::join!(
            change(&api, "pw", "nine quiet boats at dawn"),
            change(&api, "pw", "seven red bricks by the wall"),
        )
    };
    let (changes, ()) = tokio::join!(changes, async { drop(busy) });
    let mut answers = [changes.0.0, changes.1.0];
    answers.sort();
    assert_eq!(answers, [StatusCode::NO_CONTENT, StatusCode::FORBIDDEN]);
}

/// The passwords that the guides, the scripts and the examples give an agent are ones the rule takes.
#[sqlx::test]
async fn the_passwords_of_the_guides_pass_the_rule(db: PgPool) {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let mut folders: Vec<std::path::PathBuf> =
        ["docs", "scripts", "deploy", "dev", "addons", ".github"]
            .map(|folder| [root, folder].iter().collect())
            .into();
    let mut files: Vec<std::path::PathBuf> = vec![[root, "README.md"].iter().collect()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            match path.is_dir() {
                true if path.ends_with("node_modules") || path.ends_with("target") => {}
                true => folders.push(path),
                false => files.push(path),
            }
        }
    }
    let mut given = Vec::new();
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        for (at, _) in text.match_indices("HD_AGENT_PASSWORD=") {
            let value = &text[at + "HD_AGENT_PASSWORD=".len()..];
            let line = value.lines().next().unwrap();
            let password = match line.chars().next() {
                Some(quote @ ('\'' | '"')) => line[1..].split(quote).next().unwrap(),
                _ => line.split_whitespace().next().unwrap_or_default(),
            };
            // Left to whoever reads, or made by the script.
            if !password.is_empty() && !password.starts_with(['…', '$', '`']) {
                given.push((file.clone(), line.to_owned(), password.to_owned()));
            }
        }
    }
    assert!(!given.is_empty(), "docs/development.md gives one");
    for (file, line, password) in given {
        let after = |word| line.split(word).nth(1).unwrap_or_default();
        let owner = crate::passwords::Owner {
            email: after("agent add ").split(' ').next().unwrap(),
            name: after("--name ").split('"').nth(1).unwrap_or_default(),
        };
        let judged = Passwords::for_tests().hash(&db, owner, &password).await;
        assert!(judged.is_ok(), "{password} in {}", file.display());
    }
}
