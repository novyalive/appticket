//! Agents' local passwords (docs/domain-rules.md, "Signing in"): the rule that one set from now on
//! follows, and their hashes. Everything that sets or checks a password goes through [`Passwords`],
//! which works them out off the threads that serve requests, so many at once.

use std::fmt;
use std::sync::Arc;

use anyhow::anyhow;
use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use sqlx::PgPool;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

use crate::error::{Error, Result};

/// The shortest password an agent may choose; generated ones are longer.
pub const MIN_CHARS: usize = 12;

/// The longest password an agent may choose. One set before there was a longest goes on working.
pub const MAX_CHARS: usize = 128;

/// How many passwords are worked out at once at most: each takes 19 MiB of memory while it is.
const MOST_AT_ONCE: usize = 4;

/// How much of a password the estimator reads, in characters. Its time grows with the square of the
/// length, and many times over with the signs that can stand for letters: this many take about a tenth of a
/// second at worst and usually a thousandth, and a phrase has long shown what it is worth.
const ESTIMATED_CHARS: usize = 32;

/// The shortest part of a name that is looked for in a password.
const PART_LETTERS: usize = 4;

/// The shortest name that is looked for whole; under [`PART_LETTERS`] only as a word of its own, so that
/// an agent called Ada may still write of Canada.
const NAME_LETTERS: usize = 3;

/// Why a password is not taken: each has a code in the API. None tells anything of the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordRefused {
    TooShort,
    TooLong,
    /// The agent's name is in it, or a part of the name.
    HasName,
    /// The agent's e-mail address is in it, or what comes before its `@`, or a part of that.
    HasEmail,
    /// The help desk's name is in it.
    HasHelpDeskName,
    /// A common one or close to it, or made of what is tried first.
    EasilyGuessed,
    /// The one someone else gave the agent, who has to replace it.
    SameAsGiven,
}

impl fmt::Display for PasswordRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PasswordRefused::TooShort => {
                write!(f, "a password needs at least {MIN_CHARS} characters")
            }
            PasswordRefused::TooLong => {
                write!(f, "a password has at most {MAX_CHARS} characters")
            }
            PasswordRefused::HasName => f.write_str(
                "this password contains the agent's name, or a part of it: choose one without",
            ),
            PasswordRefused::HasEmail => f.write_str(
                "this password contains what comes before the @ of the agent's e-mail address, or a \
                 part of it: choose one without",
            ),
            PasswordRefused::HasHelpDeskName => {
                f.write_str("this password contains the help desk's name: choose one without")
            }
            PasswordRefused::EasilyGuessed => f.write_str(
                "this password is easily guessed: it is a common one or close to it, or made of few \
                 words, repetitions, sequences or dates. Choose another, such as a phrase of four or \
                 more words that do not usually go together",
            ),
            PasswordRefused::SameAsGiven => {
                f.write_str("this is the password you were given: choose one of your own")
            }
        }
    }
}

impl From<PasswordRefused> for Error {
    fn from(why: PasswordRefused) -> Error {
        Error::Password(why)
    }
}

/// Whose password it is, which it must not tell.
#[derive(Debug, Clone, Copy)]
pub struct Owner<'a> {
    pub name: &'a str,
    pub email: &'a str,
}

/// The one place that judges, hashes and checks passwords, each with a [`Turn`]. Those over how many are
/// worked out at once wait for theirs, in the order they came, and none is refused for it.
#[derive(Clone)]
pub struct Passwords {
    turns: Arc<Semaphore>,
    /// The name the help desk writes with; its own organization's is read from the database.
    help_desk: Arc<str>,
    #[cfg(test)]
    waiting: Arc<std::sync::atomic::AtomicUsize>,
}

/// A turn to work out passwords, which lasts until this is dropped and the work begun with it ends. Whoever
/// has one drops it before waiting for what another request holds, such as a lock on an agent.
pub struct Turn {
    turn: Arc<OwnedSemaphorePermit>,
    help_desk: Arc<str>,
}

impl Passwords {
    /// `help_desk` is the name the help desk writes with (HD_MAIL_FROM_NAME).
    pub fn new(help_desk: &str) -> Passwords {
        let processors = std::thread::available_parallelism().map_or(1, usize::from);
        // Half of the processors at most, so that the requests keep the others.
        let at_once = processors.div_ceil(2).min(MOST_AT_ONCE);
        Passwords {
            turns: Arc::new(Semaphore::new(at_once)),
            help_desk: help_desk.into(),
            #[cfg(test)]
            waiting: Arc::default(),
        }
    }

    /// Waits for a turn. Whoever waits holds no connection to the database and no lock, so that waiting
    /// keeps nothing from the other requests; whoever stops waiting gives up their place.
    pub async fn turn(&self) -> anyhow::Result<Turn> {
        #[cfg(test)]
        let _waiting = Waiting::new(&self.waiting);
        Ok(Turn {
            turn: Arc::new(self.turns.clone().acquire_owned().await?),
            help_desk: self.help_desk.clone(),
        })
    }
}

impl Turn {
    /// The hash to keep of `password`, set for `owner`; refused when the rule does not take it.
    pub async fn hash(&self, db: &PgPool, owner: Owner<'_>, password: &str) -> Result<String> {
        // Before anything that takes time.
        let length = password.chars().take(MAX_CHARS + 1).count();
        if length < MIN_CHARS {
            return Err(PasswordRefused::TooShort.into());
        }
        if length > MAX_CHARS {
            return Err(PasswordRefused::TooLong.into());
        }
        let organization: Option<String> =
            sqlx::query_scalar("SELECT name FROM customers WHERE is_help_desk")
                .fetch_optional(db)
                .await?;
        let names = Names {
            agent: words(owner.name),
            email: words(owner.email.rsplit_once('@').map_or(owner.email, |at| at.0)),
            whole_email: words(owner.email),
            help_desk: std::iter::once(&*self.help_desk)
                .chain(organization.as_deref())
                .map(words)
                .collect(),
        };
        let password = password.to_owned();
        self.work(move || {
            judge(&password, &names)?;
            Ok(hash(&password)?)
        })
        .await?
    }

    /// A new password with the hash to keep of it. It is not judged: it is random, whatever it spells.
    pub async fn generated(&self) -> Result<(String, String)> {
        let password = crate::secret::random();
        let hashed = password.clone();
        let hash = self.work(move || hash(&hashed)).await??;
        Ok((password, hash))
    }

    /// Whether `password` is the one kept as `hash`, whatever the rule says of it now. Without a hash it
    /// is not, and that takes as long to say, so that the time tells nobody whether an account exists.
    pub async fn matches(&self, password: &str, hash: Option<&str>) -> anyhow::Result<bool> {
        let password = password.to_owned();
        let kept = hash.map(str::to_owned);
        self.work(move || {
            let matches = verify(&password, kept.as_deref().unwrap_or(NOBODYS_HASH));
            matches && kept.is_some()
        })
        .await
    }

    /// Does `work` on a thread that serves no request. Once begun it keeps the turn until it ends, also
    /// when nobody waits for it.
    async fn work<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> anyhow::Result<T> {
        let turn = self.turn.clone();
        let worked = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            work()
        });
        // Without what the error says, which could tell of the password.
        worked
            .await
            .map_err(|_| anyhow!("working out a password broke off"))
    }
}

/// A hash that is nobody's, with the cost of those the core makes, for the accounts without one.
const NOBODYS_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$6PRTpowudhPWuIvH+TIXQw$bm1/R/r4v6pIsYUTQDCrYY3HybJq9UkwDZ6goFdCvv4";

fn hash(password: &str) -> anyhow::Result<String> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|error| anyhow!("hashing the password: {error}"))
}

fn verify(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|parsed| {
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    })
}

/// The names a password must not tell, each as its [`words`].
struct Names {
    agent: Vec<String>,
    /// What comes before the `@` of the e-mail address.
    email: Vec<String>,
    whole_email: Vec<String>,
    help_desk: Vec<Vec<String>>,
}

/// Whether the rule takes a password of a right length.
fn judge(password: &str, names: &Names) -> std::result::Result<(), PasswordRefused> {
    let folded: Vec<char> = folded(password).chars().collect();
    if contains_name(&folded, &names.agent) {
        return Err(PasswordRefused::HasName);
    }
    // The whole address too, for one with little before the `@`.
    if contains_name(&folded, &names.email) || contains(&folded, &names.whole_email) {
        return Err(PasswordRefused::HasEmail);
    }
    // Whole only: its parts are words anyone uses, such as `desk`.
    if names.help_desk.iter().any(|name| contains(&folded, name)) {
        return Err(PasswordRefused::HasHelpDeskName);
    }
    // What is left of the names, such as one with signs for letters, is tried first.
    let tried_first: Vec<&str> = names
        .help_desk
        .iter()
        .chain([&names.agent, &names.email])
        .flatten()
        .map(String::as_str)
        .collect();
    let read: String = without_marks(password).take(ESTIMATED_CHARS).collect();
    // The highest of its scores, for ten thousand million guesses: a common word with a year and a sign
    // stays under it, a phrase of a few ordinary words does not.
    if zxcvbn::zxcvbn(&read, &tried_first).score() < zxcvbn::Score::Four {
        return Err(PasswordRefused::EasilyGuessed);
    }
    Ok(())
}

/// Whether `password` contains a name, given as its words, or a part of it.
fn contains_name(password: &[char], name: &[String]) -> bool {
    contains(password, name)
        || name
            .iter()
            .flat_map(|word| word.split(|c: char| !c.is_alphabetic()))
            .filter(|part| part.chars().count() >= PART_LETTERS)
            .any(|part| contains(password, &[part.to_owned()]))
}

/// Whether `password` contains `words` one after the other, with nothing but signs and spaces between
/// them.
fn contains(password: &[char], words: &[String]) -> bool {
    let words: Vec<Vec<char>> = words.iter().map(|word| word.chars().collect()).collect();
    let length: usize = words.iter().map(Vec::len).sum();
    if length < NAME_LETTERS {
        return false;
    }
    (0..password.len()).any(|start| {
        let mut end = start;
        for word in &words {
            if end > start {
                let signs = password[end..].iter().take_while(|c| !c.is_alphanumeric());
                end += signs.count();
            }
            if !password[end..].starts_with(word) {
                return false;
            }
            end += word.len();
        }
        length >= PART_LETTERS
            || !(start > 0 && same_word(password[start - 1], password[start])
                || end < password.len() && same_word(password[end - 1], password[end]))
    })
}

/// Whether two characters next to each other are of one word, or of one number.
fn same_word(a: char, b: char) -> bool {
    a.is_alphabetic() && b.is_alphabetic() || a.is_numeric() && b.is_numeric()
}

/// The words of a name, as a password is compared with them.
fn words(name: &str) -> Vec<String> {
    folded(name)
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `text` as whoever writes it without care would: without accents, all in lower case.
fn folded(text: &str) -> String {
    let mut folded = String::with_capacity(text.len());
    // By the capital, so that a letter with more than one small form has one.
    for c in without_marks(text)
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
    {
        // The letters that are not another with a mark, as they are written without them.
        match c {
            'ø' => folded.push('o'),
            'ł' => folded.push('l'),
            'đ' | 'ð' => folded.push('d'),
            'ħ' => folded.push('h'),
            'æ' => folded.push_str("ae"),
            'œ' => folded.push_str("oe"),
            'þ' => folded.push_str("th"),
            c => folded.push(c),
        }
    }
    folded
}

/// `text` without accents, its wide and joined forms as plain letters.
fn without_marks(text: &str) -> impl Iterator<Item = char> {
    text.nfkd().filter(|c| !is_combining_mark(*c))
}

/// The hash of `password`, whatever the rule says of it: for the tests that need an agent with one.
#[cfg(test)]
pub fn hash_of(password: &str) -> String {
    hash(password).unwrap()
}

#[cfg(test)]
impl Passwords {
    pub fn for_tests() -> Passwords {
        Passwords::new("Help desk")
    }

    /// Takes every turn, with work that goes on until what this gives is dropped.
    pub async fn keep_busy(&self) -> Busy {
        let mut ends = Vec::new();
        for _ in 0..self.turns.available_permits() {
            let (end, ended) = std::sync::mpsc::channel::<()>();
            let (begin, begun) = tokio::sync::oneshot::channel();
            let turn = self.turn().await.unwrap();
            tokio::spawn(async move {
                let work = move || {
                    let _ = begin.send(());
                    let _ = ended.recv();
                };
                turn.work(work).await
            });
            begun.await.unwrap();
            ends.push(end);
        }
        Busy { _ends: ends }
    }

    /// Returns once exactly `many` wait for a turn.
    pub async fn waiting_are(&self, many: usize) {
        let come = async {
            while self.waiting.load(std::sync::atomic::Ordering::SeqCst) != many {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(60), come)
            .await
            .expect("as many wait for a turn");
    }
}

/// A turn of its own, for the tests of what is done with one.
#[cfg(test)]
pub async fn turn_for_tests() -> Turn {
    Passwords::for_tests().turn().await.unwrap()
}

/// One who waits for a turn, until this is dropped.
#[cfg(test)]
struct Waiting(Arc<std::sync::atomic::AtomicUsize>);

#[cfg(test)]
impl Waiting {
    fn new(waiting: &Arc<std::sync::atomic::AtomicUsize>) -> Waiting {
        waiting.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Waiting(waiting.clone())
    }
}

#[cfg(test)]
impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Work on passwords that goes on until this is dropped.
#[cfg(test)]
pub struct Busy {
    _ends: Vec<std::sync::mpsc::Sender<()>>,
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn cost(hash: &str) -> String {
        hash.rsplitn(3, '$').last().unwrap().to_owned()
    }

    /// Checking a password of an account without one takes as long as any other only while the hash it
    /// is checked against costs what the others do.
    #[test]
    fn nobodys_hash_costs_what_the_others_do() {
        assert_eq!(cost(NOBODYS_HASH), cost(&hash_of("pw")));
        assert!(!cost(NOBODYS_HASH).is_empty());
        assert!(PasswordHash::new(NOBODYS_HASH).is_ok());
    }

    #[tokio::test]
    async fn a_password_matches_the_hash_made_of_it() {
        let turn = turn_for_tests().await;
        let hash = hash_of("correct horse");
        for (password, kept, expected) in [
            ("correct horse", Some(hash.as_str()), true),
            ("wrong horse", Some(&hash), false),
            ("correct horse", None, false),
            ("correct horse", Some("no hash"), false),
        ] {
            assert_eq!(turn.matches(password, kept).await.unwrap(), expected);
        }
    }

    /// Generated passwords are not judged; the estimator would take them all.
    #[test]
    fn generated_passwords_are_never_easily_guessed() {
        let nobody = Names {
            agent: Vec::new(),
            email: Vec::new(),
            whole_email: Vec::new(),
            help_desk: Vec::new(),
        };
        for _ in 0..500 {
            let password = crate::secret::random();
            assert!((MIN_CHARS..=MAX_CHARS).contains(&password.len()));
            assert_eq!(judge(&password, &nobody), Ok(()));
        }
    }

    /// One who stops waiting leaves their place to the next, and work that breaks off gives its turn
    /// back without saying what it was on.
    #[tokio::test]
    async fn every_turn_comes_back() {
        let passwords = Passwords::for_tests();
        let turns = passwords.turns.available_permits();
        let busy = passwords.keep_busy().await;
        for _ in 0..3 {
            let gave_up = tokio::time::timeout(Duration::from_millis(1), passwords.turn());
            assert!(gave_up.await.is_err());
        }
        passwords.waiting_are(0).await;
        drop(busy);
        let next = tokio::time::timeout(Duration::from_secs(60), passwords.turn());
        let turn = next.await.expect("the turns came free").unwrap();
        let broken: anyhow::Result<()> = turn.work(|| panic!("a lantern")).await;
        assert!(!format!("{:?}", broken.unwrap_err()).contains("lantern"));
        drop(turn);
        let all = passwords.turns.acquire_many(turns as u32);
        let all = tokio::time::timeout(Duration::from_secs(60), all);
        assert!(all.await.is_ok(), "every turn came back");
    }
}
