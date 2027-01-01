//! What the pages of an export say, in each language of the portal: they are read outside the help desk, where
//! there is no UI to say it. A ticket's states and waiting reasons are called as the portal calls them.

use crate::spreadsheet::Language;
use crate::tickets::TicketState;
use crate::waiting::WaitingReason;

/// Words with a `{}` have it filled in by [`fill`].
pub struct Words {
    pub title: &'static str,
    pub made: &'static str,
    pub who: &'static str,
    pub name: &'static str,
    pub address: &'static str,
    pub address_since: &'static str,
    pub address_until: &'static str,
    pub phone_numbers: &'static str,
    pub job_title: &'static str,
    pub customer: &'static str,
    pub site: &'static str,
    pub key_requester: &'static str,
    pub recorded: &'static str,
    pub departed: &'static str,
    pub portal_language: &'static str,
    pub this_language: &'static str,
    pub portal_signed_in: &'static str,
    pub identity: &'static str,
    pub identity_told: &'static str,
    pub tickets: &'static str,
    pub no_tickets: &'static str,
    pub ticket: &'static str,
    pub ticket_anonymised: &'static str,
    pub gone: &'static str,
    pub state: &'static str,
    /// As the UI says it, which the test below holds it to.
    pub agreed_for: &'static str,
    pub topic: &'static str,
    pub opened: &'static str,
    pub changed: &'static str,
    pub no_messages: &'static str,
    pub you: &'static str,
    pub help_desk: &'static str,
    pub automatic: &'static str,
    pub anonymised: &'static str,
    pub text_gone: &'static str,
    pub sent_from: &'static str,
    pub elsewhere: &'static str,
    pub elsewhere_why: &'static str,
    pub on_ticket: &'static str,
    pub on_no_ticket: &'static str,
    pub announcements: &'static str,
    pub announced: &'static str,
    pub not_sent: &'static str,
    pub notes_title: &'static str,
    pub notes_warning: &'static str,
    pub notes_about: &'static str,
    pub notes_on: &'static str,
    pub months: [&'static str; 12],
    /// From Monday.
    pub weekdays: [&'static str; 7],
    states: [&'static str; 4],
    waiting: [&'static str; 3],
}

impl Words {
    pub fn of(language: Language) -> &'static Words {
        match language {
            Language::En => &ENGLISH,
            Language::It => &ITALIAN,
        }
    }

    /// The state of a ticket, with what it waits for.
    pub fn state_of(&self, state: TicketState, waiting: Option<WaitingReason>) -> String {
        let state = match state {
            TicketState::Open => self.states[0],
            TicketState::Waiting => self.states[1],
            TicketState::Resolved => self.states[2],
            TicketState::Closed => self.states[3],
        };
        let waiting = waiting.map(|reason| match reason {
            WaitingReason::Customer => self.waiting[0],
            WaitingReason::ThirdParty => self.waiting[1],
            WaitingReason::AgreedIntervention => self.waiting[2],
        });
        waiting.unwrap_or(state).to_owned()
    }
}

/// `words` with each `{}` replaced by the next of `with`, as it is.
pub fn fill(words: &str, with: &[&str]) -> String {
    let mut parts = words.split("{}");
    let mut filled = parts.next().unwrap_or_default().to_owned();
    for (part, value) in parts.zip(with) {
        filled.push_str(value);
        filled.push_str(part);
    }
    filled
}

const ENGLISH: Words = Words {
    title: "What the help desk keeps about you",
    made: "Made on {}, with the times of {}. The file personal-data.json has the same, for a program to read.",
    who: "Who you are",
    name: "Name",
    address: "E-mail addresses",
    address_since: "{}, since {}",
    address_until: "{}, from {} to {}",
    phone_numbers: "Phone numbers",
    job_title: "Job title",
    customer: "Organization",
    site: "Site",
    key_requester: "You speak for your organization, written to at",
    recorded: "Registered on",
    departed: "No longer with the organization since",
    portal_language: "Language you chose in the portal",
    this_language: "English",
    portal_signed_in: "Last signed in to the portal on",
    identity: "Account you sign in to the portal with",
    identity_told: "{} at {}, linked by {} on {}",
    tickets: "Your tickets",
    no_tickets: "None.",
    ticket: "Ticket #{}: {}",
    ticket_anonymised: "Ticket #{}",
    gone: "This ticket was anonymised on {}: what was written on it is gone for good.",
    state: "State",
    agreed_for: "Intervention agreed for {}",
    topic: "Topic",
    opened: "Opened",
    changed: "Last change",
    no_messages: "No messages.",
    you: "{} (you)",
    help_desk: "Help desk",
    automatic: "{}, sent automatically",
    anonymised: "Somebody anonymised on {}",
    text_gone: "This text was anonymised on {}: it is gone for good.",
    sent_from: "From {}. Subject: {}",
    elsewhere: "What you wrote elsewhere",
    elsewhere_why: "Your messages that are not on a ticket of yours, as you wrote them, with what you quoted of others. \
                    The other messages of those tickets, and whose they are, are not here.",
    on_ticket: "On ticket #{}",
    on_no_ticket: "On no ticket",
    announcements: "Announcements you received",
    announced: "Sent on {} to {}",
    not_sent: "Written on {} to {}, and not sent",
    notes_title: "Internal notes: to be checked before they are sent",
    notes_warning: "Agents wrote these notes for each other. Whoever exported them reads them first and decides whether they \
                    go to the person they are about: they may say something of somebody else. The other files are \
                    whole without this one.",
    notes_about: "About the person",
    notes_on: "On ticket #{}",
    months: [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ],
    weekdays: [
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
        "Sunday",
    ],
    states: ["Open", "Waiting", "Resolved", "Closed"],
    waiting: [
        "Waiting for an answer from your side",
        "Waiting for a supplier or another third party",
        "Intervention agreed for a date",
    ],
};

const ITALIAN: Words = Words {
    title: "Che cosa conserva di te l'help desk",
    made: "Creato il {}, con gli orari di {}. Il file personal-data.json contiene gli stessi dati, perché li legga un programma.",
    who: "Chi sei",
    name: "Nome",
    address: "Indirizzi e-mail",
    address_since: "{}, dal {}",
    address_until: "{}, dal {} al {}",
    phone_numbers: "Numeri di telefono",
    job_title: "Qualifica",
    customer: "Organizzazione",
    site: "Sede",
    key_requester: "Parli per la tua organizzazione, e ti si scrive a",
    recorded: "Data di registrazione",
    departed: "Non più nell'organizzazione dal",
    portal_language: "Lingua che hai scelto nel portale",
    this_language: "Italiano",
    portal_signed_in: "Ultimo accesso al portale",
    identity: "Account con cui accedi al portale",
    identity_told: "{} presso {}, collegato con {} il {}",
    tickets: "I tuoi ticket",
    no_tickets: "Nessuno.",
    ticket: "Ticket #{}: {}",
    ticket_anonymised: "Ticket #{}",
    gone: "Questo ticket è stato anonimizzato il {}: quanto vi era scritto non c'è più, in modo definitivo.",
    state: "Stato",
    agreed_for: "Intervento concordato per {}",
    topic: "Argomento",
    opened: "Aperto il",
    changed: "Ultima modifica",
    no_messages: "Nessun messaggio.",
    you: "{} (tu)",
    help_desk: "Help desk",
    automatic: "{}, inviato automaticamente",
    anonymised: "Una persona anonimizzata il {}",
    text_gone: "Questo testo è stato anonimizzato il {}: non c'è più, in modo definitivo.",
    sent_from: "Da {}. Oggetto: {}",
    elsewhere: "Che cosa hai scritto altrove",
    elsewhere_why: "I tuoi messaggi che non sono su un tuo ticket, come li hai scritti, con ciò che hai citato di altri. \
                    Gli altri messaggi di quei ticket, e di chi sono, qui non ci sono.",
    on_ticket: "Sul ticket #{}",
    on_no_ticket: "Su nessun ticket",
    announcements: "Annunci che hai ricevuto",
    announced: "Inviato il {} a {}",
    not_sent: "Scritto il {} a {}, e non inviato",
    notes_title: "Note interne: da controllare prima dell'invio",
    notes_warning: "Gli operatori hanno scritto queste note tra loro. Chi le ha esportate le legge prima e decide se mandarle \
                    alla persona di cui parlano: possono dire qualcosa di qualcun altro. Gli altri file sono completi \
                    anche senza questo.",
    notes_about: "Sulla persona",
    notes_on: "Sul ticket #{}",
    months: [
        "gennaio",
        "febbraio",
        "marzo",
        "aprile",
        "maggio",
        "giugno",
        "luglio",
        "agosto",
        "settembre",
        "ottobre",
        "novembre",
        "dicembre",
    ],
    weekdays: [
        "lunedì",
        "martedì",
        "mercoledì",
        "giovedì",
        "venerdì",
        "sabato",
        "domenica",
    ],
    states: ["Aperto", "In attesa", "Risolto", "Chiuso"],
    waiting: [
        "In attesa di una risposta da parte tua",
        "In attesa di un fornitore o di un altro terzo",
        "Intervento concordato per una data",
    ],
};

#[cfg(test)]
mod tests {
    use super::*;

    /// A ticket's state, and what it waits for, is called as the portal calls it.
    #[test]
    fn a_ticket_reads_as_in_the_portal() {
        let ui = |language: Language| match language {
            Language::En => include_str!("../../../web/src/i18n/locales/en.json"),
            Language::It => include_str!("../../../web/src/i18n/locales/it.json"),
        };
        for language in Language::ALL {
            let ui: serde_json::Value = serde_json::from_str(ui(language)).unwrap();
            let words = Words::of(language);
            for (key, said) in [
                ("state.open", words.state_of(TicketState::Open, None)),
                ("state.waiting", words.state_of(TicketState::Waiting, None)),
                (
                    "state.resolved",
                    words.state_of(TicketState::Resolved, None),
                ),
                ("state.closed", words.state_of(TicketState::Closed, None)),
                (
                    "portal.waiting.customer",
                    words.state_of(TicketState::Waiting, Some(WaitingReason::Customer)),
                ),
                (
                    "waitingReason.third_party",
                    words.state_of(TicketState::Waiting, Some(WaitingReason::ThirdParty)),
                ),
                (
                    "waitingReason.agreed_intervention",
                    words.state_of(
                        TicketState::Waiting,
                        Some(WaitingReason::AgreedIntervention),
                    ),
                ),
                (
                    "waiting.agreedFor",
                    words.agreed_for.replace("{}", "{date}"),
                ),
            ] {
                assert_eq!(ui[key], said, "{key}");
            }
        }
    }
}
