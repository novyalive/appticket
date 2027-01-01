//! A syslog server for the tests: it receives messages over TLS, or over plain TCP, as RFC 5425 and RFC
//! 6587 frame them and RFC 5424 writes them, stops, comes back on the same port, and misbehaves when told
//! to. It reads the messages strictly, by the grammar of the RFCs and not by what the core has.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::PrivateKeyDer;
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::{RootCertStore, ServerConfig, crypto};

/// A certificate authority of the tests' own.
pub struct Authority(CertifiedIssuer<'static, KeyPair>);

impl Authority {
    pub fn new() -> Authority {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        // A name of its own, by which a certificate says who signed it.
        let name = format!("Authority {}", uuid::Uuid::new_v4());
        params.distinguished_name.push(DnType::CommonName, name);
        let key = KeyPair::generate().unwrap();
        Authority(CertifiedIssuer::self_signed(params, key).unwrap())
    }

    pub fn pem(&self) -> String {
        self.0.pem()
    }

    /// Its private key, in PEM.
    pub fn key(&self) -> String {
        self.0.key().serialize_pem()
    }

    /// What a server for `names` presents, signed by this authority, with what `special` makes of its
    /// certificate: to whoever connects, and to those only who have one of this authority too.
    fn server_configs(
        &self,
        names: &[&str],
        special: impl FnOnce(&mut CertificateParams),
    ) -> Configs {
        let key = KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        let mut params = CertificateParams::new(names).unwrap();
        params.not_after = OffsetDateTime::now_utc() + time::Duration::days(30);
        special(&mut params);
        let certificate = params.signed_by(&key, &self.0).unwrap();
        let provider = Arc::new(crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        roots.add(self.0.der().clone()).unwrap();
        let asking = WebPkiClientVerifier::builder_with_provider(roots.into(), provider.clone());
        let [open, asking] = [None, Some(asking.build().unwrap())].map(|asking| {
            let config = ServerConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .unwrap();
            let config = match asking {
                None => config.with_no_client_auth(),
                Some(asking) => config.with_client_cert_verifier(asking),
            };
            let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
            let chain = vec![certificate.der().clone()];
            Arc::new(config.with_single_cert(chain, key).unwrap())
        });
        Configs { open, asking }
    }
}

#[derive(Clone)]
struct Configs {
    open: Arc<ServerConfig>,
    asking: Arc<ServerConfig>,
}

/// What the server does with those who connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behaviour {
    /// Reads all there is and closes the connection when the client does.
    Takes,
    /// The same, without the `close_notify` it owes the client, as rsyslog does with GnuTLS.
    TakesAndHangsUp,
    /// Does as `Takes`, but closes the connection only once the test [lets it](Receiver::let_close).
    TakesWhenLet,
    /// Takes the connection and says nothing, not even the TLS handshake.
    Silent,
    /// Reads all there is and never closes.
    NeverCloses,
    /// Reads so many messages, then breaks the connection.
    BreaksAfter(usize),
    /// Closes the connection as soon as there is one, having read nothing.
    ClosesAtOnce,
    /// The same, without a `close_notify`.
    HangsUpAtOnce,
    /// Refuses whoever has no certificate, which in TLS 1.3 they learn after their handshake.
    WantsACertificate,
    /// Reads all there is, then goes on talking and never closes.
    TalksOnAndOn,
    /// Says who it is before anything else, then does as `Takes`.
    Greets,
}

/// What the server says of itself when it greets, which nobody is to be told.
pub const GREETING: &str = "220 rack-seven.example.com ready";

#[derive(Default)]
struct Received {
    connections: usize,
    messages: Vec<String>,
    /// Told when a connection may be closed.
    may_close: Arc<Notify>,
}

pub struct Receiver {
    pub port: u16,
    /// None for one without encryption.
    configs: Option<Configs>,
    received: Arc<Mutex<Received>>,
    /// Holds the port and the connections; none while it is stopped.
    running: Option<JoinSet<()>>,
}

impl Receiver {
    /// Starts one on a free port, with a certificate of `authority` for `names`.
    pub async fn start(authority: &Authority, names: &[&str], behaviour: Behaviour) -> Receiver {
        Receiver::started(Some(authority.server_configs(names, |_| {})), behaviour).await
    }

    /// The same, whose certificate is good until `not_after`.
    pub async fn start_until(
        not_after: OffsetDateTime,
        authority: &Authority,
        names: &[&str],
        behaviour: Behaviour,
    ) -> Receiver {
        let configs = authority.server_configs(names, |params| params.not_after = not_after);
        Receiver::started(Some(configs), behaviour).await
    }

    /// The same, whose certificate is good for a client only.
    pub async fn start_as_a_client(
        authority: &Authority,
        names: &[&str],
        behaviour: Behaviour,
    ) -> Receiver {
        let configs = authority.server_configs(names, |params| {
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        });
        Receiver::started(Some(configs), behaviour).await
    }

    /// Starts one that receives without encryption.
    pub async fn start_unencrypted(behaviour: Behaviour) -> Receiver {
        Receiver::started(None, behaviour).await
    }

    async fn started(configs: Option<Configs>, behaviour: Behaviour) -> Receiver {
        let mut receiver = Receiver {
            port: 0,
            configs,
            received: Arc::default(),
            running: None,
        };
        receiver.come_back(behaviour).await;
        receiver
    }

    /// Serves again, on the port it had.
    pub async fn come_back(&mut self, behaviour: Behaviour) {
        self.stop().await;
        let listener = TcpListener::bind(("127.0.0.1", self.port)).await.unwrap();
        self.port = listener.local_addr().unwrap().port();
        let (configs, received) = (self.configs.clone(), self.received.clone());
        let mut running = JoinSet::new();
        running.spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                let (client, _) = listener.accept().await.unwrap();
                received.lock().unwrap().connections += 1;
                let (configs, received) = (configs.clone(), received.clone());
                connections.spawn(serve(client, configs, received, behaviour));
            }
        });
        self.running = Some(running);
    }

    /// Stops, with every connection it has.
    pub async fn stop(&mut self) {
        if let Some(mut running) = self.running.take() {
            running.shutdown().await;
        }
    }

    pub fn connections(&self) -> usize {
        self.received.lock().unwrap().connections
    }

    /// How many messages it has received and nobody has taken.
    pub fn messages(&self) -> usize {
        self.received.lock().unwrap().messages.len()
    }

    /// Lets one connection of `TakesWhenLet` be closed.
    pub fn let_close(&self) {
        self.received.lock().unwrap().may_close.notify_one();
    }

    /// The messages received until now, which are then forgotten.
    pub fn take(&self) -> Vec<Message> {
        let messages = std::mem::take(&mut self.received.lock().unwrap().messages);
        messages.iter().map(|text| Message::read(text)).collect()
    }

    /// Passes once it was connected to so many times.
    pub async fn connected(&self, times: usize) {
        while self.connections() < times {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }
}

async fn serve(
    client: TcpStream,
    configs: Option<Configs>,
    received: Arc<Mutex<Received>>,
    behaviour: Behaviour,
) {
    match behaviour {
        Behaviour::Silent => {
            let _held = client;
            return std::future::pending().await;
        }
        // Closed at once, a connection that does not linger is reset.
        Behaviour::BreaksAfter(_) => client.set_zero_linger().unwrap(),
        _ => {}
    }
    let Some(configs) = configs else {
        return receive(client, received, behaviour).await;
    };
    let config = match behaviour {
        Behaviour::WantsACertificate => configs.asking,
        _ => configs.open,
    };
    if let Ok(tls) = TlsAcceptor::from(config).accept(client).await {
        receive(tls, received, behaviour).await;
    }
}

async fn receive(
    mut connection: impl AsyncRead + AsyncWrite + Unpin,
    received: Arc<Mutex<Received>>,
    behaviour: Behaviour,
) {
    match behaviour {
        Behaviour::ClosesAtOnce => return connection.shutdown().await.unwrap_or_default(),
        Behaviour::HangsUpAtOnce => return,
        Behaviour::Greets => {
            let greeting = format!("{GREETING}\r\n");
            connection.write_all(greeting.as_bytes()).await.unwrap();
        }
        _ => {}
    }
    let mut unread = Vec::new();
    let mut messages = 0;
    loop {
        while let Some(message) = next_frame(&mut unread) {
            received.lock().unwrap().messages.push(message);
            messages += 1;
            if behaviour == Behaviour::BreaksAfter(messages) {
                return;
            }
        }
        match connection.read_buf(&mut unread).await {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => return,
        }
    }
    assert!(unread.is_empty(), "no message is left in part");
    match behaviour {
        Behaviour::Takes | Behaviour::Greets => {
            connection.shutdown().await.unwrap_or_default();
        }
        Behaviour::TakesWhenLet => {
            let may_close = received.lock().unwrap().may_close.clone();
            may_close.notified().await;
            connection.shutdown().await.unwrap_or_default();
        }
        Behaviour::NeverCloses => std::future::pending().await,
        Behaviour::TalksOnAndOn => while connection.write_all(&[b'.'; 4096]).await.is_ok() {},
        _ => {}
    }
}

/// Takes the first message out of `unread`, `MSG-LEN SP SYSLOG-MSG`, once it is there whole.
fn next_frame(unread: &mut Vec<u8>) -> Option<String> {
    let space = unread.iter().position(|octet| *octet == b' ')?;
    let length = std::str::from_utf8(&unread[..space]).unwrap();
    assert!(!length.starts_with('0'), "{length}");
    let length: usize = length.parse().unwrap();
    if unread.len() < space + 1 + length {
        return None;
    }
    let message = unread.drain(..space + 1 + length).skip(space + 1).collect();
    Some(String::from_utf8(message).unwrap())
}

/// A message, by the parts RFC 5424 gives it.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    /// As it came.
    pub raw: String,
    pub length: usize,
    pub facility: u8,
    pub severity: u8,
    pub timestamp: String,
    pub hostname: String,
    pub app_name: String,
    pub procid: String,
    pub msgid: String,
    /// The one element of structured data, by its name, or `-` for none.
    pub sd_id: String,
    pub values: BTreeMap<String, String>,
    pub text: String,
}

impl Message {
    fn read(message: &str) -> Message {
        assert!(
            !message.chars().any(|c| c.is_control()),
            "a server that keeps a line for each message has one line: {message:?}"
        );
        let mut header = message.splitn(7, ' ');
        let mut field = |longest: usize| {
            let field = header.next().unwrap();
            assert!((1..=longest).contains(&field.len()), "{field} in {message}");
            assert!(field.bytes().all(|b| b.is_ascii_graphic()), "{field}");
            field.to_owned()
        };
        let priority = field(7);
        let priority = priority.strip_prefix('<').unwrap();
        let priority: u8 = priority.strip_suffix(">1").unwrap().parse().unwrap();
        assert!(priority <= 191);
        let timestamp = field(32);
        assert!(timestamp.ends_with('Z') && timestamp.contains('T'));
        let decimals = timestamp.split_once('.').map_or(0, |(_, d)| d.len() - 1);
        assert!(decimals <= 6, "{timestamp}");
        let (hostname, app_name, procid, msgid) = (field(255), field(48), field(128), field(32));
        let rest = header.next().unwrap();

        let structured = !rest.starts_with('-');
        let mut rest = rest.strip_prefix(['[', '-']).unwrap().chars().peekable();
        let mut name = String::new();
        while structured && rest.peek().is_some_and(|c| !matches!(c, ' ' | ']')) {
            name.push(rest.next().unwrap());
        }
        let sd_id = if structured {
            sd_name(name)
        } else {
            "-".to_owned()
        };
        let mut values = BTreeMap::new();
        loop {
            // The `-` that stands for none was all there is.
            if !structured {
                break;
            }
            match rest.next().unwrap() {
                ']' => break,
                ' ' => {}
                other => panic!("{other:?} in {message}"),
            }
            let mut name = String::new();
            while rest.peek().is_some_and(|c| *c != '=') {
                name.push(rest.next().unwrap());
            }
            rest.next();
            assert_eq!(rest.next().unwrap(), '"');
            let mut value = String::new();
            loop {
                match rest.next().unwrap() {
                    '"' => break,
                    ']' => panic!("not escaped in {message}"),
                    '\\' => match rest.next().unwrap() {
                        c @ ('"' | '\\' | ']') => value.push(c),
                        other => panic!("\\{other} in {message}"),
                    },
                    c => value.push(c),
                }
            }
            let there_already = values.insert(sd_name(name), value);
            assert_eq!(there_already, None, "a value is given once: {message}");
        }
        assert_eq!(rest.next(), Some(' '));
        let text: String = rest.collect();
        assert!(text.is_ascii(), "{text}");
        Message {
            raw: message.to_owned(),
            length: message.len(),
            facility: priority / 8,
            severity: priority % 8,
            timestamp,
            hostname,
            app_name,
            procid,
            msgid,
            sd_id,
            values,
            text,
        }
    }
}

fn sd_name(name: String) -> String {
    assert!((1..=32).contains(&name.len()), "{name}");
    let taken = |b: u8| b.is_ascii_graphic() && !matches!(b, b'=' | b']' | b'"');
    assert!(name.bytes().all(taken), "{name}");
    name
}

/// The entries that `messages` say, as the API gives them but for `customers`, which no message has: an
/// entry in several messages is put together from its parts, which come one after the other.
pub fn entries_in(messages: &[Message]) -> Vec<Value> {
    let mut entries = Vec::new();
    let mut messages = messages.iter();
    while let Some(first) = messages.next() {
        let mut values = first.values.clone();
        let part = values.remove("part");
        let parts = values.remove("parts").map_or(1, |n| n.parse().unwrap());
        assert_eq!(part.is_some(), parts > 1);
        for n in 2..=parts {
            let next = messages.next().unwrap();
            assert_eq!(next.values["part"], n.to_string());
            assert_eq!(next.values["parts"], parts.to_string());
            for (name, value) in &next.values {
                match name.as_str() {
                    "part" | "parts" => {}
                    "before" | "after" => {
                        values.entry(name.clone()).or_default().push_str(value);
                    }
                    _ => assert_eq!(value, &values[name], "the same in every part"),
                }
            }
        }
        let severity = match first.severity {
            2 => "critical",
            3 => "error",
            4 => "warning",
            5 => "notice",
            6 => "informational",
            other => panic!("{other}"),
        };
        let mut entry = json!({"at": first.timestamp, "severity": severity});
        for name in [
            "id",
            "kind",
            "category",
            "by_whom",
            "by_agent_id",
            "by_name",
            "address",
            "concerns",
            "concerns_id",
            "concerns_name",
            "sign_in_method",
        ] {
            entry[name] = json!(values.remove(name));
        }
        let refused_for = values.remove("refused_for");
        entry["refused_for"] = json!(refused_for.map(|limits| {
            let limits = limits.split(',').map(str::to_owned);
            limits.collect::<Vec<String>>()
        }));
        for name in ["known_browser", "before", "after"] {
            let value = values.remove(name);
            entry[name] = json!(value.map(|v| serde_json::from_str::<Value>(&v).unwrap()));
        }
        assert_eq!(values, BTreeMap::new(), "nothing else is said");
        entries.push(entry);
    }
    entries
}
