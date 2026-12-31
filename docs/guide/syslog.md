# Sending the security record to a syslog server

The [security record](administration.md#security-record) is in the help desk's own database, and whoever
controls that database is beyond what the product can hold back. A copy on a syslog server of yours, run
by other people, is for that. Every entry made from the moment you set the server up goes to it, over an
encrypted connection.

## Setting it up

Under **Administration > Security record**, whoever reads the record sees the **Syslog server**; only an
agent with the Administrator role sets it up:

1. **Set up a syslog server**, and write its name, such as `logs.example.com`, or its IP address, and
   its port: 6514, unless it listens on another one.
2. Choose what its **certificate** is **checked against**: the public authorities, or an authority given
   here, whose certificate you paste in PEM. With one given here no other authority is accepted, not the
   public ones either. Several certificates go one after the other, such as the old and the new one while
   you renew the authority. Give a certificate only, never a private key: the help desk refuses one and
   keeps nothing of it.
3. Choose the **lowest severity sent**, if you do not want every entry ([the severities](#the-severities)).
4. **Save**.

The first message the server receives is the entry of the setting up, unless its severity is below the one
you chose. Look for it there within a few seconds: saving does not try the connection. When it does not
arrive, the core's log says why, on a line that begins with `the syslog server did not take the entries`.

**Change the syslog server** changes any of this: the entries that still wait for the server before go to
the new one. **Remove** stops the sending, also of the entries that still wait; they stay in the record.
Set up again, a server gets the entries made from then on. Setting up, changing and removing the server
are in the record, with what it was before and after and the authority's certificate by its SHA-256
fingerprint. The entry of a change is sent when the lowest severity until then or the new one lets it: so
a server that is to be sent less is told so first.

## What to expect

- **The order** is that of the record. Two changes made at the same moment may arrive in the other
  order, each with its own time.
- **While the server does not answer, entries wait** in the help desk's database, and all go once it is
  back, also after the help desk was restarted or a backup of it restored. The core tries again after 5
  seconds, then less and less often, up to every 5 minutes. Signing in and working on tickets go on as
  ever meanwhile.
- **An entry can arrive twice.** Syslog has no answer that says that a message was received. The core
  closes each connection once it has sent what waits, and counts it as sent when the server closes its
  side too; when the connection breaks before that, it sends the same entries again. Both copies have the
  same `id`.
- **One entry can hold back those after it.** The order is kept and no entry is left out: when the server
  never takes one, that one is sent again and again and all the others wait behind it. The core's log has
  why. As a rule the server takes no message of that length, or does not close the connection when the
  help desk has: [what the server needs](#what-the-server-needs) says what to set. Once it takes the
  entry the others follow.
- **What cannot be told**: entries count as sent when the connection is closed after the help desk has asked
  for it. One that closes before is a failure, and they are sent again. Entries can count as sent and not
  be on the server, though the record has them all,
  - when a **proxy in front of the server ends the TLS connection itself**, and closes it when asked while
    the server behind it does not answer. Then **every entry of that outage is missing** on the server, and
    the core's log has no warning. Let the syslog server itself end the TLS connection, with a proxy that
    only passes it on, or have in its place one that keeps what it takes until the server has it, such as
    another syslog server that writes to its disk;
  - when the server is stopped, or somebody in the network closes the connection in its place, while the
    help desk waits for it to close: up to 10 seconds, if the server is stalled. That is at most the 100
    entries of one connection;
  - when the server loses what it has received before it writes it to its disk.
- **An entry that waits longer than the record's [retention time](administration.md#how-long-it-is-kept)**
  is removed from it, and is not sent.
- **The retention time does not touch the copies**: how long they are kept is for whoever runs the server
  to decide.

## What the server needs

- To receive **syslog over TLS**, with TLS 1.2 or later and the length before each message ("octet
  counting") as [RFC 5425](https://www.rfc-editor.org/rfc/rfc5425) frames them, and to read messages as
  [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424) has them. Of RFC 5425 the help desk does not have
  the choice of a server by the fingerprint of its certificate.
- A **certificate for the name or the IP address** you write in the help desk, among its subject
  alternative names; a common name alone is not looked at. The server must send the intermediate
  certificates too, if there are any. The help desk has no certificate of its own: do not have the server
  ask for one, and let only the help desk's address reach the port.
- To take **messages of 8000 octets**, as rsyslog and syslog-ng do unless you set them to take less
  (`maxMessageSize` in rsyslog, `log-msg-size()` in syslog-ng). An entry that needs more, such as a
  customer access with hundreds of customers, goes in several, each with everything but the values before
  and after, and with `part` and `parts`: the pieces of `before`, put together in the order of the parts,
  are the whole of it, and so are those of `after`.
- To **close the connection** once the help desk has, and not before, as RFC 5425 asks in section 4.4 and
  as rsyslog and syslog-ng do. Until it does, the entries are sent to it again and again, one at a time.

The connection starts from the core: a firewall between the two must let it out
([Outgoing connections](../deploy.md#outgoing-connections)).

### An example with rsyslog

rsyslog 8 with its module for TLS (the package `rsyslog-openssl` on Debian). In
`/etc/rsyslog.d/helpdesk.conf`, with its certificate, its key and the authority's certificate where you
keep them:

```
global(
  DefaultNetstreamDriverCAFile="/etc/rsyslog.d/tls/ca.pem"
  DefaultNetstreamDriverCertFile="/etc/rsyslog.d/tls/server.pem"
  DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/tls/server.key"
)
module(
  load="imtcp"
  StreamDriver.Name="ossl"
  StreamDriver.Mode="1"
  StreamDriver.AuthMode="anon"
)
input(type="imtcp" port="6514" ruleset="helpdesk")
ruleset(name="helpdesk") {
  action(type="omfile" file="/var/log/helpdesk-security.log" fileCreateMode="0600"
         template="RSYSLOG_SyslogProtocol23Format")
}
```

`RSYSLOG_SyslogProtocol23Format` writes each message whole. rsyslog's usual format leaves the structured
data out, which is where the entry is.

## What a message says

The entry of an agent given another role, on one line:

```
<84>1 2026-03-02T09:14:07.512834Z helpdesk.example.com hd-core - security_record [hd-security-record@32473 id="0f6c1a52-7b0e-4b51-9c39-6a5d0f7e2c11" kind="agent.role_changed" by_whom="agent" by_agent_id="5d1f3c6e-2a94-4a0b-8f57-3f0f7d1f9b20" by_name="Marco" address="192.0.2.10" concerns="agent" concerns_id="c2a7e9b4-61d3-4f7e-b0a5-94c8d2e6f013" concerns_name="Ada" before="{\"role_id\":\"77a0…\",\"role_name\":\"Agent\"}" after="{\"role_id\":\"1b9e…\",\"role_name\":\"Supervisor\"}"] security record: agent.role_changed
```

- The number in front is the facility 10 (`authpriv`), times eight, plus the severity.
- The time is that of the entry, in UTC, by the core's clock.
- The host name is that of the address agents open (`HD_PUBLIC_URL`), or `-` when it is not set.
- `hd-core` is what sends, and `security_record` the type of message, the same for every entry.
- The values are the ones [the API](../upgrading.md#scripts-that-use-the-api) gives an entry, by the same
  names, without those it does not have. `before` and `after` are JSON. `refused_for` is `account`,
  `address` or `account,address`. Customers are there by their internal identifier only.
- A line break or another control character in a name is written as `\n` or `\u0085`, so that a message is
  always one line.
- The number after the `@` in `hd-security-record@32473` is the one reserved for documentation, as the
  project has none of its own; a later version may have another. A filter does better to look for
  `security_record`.

## The severities

An entry has the severity of its kind. The lowest severity you choose is sent with all the more severe
ones: with `warning`, those that are critical, errors and warnings. With `critical` nothing is sent for
now: the only critical entry is that of a removal, which has no server left to go to.

| Entry | `kind` | Severity |
|---|---|---|
| Syslog server removed | `syslog_server.removed` | critical |
| Attempts refused | `agent.sign_in_refused` | error |
| Sign-in failed | `agent.sign_in_failed` | warning |
| Role of the agent changed | `agent.role_changed` | warning |
| Customer access changed | `agent.customer_access_changed` | warning |
| Password reset | `agent.password_reset` | warning |
| Permissions of the role changed | `role.permissions_changed` | warning |
| Role made the default for new agents | `role.made_default` | warning |
| Customer access of new agents changed | `new_agents.customer_access_changed` | warning |
| URL of the add-on changed | `addon.url_changed` | warning |
| New token and event secret issued | `addon.secrets_issued` | warning |
| Local sign-in switched on | `local_sign_in.switched_on` | warning |
| Local sign-in switched off | `local_sign_in.switched_off` | warning |
| Portal's e-mail link switched on | `portal_email_link.switched_on` | warning |
| Portal's e-mail link switched off | `portal_email_link.switched_off` | warning |
| Figures per agent turned on | `figures_per_agent.turned_on` | warning |
| Figures per agent turned off | `figures_per_agent.turned_off` | warning |
| Retention time changed | `security_record.retention_changed` | warning |
| Syslog server changed | `syslog_server.changed` | warning |
| Agent added | `agent.added` | notice |
| Agent edited | `agent.edited` | notice |
| Password changed | `agent.password_changed` | notice |
| Local password removed | `agent.password_removed` | notice |
| Identity linked | `agent.identity_linked` | notice |
| Identity unlinked | `agent.identity_unlinked` | notice |
| Agent deactivated | `agent.deactivated` | notice |
| Agent reactivated | `agent.reactivated` | notice |
| Role added | `role.created` | notice |
| Role renamed | `role.renamed` | notice |
| Role removed | `role.removed` | notice |
| Add-on registered | `addon.registered` | notice |
| Add-on switched on | `addon.switched_on` | notice |
| Add-on switched off | `addon.switched_off` | notice |
| Sessions with a local password ended | `local_sign_in.sessions_ended` | notice |
| Portal sessions with an e-mail link ended | `portal_email_link.sessions_ended` | notice |
| Security record exported | `security_record.exported` | notice |
| Statistics exported | `statistics.exported` | notice |
| Syslog server set up | `syslog_server.set_up` | notice |
| Signed in | `agent.signed_in` | informational |
| Signed out | `agent.signed_out` | informational |

The entry of a removal is in the record only, as it is made when there is no server any more: have the
server itself tell you when nothing arrives from the help desk for longer than usual.
