# Sending the activity record to a syslog server

The [activity record](administration.md#activity-record) is in the help desk's own database, and whoever
controls that database is beyond what the product can hold back. A copy on a syslog server of yours, run
by other people, is for that. Every entry made from the moment you set the server up goes to it, unless you
leave out some [categories](#choosing-the-categories) or [severities](#the-severities), over an encrypted
connection unless you choose otherwise.

## Setting it up

Under **Administration > Activity record**, whoever reads the record sees the **Syslog server**; only an
agent with the Administrator role sets it up:

1. **Set up a syslog server**, and write its name, such as `logs.example.com`, or its IP address, and
   its port: 6514, unless it listens on another one.
2. Leave the **connection** encrypted, over TLS. The other choice is for a server that has no TLS:
   [Without encryption](#without-encryption) says what it costs.
3. Choose what its **certificate** is **checked against**: the public authorities, or an authority given
   here, whose certificate you paste in PEM. With one given here no other authority is accepted, not the
   public ones either. Several certificates go one after the other, such as the old and the new one while
   you renew the authority. Give a certificate only, never a private key: the help desk refuses one and
   keeps nothing of it.
4. Choose the **lowest severity sent**, if you do not want every entry ([the severities](#the-severities)).
5. Tick the **categories sent**: security, configuration and operation, unless you change them
   ([choosing the categories](#choosing-the-categories)).
6. **Try the server**: it receives one test message, and the page says whether it took it, or [why
   not](#when-the-server-does-not-take-what-it-is-sent). Nothing is saved yet, and nothing is written in the
   record.
7. **Save**. Saving does not try the server.

The first entry the server receives is that of the setting up, unless its severity is below the one you chose
or you left security out. Look for it there within a few seconds. The test message is no entry: its type is
`security_record_test`, and it has no structured data.

### Changing and removing it

**Change the syslog server** changes any of this, and **Remove** stops the sending. When another server takes
over, the same one is reached or checked in another way, it is sent less or it is removed, **the server used
until then is sent the entry of the change first**, whatever the lowest severity and the categories it is
sent: so the sending never stops, or shrinks, without a word on the server itself. It has 5 seconds to confirm
that it received it. When it does not in that time the change goes ahead, and its entry says *That server did
not confirm that it received this entry*: it may have it all the same. If you did not expect that, ask whoever
runs that server to look for the last entry it has.

- Entries that still wait for the server before go to the new one. After a removal they are sent nowhere, and
  stay in the record. A server set up again gets the entries made from then on.
- Entries that were already on their way at that moment, 100 at most, can reach the server before after the
  entry of its change or removal. No others do.
- A server that is only sent more from now on, by a lowest severity that is less severe or by one more
  category, is not told first: the entry of the change is sent with the others, if the new choice lets it.
- A server that stays, sent less from now on, and did not confirm the entry is sent it again with the others
  until it does, whatever the new lowest severity and categories.
- Two agents do not change the server at the same moment: the second one is refused, and sees what it is now.
- When the help desk cannot save the change after the server was told of it, it says so and the server stays
  as it was. The server then has an entry that the record does not have, of a change that was not made.
- Setting up, changing and removing the server are in the record, with what it was before and after and the
  authority's certificate by its SHA-256 fingerprint.

### Choosing the categories

Each entry of the record is of one [category](administration.md#activity-record), and the server gets those
of the categories you tick, one at least:

- **Security**: sign-ins, changes to who may do what, exports.
- **Configuration**: changes to the other settings, such as SLAs and topics.
- **Tickets**: [the work on tickets](administration.md#the-work-on-tickets), act by act. It is off unless you
  tick it, and has entries only while the help desk records that work: turning the recording on ticks nothing
  here. Whoever reads the server then sees what each agent does, so weigh it as you did the recording. All its
  entries are informational.
- **Operation**: [how the product itself runs](administration.md#of-operation), such as its starts and stops,
  and what stops working and works again.

**To send the entries of security only**, press **Change the syslog server**, take the ticks off
**Configuration** and **Operation**, and **Save**. The server is told first, as it is sent less.

What still waits of a category you leave out is not sent any more, and stays in the record: the entry of the
change says how many entries that is, for each category, as they were waiting at that moment. A category you
tick again is sent from then on, without the entries made meanwhile. The categories and the lowest severity
work together: an entry is sent when both let it.

### Without encryption

A server that has no TLS can be sent the entries over plain TCP. Then **whoever can read the network between
the help desk and the server reads every entry**: names, network addresses, and what changed. Nothing says
that the server is yours either, as no certificate is checked. The page says so, and wants you to confirm
that you know it each time you open the form to try or save such a server; the entry of the change has the
kind of connection.
Choose it only on a network that you trust whole, and prefer TLS, or a syslog server of your own beside the
help desk that passes the messages on over TLS.

The port is 514 unless you write another one, as such servers have by custom.

## When entries do not arrive

Whoever reads the record finds these notices on the **Syslog server** card, which looks again every 10
seconds.

| The notice | What it means | What to do |
|---|---|---|
| *Entries have not been arriving since …: 12 wait, and are sent once the server takes them.* | Three attempts to send have failed, and 15 seconds or more have passed since the first, which is the time it says. It has how many entries wait, and why the last attempt failed. None is lost: the core goes on trying, up to every 5 minutes. | [What the reason says](#when-the-server-does-not-take-what-it-is-sent). After that wait up to 5 minutes, or change the server if it is another one now. |
| *Entries stopped arriving on …: 12 still wait, and are being sent.* | The server takes entries again, or was changed, and those that waited are on their way. | Nothing: the notice goes once all have arrived. If it goes back to the one above, the server fails again. |
| *3 entries reached the end of their retention time before they could be sent …* | The server was away for as long as the record keeps its entries. These were removed from the record, and the server never had them: they are in the core's log only, if you keep it, and those of tickets not even there. The count is since the server was set up, and changing the server does not start it again. An entry that ends while it is being sent may be counted until it has arrived. | Have the entries arrive again before others end, and [keep them for longer](administration.md#how-long-it-is-kept) if it takes time. |

The record itself has an entry when the server begins to fail, at the same moment as the first notice, and
one once all have arrived. They are of operation, an error and informational, and reach the server too, once
it is back, if you have it sent those.

Failures of a few seconds go unsaid, as when the server is restarted. The core's log has each new reason in
more detail, on a line that begins with `the syslog server did not take the entries`.

The help desk finds out that the server is away only when it has an entry to send: with a high lowest
severity, or with few categories, that can be days later. **With `critical` the notice no longer appears**
once no entry waits from before, as hardly any new one does. Try the server now and then if you choose it.

### When the server does not take what it is sent

The reasons are the same when you try a server and when entries do not arrive. The page never shows what
the server itself sent.

| What the page says | What to do |
|---|---|
| Its name was not found | Check the name, and that the DNS server which the core asks has it. |
| The connection was refused | Check the port, and that the syslog server is running and listens on it, on that address. |
| There was no answer | Check the address and the port. A firewall between the two must let the core out to it. A port for connections without encryption can be silent when it is spoken to over TLS, and the other way round. |
| It answered, but not with an encrypted connection | The port is not the one for TLS, or the server has no TLS 1.2 or later. |
| Its certificate is not of an authority that it is checked against | Give the certificate of the authority that signed the server's. Have the server send the intermediate certificates too. |
| Its certificate is for another name or address | Write the server as its certificate has it, or give the server a certificate for the name or address you wrote. |
| Its certificate has expired, or is not valid yet | Renew it, and check the clocks of both machines. |
| Its certificate cannot be accepted | Give the server a certificate for servers, with its name or address among the subject alternative names. |
| It asks the help desk for a certificate | The help desk has none: set the server not to ask for one. |
| It closed the connection before it had everything | The server's log should say why: an address that it does not let in, or a message longer than it takes. |
| It did not close the connection once the help desk had | Set it to close it too, as [what the server needs](#what-the-server-needs) says. Until then nothing tells whether it has what it was sent. |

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
  same `id`. The entry of a change that leaves a category out also arrives twice when the number of entries
  waiting changed while the server was told: the second copy has the number that the record has.
- **One entry can hold back those after it.** The order is kept and no entry is left out: when the server
  never takes one, that one is sent again and again and all the others wait behind it, which
  [the page says](#when-entries-do-not-arrive). As a rule the server takes no message of that length, or
  does not close the connection when the help desk has: [what the server needs](#what-the-server-needs)
  says what to set. Once it takes the entry the others follow.
- **What cannot be told**: entries count as sent when the connection is closed after the help desk has asked
  for it. One that closes before is a failure, and they are sent again. Entries can count as sent and not
  be on the server, though the record has them all,
  - when a **proxy in front of the server ends the connection itself**, TLS or not, and closes it when asked while
    the server behind it does not answer. Then **every entry of that outage is missing** on the server, and
    the core's log has no warning. Let the syslog server itself end the TLS connection, with a proxy that
    only passes it on, or have in its place one that keeps what it takes until the server has it, such as
    another syslog server that writes to its disk;
  - when the server is stopped, or somebody in the network closes the connection in its place, while the
    help desk waits for it to close: up to 10 seconds, if the server is stalled. That is at most the 100
    entries of one connection;
  - when the server loses what it has received before it writes it to its disk.
- **An entry that waits longer than the record's [retention time](administration.md#how-long-it-is-kept)**
  is removed from it, and is not sent. The page counts it.
- **The retention time does not touch the copies**: how long they are kept is for whoever runs the server
  to decide.

## What the server needs

- To receive **syslog over TLS**, with TLS 1.2 or later and the length before each message ("octet
  counting") as [RFC 5425](https://www.rfc-editor.org/rfc/rfc5425) frames them, and to read messages as
  [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424) has them. Without encryption the messages are the same,
  after their length too, as [RFC 6587](https://www.rfc-editor.org/rfc/rfc6587) says in section 3.4.1. Of
  RFC 5425 the help desk does not have the choice of a server by the fingerprint of its certificate.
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
<84>1 2026-03-02T09:14:07.512834Z helpdesk.example.com hd-core - security_record [hd-security-record@32473 id="0f6c1a52-7b0e-4b51-9c39-6a5d0f7e2c11" category="security" kind="agent.role_changed" by_whom="agent" by_agent_id="5d1f3c6e-2a94-4a0b-8f57-3f0f7d1f9b20" by_name="Marco" address="192.0.2.10" concerns="agent" concerns_id="c2a7e9b4-61d3-4f7e-b0a5-94c8d2e6f013" concerns_name="Ada" before="{\"role_id\":\"77a0…\",\"role_name\":\"Agent\"}" after="{\"role_id\":\"1b9e…\",\"role_name\":\"Supervisor\"}"] security record: agent.role_changed
```

- The number in front is the facility 10 (`authpriv`), times eight, plus the severity.
- The time is that of the entry, in UTC, by the core's clock.
- The host name is that of the address agents open (`HD_PUBLIC_URL`), or `-` when it is not set.
- `hd-core` is what sends, and `security_record` the type of message, the same for every entry, of whichever
  category: `category` tells them apart.
- `by_whom` is `agent`, `command_line`, `core`, `addon`, `message` (a message received on a ticket, without
  saying from whom) or `nobody`. `by_name` is the agent's name or, on a ticket, the one the add-on is
  registered with.
- An entry of the work on a ticket has its number in `concerns_name`, and no `address`.
- The values are the ones [the API](../upgrading.md#scripts-that-use-the-api) gives an entry, by the same
  names, without those it does not have. `before` and `after` are JSON. `refused_for` is `account`,
  `address` or `account,address`, and `known_browser`, beside it, `true` or `false`. Customers are
  there by their internal identifier only.
- A line break or another control character in a name is written as `\n` or `\u0085`, so that a message is
  always one line.
- The number after the `@` in `hd-security-record@32473` is the one reserved for documentation, as the
  project has none of its own; a later version may have another. A filter does better to look for
  `security_record`.

## The severities

An entry has the severity of its kind. The lowest severity you choose is sent with all the more severe
ones: with `warning`, those that are critical, errors and warnings. With `critical` the server is sent the
entry of its own replacement or removal, that the database could not be reached, and nothing else, but for the
entries that waited from before, and [the page cannot say that it is away](#when-entries-do-not-arrive) once
none does.

| Entry | `kind` | Category | Severity |
|---|---|---|---|
| Syslog server removed | `syslog_server.removed` | security | critical |
| The database could not be reached | `database.fault_began` | operation | critical |
| Attempts refused | `agent.sign_in_refused` | security | error |
| Reading mail stopped working | `mail_reading.fault_began` | operation | error |
| Sending mail stopped working | `mail_sending.fault_began` | operation | error |
| The add-on stopped answering | `addon.fault_began` | operation | error |
| The syslog server stopped taking entries | `syslog_server.fault_began` | operation | error |
| The installation's key is not the one used before | `installation_key.mismatch_began` | operation | error |
| Sign-in failed | `agent.sign_in_failed` | security | warning |
| Wrong sign-in code | `agent.sign_in_code_failed` | security | warning |
| Recovery code used | `agent.recovery_code_used` | security | warning |
| Role of the agent changed | `agent.role_changed` | security | warning |
| Customer access changed | `agent.customer_access_changed` | security | warning |
| Password reset | `agent.password_reset` | security | warning |
| Password chosen with a link | `agent.password_chosen_with_link` | security | warning |
| Two-step sign-in removed | `agent.two_step_removed` | security | warning |
| Two-step sign-in reset | `agent.two_step_reset` | security | warning |
| Permissions of the role changed | `role.permissions_changed` | security | warning |
| Role made the default for new agents | `role.made_default` | security | warning |
| Customer access of new agents changed | `new_agents.customer_access_changed` | security | warning |
| URL of the add-on changed | `addon.url_changed` | security | warning |
| New token and event secret issued | `addon.secrets_issued` | security | warning |
| The add-on's token ended | `addon.token_ended` | security | warning |
| Local sign-in switched on | `local_sign_in.switched_on` | security | warning |
| Local sign-in switched off | `local_sign_in.switched_off` | security | warning |
| Portal's e-mail link switched on | `portal_email_link.switched_on` | security | warning |
| Portal's e-mail link switched off | `portal_email_link.switched_off` | security | warning |
| Installation's key replaced | `installation_key.replaced` | security | warning |
| Figures per agent turned on | `figures_per_agent.turned_on` | security | warning |
| Figures per agent turned off | `figures_per_agent.turned_off` | security | warning |
| Recording of the work on tickets turned on | `ticket_work_recording.turned_on` | security | warning |
| Recording of the work on tickets turned off | `ticket_work_recording.turned_off` | security | warning |
| Retention time changed | `security_record.retention_changed` | security | warning |
| Syslog server changed | `syslog_server.changed` | security | warning |
| Core ended without stopping | `core.stopped_unexpectedly` | operation | warning |
| Events for the add-on ended undelivered | `addon.events_undelivered` | operation | warning |
| Setting missing | `setting.missing` | operation | warning |
| Agent added | `agent.added` | security | notice |
| Agent edited | `agent.edited` | security | notice |
| Password changed | `agent.password_changed` | security | notice |
| Link to choose a new password sent | `agent.password_link_sent` | security | notice |
| Local password removed | `agent.password_removed` | security | notice |
| Two-step sign-in set up | `agent.two_step_set_up` | security | notice |
| Authenticator app changed | `agent.two_step_app_changed` | security | notice |
| New recovery codes made | `agent.recovery_codes_made` | security | notice |
| Identity linked | `agent.identity_linked` | security | notice |
| Identity unlinked | `agent.identity_unlinked` | security | notice |
| Agent deactivated | `agent.deactivated` | security | notice |
| Agent reactivated | `agent.reactivated` | security | notice |
| Role added | `role.created` | security | notice |
| Role renamed | `role.renamed` | security | notice |
| Role removed | `role.removed` | security | notice |
| Add-on registered | `addon.registered` | security | notice |
| Add-on switched on | `addon.switched_on` | security | notice |
| Add-on switched off | `addon.switched_off` | security | notice |
| Sessions with a local password ended | `local_sign_in.sessions_ended` | security | notice |
| Portal sessions with an e-mail link ended | `portal_email_link.sessions_ended` | security | notice |
| Activity record exported | `security_record.exported` | security | notice |
| Statistics exported | `statistics.exported` | security | notice |
| Requester's data exported | `requester.exported` | security | notice |
| Passage removed from a message or a note | `ticket.passage_removed` | security | notice |
| Requester anonymised | `requester.anonymised` | security | warning |
| Customer: anonymising began | `customer.anonymising_began` | security | warning |
| Customer anonymised | `customer.anonymised` | security | notice |
| Anonymising by itself changed | `personal_data.retention_changed` | security | warning |
| Guided step after the upgrade confirmed | `personal_data.upgrade_step_confirmed` | security | warning |
| Personal data anonymised by itself | `personal_data.anonymised` | security | notice |
| Syslog server set up | `syslog_server.set_up` | security | notice |
| SLA added | `sla.created` | configuration | notice |
| SLA renamed | `sla.renamed` | configuration | notice |
| SLA edited | `sla.edited` | configuration | notice |
| SLA made the default | `sla.made_default` | configuration | notice |
| SLA retired | `sla.retired` | configuration | notice |
| SLA settings changed | `sla_settings.changed` | configuration | notice |
| Inbox time limit changed | `inbox_time_limit.changed` | configuration | notice |
| Number of new tickets by e-mail from one address changed | `new_ticket_limit.changed` | configuration | notice |
| Topic added | `topic.created` | configuration | notice |
| Topic renamed | `topic.renamed` | configuration | notice |
| Topic moved | `topic.moved` | configuration | notice |
| Topic shown to requesters, or hidden from them | `topic.visibility_changed` | configuration | notice |
| Topic retired | `topic.retired` | configuration | notice |
| Topic brought back | `topic.brought_back` | configuration | notice |
| Asset kind added | `asset_kind.created` | configuration | notice |
| Asset kind edited | `asset_kind.edited` | configuration | notice |
| Display name of the add-on changed | `addon.display_name_changed` | configuration | notice |
| Order of the add-ons for live details changed | `live_details_order.changed` | configuration | notice |
| Customer added | `customer.created` | configuration | notice |
| Customer edited | `customer.edited` | configuration | notice |
| Mail domain added to the customer | `customer.domain_added` | configuration | notice |
| Mail domain removed from the customer | `customer.domain_removed` | configuration | notice |
| External reference added to the customer | `customer.reference_added` | configuration | notice |
| External reference removed from the customer | `customer.reference_removed` | configuration | notice |
| Customer offboarded | `customer.offboarded` | configuration | notice |
| Customer brought back | `customer.brought_back` | configuration | notice |
| Requester added | `requester.created` | configuration | notice |
| Requester edited | `requester.edited` | configuration | notice |
| E-mail address added to the requester | `requester.address_added` | configuration | notice |
| E-mail address removed from the requester | `requester.address_removed` | configuration | notice |
| Requester made a key requester | `requester.made_key_requester` | configuration | notice |
| Requester no longer a key requester | `requester.no_longer_key_requester` | configuration | notice |
| Another requester merged into this one | `requester.merged` | configuration | notice |
| Requester moved to another customer | `requester.moved` | configuration | notice |
| Requester marked as departed | `requester.departed` | configuration | notice |
| Requester brought back | `requester.brought_back` | configuration | notice |
| Site added | `site.created` | configuration | notice |
| Site edited | `site.edited` | configuration | notice |
| Site retired | `site.retired` | configuration | notice |
| Asset added | `asset.created` | configuration | notice |
| Asset edited | `asset.edited` | configuration | notice |
| Asset retired | `asset.retired` | configuration | notice |
| Asset linked into another | `asset.linked_into` | configuration | notice |
| Add-on linked to the asset | `asset.addon_linked` | configuration | notice |
| Link proposal for the asset discarded | `asset.link_proposal_discarded` | configuration | notice |
| Assets changed by the add-on | `addon.assets_changed` | configuration | notice |
| Service added | `service.created` | configuration | notice |
| Service edited | `service.edited` | configuration | notice |
| Service retired | `service.retired` | configuration | notice |
| Service given to a customer | `service.customer_added` | configuration | notice |
| Service taken from a customer | `service.customer_removed` | configuration | notice |
| Service set to run on an asset | `service.asset_added` | configuration | notice |
| Service no longer runs on an asset | `service.asset_removed` | configuration | notice |
| Import applied | `import.applied` | configuration | notice |
| Signed in | `agent.signed_in` | security | informational |
| Signed out | `agent.signed_out` | security | informational |
| Ticket opened | `ticket.opened` | tickets | informational |
| State changed | `ticket.state_changed` | tickets | informational |
| Waiting reason changed | `ticket.waiting_reason_changed` | tickets | informational |
| Priority changed | `ticket.priority_changed` | tickets | informational |
| Topic of the ticket changed | `ticket.topic_changed` | tickets | informational |
| Assignee changed | `ticket.assignee_changed` | tickets | informational |
| Customer of the ticket changed | `ticket.customer_changed` | tickets | informational |
| Reply sent | `ticket.reply_sent` | tickets | informational |
| Note added | `ticket.note_added` | tickets | informational |
| Core started | `core.started` | operation | informational |
| Core stopped | `core.stopped` | operation | informational |
| Core upgraded | `core.upgraded` | operation | informational |
| End of the database's fault | `database.fault_ended` | operation | informational |
| End of the fault in reading mail | `mail_reading.fault_ended` | operation | informational |
| End of the fault in sending mail | `mail_sending.fault_ended` | operation | informational |
| End of the add-on's fault | `addon.fault_ended` | operation | informational |
| End of the syslog server's fault | `syslog_server.fault_ended` | operation | informational |
| Entries of the record removed | `security_record.entries_removed` | operation | informational |
| Setting given | `setting.given` | operation | informational |
| The installation's key is again the one used before | `installation_key.mismatch_ended` | operation | informational |

Have the server itself tell you when an entry `syslog_server.removed` or `syslog_server.changed` arrives, or
one whose kind ends in `.fault_began` or `.mismatch_began`,
and when nothing arrives from the help desk for longer than usual.
