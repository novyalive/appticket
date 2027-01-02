# Domain rules

Rules agreed with the maintainer that the ticket schema must respect. Terms are defined in
[`GLOSSARY.md`](../GLOSSARY.md); decisions with their reasons are in [`adr/`](adr/).

## Incoming messages

- A reply to an existing ticket attaches to that ticket, whoever sends it: replies are recognised
  by their mail headers, not by the sender.
- A new message from a known requester opens a new ticket, unless it is automatic or its address has opened too
  many (see below).
- A message from an unidentified sender waits in the inbox, where an agent opens a ticket for it,
  attaches it to an existing ticket or discards it.
- The inbox is read in pages, the oldest message first, and can be narrowed to a sender: a whole address or a
  whole mail domain, in any case. A subdomain is another domain. Its count stays that of all that wait.
- One address opens at most 20 new tickets by e-mail within an hour, unless an Administrator sets another number, from
  1 to 1000, which holds from the next message; whoever may view the state of the mail reads it. Its further
  messages that would open one are held back: each waits in
  the inbox, which says why and whose ticket it would have opened, and registers no requester. An hour after the
  first of those tickets the next message opens one again. What was held back opens no ticket by itself later: an
  agent sorts it as any other message, one by one or all of a sender's. The sender is told nothing, as of any message
  in the inbox.
- What counts is the tickets that messages of the address opened as they were read, in the hour before by the core's
  clock, those that follow a closed ticket included, whatever became of them since. Tickets opened by an agent, by
  hand or from a message in the inbox, in the portal or by an add-on do not. The case of the letters makes no
  difference, and each address of a requester counts apart.
- A reply is never held back, one to a closed ticket included, which opens a ticket that follows it. A message that
  waits for a reason of its own, as it is automatic or its sender is unidentified, departed or of an offboarded
  customer, says that one only.
- All the messages of an address, not of a domain, are discarded at once by who sorts the inbox, once they have
  seen how many there are and confirmed it. Those that were there when the number was shown are, of the ones the
  agent sees, each as if discarded by hand. One that came after stays, one sorted meanwhile is left as it is, and
  so is one that changed meanwhile, as when a passage is removed from it; the answer says how many were
  discarded. There is no list of blocked senders and no filter for unwanted mail: that is the mail server's work,
  and a sender can be forged.
- Of an e-mail the help desk keeps what it shows and uses: the sender, the subject, the text and the
  identifiers that tell which messages it answers. The original, with its attachments, its HTML and its
  other headers, is only in the mailbox, which the core changes nothing of. Originals stored before an
  upgrade stay in the database until the guided step is confirmed (see "Anonymising"), and then go.
- An e-mail over the size limit of the install is not read whole: it is kept with its sender and
  subject, joins its ticket, opens one or waits in the inbox by its headers as any
  other, and in place of its text says that it was too large and how large it was. So is one the mail server
  does not give whole; without a usable sender it waits in the inbox, and says that it could not be read.
  Agents are told, in their language, to look for the original in the mailbox. The text kept of an e-mail
  is at most 1 MiB, and one that was cut says so in its last line. Its subject is kept up to 500
  characters and its sender's name up to 200, the ellipsis that ends a cut one included; a ticket
  opened from the message is titled with the subject as kept. Of the messages it says it refers to
  (References) the last 100 count, besides those it says it answers (In-Reply-To).
- When the mail server numbers the mailbox anew (a new UIDVALIDITY), the core reads it from the start again.
  Of the messages there at that moment, one that arrived before the latest message read until then is skipped:
  it was read before. One of that same instant, or whose instant the server does not say, is told by its
  identifier (Message-ID): skipped when the help desk has it, stored when it has not or when there is none, also
  if this stores again one whose identifier is no longer here. One that arrived later, or that comes after that
  moment, is read as any other.
- So the mail that a first read left alone stays out of the help desk, but for what arrived in the very second of
  the last of it, which is stored when the mailbox is numbered anew.
- While the mail server does not answer when the messages of a mailbox numbered anew arrived, or refuses to say,
  the core asks it again at every read until an hour after the first failure, and reads no mail meanwhile;
  Administration says that reading fails. Then it reads the mail and tells by the identifiers alone: the mail
  that a first read left alone comes into the help desk too, and a message whose identifier is no longer here
  is stored again.
- The cost of that rule is accepted: a message that was not read yet and has an old date, such as one moved into
  the mailbox while it was being numbered anew, is skipped too, and is only in the mailbox. The core's log says
  how many were skipped whose identifiers the help desk does not have.
- Of its reading the core keeps how far it went, when the latest message read arrived and the user name of the
  account it reads, as the rule does not hold for another account's mailbox: nothing of who sent them. A
  message dated in the future counts as arrived when it was read.
- An automatic message is one a mail system wrote by itself, such as an out-of-office reply, and
  its headers say so: `Auto-Submitted` with any value but `no` or, without one, `Precedence` with
  `auto_reply`, `bulk` or `junk`. It is marked as automatic wherever agents read it, and in the
  portal. One that answers a ticket joins it and changes nothing else: not the ticket's state, not
  when it last changed, not the address replies go to; an agent's next reply answers what the
  requester wrote. One that answers no ticket, or a closed one, waits in the inbox, whoever sends
  it: it opens no ticket and registers no requester. There agents sort it as any other message;
  attached to a ticket, it reopens it. A delivery report (a `multipart/report` of type
  `delivery-status`) is treated as any other message, and is not marked.
- The sender is identified first by address (a registered requester), then by domain (a domain
  registered on a customer, which creates a new requester of that customer); otherwise the sender
  is unidentified.
- Requesters write by e-mail or in the portal (see Portal); an agent can also open a ticket by
  hand, for a customer, with or without a requester (the same requester rules as for the inbox
  apply), with an optional internal note recording what was said, and with the customer's assets
  it is about linked as it is opened.

## People

- Every requester belongs to exactly one customer.
- A requester who has not departed has one or more e-mail addresses, and each address belongs to
  exactly one requester; a message from any of them identifies the requester. A reply goes to the
  address the requester last wrote from by e-mail on that ticket; on a ticket they opened in the
  portal, until then, to the address they signed in with (see Portal); on a ticket they have not
  written on by e-mail, the agent picks one, and later replies there go to it unless the agent
  picks another.
- A requester also has a name, phone numbers, a job title and internal notes; agents who manage
  customers correct them.
- A requester who leaves their customer is departed: their history stays, no ticket is opened for
  them, and every message from their addresses, replies included, waits in the inbox. The assets
  they hold lose their holder, and they stop being a key requester. A departed requester can come
  back, once they have an address of their own.
- A person who leaves one customer for another is not moved: they are departed at the first, with
  their history, and a new requester of the second. An address they keep passes from the departed
  requester to the new one, even when it is the last they had.
- Two requesters of the same customer who are one person are merged: the addresses, tickets and
  held assets of one pass to the other, which remains, and so does their identity at the identity
  provider for requesters, unless the one that remains has their own there: then it goes. A merge
  cannot be undone, and requesters of different customers are never merged.
- A departed requester is anonymised with all their tickets, once these are closed: who they were goes for
  good, and they never change, come back or are merged again (see "Anonymising").
- A requester identified with the wrong customer is moved, from their own page or by moving one of
  their tickets, under the rule for moving tickets below: all their tickets move with them. The
  assets they hold stay with their customer and lose their holder, they leave their site, and they
  stop being a key requester.
- A customer has any number of key requesters, who are requesters of that customer and not
  departed. They receive the messages about failures that affect their customer (the
  announcements sent from a parent ticket, and the message sent when its children are resolved)
  and the replies on its tickets that have no requester. These go to the key requester's contact
  address: one of their addresses, chosen by the agent who marks them as a key requester and
  changed by agents who manage customers; it is always one of their addresses.
- Requesters have no access to the product beyond the portal (see Portal).
- Agents are always staff of the help desk; each sees the customers of their customer access.
- A ticket has at most one assignee; other agents can still write messages and notes on it.

## Agents, roles and permissions

- Every agent has exactly one role. Every signed-in agent can read tickets, the inbox, customers,
  assets, services and statistics within their customer access; anything else needs a permission
  of the agent's role.
- The product defines the permissions: work tickets (notes, state, priority, topic, links to
  assets and services, parent and child tickets, taking a ticket for oneself), reply to
  requesters, open tickets by hand (linking at once the customer's assets the ticket is about and
  giving it its topic), assign tickets to others, move tickets to another customer, sort the
  inbox, manage customers, manage the catalog (assets and services), manage topics, manage SLAs,
  manage agents, manage roles, manage add-ons, view the state of the mail and of signing in,
  control assets remotely, see the figures of other agents (see Statistics), and read the activity
  record (see Security record). The help desk defines the roles.
- Managing customers covers their sites, external references, requesters and key requesters, and
  which SLA a customer has with its own values in place of the standard ones; managing the catalog
  covers asset kinds and every detail of an asset, its holder included. Managing SLAs covers the
  SLAs, the installation's country and time zone, the standard values that go with them and the
  inbox time limit (see SLAs).
- Managing add-ons covers switching them on and off, reading their state and setting their order for
  live details. Only an Administrator changes the URL the core calls an add-on at, or the command
  line; the add-on's token and event secret stay as they are.
- Permissions apply to every customer of the agent's customer access.
- The Administrator role exists exactly once and allows everything, including permissions later
  versions add; it is never changed or removed.
- At least one agent who is not deactivated has the Administrator role at all times; a change that
  would leave none is refused. The command line can always give an agent the Administrator role.
- An agent cannot hand out more than they hold: a role can be given to an agent, created or changed
  only by an agent who holds every permission it has (before and after the change), and an agent's
  role can be changed, their password or their two-step sign-in reset or the agent deactivated only by an
  agent who holds every permission of that agent's role. Only an Administrator acts on Administrators.
- One role, not the Administrator, is the default for new agents. Making a role the default gives it
  to them, so only an agent who holds every permission it has does it. The first agent of an
  installation gets the Administrator role.
- A role that some agent has cannot be removed, nor can the default role.
- The product makes a ready-made role, Supervisor, in a new installation and at the upgrade that
  adds the permission to see the figures of other agents. It holds that permission and those the
  ready-made Agent role starts with: working on tickets, replying, opening, assigning and moving
  them, and triaging the inbox. Where a role of that name exists already, the upgrade leaves it as
  it is and makes none. It is a role like any other: the help desk changes it, renames it or
  removes it.
- In the same way it makes the role Privacy and security, with the permissions to manage personal data
  (see "Removing a passage" and "Anonymising") and to read the activity record, and nothing of the work on
  tickets. No role there at the upgrade gets the permission to manage personal data; the Administrator has it,
  as every other.
- Changes to a role or to an agent apply from the agent's next request, without signing in again.
- A deactivated agent cannot sign in, their sessions end at once and the tickets assigned to them
  that are not closed lose their assignee. No ticket can be assigned to a deactivated agent. A
  deactivated agent can be reactivated.
- Accepting a proposal needs the permission of what it does: sorting the inbox for an inbox
  message, working tickets for priority, assets, services and topic, replying to requesters for a
  draft reply. Discarding one needs sorting the inbox or working tickets in the same way.
- Agents change their own password by giving the current one. An agent who manages agents resets
  another agent's password to a generated one, shown once. Either way the agent's other sessions
  end.
- An agent who manages agents changes their own e-mail address by giving their current password, since a link to
  choose another password goes there; a wrong one is a failed sign-in, and the right one clears the wrong passwords of
  the same count. It counts as in a browser not known to them, whichever they use: what makes one known does not go
  with this request. Nothing is asked for their name, for another agent's e-mail address, or of an agent without a
  local password.
- The UI's shortcuts that are a single key are on for every agent until they switch them off. Each
  agent chooses for themselves, with no permission, and nobody for another; the core keeps the
  choice, which holds in every browser they sign in from.

## Customer access

Decided in [ADR 0012](adr/0012-customer-access-is-on-the-agent-apart-from-the-role.md).

- Every agent has a customer access: all customers, or a list of customers, the help desk's own
  organization being a customer like any other. It is set in the product by an agent with access
  to all customers who manages agents, never from an identity provider, and applies from the
  agent's next request.
- The Administrator always has access to all customers. Agents who exist when an installation
  upgrades keep access to all customers; a new agent, created by hand or at a first sign-in, gets
  the installation's default, all customers unless it says none.
- For an agent, a customer outside their access does not exist: lists, counts, search and
  suggestions leave it out, its tickets, requesters, sites and assets are not found, and a refusal
  caused by it never names it.
- Needs access to all customers, whatever the role allows: managing agents and roles, add-ons,
  viewing the state of the mail and of signing in, reading the record of remote sessions, reading and
  exporting the activity record, changing how long the latter is kept and the syslog server it is sent
  to, reading and changing whether and when personal data is anonymised by itself, importing,
  asset kinds, topics, SLAs and the inbox time limit, changing how many new tickets one address opens by e-mail,
  turning figures per agent on and off
  and reading the record of it, turning the recording of the work on tickets on and off, creating, changing
  and removing services, creating, offboarding and bringing back customers, mapping a name of an add-on's
  system that no customer has yet, registering a customer's mail domain, sending an announcement from a parent
  ticket, resolving its children, removing a passage from a message or a note, which goes from its copies
  on other tickets too, exporting what is kept about a requester and anonymising one, who may have written on any
  customer's tickets, or a customer with all of its own. A limited agent gets no part of such an export, rather than
  one that passes for the whole.
- A limited agent gives a requester of their customers, new or already there, an address nobody has
  only at a mail domain registered on that customer (a subdomain is another domain); any other needs
  an agent with access to all customers. So on every way an agent registers an address: on the
  customer's and the requester's pages, opening a ticket by hand or from the inbox. The refusal is
  the same whether the address's domain is registered on another customer or on none. The address of
  a requester who departed from another customer within the agent's access passes at any domain. A
  limited agent still removes the domains and addresses of their customers.
- A limited agent sees in the inbox only the messages whose sender leads to one of their customers
  for certain (a departed requester, an address or domain of an offboarded customer, with nothing
  about the sender leading to another customer), and those held back in place of a ticket of one of their
  customers, as they would see the ticket: with the requester moved to another customer those they wrote go there, as
  the tickets do. A message that says from which customer its sender departed says it only to who has access to that
  customer. They sort them only towards their customers. They
  are not offered to open a ticket, by hand or by accepting a proposal, from the message of a sender
  nobody knows whose address they may register with none of the customers they can open tickets for,
  as one at the domain of an offboarded customer: the inbox says that only an agent with access to
  all customers can, and they still attach or discard it. Every other message is offered, and a
  refusal gives its own reason, such as a departed requester to bring back first. Messages from
  unidentified senders are for agents with access to all customers, and so are the automatic
  messages that wait there from any other requester or customer's domain.
- A ticket is assigned only to an agent with access to its customer, and the choice of assignee
  offers only them. When a ticket moves to a customer its assignee has no access to, or an agent
  loses access to a customer, the tickets of that customer assigned to them that are not closed
  lose their assignee.
- A limited agent sees every service, but only their customers among those that use it and their
  customers' assets among those it runs on; they link their customers to services and services to
  their customers' assets.
- A limited agent who sees a child ticket but not its parent sees the parent's number and title
  only; on a parent, they see only the children and the announcement recipients of their customers,
  the announcements that reached one of their customers, and the messages received from requesters
  of their customers, never from a sender who is nobody's requester. They neither see nor write
  internal notes on a parent, which are about every customer the failure affects. A child shows the
  announcements its customer's key requesters received, with those recipients only, to every agent.
- On a ticket that follows a closed one of a customer outside their access, because the closed
  ticket moved since, its sender was another customer's or an agent opened it from the inbox for
  another customer, a limited agent sees the closed ticket's number only, and cannot open it. So
  too, in the inbox, on a message answering such a closed ticket and, on a closed ticket, for the
  tickets following it that are of a customer outside their access.
- In the history of a ticket that moved, a limited agent sees the move, with the customers outside
  their access left without a name.
- A limited agent sees and changes only the external references of their customers, of an add-on's
  name list only the names their customers have. Every name of an add-on's list being either some
  customer's or one that no customer has yet, a limited agent maps none, all refused alike, so that
  a refusal tells nothing of the list.
- A limited agent sees a proposal of the Assistant only when it names a customer they have access
  to: on a ticket of one of their customers, any but one of assets of another customer, made
  before the ticket moved; on an inbox message they see, one that opens a ticket for one of their
  customers, attaches the message to one of their tickets or discards it, the message being shown
  without any other. One this version does not know (see "Assistant") may name anyone, so they see
  none. A proposal not shown is not found, to accept and to discard alike.
- Add-ons and the command line are not limited by any customer access.

## Signing in

Decided in [ADR 0008](adr/0008-identity-providers-authenticate-the-product-authorizes.md).

- An agent signs in with a local password, or through an identity provider: at most one OpenID
  Connect provider and one LDAP directory per installation. The identity provider says who the
  agent is and whether they may enter; what they may do is always their role in the product.
- Signing in through an identity provider needs, when an authorized group is configured, that the
  agent belongs to it, checked at every sign-in (nested groups count in Active Directory). Someone
  in the group who is not an agent yet becomes one, with the default role; without an authorized
  group, only existing agents can sign in. A deactivated agent cannot sign in through an identity
  provider either, and signing in never reactivates or recreates them.
- An identity is linked to an existing agent by e-mail the first time, only when the identity
  provider says the address is verified; from then on by the identity provider's stable identifier.
  An LDAP directory has no such word: its addresses count as verified, so only those who administer
  the directory may be able to change them. A linked agent's name and e-mail come from the identity
  provider at every sign-in and are not edited in the product; a sign-in whose e-mail belongs to
  another agent is refused.
- Agents created through an identity provider have no local password; existing agents keep
  theirs. Local sign-in can be switched off for the installation, which ends every session opened
  with a local password; the command line can always switch it back on and set a password.
  Whether local sign-in is on is kept by the product, not in the deployment, and changed with the
  command line, so that switching it back on needs nothing but the command line. It cannot be
  switched off while no identity provider is configured.
- A password is checked by one system only. With an LDAP directory configured, the e-mail of an
  agent who is not linked to it and has a local password is checked against the local password;
  everything else against the directory: a linked agent's, that of an agent without a local
  password, a username, a name no agent has. So an agent with a local password is linked by signing
  in once with their username in the directory. While local sign-in is off, every password is
  checked against the directory.
- A session ends at the first of: the browser closing; a time without activity of the agent's
  (60 minutes unless the installation says otherwise); a maximum from sign-in (10 hours unless
  the installation says otherwise), the same for a local password and an identity provider
  ([ADR 0013](adr/0013-sessions-end-with-the-browser-on-inactivity-and-within-the-day.md)).
  Activity is what the agent does, saving a draft included; the refreshes the UI makes on its own
  are not. The UI warns before either limit, and the warning before the inactivity limit lets the
  agent stay signed in; the maximum cannot be extended. After either the agent signs in again and
  comes back to the page they were on.
- A right password with something left to do opens no session. It opens a **sign-in under way**, with a
  cookie of its own, which serves only for what is left: no other route takes it. The answer says which step
  is next, and the session opens when nothing is left. It ends 10 minutes after the password, when it is
  used, when whoever began it leaves it, when another sign-in of the same browser gets as far or further,
  when the password changes again, when the agent's two-step sign-in is set up, changed, removed or reset, when the
  agent is deactivated and when local sign-in is switched off; then the agent signs in again. Used twice at once, it
  opens one session. The steps are looked for again after each one and when the session opens, so that none is
  skipped.
- One browser has either a session or a sign-in under way. One that gets under way where an agent is signed
  in signs that agent out, with its entry in the security record. Leaving it signs nobody out.
- An agent's steps are tried at most 20 times within 10 minutes from the first try, over all the agent's
  sign-ins under way; after those a step is refused until the 10 minutes have passed or the password changes,
  unless it is chosen with a link: then the tries stay counted. Only whoever has the right password tries them,
  so that knowing the e-mail address holds nobody back. A step that is not the next one is refused before it is
  counted, as a try or as a failure.
- A local password set by another agent or from the command line, that of the first agent included, is
  replaced at the first sign-in with it: the agent chooses another, by the rule below, that differs from the
  one given in at least one character. One that the agent changes in their account counts as chosen, and so
  do those there when this rule came. Signing in through the identity provider asks for nothing, also of an
  agent who was given a local password. The new one ends the agent's other sessions, as any change of their
  own password does.
- An agent who has forgotten their password asks for a link by e-mail on the sign-in page, and chooses a new one
  with it. It goes only to the e-mail of an active agent with a local password. None goes to an address that the
  core knows to be read by the help desk, since every agent would find the link in the inbox: the one it sends
  from, the one it signs in to the mailbox with, and any it has sent a message from before, whatever their case
  and with anything after a `+`. The core's log says so, with the agent's identifier alone.
- Another address whose mail reaches the help desk, an alias or a forwarded mailbox, is not known to the core. So
  a link that is in an e-mail the help desk takes in, whichever part of it has the link, has ended before any
  agent reads that e-mail. The e-mail comes first, and is taken in as any other: should the database not let the
  core end the link at that moment, the link works until its time ends. Whoever reads the mailbox itself may find
  it there before the core does. Of an e-mail too large to read the core does not see the text, nor do agents.
- The answer is the same for every e-mail, and comes before the core looks it up: neither what it says nor how
  long it takes tells whether an agent has it. Requests are limited as those for a link of the portal are, for the
  e-mail and for the network address, and counted apart from those, from failed sign-ins and from wrong codes. One
  over the limits is answered in the same way, and no link is sent. The count keeps a hash of the e-mail typed,
  never the e-mail, until its time has passed; it goes with a requester who is anonymised and has that e-mail,
  while that of an e-mail of nobody, at a mail domain of a customer that is, cannot be told and ends by itself.
- The link works once, within 30 minutes. It ends when the agent asks for another, when their password or their
  e-mail changes, whoever changes it, when their local password is removed, when they are deactivated, when local
  sign-in is switched off, and after 20 passwords tried with it. This is looked at again as the password is kept,
  so that of two requests at once one alone chooses it. Opening the link uses nothing up, and neither does a
  password that the rule below refuses. A link that does not work is refused in the same way for every reason, and
  only when a password is chosen with it.
- A password chosen with a link follows the rule below, and is not the one that someone else gave the agent. It
  takes the place of one that had to be replaced. It ends every session and sign-in under way of the agent and
  the browsers known to them, as any change of password does, and clears the wrong passwords counted for their
  account. The wrong codes of two-step sign-in stay counted, and so do the tries at it: the link says nothing of
  the app, and asking for another gives no more codes to try. It signs nobody in, and leaves two-step sign-in
  and the link with the identity provider as they are.
- The link leads to the installation's public address, never to the one the request came to, with its token after
  the `#`, which browsers send to no server; the page takes it out of the address as it opens. The database has
  only a hash of the token, but for the e-mail that waits to be sent, and no entry and no log has it. The e-mail is
  in the language of the page that asked, greets without a name and says that it is automatic. Without a public
  address, an address to send from or a server to send with, the page does not offer the link.
- An agent with a local password can set up **two-step sign-in** for themselves, which is off until then
  ([ADR 0024](adr/0024-two-step-sign-in-starts-from-an-authenticator-app-and-is-off-until-turned-on.md)). From
  then on each sign-in with the password, in a known browser too, asks for a code of their authenticator app or for a
  recovery code, before anything else that is left to do, on every route that opens a session. A password changed,
  reset from Administration or from the command line leaves it on. A sign-in through the identity provider asks
  for no code, and an agent without a local password is not offered it.
- Setting it up takes the current password, as changing it does and under the same limits; then a code that
  proves the app; then the agent's confirmation that they have the ten recovery codes, which are shown once. Before
  that nothing is on, and nothing changes for who stops half-way. It has 30 minutes, belongs to the session it began
  in and ends with it; one begun again takes the place of the one before, and a code proved again gives other recovery
  codes. Turning it on ends the agent's other sessions and their sign-ins under way.
- From their account an agent with two-step sign-in moves to another app, makes new recovery codes or removes it, each
  with a code of their app or a recovery code, which is taken once as at a sign-in. They read there when the app was set
  up and how many recovery codes are left. Each change ends their other sessions, their sign-ins under way and what else
  they had begun of these; the session it is made in stays, and so do the known browsers.
- The app there is works until the other one has shown a right code, which puts it in its place at once; the recovery
  codes stay as they are. New recovery codes void all those before when the agent confirms that they have them, and
  until then the ones before hold. A recovery code given to begin either is used up when the change is made, and by one
  change alone: left half-way it stays the agent's, so that none is without. Both have 30 minutes, as setting up has,
  and are of the session they began in.
- An agent who manages agents resets a colleague's two-step sign-in by the rules for acting on an agent, and nobody their
  own; the command line resets anyone's, and says when there is none. A reset takes away the app and the recovery codes,
  ends the agent's sessions, their sign-ins under way, the tries at these and their known browsers, and leaves the
  password, which is enough from then on for who has one, until they set it up again. It needs no installation's key.
  In the list of agents only who manages agents reads which have two-step sign-in; the activity record, for whoever
  may read it, has when it was set up, changed or taken away.
- The app's codes are those of RFC 6238 with HMAC-SHA-1, 6 digits and steps of 30 seconds, by the core's clock. The
  code of the current step is taken, and that of the step before or after; each once, and none older than the last
  taken, the one that proved the app included. Of two requests at once with the same code one is taken.
- A recovery code is made by the core, from 80 random bits, and works once. Whoever signs in with one is told how many
  are left, and when the app's codes cannot be checked, that too.
- With its key the app is given the name of the help desk and the agent's e-mail address, no longer than these limits,
  cut at a whole character, so that they always fit the code to scan: the name 40 characters, and 120 as a web address
  writes it, where a letter other than a to z takes from 6 to 12; the e-mail address 362, written so too.
- A wrong code, at a sign-in or to ask for a change of two-step sign-in, is a failed sign-in of the agent's account,
  in the count of the browser it comes from, and of the address, and is held back by the limits below as a password
  is: past them the right one is refused too, without being checked, and counts as none of the 20 tries, which are of
  the sign-ins under way alone. A wrong code is counted for the agent from when it comes, whichever e-mail address
  they have then or later and whoever changes it, while a wrong password stays with the address it was typed for. A
  right code that removes two-step sign-in clears the account's failures of that count, wrong passwords and wrong
  codes; one that only begins a change clears none. A wrong code of an app being set up, or moved to, is none: the
  agent has its key already.
- The app's key is encrypted with the installation's key, and a recovery code is kept only as a hash. While the core has
  not the key that the app's was encrypted with, the app's codes are refused, saying so, which is no failure and none
  of the 20 tries; a recovery code is taken still. The step is never skipped for it. Two-step sign-in is set up, or
  moved to another app, only with the installation's key in use.
- A request with a session, an agent's or a requester's, or with a sign-in under way, that changes
  something is taken only from the installation's own pages: one that the browser says another site
  started is refused before anything is read or changed. A client that says nothing, as a command-line
  one, is taken.
- Signing out ends the product's session and, for a session opened through an identity provider
  that offers it, the provider's session too. A session that ends on its own ends only the
  product's.
- Repeated failed sign-ins, local or LDAP, are slowed and then refused for a while, per account and
  per address, before a directory's own lockout would trigger. The address is that of the
  connection; behind a reverse proxy it is taken from the forwarded headers only when the connection
  comes from a proxy the installation lists as trusted, so that a client cannot choose the address
  it is counted under. At most 5 passwords are checked per account within a window of 15 minutes,
  unless the installation says otherwise: the first at once, the next ones after 1, 2, 4 and 8
  seconds. From an address, which many people may share, the wait starts after 5 failures within the
  window, unless the installation says otherwise, and holds for the next four attempts. Attempts
  after those are refused, without checking the password, until a window has passed since the last
  failure. A refused attempt is answered the same way whether or not the account exists, and is not
  counted. A password that could not be checked is no failure, but an attempt whose client goes away
  while it waits is not checked and stays counted. Signing in clears the account's failures, not the
  address's, once it is completed: the right password with steps left is no failure, and clears none.
  The failures it clears are those of its own count, when the account has several.
  The account is what was typed in, trimmed and in lower case, whether
  or not an agent has it; a password for the directory counts also for the person it finds, by their
  stable identifier, so that their username and their e-mail share one count. An IPv6 address counts
  by its /64 network.
- A completed sign-in with a local password makes the browser a **known browser** of that agent, until 90
  days have passed since their last one there. An account's failed sign-ins have a count for each known
  browser of its agent and one for all other browsers, each with the limit above: so mistakes made elsewhere
  with an agent's e-mail do not hold them back where they always work, and a known browser past its limit
  holds back no other. The limit per address is one, whatever the browsers.
- What makes a browser known is a random mark in a cookie, of which the core keeps the hash; scripts of the
  page do not read it, and it goes only to the requests about an agent's own sign-in and session
  (`/api/session` and what is under it). The mark is no credential: the password and every other step are
  asked as anywhere. It is another one after each sign-in and after the agent changes their password there,
  which starts no 90 days anew; none is given by a sign-in with steps left or one through the identity
  provider. It ends when the agent's password changes or is removed, whoever does it, unless the agent
  changes it in that same browser, when their two-step sign-in is reset and when the agent is deactivated.
- Agents who share a browser have a mark each there, the ten who signed in last. An agent has at most fifty
  known browsers: one more ends first those signed in from only once, the oldest first, then the others in
  the same order. A browser without a mark, or with one of another agent, one that has ended or one made
  up, counts with those never used. An attempt that fails, or that is refused, is answered the same way,
  and as quickly, whichever it was and whether or not the account exists.
- A password for the directory has one count per person for all browsers, known or not, so that the
  directory's own lockout is not reached.
- An agent who changes their own password gives the current one, under the same limits and the same
  count as signing in with it: a wrong one is a failed sign-in of the agent's account, failed
  sign-ins hold back the change too, and past the limit the change is refused, also with the right
  one, for as long as a sign-in is. The right one changes the password, clears the account's
  wrong passwords of that count and ends the agent's other sessions. The current password clears no wrong codes of
  two-step sign-in, here or wherever else it is asked in a session: it says nothing of the app. Nor does another
  e-mail address. A change refused for another reason (no local
  password, a new password the product does not accept, a session that has ended meanwhile) is no
  failure.
- A password set for an agent from now on, by themselves, by another agent or from the command line, has 12
  to 128 characters and is not easily guessed. It is refused, saying why, when a library that estimates how
  easily a password is guessed, with its own lists of common passwords and words, mostly English ones, does
  not give its first 32 characters its highest score; when it contains the agent's name or what comes
  before the `@` of their e-mail address, whole or a part of four letters or more, or the whole address; and
  when it contains the help desk's name, which is that of its own organization and the one it writes with.
  Capitals, accents and the signs between the words of a name make no difference; a name of three letters
  counts only as a word of its own, and a shorter one is not looked for. Nothing asks for signs or
  capitals: a long phrase of ordinary words is taken. No request leaves the core for this. The passwords
  the core generates are always taken, and those there already go on working.
- Agents' passwords are checked and hashed apart from the threads that serve requests, a few at a time:
  the others wait for their turn, and none is refused for it. A password checked for an account that does
  not exist, or that has none, takes the same time and the same turn. One that was changed while it was
  being checked opens no session. Whoever adds an agent or resets a password must still be signed in and
  allowed to when its turn has come.
- Unlinking an agent's identity or removing their local password follows the rules for acting on
  an agent above, and is done by another agent: nobody changes how they sign in themselves.
  Neither leaves an agent without a sure way to sign in: an identity is unlinked only from an
  agent with a local password, and a local password is removed only from an agent linked to the
  identity provider configured now. Unlinking ends the sessions opened through the identity
  provider; removing the local password ends the sessions opened with it.

## The installation's key

- The secrets of agents' authenticator apps, which the core has to read back to check a code, are encrypted
  with the installation's key. The key comes with the deployment and is never in the database, nor in a dump
  of it, and no log line, answer or error holds it.
- A secret is encrypted for whom it belongs to and for what it is: moved to somebody else, used for something
  else or changed, it is not read.
- The first key an installation is given is the one it uses. The database has a value derived from it, which
  tells whether a core has the same one and from which the key cannot be found.
- A core starts also without a key, or with one that is not the one in use. It says which of the two, and what
  to do, in its log, in Administration and on the command line, and everything that needs no key goes on. It
  encrypts nothing until it has the key in use, so that no installation has secrets of two keys by mistake.
- What is not 64 hexadecimal digits is not a key, and the core does not start with it: the message says what
  is expected, never what was given.
- Another key takes the place of the one in use only when whoever runs the core says so, from the command line,
  with an entry of security. What was encrypted with the one before is not read any more.
- How the key is can be read by who may see the state of mail and sign-in, with access to all customers.

## Security record

- There is one record, the activity record, and each of its entries is of one category: security,
  configuration, tickets or operation. The security record is the category security; the rules here hold
  for every entry unless they name a category. The entries from before there were categories are security.
- Every kind of entry has one category and one severity (critical, error, warning, notice, informational),
  the same for all its entries.
- Every change to a setting of the installation has an entry of configuration, unless it is one of security
  below: SLAs (made, renamed, edited, made the default, retired) and what the installation says for all of
  them, the inbox time limit, how many new tickets one address opens by e-mail within an hour, topics (added,
  renamed, moved, shown to requesters or hidden, retired, brought back), asset kinds (added, edited), the order of
  the add-ons for live details, and an add-on's
  display name, which the add-on gives itself: the entry says that the add-on did it.
- Every change to customers, requesters, sites, assets and services has one too, whoever makes it. Of
  customers: added, edited (the choice of the SLA and the thresholds of their own included), a mail domain
  or an external reference added or removed, offboarded, brought back. Anonymising one is of security. Of requesters: added, edited, an
  address added or removed, made a key requester or no longer one, another merged into them, moved to
  another customer, departed, brought back. Of sites: added, edited, retired. Of assets: added, edited,
  retired, linked into another, an add-on linked by an accepted link proposal, a link proposal discarded. Of
  services: added, edited, retired, used by a customer or no longer, running on an asset or no longer.
- These entries have what they tell of by its internal identifier alone, and the names of the fields that
  changed or, of a new customer, that were given: never what a field says, nor a name. A requester or an
  asset moved, linked or merged has the other customer, requester or asset by identifier too, and an address
  that passes from a departed requester says from whom. Whoever reads the record is told the name of each as
  it is now, the customer it is of and whether it was offboarded, retired, departed or merged since; one
  merged is named as the one who remains.
- What follows from such a change by the rules here has no entry of its own: the assets that a requester who
  departs or moves no longer holds, and their being a key requester; the one who remains being made a key
  requester when one is merged into them; the site that nobody is at once it is retired; the link proposals
  discarded as an asset is linked into another; the services that the help desk's own organization uses from
  the start, since it uses them all.
- The language a requester chooses for the portal has no entry either, nor has the one their first sign-in
  gives them: it is their own choice, which no page of the help desk shows.
- An import has one entry, with how many customers, sites, requesters and assets it added and edited; a
  preview and an import that changes nothing have none.
- What an add-on does to its assets has one entry for each run, with how many it added, edited, retired,
  brought back and unlinked, and from when to when. A run is over once the add-on has sent no asset for 30
  seconds, and has its entry after an hour even if it goes on. An asset sent as it is already is no change,
  but the run goes on. The count is kept with the changes: a restart loses none.
- A requester whom the core makes, for an incoming e-mail or at a first sign-in to the portal, is made by
  the core: the entry says for which, and has no address, which would be the requester's. When work on a
  ticket or on a message in the inbox makes, names or moves a requester, the agent who does it has the entry
  of that; what is done to the ticket has entries of its own only while the work on tickets is recorded.
- The work on tickets has entries of tickets only while the help desk has it recorded, which it has not in a
  new installation nor after an upgrade. While it is off that work leaves nothing in the record nor in what
  waits for the syslog server. While it is on, one entry is there for each ticket opened, each change of state,
  waiting reason, priority, topic, assignee and customer, each reply sent, to however many people, and each
  note added, whoever does it: an agent, an add-on, a received message or the command line. A change
  of many tickets has one for each. Announcements, drafts, and the assets, services and parents of a ticket
  have none.
- An entry of tickets is written with what it tells of, from where the ticket's history is written: a change
  that the history has is in both, at the same instant, by the same agent or add-on and with the same values.
  It names the ticket by its number, agents and topics as every entry does, a customer by its internal
  identifier, and an add-on by the name it is registered with. Of a received message it says only that it was
  one. It has no network address, and does not go to the core's own log. The entries of one act are in the
  order they were written.
- Only an agent with the Administrator role turns the recording on, once they confirm having read what it
  does: it shows each agent's work act by act, whoever reads the record or the syslog server sees it, and rules
  on monitoring at work may ask for more, which the help desk checks with its own adviser. The same agents turn
  it off. Both have an entry of security, and neither changes which categories the syslog server is sent. The
  work on tickets under way as it is switched, and another change of the settings, are waited for, less than
  two seconds in all: if that is not enough, nothing changes, and they try again.
  Turned off, the entries there are stay until their retention time ends.
- Every agent can read whether the work on tickets is recorded, and since when. A ticket's history and the
  figures per agent do not depend on it.
- The names a help desk gives to its SLAs, topics and asset kinds, and add-ons to themselves, are in these
  entries, with the times, the days and the thresholds. Never in any entry: a password, a token or a secret, a
  text or a title of a ticket, a message or a note, the name or an address of a requester, nor the values of
  a customer's or a requester's record.
- The core keeps an entry for each sign-in of an agent, with whether it used a local password or the
  identity provider, for each failed one, for each sign-out, and for each change of how long the
  record itself is kept and of the syslog server it is sent to. A session that ends on its own is no
  sign-out. Requesters' sign-ins to the portal are no part of it. The record starts empty: nothing from
  before the upgrade that brings it is in it.
- A sign-in with steps left has its entry when the session opens, after those of the recovery code used and of the
  password chosen in it; the right password before has none.
- Two-step sign-in set up, moved to another app, given new recovery codes, removed by the agent or reset by someone else
  has an entry, and so have a wrong code, which nobody known gave for the agent whose password was right, unless it was
  given in their session, and a recovery code used, with how many are left. A code refused because it could not be
  checked has none. No entry has a code or the app's key, nor has the core's log.
- A link to choose a new password has an entry once it is made for an agent, as asked for by nobody known, and so
  has the password chosen with it, by the agent. A request that sends none has no entry, so that nothing is kept of
  an address no agent has.
- A failed sign-in is a wrong password, an account with no local password or deactivated, a wrong
  current password when an agent changes theirs or sets up two-step sign-in, a wrong code of two-step
  sign-in, which has the entry of its own above, or a person the identity provider names whom the help
  desk refuses. Three things are none: a password while local sign-in is off, which is not
  checked; a sign-in through the identity provider refused as it sets out, because too many from its
  address are under way; and a return from the identity provider that does not say who signed in,
  which anyone can make up.
- When the limits on failed sign-ins begin to refuse attempts for an account, an address or both, the
  first attempt refused has an entry, which says for which, and whether the browser was a known one of the
  account's agent; the next ones have none until the refusals end and others begin. Each count of an account
  has refusals of its own.
- Every change to agents, roles and customer access has an entry, whoever makes it and also from the
  command line. For agents: added, name or e-mail address edited, another role, customer access,
  password changed by themselves, chosen with a link, reset by someone else or removed, identity linked or unlinked,
  deactivated and reactivated. For roles: created, renamed, permissions, made the default, removed.
  For new agents: their customer access.
- One entry is one kind of change. What is asked for at once and is of two kinds has two entries: a
  role given a new name and other permissions, or an agent given the Administrator role who had a
  list of customers and now has access to all. An agent's name and e-mail address are one kind. A
  first sign-in through the identity provider that makes an agent has one for the agent added, one
  for the identity linked and one for the sign-in; the core makes the first two, and the edit when
  the provider gives another name or address, from the address of the sign-in.
- Every change to add-ons and to how people sign in has an entry too, and so has figures per agent
  turned on or off, beside its own record (see Statistics). For add-ons: registered, switched on or
  off, given another URL, issued a new token and event secret, and a token that has ended, which the core records
  once, by itself, also when the add-on does not call. For how people sign in: local sign-in
  and the portal's e-mail link switched on or off.
- The core itself never switches local sign-in or the e-mail link. When it starts while one is
  off, it ends the sessions still open that were opened that way: the entry says that the core did it
  and how many ended, not counting those that had ended on their own. Asking the command line to switch
  off what is off already does the same, and the entry says that the command line did it. When none
  ends there is no entry.
- The entries of operation tell how the product runs, and the core writes them. Its start, its stop and
  another version of it have one, with the migrations applied. A core that ended without stopping is told by
  the next one, with when it was last at work: at its start, or at most two minutes later, as until then it
  may be another core at work beside it; once for each, also if it was only held still and goes on. When a core
  was last at work goes by the database's clock. A new help desk is no upgrade.
- A fault is something that does not work for longer than a moment: reading mail, sending it, an add-on,
  the syslog server, the database. It begins with the third failed attempt in a row, once 15 seconds have
  passed since the first, and ends with the first that works; it has one entry when it begins and one when
  it ends, whatever the attempts in between, the restarts and the cores at work. Reading mail has it at
  once when the file of `HD_MAIL_CA_FILE` cannot be read, as the core does not try again until it starts.
  Both say since when it failed, which is the first failed attempt; the last also says how long it lasted,
  so it stands alone when the first has ended with its retention time. What fails for less leaves no entry.
  A fault also ends, and its entry says so, when what it is of is no longer there: an add-on switched off,
  a syslog server removed, mail no longer set up. That of the syslog server ends when all that waited has
  arrived, or when nothing waits any more.
- An add-on has a fault when it does not answer: one that answers with a refusal has none, nor has one that is
  switched off. Both the deliveries of its events and the reading of its assets' states say it, each counted
  apart, and any answer is one, an error too. An add-on that fails in both ways, or in one while the other
  works, has one fault, which ends when neither fails.
- Sending mail has a fault when the server cannot be reached or refuses the password, or when it takes the
  connection and no message: it refuses several to requesters in a row, or puts them off or drops them. A
  single address it does not take is none. An answer to a message ends a fault of the first sort, if the server
  takes the connection and the password; only a message sent ends one of the second.
- What failed is also looked at without anything to do, from its first failure, and that counts as any
  other attempt, so that a failure nobody comes back to is no beginning of a later fault. The core connects to
  the mail server once a minute, but every 30 minutes, and as it starts, when it refuses the password, as many
  tries can lock the account; not when it only takes no message, which a connection cannot tell. It asks an
  add-on for its assets' states once a minute: that says nothing of its events while some wait, which are
  tried again within 5 minutes, and is enough once none does.
- An entry of a fault has its reason from a fixed list, never the words of a server or a library: no entry
  of operation holds a password, a token, a URL, the name or the address of a person. A setting is there by
  its name, without its value.
- While the database cannot be reached nothing is recorded, and the core's log says so; the two entries of
  that fault are written once it is back, the first with the time it began.
- Administration says that reading mail, sending it, an add-on or the syslog server does not work exactly
  while the record has that fault open.
- Entries that end with their retention time and events that end undelivered have an entry of operation that
  says how many: at most one a day, and one a day for each add-on. The removal of such entries themselves is
  not counted.
- A setting that a function of the product needs has an entry when the core first starts without it, and one
  when it is given, but none when it is only no longer needed: `HD_IMAP_URL`, `HD_SMTP_URL`, `HD_MAIL_FROM`,
  `HD_PUBLIC_URL`, `HD_INSTALLATION_KEY`, and `HD_TRUSTED_PROXIES` when the public URL is `https://`.
- When the core first starts with an installation's key that is not the one in use there is an entry, and one
  when it starts with the right one again. None has anything of a key.
- No other way of changing what an agent or an add-on may do, a setting, or a customer, a requester, a site,
  an asset or a service, is there without its entry: a route of the API or a command that has none is listed
  in the tests, with why it needs none.
- What changes nothing has no entry, such as a role given to an agent who has it, the same closed days in
  another order, or the display name an add-on has already. An SLA edited to what it says already has a new
  version (see SLAs) and no entry. A password or an add-on's secrets set are always a change.
- A passage removed from a message or a note has one entry of security, however many copies it went from:
  who, when, the ticket by its number, the message or the note by its internal identifier and the other
  tickets whose messages or notes lost it. Never the passage, nor where it was in the text.
- Every copy of a person's data that is made leaves an entry, also from the command line: who, when and the requester's
  internal identifier. It is written as that of the other exports, before any of the file goes out.
- Every export that agents make leaves an entry, whoever makes it: that of the statistics, as a CSV
  file or as a PDF, the report for the customer included, and that of the record itself. It says the
  days the export covers and what it was asked for with: a customer by its internal identifier only,
  as every entry has them (so would a requester or a ticket be, by identifier or number), agents,
  roles and topics also by their name of that moment. One of the statistics also says which customers
  the agent had access to, all or by internal identifier, unless it is filtered on one of them. The
  entry is written when the file is ready and before any of it goes out: when it cannot be written, no
  file does, and one that is refused has no entry. A file that then does not reach the agent has its
  entry all the same. For a PDF, which the browser prints, the page asks for the entry once it has
  read every tab, and opens no print dialog without it. The core does not see what the browser's own
  print command prints, which has no entry.
- An entry of a change says what changed only, with the values before and after; what is added, created or
  removed has all there was of it. A topic is named by its place in the list, in English; one retired has
  those under it that were retired with it, the first 20 of the list, and how many they are in all. An entry
  of a password says only whether the agent had one before and after, and one of an identity which identity
  providers the agent is linked to, by issuer, without the provider's identifier of the person. A new token
  and a new event secret are said to be issued, with the token's end if it has one and nothing else of them. An
  add-on's URL is there without the user name, password, query and fragment it may hold: when only those change,
  the entry has the same URL before and after. Nothing is there of one with an `@` after its host, where a part of
  a password written wrong may be; the core takes no such URL.
- An entry holds a customer, a requester, a site, an asset or a service by its internal identifier, and so
  does its line in the core's own log: the name is looked up as the entry is read, so it is the name of that
  day, and what is no longer there has none. Entries never change, while a name may.
- An entry holds its category, its kind, its time by the core's clock, who did it (an agent, the command line,
  the core by itself, an add-on, which is the one the entry concerns unless it has its name, a received
  message, or nobody known), the address the request came from, what it concerns, and the values before and
  after a change. The names of agents and roles are those of that moment, whatever becomes of who has them,
  and those from before the change when it is a new name. Whoever fails to sign in is nobody known, and the
  entry concerns the account they tried, deactivated agents' too; an account that no agent has is recorded as
  unknown, without what was typed or what the identity provider said. No entry ever holds a password, a token
  or a secret.
- An entry holds at most the first 255 characters of a name, an address, an issuer or an add-on's
  URL, and `…` when there are more.
- An entry is written together with what it tells of: when it cannot be written, there is no
  sign-in, no sign-out and no change, from the command line either, and a change that is refused or
  fails has no entry. A failed sign-in stays counted by the limits even then. What a sign-in, a
  sign-out or a change has begun is done to its end, with its entry, also when whoever asked does
  not wait for the answer; a core that stops waits a few seconds for what is left, and no longer. A
  failed sign-in is answered the same way, and as quickly, whether or not the account exists.
- Nobody changes an entry, and the record cannot be switched off, but for the work on tickets. It is
  read and exported in Administration by an agent whose role allows it and who has access to all
  customers. Only the Administrator role allows it until it is given to another one.
- The record is filtered by period, by who acted, by whom or what an entry concerns, by category, by severity
  (that one alone) and by kind, all together. The period is of whole days of the installation's time zone,
  both ends included, and may be open on either. Who acted is one agent, any agent, the command line, the
  core, an add-on, a received message or nobody known. Agents and roles are chosen by the name they have now,
  deactivated and removed ones too, and filtered on by identifier, so also when they were called something
  else.
- An export of the record has every entry of the filters, not only those the page shows, under the
  limits and the rules of the other exports: its size, its turns, how long it may take, and texts that
  a spreadsheet would take for a formula (see Statistics). It names a customer in the
  values as it is called when the file is made, and one that is no longer there by its identifier; what an
  entry concerns, when the entry has no name of it, and a requester, a site, an asset or a service in the
  values are there by identifier. Among the values of a change, a
  text that could be read as more than one, or as a word of the API, is in quotation marks. It does
  not have its own entry.
- An entry is kept for its retention time and then removed by the core, for good. Those of security have a
  time of their own, 12 months unless changed, from 6 to 120; those of the other categories share another, 3
  months unless changed, from 1 to 24. Each time removes its own entries only. The months are the calendar's,
  by UTC: an entry's time passes on the same day and hour that many months later, or on the last day of a
  month that has no such day, so that one of 31 August kept for 6 months goes on 28 February, or on the 29th.
  The core removes the entries within about a minute, the oldest of each category first, a few hundred at a
  time and one core at a time; what stops it leaves the others for later.
- Whatever writes to the database, it refuses to change an entry, or to delete one whose time has not
  passed. It judges by its own clock and by the retention time it holds for the entry's category, which it
  keeps within the limits. An entry goes once its time has passed by the core's clock and by the database's.
- Whoever reads the record reads its retention times, and only an agent with the Administrator role
  changes them, in Administration. To shorten one they confirm how many entries that removes; when it
  removes more by then, or nothing was confirmed, nothing changes and they are told how many. A longer
  time takes no confirmation, and brings back nothing. The change has an entry, with the time before and
  after; setting the same retention time changes nothing and has no entry.
- Each entry goes to the core's own log too, but for those of tickets. That of a change made with an `hd`
  command goes to the command's standard error, as all it logs.
- The entries are also sent to one syslog server, if one is set up: as RFC 5424 messages over TLS (RFC
  5425), with the entry as structured data. They go over plain TCP (RFC 6587) only when whoever sets the
  server up says that they know that the entries can be read on the way; the entry of the change has which of
  the two it is. Only an agent with the Administrator role tries a server, sets it up, changes or removes it,
  in Administration, and whoever reads the record sees it. Setting up, changing and
  removing each have an entry, with the server before and after and the authority of its certificate by
  fingerprint; setting the same server changes nothing and has none.
- The server's certificate must be for the name or the address the server is given by, and of a public
  authority or, when certificates of authorities are given with the server, of one of those and no
  other. A private key given in their place is refused, and nothing of it is kept.
- Trying a server sends it one test message, which is no entry, and saves nothing. The answer says that the
  server took it or gives one of a list of reasons, and nothing that the server sent, nor does the log. Each
  core tries two servers at a time, and refuses to try another until one ends.
- Entries less severe than the lowest severity chosen, which is informational unless changed, are not sent
  and do not wait: a change of it holds for the entries made from then on.
- The categories to send are chosen too, at least one: security, configuration and operation unless
  changed. Entries of a category not chosen are not sent and do not wait. When a category is left out, what
  still waits of it no longer does, but for the entry of a change of the server that it did not confirm; one
  chosen again is sent from then on. The entry of the change has the categories before and after and, for
  each one left out, how many of its entries waited at that moment and are not sent any more; one written at
  the same time as the change is not sent either, and may not be counted.
- Before a server is replaced, sent less or removed it is sent the entry of that change, whatever the lowest
  severity and the categories it is sent. It is replaced when it is reached or checked in any other way. It
  has 5 seconds: then the change goes ahead, and its entry says that the server did not confirm that it
  received it. Meanwhile any other change of the server is refused, and no connection is begun to send the
  entries that wait. An agent who is no longer an Administrator by then changes nothing.
- Forwarding starts with the entry of the setting up. When the server is changed, the entries that wait go to
  the new one, and so does the entry of the change if its lowest severity and its categories let it. A server
  that stays and will be sent less is sent it again until it confirms it, whatever its severity and category,
  and no more after that; also when it confirmed it but the entry in the record counts more or fewer entries
  that waited than the one it was told. When the server is removed no connection is begun any more, not for
  the entries that wait either, and a server set up later gets the entries from then on.
- Entries are sent in the order of the record, one core at a time, and wait while the server does not
  take them, whatever becomes of the core meanwhile. One committed after a later one was sent goes after
  it. An entry counts as sent once the server has closed the connection that carried it, after the core
  has; one that may not have arrived is sent again, so that a server may have an entry twice, with the
  same identifier. One that the server never takes holds back those after it: none is left out. No sign-in
  and no change but that of the server waits for any of this. An entry whose retention time passes before it
  was sent is removed as any other, and is not sent: these are counted, from the setting up of the server on.
- Whoever reads the record is told that entries are not arriving from the third attempt that fails, once 15
  seconds have passed since the first one did, with that time, how many entries wait and why the last attempt
  failed, until none waits any more.
- An entry too long for one message goes in several, numbered, that together have all of it: none is cut.

## Tickets

- A ticket has a priority: low, normal (the default), high or urgent. Agents who work tickets change
  the priority of a ticket that is not closed, and may give one to a ticket they open by hand; a
  ticket another agent opens by hand is normal.
- A ticket has an origin, set as it is opened and never changed: mail, the portal, an add-on, or
  an agent who opened it by hand. A ticket an agent opens from a message in the inbox comes from
  mail ([ADR 0020](adr/0020-waiting-needs-a-reason-and-the-core-keeps-each-ticket-s-history.md)).
  A ticket that follows a closed one has the origin of the way it came, not that of the closed
  ticket. At the upgrade the tickets there are take it from what opened them: an add-on, else a
  message written in the portal, else a message received by mail, else an agent. One an agent
  opened by hand counts as from mail only if an older message with the very title of the ticket
  was attached to it from the inbox. The ticket list and the ticket itself say the origin, which
  only agents read there.

- Every ticket belongs to exactly one customer; the requester is optional (planned work, monitoring
  alerts) and, when present, belongs to that customer.
- A reply on a ticket with a requester goes to the requester; on a ticket without one, it goes to
  every key requester of the ticket's customer, and the ticket stays without a requester. A ticket
  with neither cannot be replied to. A reply goes through the outbox and moves the ticket to the
  state the agent picks: waiting, unless the agent says otherwise. A reply that leaves the ticket
  waiting gives it the reason waiting for the customer.
- What an agent writes on a ticket and has not sent yet is kept as their draft, one per agent and
  ticket, until they send it as a reply or a note; it survives leaving the page.
- A closed ticket changes no more: no state change, no assignee change, no reply, no message
  attached from the inbox. Agents can still add internal notes to it, and a passage can still be removed
  from what is written on it (see "Removing a passage").
- A closed ticket is anonymised, with its requester or by itself once its retention time has passed: its texts
  go for good, and nothing is added to it any more (see "Anonymising").
- Opening a ticket from an inbox message makes the sender its requester, registered with the
  ticket's customer if new, with the name the message carries; a sender who is already a requester of another customer is refused.
- A ticket links zero or more assets of its own customer and zero or more services its customer
  uses, at any time.
- A ticket has at most one topic, at any level of the list; it is optional, except when a
  requester opens the ticket in the portal. Agents who work tickets set and change it, except on
  a closed ticket, and agents who open tickets by hand may give it as they open one; add-ons do
  not set it for now.
- A ticket's states are open, waiting, resolved (a reply from the requester reopens it, an automatic
  message does not) and closed (final; a new message opens a new ticket). A message on a closed
  ticket, by e-mail or written in the portal, opens a ticket of its sender's that follows the closed
  one. A message on a closed ticket that waits in the inbox instead (automatic, its sender
  unidentified, or a requester who departed) makes the ticket an agent opens from it follow the
  closed one too, for whichever customer the agent opens it. The closed ticket is the one the
  message's mail headers lead to, as for a reply, judged as the new ticket is opened; the inbox says
  beforehand which one it is, judged as the inbox is read, and nothing when the ticket the message
  answers is not closed. Agents see on the new ticket which ticket it follows, and on the closed one
  every ticket that follows it, newest first; the closed ticket changes in nothing else, and the
  sender sees nothing of it. Tickets opened any other way follow none.
- An agent resolves a ticket only with its solution written: the reply sent to the requester with the
  change of state or, on a ticket with nobody to reply to (without a requester, or whose departed
  requester has no address left) or where the help desk sends no mail, an internal note written in the
  same change. Where a ticket without a requester has key requesters, a reply to them that resolves it
  is kept as such a note too. Spaces alone are no solution. Without one the ticket is not resolved and
  nothing changes, whatever asked for it: the ticket's page, a command, an Undo or the API. A ticket
  already resolved asks for no other solution; one reopened since does. Resolving takes the permission
  to work tickets, and where the solution is a reply also the one to reply; a parent whose solution is
  a note is resolved by an agent with access to all customers, as its notes are theirs to write.
- A help desk sends no mail while no address to send from is configured, and no reply can then be
  written: the requester does not receive the solution, and the ticket's page says so to the agent.
  A mail server that is not set, or does not answer, is another matter: the reply is written, and waits
  to be sent. Once sending mail is configured the tickets resolved before stay so, their notes are never
  sent, and the next solution to a requester is a reply.
- Only a resolved ticket is closed, however it was resolved: an open or a waiting one is resolved
  first, and one reopened is resolved again. Tickets closed from another state before this rule, and
  those resolved with nothing written, stay as they are. So do those closed, from whatever state the
  restored backup had them in, to anonymise somebody again (see "Anonymising").
- An add-on resolves the tickets it opened without a text, as nobody asked and its own notes say what
  happened; an agent then closes them.
- A ticket is waiting only with a waiting reason, and has one only while it waits. The reasons
  are a fixed list of the product, not the help desk's to extend: waiting for the customer,
  waiting for a supplier or another third party, an intervention agreed for a date. The last has
  its date, which is required and not in the past, by the installation's time zone: today is not
  past. The others have none. Agents change the reason, or the date, while the ticket waits, and it
  waits since when it did. Such a change can be asked for only if the ticket still waits, as the bench
  always asks: it is then refused on a ticket that a message, or anyone else, took out of Waiting
  meanwhile, a closed one too, and never puts it back there. A reply that leaves the ticket waiting
  makes it wait for the customer, whatever it waited for before. A requester's message
  reopens a waiting ticket whatever the reason
  ([ADR 0020](adr/0020-waiting-needs-a-reason-and-the-core-keeps-each-ticket-s-history.md)).
- No ticket changes state by itself: one waiting for an intervention agreed for a date stays waiting
  on that day and after it, its solution time stopped, until an agent changes it or a requester's
  message reopens it. The date has passed from the day after it, by the installation's time zone. So
  that the ticket is not forgotten, agents read on it and on its row that the date is today, and then
  that it has passed, and those whose date has passed come first among the waiting ones (see the order
  of the bench below). A later date or another reason takes that away, and such a change, as any
  other away from a date that has passed, is not undone, as that date could not be given again.
  While the core does not know the time zone no date is said to have come. Add-ons are told nothing
  as a date passes, and requesters go on reading the date in the portal, which does not say that it
  has passed.
- A ticket that is waiting when an installation upgrades is waiting for the customer. The changes
  to Waiting made before then stay in its history without a reason, as none was asked for.
- A ticket keeps since when it is the turn its state says. On an open ticket the help desk owes
  the next step since the last of its opening, its return to Open and the last message received
  on it. An agent's reply or note does not change that, nor does an automatic message that joined
  the ticket by itself; a message an agent attaches from the inbox counts from when the help desk
  received it. A waiting ticket keeps since when it waits, a resolved or closed one when it was
  resolved or closed. At the upgrade the tickets there are take it from the changes of state
  recorded for add-ons and from the messages received. One whose last change of state is older
  than that record has when it last changed in any way, if it is waiting, resolved or closed, and
  the last of its opening and the last message received, if it is open.
- The ticket list and the ticket itself say the same turn and the same sites, which only agents
  read there.
- Agents read the ticket list in pages of at most 200 tickets, the last changed first or by whose
  turn it is, which is the order of the bench: open tickets by the longest wait, then waiting ones,
  first those whose agreed date has passed, the earliest date first and of one date the longest
  wait, then the others by the longest wait, then resolved ones by the latest, then closed ones by
  the latest. Which dates have passed is told by the day the reading began on, on every page of it:
  a day that ends between two pages moves no ticket. Every page is narrowed to the agent's customer
  access and to the filters asked with it, whatever the page before was. A ticket that does not
  change while the list is read comes once.
- The Open tickets assigned to the agent, which the bench tells them, are counted whole, not up to
  a page, and within their customer access: a ticket still assigned to them of a customer they no
  longer reach does not count.
- Read one state at a time in the order of the bench, as the bench reads it, the open tickets and
  the waiting ones are read forwards: a turn that changes moves its ticket further on, never back,
  and so does a change of the waiting reason or of the agreed date, so that no ticket already among
  them is missed. Only an agreed date that passes moves its ticket back, among the first of the
  waiting ones, and not in a reading under way: it is there when they are read again from the first
  page. A ticket whose turn starts now, by a change of state or a message just received, is last
  among them, further on than any page read, and comes again if it was read already. An open ticket
  an agent attaches a message to from the inbox counts from when the message was received, if that
  is later than its turn: it stays where it is or moves further on, and need not be last nor come
  again. Attached to a waiting or resolved ticket, the message reopens it, which counts from now as
  any return to Open.
- A ticket that joins what is being read with its turn as it was can be behind the place already
  read: for instance one assigned to the agent, moved to the customer, of a customer added to the
  agent's customer access, or given the topic, the site or the asset asked for. So can one whose
  change is saved only after the page was read. It is there when the tickets are read again from
  the first page. Among the resolved and the closed ones a ticket resolved or closed meanwhile is first: it
  is on the first page when that is read again.
- Read whole in the order of the bench, across the states, the list misses a ticket that moves
  back to a group already read: one opened or returned to Open once the reading is past the open
  tickets, and one that goes from Resolved back to Waiting once it is past the waiting ones. Read
  the last changed first, it misses every ticket not read yet that changes, which moves to the
  start. Such a ticket is there when the list is read again from its first page; one that moves
  further on comes again there, as it is then. A change that is saved only after a page was read
  can be missed in the same way, as it counts from before: from when it was made in the order of
  the bench, from when it began among the last changed.
- The core keeps the history of every ticket: each change of its state, of its priority and of its
  assignee, and each move to another customer, with its time and who or what made it (an agent, a
  received message or an add-on), and, for a change to Waiting, the reason and its date. Two changes can have no
  maker, both from the command line: an assignee lost as the agent was deactivated, and a ticket closed to anonymise
  somebody again after a restore.
  Another reason or date while the ticket waits is a change of its own there, with both the old and
  the new; add-ons are told of none, as the ticket's state is the same. The history lasts
  as long as the ticket, and nobody changes or deletes it. It is apart from the events stored for
  add-ons, and is filled at the upgrade from the changes of state they recorded; changes of
  priority, moves and changes of assignee made before the upgrade are not known. Who a ticket was
  assigned to then is known only from its first change of assignee after it, which says from whom.
- A change of assignee is in the history from whom to whom, nobody being one of the two when the ticket
  had no assignee or is left with none. A ticket also loses its assignee by another change: the agent
  is deactivated, loses the ticket's customer from their customer access, or has no access to the
  customer the ticket moves to. The history then says which of the three it was, and names who made that
  change; an agent deactivated from the command line leaves nobody to name, and nobody is. A move that
  takes the assignee off is two changes at one instant, the move first. A ticket is opened with no
  assignee, so that one assigned as it is opened has that in its history. Statistics count none of
  these changes: a ticket counts for the assignee it has.
- Every agent who can read a ticket reads its history, newest first; requesters and add-ons do not.
  What changes nothing, such as a ticket given the priority or the assignee it has, is not in it, and
  nor is the opening, which the ticket itself says. An agent who changes the assignee of a ticket that
  got another one meanwhile is refused, and reads it again first.
- When a ticket was opened, when a message or a note was written on it and the instants of its
  history and of its turn are of the core's own clock, not of the database's. They never go back on
  a ticket: what a core whose clock is behind another's writes on it or changes comes just after the
  last thing there is, the announcements a child lists of its parent included. An announcement comes
  after the last thing on the parent, not on each child. When a ticket was last changed, in any way,
  is still of the database's clock: a new ticket was never changed before its opening, but one
  changed soon after can read so, while the core's clock is ahead.
- A ticket that is not closed can be moved to another customer. Linked assets and services that do
  not fit the new customer are unlinked after a warning, and the agent either moves the requester
  too or removes the requester from the ticket. Moving the requester means the requester was
  identified with the wrong customer, so all of the requester's tickets move with them, closed ones
  included, and so do the messages they wrote that are held back in the inbox. One that came while its
  address was nobody's stays with the customer that has the mail domain, unless the requester is the
  only one who ever had the address and has it again. No ticket is ever left breaking the rules above.
- A parent ticket belongs to the help desk's own organization; its children keep their own customer
  and requester. Resolving the children of a parent sends a message to each child's requester and to
  the key requesters of each child's customer, each person once, and resolves every child that is open
  or waiting; the parent itself is resolved separately. The message is the solution of each child, and
  its first reply when it had none, also on a child whose requester was sent it on another child: it
  is kept there too, and says on which ticket it was sent. A child with nobody to reply to keeps it as
  an internal note. Where the help desk sends no mail nobody is written to, and every child keeps it
  as an internal note: it then takes the permission to work tickets and not the one to reply. The
  agent asks for the message or for the note, as the help desk is when they write it; when it is the
  other way by then, they are refused and nothing changes. Before that, at any time and as often as
  needed, an agent who can reply to requesters sends an announcement from a parent that is not closed:
  it goes to the key requesters of its children's customers and of the customers that use the services
  the parent links. Apart from a ticket that follows a closed one of another customer's (see above),
  this is the only link between tickets of different customers. Parents are one level deep, a parent
  stays with the help desk's own organization, and closed tickets are neither attached nor detached.

## Removing a passage

Decided in [ADR 0022](adr/0022-personal-data-is-anonymised-not-deleted-and-the-texts-go-with-it.md).

- An agent who manages personal data and has access to all customers removes a passage, such as a password,
  from a message received or sent, a message written in the portal or an internal note, on a ticket in any
  state. It cannot be undone. An announcement stays as it was sent, and no title or subject is changed.
- In its place there is a mark, which everyone reads as "[removed]" in their language. It is kept as a
  mark and not as a word: the same word written by someone, in an e-mail or in the product, is theirs, and
  the API says where the marks of a text are.
- The passage goes from every copy the core keeps, at once or not at all. It is looked for on the ticket, on
  those that follow it and those it follows, one after the other, on the tickets that have a copy of the
  same text, and in the messages of the inbox that answer them. It goes from the same text kept once for
  each person a reply went to, or on each child resolved together; from the other messages and notes there
  that quote it; from the agents' drafts and the add-ons' proposals there, their reasons included, wherever
  they have the same words; from the events add-ons have not received yet; and from a reply that waits to be
  sent, which goes out with the mark.
- A text quotes the passage when it repeats it with what is around it, at least 20 characters in all, or, on
  a quoted line, all there is around a shorter one. The same words written apart in a message or a note
  stay, as they may be about something else, and whoever removes is told on which tickets and where they
  are, or that they are in the inbox. A discarded message, which nobody reads any more, loses them too.
  The text of an e-mail that is only HTML may join words that are apart on its page, as those of two cells:
  they are told there in the same way, also when the original is gone and they may be part of a longer word,
  and nothing takes a part of a word by itself.
- A passage selected over an earlier mark is looked for whole, also where a text quotes the mark as a word,
  and by the words on each side of the mark, those of at least 4 characters also where they are written
  apart. Accents are the same however they are encoded; capitals are not the same as small letters.
- Nothing can be changed in the original of an e-mail received when originals were still stored, which goes
  whole, with its attachments, when the passage goes from the message's text. When that text keeps the same
  words, and whoever removes is told, the original stays too, until they are removed from there. When the text
  does not have them, the original goes if they can be read in it: in its texts, in what its HTML shows, or in a
  link or the words that describe a picture; how the HTML is written, as its styles and sizes, does not count.
  The message stays as the ticket shows it. Nothing in the product reads an original.
- What has left stays as it was: an e-mail already sent, a message an add-on already received, a backup. An
  e-mail that comes later and quotes the passage brings it again.
- The ticket stays as it was: its state, deadlines, instants and history do not change. The activity record
  has one entry (see "Security record").
- A passage is refused, and nothing changes, when the text does not have it there any more, as someone else
  removed one meanwhile.
- Each ticket counts the removals that looked at it. A reply, a note, a draft, an announcement or a solution
  for the children says the count there was when it was begun, and is refused when it has grown, as the text
  may have the passage still: the agent reads it again first. One that does not say it, as a script's may
  not, is taken as written after. What an agent has typed is not lost for that: it stays in front of them
  where it can, and is not saved again until they change it or send it.

## A copy of a person's data

Decided in [ADR 0022](adr/0022-personal-data-is-anonymised-not-deleted-and-the-texts-go-with-it.md).

- An agent who manages personal data and has access to all customers exports what is kept about a requester from the
  requester's page, and whoever runs the help desk from the command line (`hd requester export`): one file, to be given
  to the person. Whether the agent may do it is asked again once the file is made.
- It has a page that a person reads and the same for a program, in the language the requester chose in the portal or,
  without one, in that of who asks. The page loads nothing and runs nothing, and what somebody wrote is there as text.
- It has who they are, as it is kept: name, phone numbers, job title, customer, site, every address with when it was
  theirs, whether they are a key requester, and how and when they signed in to the portal.
- It has their tickets, all of them, with what the portal shows them of each, by the portal's own rules (see "Portal"),
  and with no more than their own tickets for a key requester too. A parent ticket is never there.
- Whose a message is goes by who had its address when it was written, as in anonymising, where the portal goes by who
  has it now: what they wrote, and the replies sent to them, stay theirs once the address was removed or passed to
  somebody else, and nothing that somebody of another customer wrote while the address was theirs is there. What a
  colleague wrote on this requester's own tickets is there as the portal shows it. Where nobody knows who had an address
  then, there is what the portal shows.
- It has the other messages known to be theirs, by the rule that anonymising follows, such as on the tickets of others
  or in the inbox: with the ticket's number, and neither its title nor the messages of others there. Their own are as
  they wrote them, and can quote somebody else's: whoever exports them reads them first. One that may be somebody
  else's is not there.
- It has the announcements they were a recipient of, with the address each was sent to, those of whoever was merged into
  them too.
- The internal notes about them and on their tickets, parents included, are in a file apart, whose name and first lines
  say to check it before it is sent. The others do not mention it. Without notes there is no such file.
- A removed passage reads as removed and an anonymised ticket as anonymised, with since when.
- A requester who departed is exported, and one who is anonymised is not, as nothing that says who they were is kept. One
  of a customer being anonymised is not either: part of it is gone already. The refusal says why.
- Two lists in the code, in a test, say what is in the file and what is not, with why: one of the columns whose text can
  tell who a requester is or what was written on their tickets, those that anonymising empties; the other of the columns
  that refer to a requester, by a foreign key or by the name `requester_id`. The build fails when a column of either kind is in neither. Not in the file are agents'
  drafts and add-ons' proposals, the second copies of a message, what signs them in, the identifiers of e-mails, the
  original of an e-mail, where a reply was sent, and the assets they hold, which are their customer's.
- It takes its turn with the other exports and is held to their limits (see "Statistics"); the command line makes larger
  ones. A file that would be larger, or takes too long, is refused and never cut.

## Anonymising

Decided in [ADR 0022](adr/0022-personal-data-is-anonymised-not-deleted-and-the-texts-go-with-it.md).

- An agent who manages personal data and has access to all customers anonymises a requester from the
  requester's page, and whoever runs the help desk from the command line (`hd requester anonymise`). Both show
  first whom and what it concerns and want their name typed. It cannot be undone.
- An agent confirms what they saw: when it concerns something else by then, nothing changes, and they see what
  it is now and confirm again. An e-mail being sent is waited for, and counts as sent. Whether the agent may do
  it is asked again once nothing else is changing what it concerns.
- Once it is done nothing tells on which tickets of others they wrote: the core does not keep the list, which
  would lead back to the person. Only the browser tab of an agent who confirmed it has it, until it is closed,
  also when no answer said whether it was done; it is forgotten when the core answers that it was not.
- It is for a requester who departed, with every ticket of theirs closed; otherwise it is refused, with the
  reason, and nothing changes. It is done all at once or not at all, and done again it changes nothing more: an
  agent who confirms it after somebody else is told that it was done already.
- An anonymised ticket loses its title, its messages, whoever wrote them, with their subjects, senders,
  recipients and identifiers, its internal notes, the agents' drafts and what add-ons proposed there with their
  reasons. Everything else stays as it was: its number, instants, states, priority, topic, customer, assignee,
  requester, links, history and deadlines, that there was each message and note, when and by which agent, and
  the tickets it follows, that follow it, its parent and its children. When it was last updated does not change.
- An anonymised requester loses their name, addresses, phone numbers, job title, notes, site, the identity at
  the identity provider, the portal's sessions, links and language, the failed sign-ins and the requests for
  links counted for their addresses and when they last signed in. The requesters merged into them before go with
  them.
- On the tickets of others only the messages the requester wrote are anonymised, and their address goes from the
  replies sent to them, whose text stays. What others wrote there may still name them, and so may the title of a
  ticket of somebody else that follows one of theirs, or that was opened from an address of theirs: whoever
  anonymises is told on which tickets to look. Of an e-mail of others there, or that answers theirs, the
  original goes too, where it was still stored.
- A message on no ticket of theirs is anonymised only when it is known to be theirs, since that cannot be undone:
  when they had its address at its instant. When nobody had it then, it is of the one who got it afterwards, as a
  sender becomes a requester after their first message, if nobody else ever had that address. Whether somebody
  did is not known of an address with messages from before the core kept who had each, for as long as one of them
  keeps the address: once they are all anonymised, with a ticket or as discarded messages, one written afterwards
  counts as of whoever got the address next, as nothing tells any more that somebody else may have had it. Nor
  is it kept of who was anonymised, once no message with their address is left: one they write afterwards, as
  somebody new, counts as of whoever gets the address next.
- Any other message stays, and whoever anonymises is told on which tickets such messages are, and how many are on
  none: one written after an address was removed from them for good, one between two requesters who had the same
  address, which for the first ends when they departed, and one from before the core kept who had each address
  when nobody is known to have had it then. It keeps its sender's name and address, and is looked at by hand.
- For this the database keeps who had each address, from when to when, also once it was removed or passed to
  somebody else, and a merge gives it all to the requester who remains. Only a copy of their data shows it. When the requester is
  anonymised it goes, but for an address that a message which stays is from or to: of that one it keeps when
  somebody had it, not who.
- Their messages that wait in the inbox leave it, discarded, and count in no figure of the messages sorted in
  time. An e-mail to them, or on their tickets, that has not been sent yet never is. Add-ons no longer get the
  events that say one of those messages was received.
- An announcement stays as it was sent, with its text, whether the ticket it was sent from is anonymised or
  not. As one of its recipients the requester loses their name and their address, and who else received it
  stays. It is the one change an announcement ever has, and the database allows no other.
- In the place of what is gone everyone reads that it is anonymised and since when, in their language: agents
  on every page, requesters in the portal, where the conversation of an anonymised ticket is not shown. The API
  says since when in `anonymised_at`, and has words in English in those places, such as "Anonymised ticket".
- Whoever saw a ticket or a message before sees that there is one: an agent with a list of customers and a key
  requester do as if the message were still from their customer.
- Nothing is added to an anonymised ticket: no note, message, draft, proposal or remote session, by agents,
  requesters or add-ons. A key requester who writes on one in the portal is told to open a new ticket.
- The statistics, their files included, are the same as before, but for the titles and the names.
- A later e-mail from the address of an anonymised requester is from somebody new: a new requester where its
  mail domain is registered, and a message in the inbox otherwise. Nobody can tell that they wrote before, and
  an answer to a message that is gone answers nothing.
- The activity record has one entry for each requester somebody anonymised (see "Security record"): when, by
  whom and the requester's identifier, and neither who they were nor how many tickets they had. Those anonymised
  by themselves are told together (see below), and those who go with a customer have no entry of their own.
- What has left stays as it was: an e-mail already sent, what an add-on already received, the mailbox the help
  desk reads, a backup. After a backup is restored, anonymising is done again.
- Whoever runs the help desk repeats, from the command line (`hd personal-data anonymise-again`), what was
  anonymised by hand after the backup was made: requesters and customers, by the identifiers that the security
  record gave. A syslog server has them all; the core's log has those of agents, and not those of the command line,
  nor any while it leaves out the level `info`. What is anonymised by itself is done again by itself, by the switches
  and the times that the backup has. An identifier nobody has is said and passed over, as is somebody anonymised already; a list with a line
  that is no identifier changes nothing.
- Who is still there in the backup, a customer active in it, and their tickets not closed are left as they are, and
  the command says why, unless it is told to end that too. Then the requester departs or the customer is offboarded,
  each with its own entry, and their tickets are closed from whatever state they are in, without a solution: no
  e-mail leaves, no add-on is told, and the ticket's history says when it was closed and that who did it is not known.
  A customer that cannot be anonymised in any case stays as it was.
- In the statistics such a ticket is as one closed without being resolved: it does not count as resolved by that, and
  its deadlines that had not ended end as it is closed. One past its due instant by then is missed, though the ticket
  may have been solved in time after the backup was made; one not missed counts neither as met nor as missed.
- A customer goes with the requesters and the tickets that the backup has at it, and a requester with the tickets that
  it has as theirs, also one moved to another customer since: the command says how many they are, and names the tickets
  not closed, before it ends anything, and whoever runs the help desk makes that move again first. It says too what stays and may say who it was, and never the name of whom it anonymises.
- The entries of what was repeated say so, and that it was the command line.

### A customer

- An agent who manages personal data and has access to all customers anonymises a customer from its page, and
  whoever runs the help desk from the command line (`hd customer anonymise`), as a requester: both show first what
  it concerns and want its name typed, and an agent confirms what they saw.
- It is for an offboarded customer with every ticket of its own closed, and never for the help desk's own
  organization. It is refused too while an add-on lists an external reference of the customer nested in a name of
  an active one: without the reference, the add-on would import for the active customer what is in there. The
  reason is told, and nothing changes.
- All its requesters and all its tickets are anonymised, as said above, whether or not their retention time has
  passed. Requesters who have not departed are marked as departed.
- The customer loses its name, details, notes, mail domains and external references. Its sites lose their name and
  address, and its assets their name, serial number, hardware UUID, source, the add-ons they are linked to and the
  link proposals. The customer's names go from the add-ons' latest name lists, and a conflict that has one of its
  names, or one of an asset of its own, goes too: an add-on reports it again if it is still there. What an add-on
  proposed anywhere about the customer, one of its tickets or one of its assets loses its reason, and is closed if it
  was open. What counts in the statistics stays: its SLA, the services it uses, the kind and the site of each asset,
  and when each site and asset was retired.
- The names of its SLA and of those services stay too, as they are the help desk's, and so does all of a ticket that
  was moved to another customer. They may say which customer it was: whoever anonymises is told the names, to change
  them first, and on which tickets to look.
- A message on no ticket is the customer's when one of its requesters wrote it, or when the inbox attributed it to the
  customer and its sender neither is nor was a requester of another one. For one that waits that is the customer that
  has the sender's mail domain or, when it was held back, the one whose ticket it would have opened; for one that was
  sorted, such as one discarded, the customer kept as it was. It is
  emptied, and leaves the inbox discarded. One sorted when it was nobody's, as before the customer had the domain,
  stays whole, since it may be somebody else's, until its time as a discarded message has passed (see below): whoever
  anonymises is told how many there are. What stays is counted in the statistics for the customer it was attributed to.
- It is called "Anonymised customer" with a number of its own, and so are its sites and assets, numbered within
  it: everyone reads that in their language, also in the files of the statistics, in the record of remote
  sessions, which does not change otherwise, and in older entries of the activity record. Nobody gives a customer
  such a name by hand.
- It takes several steps, since a customer can have many tickets. When it is confirmed, all at once, its
  requesters depart and lose their addresses, its mail domains, external references, names in the lists and messages
  on no ticket go, and from then on nothing stops it: nothing is added to the customer or changed, by agents,
  requesters, add-ons, imports or e-mails, nor the services it uses and those that run on its assets, it does not
  come back, and no e-mail on its tickets leaves, but for an announcement. An e-mail received from then on is from
  somebody unknown, whoever wrote it: nothing of it goes, however long the rest takes. Then its tickets go, and its
  requesters, in the batches of what is anonymised by itself (see below), and what a batch leaves aside is tried
  again as there. Last, all at once, the customer, its sites and its assets lose what they are called.
- Only then it counts as anonymised. Until then its page says that it is under way, with the name it still has. The
  core looks about every ten seconds for customers under way, and goes on from where it was, also after a restart.
- Nobody can tell afterwards which customer it was, and nothing recognises it: a later e-mail from one of its
  domains is from an unknown domain, an import that names it again makes a new customer, and a name that an
  add-on's system still has is listed as covered by no external reference, as one never seen. Whoever does not want
  it back there removes it from that system.
- The activity record has two entries of security, with the customer's identifier only: one when it begins, with who
  asked for it, and one by the core when nothing is left.

### By itself

- While it is switched on, the core itself anonymises in the same way every closed ticket, alone, and every
  departed requester whose retention time has passed: one time for both, 12 months unless changed, from 1 to
  120. The switch is on from the start in a new installation, one whose database is empty when the core first
  starts, and off in one that is upgraded until somebody turns it on, whatever tickets it has.
- In a new installation that is a default, and nobody's choice, until who manages personal data turns it on or
  off, or confirms a shorter time. Meanwhile, when a ticket or a requester is older than the installation, as when
  those of another are loaded into it, nothing is anonymised: it waits for one of these. Administration says so,
  and the log once.
- A ticket's time counts from when it was closed. Of one closed before the core kept that, it counts from its
  last change, which is no earlier. A resolved ticket is never anonymised by itself, however old: only closing
  it starts the time.
- A requester's time counts from when they departed, the last time if they came back in between. Then they are
  anonymised once every ticket of theirs is, or has passed its own time. One whose message waits in the inbox
  keeps their data until an agent sorts it, as it would be discarded unread. A requester who did not depart
  keeps theirs, with the texts gone from their old tickets.
- The months are the calendar's, as for the entries of the activity record (see "Security record"), and a time
  has passed once it has by the core's clock and by the database's. It counts from what was written then: the
  closing of a ticket by the core's clock, the departure of a requester by the database's. What the other clock
  said at that moment is kept nowhere, so a wrong clock at a closing dates it wrong for good.
- The core looks about once a minute, and goes in small batches, the tickets first, those closed longest ago
  before the others, and one core at a time. Each batch is done whole or not at all: what stops the core leaves
  the rest for later, and nothing is done twice. What changed since a batch found it is looked at again before
  anything goes: a requester who came back keeps their data, and so does everything once the switch is off or
  the time is longer. When somebody else holds something of it for more than three seconds, as an e-mail being
  sent may be held, the batch lets go of everything, and the next run finds it anew. After five runs in a row
  that anonymised nothing for this, the log says so, once.
- A ticket or a requester that the database refuses to anonymise is left aside, and the others go on. The log says
  which, by number or internal identifier and never with a text, and it is tried again a day later. After twenty
  tickets left aside a run goes on with the requesters, and after twenty of them it ends; when it refused them all,
  the next run is an hour later. A failure that is not of one of them, such as a lost connection, ends the run, and
  the next starts within about a minute.
- A ticket that another one follows is anonymised like any other, and the one that follows it stays as it is.
- Nobody is told on which tickets of others a requester anonymised by itself may still be named, as who
  anonymises one is.
- Who has the permission to manage personal data and access to all customers sees the switch and the time, in
  Administration, and changes them, one or both: what is not being changed stays as it is by then. Nobody else
  does either, but the list of tickets below tells an agent about how long the time is. To turn it on and to
  shorten the time, also while it is off, they confirm how many closed tickets and departed requesters it
  concerns at once; when they are others by then, or none were confirmed, nothing changes and they are told
  the numbers of now. What is confirmed is the change as it was shown: when somebody else changed the switch or
  the time since, nothing changes either, and they read how it is set now. Turning it off and a longer time
  never take a confirmation, and bring back nothing. A batch under way ends first.
- While one of the two switches does nothing, or the guided step is to be done, the other pages of Administration say
  so to who can change it.
- Administration also says how many tickets were resolved longer ago than the retention time and never closed,
  whether the switch is on or off. The ticket list can be narrowed to them by every agent, each within their
  customer access.
- Each change of the switch or the time has an entry of security in the activity record, with both values that
  changed before and after; what is set already changes nothing and has none. What was anonymised by itself
  has one entry that says how many tickets, requesters and discarded messages, and how many originals were
  removed, never which: at the end of a run and at most one a day, or at once after a change of a switch or a
  time, so one entry has all that was done since the one before, by a run that was interrupted too. When there
  was nothing to anonymise there is no entry.

### Discarded messages

- While it is switched on, the core itself anonymises every discarded message once a retention time of its own has
  passed since it was discarded: 30 days unless changed, from 1 to 365 days, of 24 hours each. A message is
  discarded once and for good, so the time never starts again.
- It loses what a message of an anonymised ticket does: sender, subject, text and identifiers, with what an add-on
  proposed on it and the events that say it was received. When it came, when and how it was sorted, by when it
  should have been, and for which customer it counts stay: the statistics are the same. Its identifier also goes
  from the messages that answer it. Whose it was makes no difference; one that went with its customer before does not
  go again.
- Its switch and its time go by the rules of those of tickets and requesters, and each of the two leaves the other
  as it is: who changes them, what is confirmed and how, the default of a new installation and its waiting, here
  when a message was discarded before the installation was made, the batches, what is left aside, and the reminder
  in Administration.

### After an upgrade

- An installation whose database was there before the version that brought this step, with anything in it, has a
  guided step to do. Until an agent who manages personal data, with access to all customers, confirms it, nothing is
  removed by itself: no ticket, requester, message or original, however long it takes, and also where anonymising
  tickets and requesters was on already. Neither switch changes before. What somebody anonymises by hand does not
  wait for it, and the originals of its messages go with it: a requester, or a customer, with which the core goes on
  meanwhile. The step then counts what is left.
- The step says how many closed tickets, departed requesters and discarded messages are past the times that the
  agent chooses, how many originals of e-mails are stored and about how much room they take, and that these hold the
  only copy in the product of the attachments, and of the whole content of the messages that could not be read, which
  it counts. For each switch the agent chooses a time, or to leave it off; none is chosen beforehand, but one that was
  on already is proposed as it was. Nothing is kept of a step left halfway.
- It is confirmed with the numbers shown, of what goes at once, and refused when they are others by then. Of two
  agents the first does it, and the other is told. From then on the switches are as chosen, and nothing waits to be
  confirmed any more.
- The stored originals go from then on, also with both switches off, before anything else and in small batches: an
  interrupted run goes on where it stopped. A message that somebody holds is passed by and its original goes later.
  Administration says how many are left, and then since when there is none.
- A new installation has no such step. One into which e-mails with their originals are loaded, as from an older
  installation, has it from then on.
- The step has an entry of security in the activity record, with both switches and times before and after and how many
  originals there were.

## Topics

Decided in [ADR 0016](adr/0016-a-ticket-has-one-topic-from-one-translated-list-that-drives-nothing.md).

- The help desk keeps one list of topics, the same for every customer, as a tree of at most three
  levels. A topic describes the ticket and drives nothing: no priority, no assignee.
- Every topic has a name in each language of the product (English and Italian for now), all
  required; each agent and requester reads it in their own language, and a name missing in a
  language the product adds later is read in English. Topics under the same parent, or at the
  top, have different names in each language, ignoring case.
- A topic says whether requesters may choose it in the portal; a topic hidden from requesters
  hides the topics under it. A requester still sees the topic an agent gave their ticket, hidden
  or not.
- Topics are retired, never deleted: a retired topic stays on the tickets that have it but is
  given to no other; retiring a topic retires the topics under it, and bringing it back brings
  back none of them. No topic that is not retired sits under a retired one: none is added, moved
  or brought back there, so a topic is brought back only under a parent that is not retired, or
  at the top.
- A topic can move in the tree with the topics under it and keeps its tickets. It stays within
  three levels counting the topics under it, retired ones too, and goes neither under itself nor
  under a topic under it. A retired topic moves too and stays retired, to be brought back where
  it is then.
- Managing topics needs its permission and access to all customers.
- The Assistant proposes a topic for a ticket that is not closed and has none, among the topics
  agents can give, at any level of the list. An agent who works tickets accepts it, which gives
  the ticket that topic as giving it by hand does, or discards it. Giving the ticket a topic by
  hand closes the open proposal of one, superseded as by a newer proposal; removing the topic
  neither closes a proposal nor brings one back. A proposal whose topic was retired since, or on a
  ticket that was closed since, cannot be accepted: the ticket stays as it is and the agent discards
  the proposal, as one whose asset was retired since.
- A new help desk starts with Account › Unlock, Password reset, New account; Software ›
  Installation, Problem; Hardware › Failure; Network › Connection; Mail; Printing, in English and
  Italian, all seen by requesters, and can rename and change them; a help desk whose database was
  already there starts with none.

## SLAs

Decided in [ADR 0019](adr/0019-a-customer-has-an-sla-and-its-timer-starts-again-when-the-priority-changes.md).

- The help desk makes any number of SLAs, each with a name. While any exists, exactly one that is
  not retired is the default: the first one made becomes it, making another the default takes it
  from the one before, and the default is not retired until another is. SLAs are retired, never
  deleted: a retired SLA stays on the tickets and the customers that have it, and can no longer be
  chosen for a customer. A retired SLA is not renamed, edited or made the default.
- A name is of one SLA among those not retired, ignoring case, so that the name of a retired SLA
  is free for another. It is on one line, trimmed, and at most 100 characters long.
- What an SLA says, its coverage, closed days and times, is kept as versions that are never
  changed: each edit makes a new version, also one that changes nothing, and the latest is the
  SLA as it reads now.
- Every customer has one SLA by name, the default, whichever SLA that is at the time, or none.
  Several customers can have the same one. A customer has the default until another choice is
  made for it. There is no contract in the product: an agent who manages customers chooses.
- A retired SLA cannot be chosen for a customer. A customer that has an SLA by name when it is
  retired keeps it, shown as retired, until another choice is made for it: retiring an SLA neither
  takes it from a customer nor waits for one to give it up. Until then the tickets opened for that
  customer take the retired SLA, as its latest version reads. An offboarded customer's SLA and
  values do not change.
- An SLA gives each priority a first response time and a solution time; either can be missing,
  and a ticket whose priority has no time has no deadline of that kind. A time is a whole number,
  at least 1, of minutes, hours or working days.
- Times go by priority only. Nothing else about a ticket, its topic included, changes them.
- An SLA has its own coverage: the days of the week and the hours of each in which its times
  count. It can count a priority at all hours of every day, closed days included. It says whether
  the national holidays of the installation's country are closed days, and lists any other closed
  day by hand, at most 1000 of them.
- When an SLA is made or edited, what cannot be counted then is refused: hours that do not close
  after they open, and a time that has no end in the coverage within the century the product
  counts ahead. A coverage with no hours on any day is allowed as long as no time is counted in
  it. The check is made once, on the version as it is written: a later change of the
  installation's country or time zone, or of the list of national holidays, is not checked
  against the versions there are, so whoever counts a time still allows for no answer.
- An installation has one country, of the list the product knows (only Italy for now), and one
  time zone, one of the IANA time-zone database by its name there. The product computes the
  national holidays of the country; nobody enters them. A change of either, or of a standard
  value, applies to what is worked out afterwards. A time zone the core no longer knows, as after
  its database changed, can stay while the other settings change; a new one is always one it knows.
- The hours of a coverage are hours of the installation's time zone, and a day is closed, or a
  national holiday, by its date there: a time counts while the clock of that zone reads a time
  within the day's hours, on a day that is not closed. A day's hours are one interval, which
  can run up to midnight. Where the clocks change, the hour the clock skips is not counted and
  the hour it reads twice is counted twice, for whatever part of either the day's hours take. A
  priority that counts at all hours goes by the clock alone.
- A time given in working days is worth, for each, the hours of the longest day of the coverage,
  and 24 hours for a priority that counts at all hours. A coverage with no hours on any day has
  no working day, as no time ever passes in it: a time counted in it has no end, in working days
  as in hours.
- A time is used up at the earliest instant by which that much of it has passed: one that ends
  with a day's hours ends at their closing, not at the next opening. A time that starts outside
  coverage, or on a closed day, starts counting at the next opening.
- Italy's national holidays are the days the law in force lists, with Easter Monday computed:
  1 January, 6 January, Easter Monday, 25 April, 1 May, 2 June, 15 August, 4 October, 1 November,
  8 December, 25 December and 26 December. The list is read from these acts, as Normattiva
  publishes them, and was checked on their text in December 2026:
  - Legge 27 maggio 1949, n. 260: art. 1 for the national day, 2 June, and art. 2 for the other
    days, the Monday after Easter among them.
  - Legge 5 marzo 1977, n. 54, art. 1, by which seven days of the law of 1949 ceased to be
    holidays. Of them, 19 March, the Ascension, Corpus Domini, 29 June and 4 November are not on
    the list; 6 January and 2 June are, by the two acts that follow.
  - D.P.R. 28 dicembre 1985, n. 792, art. 1, for 6 January, and art. 2, by which the decree is
    in force from the day after its publication, in the Gazzetta Ufficiale of 31 December 1985:
    it counts from 1986.
  - Legge 20 novembre 2000, n. 336, art. 1, for 2 June: it counts from 2001.
  - Legge 8 ottobre 2025, n. 151, art. 1, comma 2, and art. 3, comma 3, for 4 October: it counts
    from 2026.
- Sundays, which the law lists among the holidays, are not national holidays here: whether a
  Sunday counts is said by the coverage, Easter Sunday as any other. A local holiday, such as a
  patron saint's day, is no national holiday either: an SLA lists it among its closed days.
- The list is the one in force, for the years in which the product has SLAs. For an earlier year
  it gives the same days, each from the year above and none before 1950, the first whole year of
  the law of 1949, and not the law as it read then. When a law changes the list, a new version of
  the product changes it.
- A ticket takes the SLA its customer has when it is opened, and which deadlines it has goes by
  its origin. From mail or from the portal: first response and solution. Opened by an agent by
  hand: only the solution. Opened by an add-on: no SLA, ever, also when its customer has one and
  when it moves to another customer. A ticket opened for a customer without an SLA has none, also
  when the customer has one afterwards.
- A deadline's due instant is worked out as its time starts, with the installation's country and
  time zone of that moment. Where it then has no answer, as a later change of either can bring
  about, the ticket is opened, changes priority or moves all the same, with its SLA and without
  that deadline: opening a ticket, by e-mail above all, never fails for it. A time that counts at
  all hours needs the two as well to start: while the core does not know one of them, it gives no
  deadline either.
- A child ticket has the SLA of its own customer, whatever its parent has. A ticket that follows
  a closed one is a new ticket, with an SLA and deadlines of its own.
- Both times count, within the coverage, from when the ticket is opened, or start again as said
  below when its priority changes or it moves; never from when a message arrived: the time a
  message waited in the inbox is not part of them.
- The first response time ends with the first reply an agent writes on the ticket: the deadline is met
  up to its due instant, that instant included, and missed after it, and later replies change nothing.
  Automatic messages, announcements and notes are no reply, nor is a draft not sent. The message sent
  as the children of a parent are resolved is a reply on each child it is written on, whether it goes
  there to the requester or to a key requester, and on each child whose requester was sent it on
  another. So a ticket resolved with a reply nobody had replied to before, as one solved on the phone,
  ends its first response time at that reply. A solution written as a note, with nobody to reply to or
  where the help desk sends no mail, ends it too, as closing the ticket does (see below): one missed
  by then is missed, one not missed counts neither as met nor as missed; while the ticket stays
  resolved with it no other starts, whatever its priority or its customer becomes. Until the ticket is
  closed nothing else stops the first response time: not waiting, nor an add-on resolving a ticket
  without a text.
- The solution time ends when the ticket is resolved: the deadline is met up to its due instant,
  that instant included, and missed after it. It stops while the ticket is waiting, whatever the
  waiting reason, and runs on when the ticket returns to Open: meanwhile the deadline has no due
  instant, and then it is due after the working time that was left. A ticket resolved while it
  waits meets it. One already past its due instant when the ticket starts to wait is missed, and
  does not stop.
- When a resolved ticket is reopened the solution time runs on, the time it spent resolved not
  counted, and the ticket is judged at its last solution. Put in Waiting from resolved, it stops
  with what was left when it was resolved. Reopened tickets are counted apart.
- Unless the time starts again, what is left of a time in the coverage is counted as the ticket
  changes state, under the country and the time zone of that moment. Where it then has no answer
  the ticket changes state all the same, and its solution deadline stays as it was. One left
  running is due when it was, and that wait is not given back; one left stopped runs on after the
  next wait; one left met stays so, whenever the ticket is resolved again, unless it waits or is
  reopened once more. A time that counts at all hours always has an answer.
- When the priority of a ticket changes, its solution time starts again from the change, with the
  time its SLA gives the new priority as the SLA reads at that moment; its first response time
  starts again too, if no reply was written yet, on a ticket whose requester awaits one and that is
  not resolved with a note. The deadlines that had not ended end then: missed after their due
  instant, that instant not included, else neither met nor missed, as others take their place. On a
  ticket that is waiting the new solution deadline is stopped until the ticket is open again, with
  all its time left. The priority the ticket has already, given again, changes nothing. Every
  change is in the ticket's history, and tickets whose priority changed are counted.
- When a ticket moves to another customer it takes that customer's SLA as it reads at that
  moment, and its times start again from the move as on a change of priority; moved to a customer
  without an SLA, it has none from then on. A closed ticket that moves with its requester takes the
  SLA too, but no time starts: the deadlines it has stay as they ended.
- A change of priority or a move leaves a resolved ticket judged at the solution it had. If it is
  reopened, or put in Waiting, its solution time starts again then with all the time its SLA gives
  the priority, as the SLA read at the last such change, and the solution before counts no more,
  unless it was late. Where the new time has no answer then, the ticket goes without that deadline,
  as one opened does.
- The nearest deadline of a ticket is, of those that have not ended, the one due first, also once
  it is missed; when both are due at the same instant it is the first response's. One that is
  stopped has no part in it, and a ticket whose deadlines have all ended or stopped has none.
- A deadline that was missed stays missed, whatever happens to the ticket afterwards: a change of
  priority, a move, a reopening.
- Closing a ticket nobody replied to ends its first response deadline when that has not ended. One
  missed by then is missed; one not missed counts neither as met nor as missed. The same holds for
  both deadlines of a ticket closed without being resolved, or reopened and then closed without
  another solution, though it met its deadline at the one before: only tickets closed before that
  needed a solution are such.
- Apart from a change of priority and a move, a ticket keeps the SLA it was opened with, as it
  read then: editing an SLA, giving a customer another one or making another one the default applies
  to the tickets opened afterwards, and retiring an SLA to no ticket, open or to come.
- The installation has two standard values: the share of deadlines to respect, which statistics
  show the share met against, and the threshold under which a ticket with a deadline not yet
  missed is at risk. Each is a whole number of hundredths, the share from 1 to 100 and the
  threshold from 0, under which no ticket is at risk, to 100. Each can be replaced on a single
  customer, for that customer's tickets, within the same bounds, and given back to the standard. A
  value replaced is the customer's own also when it equals the standard one, and stays as it is
  when the standard changes; one not replaced follows it.
- The threshold is a share of the working time the deadline was given: a ticket is at risk when
  less than that share of it is left, counted from now to the due instant in the same coverage, or
  by the clock at all hours. So the hours outside coverage bring no ticket nearer to its deadline.
  Whether a deadline that has not ended is at risk or missed is worked out whenever someone looks,
  by the threshold the ticket's customer has then: a threshold changed counts at once for the
  tickets already open. Where the time left in the coverage has no answer, under a country or a
  time zone set since, the deadline is not said to be at risk: it runs until its due instant, which
  holds.
- A deadline missed, or at risk, is shown to agents and counted. It changes nothing by itself:
  not the ticket's state, priority or assignee. No notification is sent and no event goes to
  add-ons for now. Requesters never see a deadline, in the portal or in a message.
- The bench counts the tickets at risk now in a box, and the ticket list can be narrowed to them.
  They are the ones the statistics count: open or waiting, with any deadline, not only the nearest,
  that is at risk, or missed and not ended yet. They are all those within the agent's customer
  access, whoever they are assigned to, so the box shows the queue of exactly the tickets it counts,
  in place of the filters in force before. It says how many have a deadline missed and how many are
  only near one. While no SLA exists there is no box, and the list narrowed to them is empty.
- The inbox has a time limit of its own, one for the installation and part of no SLA: the time
  within which a message that waits there should be sorted, counted from when it arrived, in the
  coverage of the default SLA, and in clock hours while no SLA exists. It is set where the mail
  is administered. A message past the limit is shown and counted, and nothing else happens to it.
- The inbox time limit is in minutes or hours, 720 hours at most. Every agent reads it. Each message
  that waits says by when it should be sorted, how much of the limit is left or by how much it is
  past, both told in the time the limit counts in, and whether it is near: with less left than the
  installation's standard threshold for at risk. It is read by the limit, the default SLA and the
  threshold as they are then, for the messages already waiting too. In the coverage of a default SLA
  with no hours on any day no limit can be set, and one set before counts nothing, as while the core
  does not know the installation's country or time zone.
- The inbox's count in the bar of every page shows, by its colour and an icon, that a message is near
  the limit or past it, and for who sorts the inbox the box that counts it on the bench says how many
  are past and how many near. Both are of all the messages the inbox lists to the agent, on whatever page,
  by the same reading as there. Past weighs more than near: one message past the limit gives the count its colour.
- The core keeps when each message left the inbox and how, by hand or by accepting a proposal: a
  ticket opened from it, attached to a ticket, or discarded. With it the core keeps by when the
  message should have been sorted, by the limit, the default SLA and the settings there were then,
  so that nothing changed afterwards changes what the statistics say of it. A limit that is not set
  or cannot be counted keeps no message from being sorted: it is then sorted without one.
- Managing SLAs needs its permission and access to all customers; it covers the SLAs, the
  installation's country and time zone, the two standard values and the inbox time limit.
  Choosing a customer's SLA, and replacing the standard values on it, needs managing customers
  and access to that customer.
- Every agent reads the SLAs and the standard values. Each SLA says how many customers have it, by
  name or as the default, offboarded ones left out; for a limited agent, how many of their customers
  do.
- For a message that left the inbox before the upgrade that brings this, when and how is known if it
  was discarded, or if a ticket was opened from it, or it was attached to one, by accepting a
  proposal; not if either was done by hand.
- After an upgrade no SLA exists and no inbox time limit is set, and the tickets open then stay
  without an SLA until they move to a customer that has one. An add-on's tickets get none then
  either.

## Statistics

Decided in [ADR 0021](adr/0021-figures-per-agent-are-off-until-the-help-desk-turns-them-on.md).

- Every agent reads statistics, with no permission. They count only the customers of the agent's
  customer access: a customer outside it changes no figure, and appears in no list, filter or
  export. So too for the inbox: an agent's figures count the messages that agent sees there.
- Statistics count from what the core keeps: the tickets, their origin and their history, the
  deadlines met and missed, the messages of the inbox sorted within its time limit or not and those
  past it that still wait, the add-ons' proposals with how they ended, and the remote sessions.
  They count apart the tickets that were reopened and those whose priority changed, and the time
  tickets waited by waiting reason.
- Statistics are of a period: whole days of the installation's time zone, the first and the last
  included, three years at most. The ready-made ones end today: 7, 30 or 90 days, or 12 months. A
  figure is compared with the period of as many days that ends the day before.
- Over a period the figures are told by day up to 31 days, by week up to 26 weeks (182 days) and by
  month beyond, by how many days the period has. Weeks go from Monday to Sunday and months are the
  calendar's: one that is only partly in the period counts its days that are, and the page says that
  it is not whole. One in which there is nothing to count is shown too, and the days, weeks or
  months of a period add up to its figure.
- A ticket counts as opened on the day of its opening, and as resolved on the day of its last
  solution, while that stands: one reopened since does not count as resolved until it is resolved
  again, one closed after it was resolved still does, and one closed without being resolved, as could
  be done before closing needed a solution, never does.
- A ticket counts under the customer, the topic, the priority and the assignee it has when the
  figures are read, as in the ticket list: moved to another customer, it counts there with its past,
  and no longer where it was; assigned to another agent, it counts for them, also when it was
  resolved before.
- When a ticket was resolved is known only from when the core keeps changes of state. A ticket
  resolved before counts as opened and not as resolved. While the period, or the one it is
  compared with, starts before the first whole day on which they were kept, and a ticket counted
  is older than that, the page says from which day the figures are complete, and what cannot be
  compared is not.
- A ticket's times are two, both from its opening: the wait for the first response, until the first
  reply an agent sent on it, and the time to the solution, until its last one. They never start
  again, on a change of priority or a move either, unlike the deadlines. An automatic message, an
  announcement and a note are no first response, as said under SLAs. Only a ticket that came by mail
  or from the portal has a wait for one: nobody awaits a first response on the others.
- A ticket's times are counted in the coverage of its SLA, and of the default SLA for a ticket
  without one; they can be read in clock hours instead, and are while there is no SLA. A priority
  its SLA counts at all hours goes by the clock. Where the coverage has no hours the ticket's times
  are left out, except by the clock, and the page says how many are.
- The time to the solution leaves out the time a ticket reopened since was resolved. The rest was
  spent worked on or waiting, by waiting reason; a wait from before reasons were kept was for the
  customer.
- A time counts in the period in which it ended: a first response on the day of the first reply, a
  solution on the day the ticket counts as resolved. The times of a ticket opened before the core kept
  changes of state are left out, whenever it was replied to or resolved, and the page says how many are:
  that no time can be told is not that no ticket was answered or resolved.
- Times are told by their median, the one in the middle or halfway between the two there are, and by
  the time that nine tickets in ten took no longer than. A figure over fewer than 5 tickets says how
  many it counts.
- The page says which hours it counts. From two days on a time is told in days, each worth the
  longest day of the default SLA's coverage whichever SLA a ticket has, and 24 hours by the clock;
  where that coverage has no hours, times are told in hours. A time whose tickets all count at all
  hours, as those of a priority may, is told in days of 24 hours, and says so.
- The tickets resolved with a single reply are, of those resolved in the period with at least one
  reply until the solution, those with exactly one. A reply sent to several people is one. This is no
  time, so it counts also the tickets opened before the core kept changes of state.
- By topic, a ticket's times count under its topic and under each one above it, once for each; the
  tickets without a topic have a line of their own.
- A deadline counts on the day it ended, as met or as missed. One past its due instant that has not
  ended counts as missed today, however long ago it was due, so in a period that reaches today and in
  no other, until it ends. One that ended as neither met nor missed counts nowhere, nor does one that
  is running or stopped. Every deadline of a ticket counts, so that one missed before a change of
  priority is counted beside the one that took its place; a deadline met counts nowhere while the
  solution that met it is undone, unless what was left of its time could not be counted as the ticket
  was reopened: that one stays met, as said under SLAs, and counts on the day it was.
- The share of deadlines met is, of those that ended as met or as missed, how many were met: of first
  responses and of solutions apart, by when they ended, by priority and by customer. Only the Customers
  and assets tab tells one share for each customer, of the two together. Where none ended there is no
  share, which is neither none nor all of them.
- The share of deadlines met is shown against the share to respect: the installation's standard
  value over several customers, the customer's own over one customer, also where customers are told
  one by one. It is the share to respect as it is when the figures are read, also for the past.
- A share is told in whole hundredths, rounded down, so that 99.6% never reads as all, nor a share
  just under the one to respect as respecting it.
- How many deadlines were met or missed is compared only with a period that starts after the help
  desk's first SLA was made, as no ticket could have a deadline before.
- The deadlines missed are also listed one by one, the most late first: how late is counted until the
  deadline ended, or until now for one that has not, in the hours the deadline was given in: by the
  clock for a time that counts at all hours, which the list says, and else in the coverage of the SLA it
  was given by, as that read then. The core keeps that SLA with the deadline, so that neither a move, a
  change of priority or of the SLA nor another default changes how late one already missed was; the
  installation's country and time zone are those of now. A deadline from before the core kept it is
  counted by the SLA its ticket had at the upgrade, or by the default SLA. None of that coverage may
  have gone by, and where it has no hours how late is not told.
- The tickets whose priority changed in the period and those reopened in it are counted apart, each
  ticket once however many times it was, with or without a deadline. A ticket counts as reopened when
  it goes from Resolved to Open or to Waiting. Changes of priority are kept from a later release than
  changes of state: while a ticket counted is older than either, the page says from which day that
  figure is counted, and does not compare it.
- Whoever edits an SLA sees how the deadlines it gave went in the last 90 days, beside how they would
  have gone with the values typed, before saving. As they were, they count as above, for every
  customer. As they would have been, each deadline that ended in those days, or has not ended, is
  followed again through its ticket's history under the rules of SLAs, with the time the draft gives
  the priority it was given for and in the draft's hours. So one that a change of priority, a move or
  a closure ended may turn out late, or no longer so, one for which the draft gives no time is no
  deadline, and a time given to a priority that had none counts nothing. One that has not ended and
  would have before those days is of then, and is left out. With nothing changed the two are the same
  but for the deadlines given before an earlier edit of the SLA or a change of the installation's
  country or time zone. By priority they count under the one each was given for. The core counts few
  at once and gives up one that takes long, or that nobody waits for. The read needs what editing the
  SLA needs, is refused as it, and stores nothing.
- The open tickets by their nearest deadline are listed whatever the period, one missed and not ended
  included; those whose only deadline is stopped come last. This list and that of the deadlines missed
  have 100 rows at most, and say how many there are in all.
- An inbox message counts on the day it was sorted, as sorted in time up to the instant it should have
  been sorted by, that instant included. Of the messages sorted, only those sorted while there was a
  limit that could be counted are told: not one sorted before the upgrade that brings this.
- One that still waits counts today, as not sorted in time, as soon as it is past the limit, as a
  deadline past its due instant and not ended does: in whatever period today is in, and never in the
  period it is compared with, also for a period that starts after today. Where it stands
  is judged as in the inbox, by the limit and the default SLA there are when the figures are read, and
  every one counts, on whatever page of the inbox. One still within the limit counts
  nowhere, and none does while there is no limit or it cannot be counted. Once sorted it counts only
  on the day it was sorted. The page says how many of the late ones still wait.
- The period before counts only messages sorted: how many were waiting past the limit as it ended is not
  told. So while messages wait past the limit, the page gives the share of the period before without
  saying that it went up or down, and says that those waiting then are not counted.
- A limited agent's figures count, of those messages, the ones the inbox showed them, or shows them
  while they wait: those attributed to one of their customers, for one sorted as it was sorted. Under
  a customer, a topic, a priority or an origin a message counts by the ticket it is on now, where the
  agent may read it, else under the customer it was attributed to as it was sorted, or is while it
  waits, and under no topic, priority or origin.
- The tickets open now are those open or waiting when the figures are read, whatever the period: the
  open ones wait for the help desk, as on the bench, and those with no assignee are unassigned.
  How old they are is told by the days of the installation's time zone since they were opened: today,
  1 to 3 days ago, 4 to 7, 8 to 30, or more than 30.
- The tickets at risk now are, of the tickets open now, those with a deadline that is at risk, or
  missed and not ended yet, as said under SLAs: one missed that has ended is no risk any more, and a
  resolved ticket that still owes its first response is not open. While no SLA exists there is no
  such figure, which is not the same as none.
- A ticket is still open at the end of a day, a week or a month if it was open or waiting then; the
  day, the week or the month that is not over tells how many are now, and one still to come nothing.
  A ticket opened and resolved within one is in none of these. How many were open at an instant
  before the core kept changes of state is not known while a ticket counted is that old, and the
  page says so.
- When tickets arrive is told by the day of the week and the hour of their opening as the
  installation's clock read, on the days it changes too: the hour it goes through twice counts the
  tickets of both times.
- An add-on's proposal on an inbox message or a ticket counts on the day an agent accepted or
  discarded it. The share of proposals accepted is, of those, how many were accepted, in all and by
  kind. One that no agent decided on counts nowhere: replaced by a newer one, closed as the ticket
  was given a topic by hand, or still open, also when it no longer applies. Link proposals, which
  are about the catalog, are not among them.
- A proposal on a ticket counts with the ticket, and one on an inbox message with the ticket that
  message is on now. While the message is on none, it counts under the customer its sender is
  attributed to for certain, if any, and under no topic, priority, origin or agent. A limited agent's
  figures leave out, as what they are shown does, a proposal that names a customer outside their
  access, one this version cannot read, and one on a message they are not shown on a parent ticket.
- A remote session counts on the day it was opened, under its asset's customer, by view; a refused
  attempt is none. Under a topic, a priority, an origin or an agent only one opened from a ticket
  counts, by what that ticket is now, and for a limited agent only while the ticket's customer is
  within their access.
- The Customers and assets tab has a row for each customer with a ticket opened or resolved in the
  period, one open now or a deadline that counts in the period, offboarded ones too: the one with the
  most tickets opened first, and by name those with as many. Its share of deadlines met is of first
  responses and solutions together, against that customer's own share to respect.
- The customers with a new ticket are those with one opened in the period. The tickets with an asset
  linked, those from the portal and those from add-ons are each a share of the tickets opened in the
  period. An asset counts while it is linked, when the figures are read: a ticket with several
  counts once.
- By topic, on the same tab, a ticket opened in the period counts under its topic and under each one
  above it, retired topics too, and those without a topic have a line of their own, the last.
- The requesters and the assets with the most tickets are those of the tickets opened in the period,
  as they are when the figures are read: a requester merged into another counts under that one, and
  one who departed, like a retired asset, is listed and marked. A ticket with several assets counts
  for each. Each list has 100 rows at most, those with as many tickets by name, and says how many
  there are in all.
- Figures that single out a requester, such as those with the most tickets, are no figures per
  agent and are shown as any other.
- Figures per agent are the ones that single out an agent: a table by agent, a filter by agent,
  the assignee in an export filtered on an agent. They are off in a new installation and after an
  upgrade.
- An agent who manages roles and has access to all customers turns them on, with a step that says
  that laws on monitoring workers may apply (in Italy, article 4 of law 300/1970) and that the
  help desk must check its own obligations; the product keeps who turned them on and when. The
  same agents turn them off again, which is kept too. Only they read this record, which is never
  changed or deleted.
- Every agent can read whether figures per agent are on, and since when.
- While they are on, the statistics page says so to every agent, and every agent sees their own
  figures. The figures of other agents need the permission to see them, within the agent's
  customer access. While they are off nobody sees any, whatever their role, and the Team tab says
  where they are turned on. Whether they are on is read at the same moment as the figures.
- The figures of an agent are those of the tickets assigned to them when the figures are read, whoever
  wrote on them, resolved them, sorted their messages, decided on their proposals or opened their
  remote sessions. What is on no ticket is no agent's.
- The filter by agent applies to the whole page: every figure is then of that agent's tickets, and the
  page counts them without telling times or deadlines, to anyone, that agent included. So it has no
  first response or solution time, no time by waiting reason, no deadline met, missed, at risk or still
  to come, no share of them, no inbox message sorted in time and no list of late tickets. The core
  leaves them out, and the page and the paper say that times and deadlines are not told per agent, which
  is neither none nor zero. No customer has a row for a deadline alone.
- The filter by agent offers
  every agent themself and, to who has the permission, every agent who is not deactivated and the
  deactivated ones that a ticket within the customer access is still assigned to. Without the
  permission a filter on any other agent is refused, in the same words whether they exist or not; so
  is any filter on an agent, whatever the role, while figures per agent are off. With the
  permission, a filter on an agent who does not exist counts nothing, as one on a deactivated agent
  with no such ticket.
- The Team tab tells of each agent how many tickets they have open now, of these how many wait for the
  help desk and how many are waiting, and how many resolved in the period. An agent without the
  permission sees their own row alone; one with it a row for every agent who is not deactivated, also
  with no ticket, for the deactivated ones with a ticket counted, and for the unassigned tickets. The
  table tells no time. It says from which day the tickets resolved are complete, as said above, by the
  period alone.
- Agents are never ranked: no figure orders them from best to worst. They are in the order of their
  names.
- On paper a list that the page cuts at its first ten rows has those ten, in the page's order and whatever
  rows are open on the page, and says of how many: of every one there is, also where the core lists only
  the first of them. Under a list of tickets, or of their deadlines, it also says that the tickets opened
  in the period are all in the CSV export: the list can have older ones, which are not. A list of ten or
  fewer says nothing. The table that stands beside a chart has every row. The report for a customer goes
  by the same rule, and names its own CSV file.
- An export is made by the core, one row per ticket, under the same rules as the page it comes
  from: the customers of the agent's customer access. It has an entry in the security record.
- No export names a ticket's assignee beside its times and deadlines. Made without the filter by agent it
  has no column for the assignee, whoever makes it and whether figures per agent are on or off.
- An export filtered on an agent has every column of one made without that filter and, for an agent who
  may see the figures of other agents, a last one more with the assignee. Those of times and deadlines are
  empty, and so are the instants of the first response and of the solution, which beside that of the
  opening tell how long they took. The ticket's state says whether it is resolved, and the name of the
  file that it is without times and deadlines.
- In an export a text that a spreadsheet would take for a formula is written so that it stays a text.
- A report for the customer has only that customer's SLA, times and volumes, and no agent's name,
  whatever is turned on. It is made, on paper and as a file, from the page filtered on that customer,
  and not while the page is filtered on an agent, whose figures it would be.
- One thing of the default SLA is in it, without its name, as the times count by it: what a day is worth,
  which is the longest day of its coverage, and for a customer without an SLA also that coverage and its
  closed days.
- A ticket that moved from another customer counts in the report of the one it has now with its past,
  the deadlines met and missed included. The file never says the time the other customer's SLA gave, nor
  when such a deadline was due, which would tell it.
- What is the help desk's own is not in a report for a customer: the figures of the team and of the
  inbox, the tickets at risk and the deadlines still to come, which the portal shows no requester
  either, the table of customers, the names of the SLAs, and the list of the requesters with the most
  tickets, which singles out people. A parent ticket counts in it without its title, as requesters
  never see one and its title can name other customers. In the file, a deadline with no outcome yet has
  no due instant.
- A report says what the customer's SLA is when it is made, or that the customer has none, and that a
  ticket opened before the SLA last changed keeps the times it was given.
- Requesters see no statistics.

## Portal

Decided in [ADR 0017](adr/0017-requesters-sign-in-to-the-portal-with-an-e-mail-link-or-one-identity-provider.md).

- The portal is part of every installation, at its own path on the same host, with sessions apart
  from the agents': a person who is both agent and requester signs in to each separately.
- A requester signs in with a link sent by e-mail to one of their addresses, valid for 15 minutes
  and once, or through the identity provider for requesters: at most one OpenID Connect provider
  per installation, apart from the agents' one and configured with the deployment like it. The
  sign-in page offers both; the installation can switch the e-mail link off, but not while no
  identity provider for requesters is configured. Whether it is on is kept by the product and
  changed with the command line, as whether local sign-in is on. Switching it off voids the links
  not yet followed and ends the sessions opened with one; the sign-in page then offers only the
  provider. Should the provider later be gone from the deployment, links work all the same, so
  that requesters always have a way in, until a provider is configured again.
- The person is recognised as an incoming message's sender is: an address of a requester leads to
  that requester, a domain registered on a customer creates a requester of that customer, anything
  else is refused. The page answers the same whether or not the address leads anywhere. From the
  identity provider only a verified address counts, at the first sign-in; after it the provider's
  stable identifier leads to the requester whatever address the provider gives then, so that
  changing it there locks nobody out; the identity is never linked to anyone else. The address they
  sign in with is always one of theirs: the provider's when it is verified and theirs, else the one
  the identity was linked by while it is theirs, else their first. The provider never says which
  customer a person belongs to and never changes a requester's name or addresses; an authorized
  group, when configured, limits who enters, checked at every sign-in. Accounts in that provider are
  the help desk's to make there: the product neither creates nor syncs them. A departed requester,
  or one of an offboarded customer, does not sign in, and is never created or brought back by
  signing in.
- The e-mail with the link says that it is automatic (`Auto-Submitted: auto-generated`), so that
  other systems do not answer it. Replies and announcements are agents' words and do not.
- Requests for e-mail links are slowed and refused like failed sign-ins, per address and per
  network address, with the same settings, but counted apart from agents' failed sign-ins: link
  requests count only against link requests, and wrong passwords only against wrong passwords, so
  neither holds the other back. An agent's sign-in clears only the agents' count, and following a
  link clears nothing. The page answers a refused request as any other, and a slowed one only
  later, before the address is looked up. A new link voids the ones sent before to the same
  address or to any of the same requester's. An address of a registered domain
  becomes a requester when its link is followed, by the rule as it stands then, not when the link
  is asked for.
- Links to addresses of a registered domain that lead to no requester yet are also limited per
  domain, so that made-up addresses of one domain (plus-addressing, a catch-all mailbox), asked for
  from many network addresses, do not flood the customer's mailbox: within the window, at most as
  many as a setting of its own, larger by default than what one address may ask for, as a
  customer's people sign in for the first time together. Past it no link is sent, and none sent
  before is voided, until the oldest has left the window. They are counted where the address is
  looked up, after the page has answered: the answer is the one every request gets, with the same
  status, body and timing, so it tells neither a registered domain nor one over its limit apart.
  An address that is already a requester's is never counted per domain, so a flood never holds
  back the customer's own people.
- Agents see on a requester's page whether and when they last signed in to the portal.
- A requester's session ends as an agent's does (browser closing, inactivity, maximum from sign-in,
  same settings), and at once when the requester departs, is moved to another customer, is merged
  into another requester, or their customer is offboarded, and when the address it was opened with
  is no longer theirs, as follows. Signing out also ends the identity provider's session when it
  offers it.
- An address that is removed from a requester, or passes to another one, ends at once the
  requester's sessions opened with it, and voids the links sent to it; their sessions opened with
  other addresses stay. A session opened through the identity provider for requesters stays too,
  while the requester's identity is linked at the provider configured, as that identity leads to
  them: it goes on with the address they would sign in with there now. The requester's page says so
  before an agent removes an address. Someone at a removed address signs in again only as the rules
  above recognise the address then.
- A requester sees the tickets they are the requester of; a key requester also sees every ticket of
  their customer, those without a requester included, from their next request after becoming one
  and no longer once they stop. Notes are never shown, and parent tickets are never shown to
  anyone, not even to key requesters of the help desk's own organization; a requester sees their
  customer's child. A key requester's list says it holds their customer's tickets, and whose each
  is: theirs, a colleague's, departed or not, by name or else the address they registered first,
  or nobody's.
- A requester opens a ticket of their own, for their customer, with a title, a message and a topic
  seen by requesters, and optionally an active asset they hold; no priority, and no ticket for
  someone else. It does not pass through the inbox, and no e-mail confirms it.
- A requester reads the conversation of the tickets they see, with the state of each and, of a
  waiting one, its waiting reason, with the date of an agreed intervention, never its deadlines, and
  writes messages on them, as a key requester on their colleagues' tickets too; a message written in the
  portal counts as one received by e-mail: it reopens a resolved ticket, and on a closed one opens
  a new ticket, the writer's own, with the closed one's title and no topic, whose replies go as on
  a ticket opened in the portal. For agents, that ticket follows the closed one (see Tickets);
  the portal shows nothing of it, and the message is the first of the new ticket as written.
  Agents see that it was written in the portal, and by whom. Agents' replies still go by e-mail:
  on a ticket the requester opened in the portal, to the address they signed in with to open it,
  until they write on it by e-mail; any other message written in the portal changes no address
  replies go to.
- The conversation a requester reads is the messages the help desk received on the ticket and the
  replies sent to one of the requester's own addresses once they have left the outbox, as their
  mailbox received them: a reply that went only to someone else, such as a key requester, is not
  theirs to read. A key requester, who speaks for their customer, also reads the replies sent to
  an address that still belongs to one of their customer's people. A message received from an
  address that now belongs to a person of another customer than the ticket's, departed or not, is
  not shown to any requester. So once a ticket is moved to another customer without its people,
  what they wrote and what was sent to them are not shown, while the messages of the ticket's
  customer's people and those from an address that belongs to nobody, such as a supplier in copy,
  are. A reply sent to several people shows once.
  Notes, drafts, the Assistant's proposals and announcements are never shown, nor where a reply
  went.
- The portal is in English or Italian, from the browser at first, then as the requester chooses;
  the choice is kept on the requester.

## Customers, assets and services

- Exactly one customer is the help desk's own organization, and it uses every service the help desk
  provides.
- Customers are offboarded, never deleted. Every message from an offboarded customer's requesters
  or domains, replies included, waits in the inbox, and its sites and requesters do not change. An
  offboarded customer can come back, with its history, requesters and assets.
- An offboarded customer whose tickets are all closed can be anonymised, with its requesters, tickets, sites and
  assets. It cannot be undone: from when it begins nothing of the customer changes, and it never comes back (see
  "Anonymising").
- A customer has a name, and optionally a legal name, a tax identifier with its country, an
  address, a phone number, a website and internal notes.
- A customer has any number of external references, each made of a system and a name in it; a
  customer can have several in the same system, and each one names exactly one customer.
- A customer has any number of sites, each with a name and an address. A customer's active sites
  have different names, ignoring case. Sites are retired, never deleted: a retired site gets no
  new requesters or assets, and those at it are left without a site after a warning. A retired
  site can still be corrected.
- An asset belongs to exactly one customer.
- Every asset has an asset kind from the list the help desk manages; the kind says whether its
  assets move with their holder or stay at their site. No two asset kinds have names that differ
  only in case. Each kind has an icon from a fixed set (workstation, laptop, server, firewall,
  switch, access point, NAS, printer, phone, application, licence, generic), generic until those
  who manage the catalog choose another. An add-on that supplies assets maps its own kinds to that
  list in its configuration, and never sets an icon. A new help desk starts with Desktop, Laptop
  (which moves with its holder), Network device, Printer and Server, which it can rename and
  change; a help desk whose database was already there keeps its list as it is.
- An asset has optionally a serial number, a hardware UUID, which only its source supplies (see
  Add-ons), a site of its customer and a holder, who is a requester of its customer and not
  departed. An asset whose kind moves with its holder is at its holder's site while it has a
  holder, and at its own site otherwise; any other asset is at its own site.
- A ticket that is not closed is at the sites of the assets it links, or, when it links none, at
  its requester's site; a closed ticket stays at the sites it was at when it was closed.
- A service is linked explicitly to the customers that use it, and optionally to the assets it runs
  on, which can belong to any customer.
- Assets and services are retired, never deleted: a retired one stays on the tickets that refer to
  it but gets no new links, except that a retired service passes to the chosen asset when the asset
  it runs on is linked by hand (see Add-ons). A retired asset loses its holder.
- A customer stops using a service only once none of its tickets refers to the service; the help
  desk's own organization never stops.
- The links of a closed ticket do not change.

## Importing

- Customers, sites, requesters and assets can be imported from CSV files, one file per kind with
  fixed column names; several files in one import are taken in that order, so that a row can refer
  to something created by an earlier file.
- An import recognises what exists already: a customer by external reference, else by name; a
  requester by any of their addresses; an asset by serial number within its customer, else by name
  and customer. Sites, holders and kinds are named and must exist. A filled cell sets a value, an
  empty one leaves it; an import never deletes or retires anything, and never changes an asset an
  add-on is the source of.
- Rows that break a rule are left out with their reason, together with the rows that depend on
  them; the other rows are imported. Every import first shows what it would create, update and
  leave out, and applies only when asked; the rows left out come back as a file with their reason,
  ready to correct and import again.
- Importing needs managing customers, and managing the catalog for assets.

## Add-ons

- Agents read an add-on by its display name, the name of its system as it is written
  ("MeshCentral"), which the add-on gives the core itself at every start, wherever the add-on is
  named, the core's sentences to them included; one that gives none, such as one of an earlier
  version, reads as its registered name: with a capital letter in the UI, as registered in the
  core's sentences. The registered name stays the identifier of commands, configuration and the
  API, and Administration shows it beside a display name that reads otherwise.
- No two add-ons come to read the same: an add-on is not given a display name that equals, case
  aside, the registered name or the display name of another, switched off or not, and keeps the one
  it had; nor is one registered under the display name of another. Those that read the same from
  before the rule keep their names.
- The core calls an add-on only at the URL it is registered at: it follows no redirect, and an event
  answered with one is not delivered.
- An add-on's token has no end unless one is given when it is made, later than that moment. From its end on the
  add-on is refused as with a wrong token, but the core says to it, and to nobody else, that its token has ended, so
  that its own log says so. A call the core accepted before the end goes on to its own end, as one accepted before the
  add-on is switched off or its token replaced. Nothing else changes: its events go on going to it until somebody
  switches it off, and it works none that it needs the core for.
- The core keeps when a token was made and the hour in which it was last used, a refused call aside. Of a token from
  before the upgrade that began to keep them, the age counts from that upgrade and Administration says so; it has no
  end. Administration points out a token from 12 months after it was made, by the calendar in UTC, from 14 days before
  its end, and from its end on. Of two reasons it gives the nearer: the end before the age.
- A new token replaces the one before at once, with an end of its own or none, and is counted anew. No page and no
  route makes one: the command line does.
- The core stores an event only for the add-ons that receive its kind when it is made, those switched
  off included: with none, nothing of it is stored, and an add-on registered later gets nothing from
  before. It removes the event once it is delivered to all of them.
- An event not delivered within 30 days of when it was made is removed too: until then the core tries
  again, or the event waits for an add-on that is switched off, which gets it when it is switched on.
  Administration says, for each add-on, how many events ended undelivered and since when. The count
  never goes back to zero, and holds nothing of what they said.
- An add-on that does not take its events never keeps another from getting its own. An event an add-on
  refuses does not hold back the add-on's others; while it does not answer at all they wait together,
  and go out the oldest first once it does.
- An add-on changes only what it is the source of: the assets it supplied (their name, kind,
  serial number, hardware UUID and site, and retiring them when they leave its system), never a
  holder, an asset entered by hand or one another add-on supplied. Customers and requesters
  supplied by add-ons will follow the same rule.
- An add-on knows each asset it supplies by a reference of its own, which names one asset of one
  customer for good: supplying an asset with a reference the add-on gave before updates that asset,
  and brings it back if the add-on retired it; nothing else brings back a retired asset. It names
  the kind from the help desk's list and the site from the customer's active sites, and changes
  nothing of an offboarded customer. Agents give a supplied asset a holder, which the add-on
  supplying it again leaves, but change nothing else its source supplied, nor retire it.
- The core keeps a hardware UUID in the 8-4-4-4-12 form, lower case, whatever the case, surrounding
  white space or pair of braces the add-on sent it with. A value that is not a UUID in that form,
  or is a placeholder some firmware reports (all zeros, all F,
  `03000200-0400-0500-0006-000700080009`), is stored as none, and the asset is supplied all the
  same: add-ons do not filter what their systems report.
- An asset has at most one source and can be linked to other add-ons, which only supply live
  details and links. When an add-on would create an asset and its customer already has an active
  one with the same hardware UUID, else the same serial number, else the same name (serial numbers
  and names ignoring case), entered by hand or supplied by another add-on, the core records a link
  proposal instead of a second asset; when several match by the same, the oldest is proposed. Two
  hardware UUIDs that both exist and differ are two machines: an asset whose hardware UUID differs
  from the one the add-on sent is never proposed, whatever its serial number or name, while a
  hardware UUID missing on either side blocks nothing. It stays a proposal, even when the hardware
  UUIDs are the same: only agents link. A reference of an add-on has at most one open link
  proposal, which shows the name, serial number and hardware UUID the add-on sent last, and says
  when that hardware UUID and the asset's, both present, differ by then: it can then only be
  discarded. Every agent sees it on the customer's assets; accepting or discarding it needs
  managing the catalog, and once it is discarded the add-on's next attempt with that reference
  creates its own asset.
- Accepting a link proposal links the add-on to that asset, if it is still active and the
  hardware UUID the add-on sent last and the asset's do not differ, with its reference; an add-on
  is linked to an asset at most once, and never to one it is the source of. From then on the reference reaches that asset, and any change the add-on sends to its kind,
  name, serial number or site is refused (names and serial numbers compared ignoring case), and
  so is a hardware UUID other than the asset's; one the add-on leaves out, or sends for an asset
  that has none, is not compared, since two hardware UUIDs differ only when both exist. All this
  holds unless the asset is retired, which the reference then reaches as it is, so that the add-on
  unlinks itself. A linked add-on unlinks itself when the asset leaves its
  system, which never retires the asset; an asset lists its source and its linked add-ons.
- For the pair no link proposal matched, agents who manage the catalog link by hand an active asset
  an add-on supplied into another active asset of the same customer that it is, entered by hand or
  supplied by another add-on: the add-on that is the first asset's source becomes linked to the
  chosen asset with its reference, as when a link proposal is accepted, and the first asset is
  retired, losing its holder and the reference, and says which asset it was linked into. It is
  refused for an asset entered by hand, for two assets of the same add-on, for a chosen asset that
  add-on is already linked to, for assets of different customers, for a retired asset on either
  side, and for two assets whose hardware UUIDs both exist and differ. Tickets that are not closed
  and link the first asset link the chosen one in its place; closed tickets keep the first asset,
  as a closed ticket changes no more, and so do the remote sessions recorded on it. It is not
  undone by hand: each add-on unlinks itself when the asset leaves its system, as from any asset it
  is linked to.
- When an asset is linked by hand, this passes to the chosen asset too:
  - The services that run on it run on the chosen asset in its place, retired ones too, and one that
    runs on both runs on the chosen asset once. The link passes them whichever customers use them,
    also those outside the access of the agent who links, and tells that agent nothing of those
    customers. A service removed from the first asset after the link stays on the chosen one.
  - The other add-ons linked to it become linked to the chosen asset, each with its reference. One
    that already knows the chosen asset by another reference, as its source or linked to it,
    refuses the whole link: an add-on knows an asset by one reference. When the two are one asset,
    the first reference is removed from the add-on's system, and the add-on unlinks itself from the
    first asset.
  - The open link proposals about it are about the chosen asset from then on, and still say which
    asset matched, and by what. Those agents could not accept there are discarded, by the agent who
    links: those of an add-on that is the chosen asset's source or linked to it, and those whose
    hardware UUID differs from either asset's. As after any discard, the add-on's next attempt with
    that reference creates its own asset. The proposals already on the chosen asset stay.
  - Its holder, when the chosen asset has none; the chosen asset otherwise keeps its own.
- Agents who manage customers set a customer's external references in an add-on's system,
  choosing from the add-on's name list; the add-on only reads them. The add-on replaces its whole
  name list, with the nesting of its names (each name once ignoring case, nested in another of
  the list or at the top, never in itself), under its system's name; the core keeps the latest
  list, also while the add-on is switched off, and a system's names come from one add-on. In that
  system a new external reference, typed or imported, is one of the listed names, spelled as the
  list spells it and its system, and a name that is already an external reference of a customer
  cannot be picked for another. Replacing the list changes no external reference: those typed by
  hand before, and those whose name left the list, stay. A list sent under another system's name
  renames nothing: the references picked before stay under the old name, which no add-on lists
  any more, so names can be typed there again, and the add-on no longer finds them under its
  system. An external reference covers the names nested in it too, unless one of them is an
  external reference of another customer, which then covers it and the names nested in it.
  Anything of the external system that no external reference covers, or that two cover, is not
  imported: the add-on reports it as a conflict, with a sentence that those who manage add-ons can
  act on, replacing its whole list of conflicts. A name that an external reference of an active
  customer covers and that the add-on no longer sees in its system, as when it lost access to it,
  is a conflict too. While it is, the add-on retires none of that customer's assets, and still
  updates those it sees; once no external reference covers the name, what it imported under it is
  retired like anything that left its system
  ([ADR 0011](adr/0011-an-add-on-leaves-alone-what-it-no-longer-sees.md)). The add-on's state,
  which only those who manage add-ons read, shows the latest list, also while the add-on is switched off, and the names of its
  latest name list that no external reference covers. A name an offboarded customer has is
  covered, and so are the names nested in it, even inside the name of an active customer: they
  are not listed, and nothing of them is imported for either customer. Add-ons do not read
  offboarded customers, but read the names they have, without whose they are, so as to import
  nothing of them.
- The live details of an asset come from its source and each add-on it is linked to, asked with
  that add-on's reference when the asset is shown, and only for an active asset of a customer
  that is not offboarded; when an add-on does not answer within 2 seconds, answers with an error
  or is switched off, they are unavailable, and nothing else changes or waits for it. A ticket
  asks first for its assets with a problem, then those with a warning, by the asset states the
  core already has, and shows them in its own order all the same.
- A measure, time or text field of live details that names a standard measure (CPU, memory, a
  volume by its name, boot, operating system) is shown only from the first of the asset's add-ons
  that gives it in the order of add-ons for live details; the others' values of that measure are
  dropped, and the next add-on's is shown only when the ones before it do not answer or do not give
  it. A value read more than 15 minutes ago yields to the first later add-on whose value of that
  measure is current, read within 15 minutes or without saying when, by the core's clock; when no
  later one is, the first's shows however old it is. An add-on with one old value of a standard
  measure yields that measure as a whole. Values that name no standard measure, problems and links
  of every add-on are all shown, however old; an add-on's measures read CPU, memory, volumes by
  name, then the rest in the add-on's order
  ([ADR 0018](adr/0018-live-details-carry-typed-values-and-one-add-on-speaks-for-each-standard-measure.md)).
  The order is one for the whole installation, by default the order the add-ons were registered
  in, an add-on registered later going last; those who manage add-ons read and change it, naming
  every add-on once. It is a setting of the installation: nothing of live details is stored.
- Agents see the assets of all their customers in one list, grouped by asset state, and beside the
  list's entry the number of assets with a problem. The states come from a read of all the assets
  of each add-on at once, which an add-on may offer, with a line saying why in the agents'
  languages; the core waits for it at most 5 seconds and keeps it in memory for 30 seconds, never
  in the database
  ([ADR 0015](adr/0015-the-asset-list-reads-every-add-on-s-states-at-once-and-keeps-them-only-in-memory.md)).
  The assets of an add-on that does not offer it, or is switched off, have no state from it in the
  list, and those of one that does not answer in time have no answer from it; the list does not
  ask them one at a time.
- A row of the ticket list says which add-on opened its ticket, and whether one of the ticket's
  assets has a problem: its asset state is a problem in the list of assets, from the same reads
  of the add-ons. An add-on is read at most once in 30 seconds, and every request of the ticket
  list that arrives while it is being read waits for that read, at most 5 seconds, as the list of
  assets does. An add-on that does not answer, does not offer the read or is switched off does
  not fail the ticket list: the row then says nothing of its assets.
- An add-on that offers remote access opens one view of an asset, such as its desktop, terminal or
  files, through a link that ends after a while (60 minutes unless the add-on is set otherwise),
  made at each opening and never shown nor kept by the help desk
  ([ADR 0014](adr/0014-remote-access-by-short-lived-links-an-add-on-makes-for-one-device.md)).
  Opening it needs the permission to control assets remotely, which only the Administrator has
  until it is given to another role, and access to the asset's customer; it is offered only for
  an active asset whose add-on can reach it now, and for a device that is offline it is shown but
  not offered. The help desk records every remote session, and every refused attempt with its
  reason: agent, asset, customer, view, start, end (or the link's expiry), the ticket it was
  opened from and the add-on's identifier for it. Nobody changes or deletes that record. A remote
  session opened from a ticket shows on that ticket; an asset's remote sessions and
  refused attempts show on its page to every agent with access to its customer, whatever the role
  allows, with the ticket each was opened from only when that ticket's customer is within the
  agent's access too; the whole record is read in Administration by an agent with access to all
  customers.
- An add-on allowed to work tickets opens tickets without a requester for a customer, with a
  priority, assets and services; it adds notes to any ticket and resolves the tickets it opened,
  when they are open or waiting. It never replies and changes nothing else on tickets. It reads
  whether an agent has worked on a ticket, never the notes themselves: an agent has once they
  have been its assignee, written a reply, a note or an announcement on it, or changed it by hand:
  its state (even to the one it had, as when attaching an inbox message to it), priority, links or
  customer, or a child attached to or detached from it, or it to or from a parent. It stays so,
  also once they are unassigned. Notes of add-ons and messages received are no work of an agent.
- An add-on can give a ticket it opens a ticket reference, such as the id of the problem of its
  system the ticket is about, which names that ticket for good: nothing adds, changes or removes
  it later. Opening a ticket again with a ticket reference the add-on gave before opens no second
  ticket, also when two opens come at once: the add-on gets the ticket opened then, in any state,
  closed included, and nothing on it changes, whatever else it sends. A ticket reference names one
  ticket of one add-on, and another add-on's ticket references are its own. Only the add-on that
  gave it reads it, on the ticket and in the changes of its state it is told of; agents and other
  add-ons do not.
- Add-ons registered for `ticket.state_changed` are told of every change of a ticket's state, but for a closing
  to anonymise somebody again after a restore (see "Anonymising"), once, with the state it left, the state it reached and who changed it: an agent, a received
  message that reopened it, or the add-on that resolved a ticket it opened. With a change to Waiting
  they are told the waiting reason and the date of an agreed intervention. A move to the state the
  ticket is already in is no change.
- An alert opens a ticket of the customer of the asset it is about, only when the monitoring
  add-on's rules say so, and at most one ticket per problem of the monitoring system: the add-on
  gives the ticket the problem's id as its ticket reference. When the problem recovers, the add-on
  adds a note and resolves the ticket only if no agent has worked on it (as above), unless its
  rule says otherwise. What the add-on missed, such as while it was down, it catches up on: the
  problems still active that its rules open get their tickets, and the recoveries of open or
  waiting tickets that the monitoring system says it did not deliver are handled as above.
- A monitoring add-on opens at most a safety limit of tickets in a few minutes (by default 20 in
  5), counting every alert ticket it opens. Reaching it, it opens no more and opens one urgent
  ticket for the help desk's own organization, saying how many problems it held back and since
  when, once per time it stops. It resumes only when an agent resolves or closes that ticket, a
  restart included: meanwhile the problems the rules open get no ticket, while recoveries and
  updates still add notes to the tickets already opened and resolve them as the rules say. It then
  opens the tickets of the problems still active that the rules open, under the limit again.

## Assistant

- It proposes on inbox messages (open a ticket for a customer, attach to a ticket, discard) and on
  tickets (priority, assets and services involved, a draft reply, and a topic for a ticket without
  one).
- It never acts alone: every proposal waits for an agent to accept, edit or discard it. An
  accepted draft reply goes into the composer; the agent sends it. An automatic message that joins
  a ticket leads to no proposal there, and is no answer of the requester's to draft a reply to.
- A proposal's rationale is written in every language of the agents' UI, and each agent reads it in
  the language they chose (English when theirs is missing). A draft reply is in the requester's
  language.
- A message or ticket has at most one open proposal of each kind; a newer one replaces it. A
  proposal that no longer applies (the message left the inbox, the ticket was closed) cannot be
  accepted.
- A stored proposal this version does not know, of another kind or of a known kind with a content it
  cannot read, keeps no ticket and no message from opening: it is shown without its content, only
  with its rationale, and an agent discards it but cannot accept it. On an inbox message the triage
  is shown before it. An add-on that proposes such a thing is refused.
- Its language model is a setting: an external service by default, or one on the help desk's own
  servers. Sending customers' mail to an external service is each help desk's data-protection
  decision, and the configuration says so.

## Out of scope for now

Contracts and billing; notifications about deadlines and SLA events for add-ons; an API for
requesters' own programs; identity providers of single customers for the portal; attachments;
custom ticket states.
