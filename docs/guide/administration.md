# Administration

**Administration** needs access to all customers and, for most of its tabs, a permission: you see the
tabs your role allows, and **SLA** and **Remote sessions** in any case. Agents and roles can also be
managed from the [command line](../deploy.md#agents-and-roles).

## Agents

Whoever manages agents adds them, changes their role, resets their password, deactivates and reactivates them.
The first password, and one that is reset, is generated and shown once, to pass on; the agent then has to
choose their own [at the first sign-in with it](README.md#your-first-sign-in), by [the rule for
passwords](README.md#your-password). You act only on agents whose role allows nothing beyond your own, and
only an Administrator acts on Administrators. You do not reset your own password: you change it in **Your
account**, giving the current one. Your own e-mail address, which has no page here and is changed by a script,
asks for the current password too. The same rules hold for resetting
[two-step sign-in](#two-step-sign-in-of-the-agents). Agents who forgot their password can [get a link by
e-mail](README.md#when-you-have-forgotten-your-password) by themselves, where the help desk can send it.

A deactivated agent is signed out and cannot sign in. Their history stays, and their tickets that are
not closed lose their assignee.

### Two-step sign-in of the agents

The list says which agents have [two-step sign-in](two-step-sign-in.md): only who manages agents reads it there. The
[activity record](#of-security), for whoever may read it, has when each set it up, changed it or lost it. Each agent
sets it up for themselves. When one has lost their app and has no recovery code left, press **Reset two-step sign-in**
in their row. Make sure first that it is really them who ask: whoever has their password gets in with it alone from
then on. An agent without a local password goes on signing in through the identity provider.

A reset ends the agent's sessions, and the browsers they always use are no longer [known
ones](README.md#when-a-password-is-wrong). It does not change their password, which alone signs them in until they set
two-step sign-in up again. If that may be known to somebody else, reset it too.

Nobody resets their own: with a code, an agent [changes app or removes it](two-step-sign-in.md#changing-phone-or-app) in
**Your account**. Where no other agent may act on the one who is locked out, as with the only Administrator, whoever
runs the help desk does it from the [command line](two-step-sign-in.md#without-the-phone).

### Customer access

An agent has access to all customers, or to a list of them. For an agent with a list the other
customers do not exist. A change applies at once, and takes them off the tickets of a customer they
lose: the UI says how many. The Administrator always has access to all customers, and giving an agent
that role gives it.

New agents, added here, from the command line or at their first sign-in through the identity provider,
get **Customer access of new agents**: all customers, unless it is switched to none, in which case they
see no customer until given some.

What belongs to the whole installation needs access to all customers, whatever the role allows. An
agent with a list:

- has no administration;
- does not add, import, offboard or bring back customers, and registers no mail domain;
- does not add, change or retire services;
- chooses no name from an add-on's name list, and sees there only those their customers have. They
  still type external references of systems that no add-on lists;
- sends no announcement, does not resolve the children of a parent, and neither reads nor writes a
  parent's internal notes.

What else is different for them is in the pages on [the inbox](inbox.md#with-access-to-some-customers-only),
[tickets](tickets.md#one-failure-several-customers) and
[customers](customers-and-assets.md#requesters).

## Roles

A role is a set of permissions, and every agent has one. Reading tickets, the inbox, customers and the
catalog needs none. A help desk starts with four, and makes others as it needs:

- **Administrator** allows everything, and can be neither changed nor removed. There is always one
  active agent with it.
- **Agent**, the default for new agents, works tickets and sorts the inbox.
- **Supervisor** has what **Agent** starts with, and the permission to see the figures of other agents.
  It is changed, renamed or removed as any other.
- **Privacy and security** has the permissions **Manage personal data**, to
  [remove passages from messages and notes](tickets.md#removing-a-passage), to [export what is kept about a
  requester](personal-data.md#when-a-person-asks-for-a-copy-of-their-data) and to
  [anonymise requesters](personal-data.md), one at a time or [by themselves](personal-data.md#anonymising-by-itself), and
  [customers](personal-data.md#anonymising-a-customer),
  and to read the [activity record](#activity-record), for who looks after personal data without working tickets.
  It is changed, renamed or removed as any other. For **Manage personal data** the agent also needs access to all
  customers.

The default role, and one that some agent has, cannot be removed.

Where the help desk sends mail, resolving a ticket with a requester sends a reply: a role that resolves
tickets needs **Reply to requesters** beside **Work tickets**.

### Figures per agent

The statistics that single out an agent are off after installing and after upgrading. An agent who
manages roles and has access to all customers turns them on, and off again, in the tab **Roles**.

They let the work of single people be followed, and laws on monitoring workers may apply: in Italy,
article 4 of [law 300/1970](https://www.normattiva.it/uri-res/N2Ls?urn:nir:stato:legge:1970-05-20;300~art4)
can ask for an agreement with the workers' representatives or an authorization of the labour
inspectorate, and for workers to be informed. The UI says so before turning them on, and the product
cannot check it: the help desk answers for its own obligations, to look into with its own labour
consultant first.

Who turned them on or off, and when, is recorded each time. Nobody changes or deletes the record, and
only those who can turn them on read it. The [activity record](#activity-record) has it too, for as long
as it is kept. Every agent can read whether they are on, and since when.

- Only the Administrator and **Supervisor** have the permission to see the figures of other agents,
  until another role is given it. While figures per agent are off it shows nothing more.
- Each ticket still shows its assignee, its times and its deadlines to every agent who can read it, and
  its history says which agent had it and when, whether figures per agent are on or off.
- Who has the permission can still match the CSV file filtered on an agent, which has no times, with
  the one that has them, by the number of each ticket. Weigh it before giving the permission.

## SLA

The SLAs, the country, the time zone and the standard values: see [SLAs](slas.md).

## Asset kinds

Every asset has a kind from this list, which says whether its assets move with their holder or stay at
their site. A new help desk starts with Desktop, Laptop, which moves with its holder, Network device,
Printer and Server. The kinds an add-on's configuration names have to be on the list: an asset of
another kind is refused.

## Topics

What tickets are about, in one list for every customer, up to three levels deep and named in each
language. A new help desk starts with Account (Unlock, Password reset, New account), Software
(Installation, Problem), Hardware (Failure), Network (Connection), Mail and Printing.

A topic can be renamed, moved, hidden from requesters, retired and brought back. A requester who opens
a ticket in the portal has to choose one, so while none is visible to them they can open no ticket
there. A retired topic stays on its tickets, and is given to no other.

## Add-ons

Add-ons are registered on the server's command line ([Deploying the help desk](../deploy.md)). Here
they are switched on and off, and the page shows how delivering events to them goes, the names of their
system that no customer's external reference covers, and the conflicts they report. Until a conflict is
gone the add-on does not import what it is about.

The core tries again to deliver an event that an add-on did not take, at most an hour later each time,
and keeps the events of an add-on that is switched off until it is switched on. Either way an event is
removed 30 days after it was made. A line under the add-on then says how many events ended undelivered
and since when: the add-on did not hear of those messages and tickets. The count never goes back to zero.
If it grows, check that the add-on runs, that its URL is right and that it was not left switched off.
While events still wait, the page also says why the latest delivery failed.

An add-on that has not answered for longer than a moment is shown as **not answering**, with since when, and
the [activity record](#of-operation) has an entry of it.

Under each add-on is the URL the core reaches it at. Only an Administrator changes it, or the command
line: the permission to manage add-ons is not enough.

When two add-ons give the same measure of an asset, such as its memory, agents see that of the first in
**Order for live details**.

### An add-on's token

An add-on calls the core with a token of its own. Under each add-on the page says when its token was made and in
which hour the add-on last used it. Three notices ask for a new one:

| Notice | When | What happens |
| --- | --- | --- |
| The token is 12 months old or more | From the same day and hour 12 months after it was made | Nothing: it goes on working. Whoever has copied it over the years can use it too, so replace it. |
| The token ends | From 14 days before its end | Nothing until then. |
| The token ended | From its end on | The add-on's calls are refused, and its log says why. Events still reach it while it is switched on, and it does not work them. |

A token has no end unless whoever makes it gives it one, such as for a trial. Of a token from before the upgrade to
the version that brought this, nobody knows when it was made: its age counts from that upgrade, as the page says,
and it never ends.

Before a token ends, switch the add-on off, so that its events wait, or replace the token.

The notice has the command that makes a new token, `hd addon new-token` with the add-on's name, for whoever
installs the help desk. It makes a new event secret too, and the add-on needs both: follow the four steps of
[Changing the URL or the secrets](../../sdk/README.md#changing-the-url-or-the-secrets), so that no event is lost. A
new token has no end either, unless it is given one with
[`--token-ends`](../../sdk/README.md#a-token-with-an-end).

## Mail and sign-in

Whether reading and sending mail work, or since when they do not, the replies that wait or were given up, and
how agents and requesters sign in. It also shows whether the core has the [installation's
key](../deploy.md#the-installations-key), which the secrets of agents' apps are encrypted with, and when it does
not, what to do: whoever runs the help desk does it, on the server. The [activity record](#of-operation) tells of
each time that reading or sending mail stopped working; **The last attempt failed** is a failure that may still
pass. The settings themselves are on the server. The [inbox time limit](inbox.md#the-time-limit) is set here
too, and so is how many new tickets [one address opens by e-mail](inbox.md#many-messages-from-one-address) within an
hour: whoever sees this page for the state of the mail reads that number, and only an agent with the Administrator
role changes it.

## Remote sessions

Every remote session and every refused attempt, by agent, customer, asset and period. Nobody changes or
deletes this record.

## Activity record

Who did what in the help desk, when and from where, the most recent first. Reading it takes the permission
to read the activity record, which the roles **Administrator** and **Privacy and security** have until you
give it to another one: a role with that permission alone lets someone check without managing agents or
roles. The record starts empty:
nothing from before the upgrade that brings it is in it.

Each entry is of one **category**, which decides [how long it is kept](#how-long-it-is-kept) and whether a
syslog server gets it, and has a **severity**, by what happened alone:

| Category | What it has |
|---|---|
| **Security** | [Who signed in and who tried to](#of-security); who changed agents, roles, customer access, add-ons, how people sign in, whether there are figures per agent, whether the work on tickets is recorded, how long the record itself is kept or where it is sent; who exported data; who removed a passage from a message or a note, who anonymised a requester or a customer, and [what is anonymised by itself](personal-data.md#anonymising-by-itself) |
| **Configuration** | [Every change to the other settings](#of-configuration): SLAs, the inbox time limit, how many new tickets one address opens by e-mail, topics, asset kinds, the add-ons' display names and their order for live details; and [customers, requesters, sites, assets and services](#of-customers-requesters-sites-assets-and-services), with imports |
| **Operation** | [How the product runs](#of-operation): the core's starts, stops and upgrades, what stops working and works again, what was removed at the end of its time, the settings that are missing |
| **Tickets** | [The work on tickets](#the-work-on-tickets), act by act, only while the help desk has it recorded: at first it has not |

[The severities](syslog.md#the-severities) of every kind of entry are in the page on the syslog server.

### Of security

Each entry says when it happened, who did it, what it concerns and the address it came from:

- **Signed in**, with a local password or through the identity provider, and **Signed out**. An agent who
  has to give a code or choose a password first has signed in once they have: until then there is no entry.
  **Signed out** is also there, as done by the agent whose session it was, when someone else signs in from the
  same browser and has one of these to do first. A session that ends on its own, after a time without activity or at
  its maximum, has no entry.
- **Sign-in failed**: the password was wrong, the agent has no local password or is deactivated, or the
  identity provider said who it was and the help desk did not let them in. A wrong current password,
  when an agent changes theirs or sets up two-step sign-in, is one too. Nobody is known to have done it,
  unless an agent was already signed in; the entry says whose account was tried.
- **Wrong sign-in code**: somebody gave the right password of an agent who has [two-step
  sign-in](two-step-sign-in.md), and then a wrong code. The entry says whose account it was. If the agent knows
  nothing of it, somebody else has their password: have it changed. It is there too for a wrong code given in **Your
  account** to ask for a change of two-step sign-in, and then says that the agent did it.
- **Recovery code used**: an agent signed in, or changed their two-step sign-in, with one of their recovery codes in
  place of the app, and how many they have left.
- **Retention time changed**: an Administrator changed how long the entries of security, or the others, are
  kept, from how many months to how many.
- **Syslog server set up, changed or removed**: an Administrator changed
  [where the entries are sent](#a-copy-on-a-syslog-server), with what it was before and after. It says so
  when the server until then did not confirm that it received the entry.
- **Statistics exported** and **Activity record exported**: an agent exported them, the statistics as a
  CSV file or as a PDF, for themselves or for the customer. The entry says which days it covers and with
  which filters and, of the statistics, which customers the agent had access to unless they chose one of
  them. It is there also when the download was then broken off or the print dialog closed, and there is no
  export without it. A page printed with the browser's own command has no entry.
- **Requester's data exported**: an agent, or whoever runs the help desk [from the command
  line](../deploy.md#exporting-what-is-kept-about-a-requester), [exported what is kept about a
  requester](personal-data.md#when-a-person-asks-for-a-copy-of-their-data). The entry has the requester's identifier
  and never their name.
- **Passage removed**: an agent [removed a passage](tickets.md#removing-a-passage) from a message or a note.
  The entry says on which ticket, and on which others its copies were. It never says what was removed.
- **Requester anonymised**: an agent [anonymised a requester](personal-data.md#anonymising-a-requester) with
  their tickets, or whoever runs the help desk did [from the command
  line](../deploy.md#anonymising-a-requester). The entry has the requester's identifier and never who they
  were. Older entries about them name them as anonymised too. **Repeated after a backup was restored** means that
  whoever runs the help desk [did it again](../deploy.md#after-a-backup-is-restored) because a backup had brought
  them back; it can stand under the next one too.
- **Customer: anonymising began**: an agent, or whoever runs the help desk [from the command
  line](../deploy.md#anonymising-a-customer), began to [anonymise a
  customer](personal-data.md#anonymising-a-customer) with its requesters and tickets. **Customer anonymised** is the
  core's own entry for when nothing is left to do. Both have the customer's identifier and never its name.
- **Anonymising by itself changed**: an agent turned [anonymising by
  itself](personal-data.md#anonymising-by-itself) on or off, for tickets and requesters or for discarded messages, or
  changed the retention time, with the values before and after.
- **Guided step after the upgrade confirmed**: an agent did [the guided step](personal-data.md#after-an-upgrade),
  with both switches and times before and after and how many stored originals of e-mails are removed.
- **Personal data anonymised by itself**: how many tickets, requesters and discarded messages, and how many
  stored originals were removed, since the last such entry, one a day at most.
- **Attempts refused**: there were too many failed sign-ins for an account, from an address or both, and
  the help desk began to refuse them. The entry also says whether they came from a [known
  browser](README.md#when-a-password-is-wrong) of that agent: if not, and the refusal is for the account
  alone, the agent still signs in where they always do. The attempts refused after the first are not listed,
  until the refusals end.

Changes are there whoever makes them: an agent, the command line, or the core, at a sign-in through the
identity provider or as it starts. Under what happened, the entry says what it was before and after:

- **Agents**: added, also at their first sign-in through the identity provider; edited, which is their
  name or e-mail address, also when they come from the identity provider; given another role;
  deactivated and reactivated.
- **How agents sign in**: password changed by the agent, also at their first sign-in, reset by someone else, or
  removed; [link to choose a new password](README.md#when-you-have-forgotten-your-password) sent, which nobody is
  known to have asked for, with the address the request came from, and password chosen with it; two-step sign-in
  set up, moved to another app, given new recovery codes or removed by the agent, or reset by someone else; identity
  linked, at a sign-in through the identity provider, or unlinked. The entry never holds the password, a code or
  the app's key.
- **Roles**: added; renamed; given other permissions, with those added and removed; made the default for
  new agents; removed.
- **Customer access**: an agent's, and the one new agents get.
- **Add-ons**: registered, with the events it receives and the scopes of its token; switched on or off;
  given another URL; issued a new token and event secret, with the token's end if it has one; and a token that
  ended, once, within seconds of its end or as the core next starts. The entry never holds the token or the
  secret, and has the URL without the user name, password, query and fragment it may hold: when only those
  changed, it says that the part that changed is not kept. Of a URL with an `@` after its host, where a part of a password
  may be, it has nothing.
- **How people sign in**: local sign-in switched on or off, and the portal's e-mail link, both from the
  command line. When the core starts while one of the two is off, it ends the sessions still open that
  were opened that way, such as those that a restored backup brought back: the entry **Sessions with a
  local password ended**, or **Portal sessions with an e-mail link ended**, says how many, and that the
  core did it. A start that ends none leaves no entry. Switching off from the command line what is off
  already does the same, and the entry says that the command line did it.
- **The installation's key**: [replaced with another one](../deploy.md#the-installations-key), from the
  command line, after the one before was lost. What was encrypted with that one cannot be read any more.
- **Figures per agent**: turned on or off.
- **The recording of the work on tickets**: [turned on or off](#the-work-on-tickets).

### Of configuration

Each change to a setting has an entry, with who made it, from where, and the values before and after:

- **SLAs**: added, renamed, edited, made the default, retired. An SLA added has all it says, and one edited
  what changed of its coverage, its closed days and its times.
- **The SLA settings**: the country, the time zone, the share of deadlines to respect and the threshold for
  at risk; and the **inbox time limit**.
- **New tickets from one address**: how many one address opens by e-mail within an hour.
- **Topics**: added, renamed in either language, moved, shown to requesters or hidden, retired, brought
  back. A topic is written with the ones above it, by the English names of that moment. The entry of one
  retired has the topics under it that were retired with it: the first 20, and how many they are in all.
- **Asset kinds**: added and edited.
- **Add-ons**: the display name an add-on gives itself, which the entry says that the add-on did, and the
  order for live details.

The names of SLAs, topics, asset kinds and add-ons are in the entries, which stay when a name is changed: do
not name one after a person.

#### Of customers, requesters, sites, assets and services

Of these the entry never says what was written, not even a name: only which one it is, by its internal
identifier, and which fields changed. The page shows the name that the customer, the requester, the site,
the asset or the service has now, with the customer it is of, and says when it was offboarded, has departed
or was retired since. A requester without a name is shown by their first address, and one merged into
another by the name of the one who remained.

- **Customers**: added, with the names of the fields given; edited, their SLA and their own thresholds
  included; given a mail domain or an external reference, or without one of them any more; offboarded and
  brought back.
- **Requesters**: added; edited, a key requester's contact address included; given an e-mail address, or
  without one any more; made a key requester, or no longer one; merged, with the entry on the one who
  remains; moved to another customer, which the entry says; departed and brought back. When an address was
  of a departed requester, the entry says of whom.
- **Sites**: added, edited, retired.
- **Assets**: added, edited, retired; linked into another; linked to an add-on, or not, when a link proposal
  is accepted or discarded.
- **Services**: added, edited, retired; given to a customer or taken from one; set to run on an asset, or no
  longer.
- **Imports**: one entry for each, with how many customers, sites, requesters and assets it added and
  edited, whichever they were. A preview has none, nor has an import that changes nothing.
- **What an add-on changes of its assets**: one entry for each run, with how many it added, edited, retired,
  brought back and unlinked, and from when to when. A run is over when the add-on has sent nothing for 30
  seconds, so its entry comes a little later; one that goes on has an entry every hour. An add-on that sends
  the same assets again and again leaves none.

**The core** makes requesters too: for an e-mail from a new address of a customer's mail domain, and at a
first sign-in to the portal. Their entries say for which of the two and have no address, as it would be the
requester's own. When an agent opens a ticket for a new address, or from a message in the inbox, or moves a
ticket with its requester, what that does to the requester has its entry, by the agent.

What follows from a change has no entry of its own:

- a requester who departs or is moved is no longer a key requester and holds no assets;
- one into whom a key requester is merged is a key requester from then on;
- a site that is retired is no longer that of anyone;
- linking an asset into another discards the link proposals that can no longer be accepted;
- your own organization uses every service, from when the one or the other is added.

The language that a requester chooses for the portal has none either: it is their own choice.

### Of operation

The core writes these by itself. They help to see when something broke and for how long; what is wrong now
is also under **Mail and sign-in**, **Add-ons** and **Syslog server**, since the same moment.

A **fault** is something that has not worked for longer than a moment: three attempts in a row have failed,
over 15 seconds or more. There is one entry when it begins and one when it ends, whatever the attempts in
between, and none for a failure that passes at once, such as a server that restarts. Only a file of
certificate authorities that cannot be read (`HD_MAIL_CA_FILE`) is a fault of reading mail at the first
attempt, as there is no other until the core is restarted. Both say since when it
did not work, which is the first failed attempt, some time before the entry; the last one also says how long
it lasted. A restart of the help desk in the middle changes nothing of this. A fault without the entry of its end
is still there.

| What happened | What it means | What to do |
|---|---|---|
| **Core started** | The help desk was started, in that version. | Nothing, if you expected it. |
| **Core stopped** | It was stopped as it should be, by an upgrade, a restart or whoever runs it. | Nothing, if you expected it. Until it starts nobody can use the help desk. |
| **Core ended without stopping** | It was not told to stop, or was given no time: it was killed, it ran out of memory, the machine went off. It says when it was last at work. The next core writes it, up to two minutes after its start. | Look at the container's log and at the machine around that moment. If it happens again, check the memory the container may use. After a backup made while the help desk ran is restored there is one too, and nothing to do. |
| **Core upgraded** | Another version runs than before, or changes were applied to the database, which it says by their numbers. | Nothing, if you expected it. |
| **The database could not be reached** | The core could not reach its database: nobody could use the help desk, and no mail was read. The entry has the time when it began, but it is written only once the database is back: meanwhile the container's log says it. | Check the database, its disk and the network to it, and why it was away. |
| **End of the database's fault** | The core reaches it again. It says for how long it did not. | Nothing. |
| **Reading mail stopped working** | New e-mail does not become messages in the inbox. None is lost: it stays in the mailbox, and is read once it works again. | [What the reason says](#why-something-does-not-work). |
| **End of the fault in reading mail** | It works again, or no mailbox is set any more: the entry says which, and for how long it had not worked. | Nothing: what arrived meanwhile is read now. |
| **Sending mail stopped working** | Replies to requesters and links to the portal wait. A reply is tried again less and less often, and given up in the end. | [What the reason says](#why-something-does-not-work), then look under **Mail and sign-in** at the replies given up. |
| **End of the fault in sending mail** | It works again, or no server is set any more. While the server cannot be reached the help desk tries it once a minute, also with nothing to send; when it refuses the password, every 30 minutes and at a restart, so as not to have the account locked. When it answers but takes no message, the fault ends with the next message it takes. | Nothing: what waits goes by itself. |
| **The add-on stopped answering** | What that add-on does has stopped: its events wait, and its assets show no state. It is told by the events and by its assets' states, whichever it does not answer. One that answers with an error has no such entry. | Check that it runs and that its URL is right, [under Add-ons](#add-ons), and what the reason says. If you no longer use it, switch it off. |
| **End of the add-on's fault** | It answers again, both to its events and when asked for its assets' states, or it was switched off. While it does not, the help desk asks it once a minute, and tries its events again at least every 5 minutes. | Nothing: the events that waited are delivered now. |
| **Events for the add-on ended undelivered** | They were removed 30 days after they were made, and the add-on never heard of those messages and tickets. The entry says how many since the last such entry, one a day at most, and how many in all. | See why it does not get them: it does not run, it refuses them or it was left switched off. |
| **The syslog server stopped taking entries** | Entries wait, and none is lost until its retention time ends. The server gets this one too, once it is back, if its category and severity are sent. | [When entries do not arrive](syslog.md#when-entries-do-not-arrive). |
| **End of the syslog server's fault** | All those that waited have arrived; or the server was removed, or nothing waits for it any more. | Nothing. |
| **Entries of the record removed** | Their [retention time](#how-long-it-is-kept) ended. It says how many of each category since the last such entry, one a day at most. | Nothing. Keep them for longer if you need to. |
| **Setting missing** | The core started without a setting that something needs. It says which one, by the name it has on the server, once and not at every start. | If the help desk is to do that, [give it on the server](../deploy.md); otherwise nothing. `HD_IMAP_URL` is for reading mail; `HD_SMTP_URL` and `HD_MAIL_FROM` are for sending it, both of them; `HD_PUBLIC_URL` is the address in the links it sends; `HD_INSTALLATION_KEY` is the [installation's key](../deploy.md#the-installations-key); without `HD_TRUSTED_PROXIES`, behind a proxy, every sign-in seems to come from the proxy's address. |
| **Setting given** | The core started with a setting that was missing until then. | Nothing. |
| **The installation's key is not the one used before** | The core started with another key: it goes on, but does not read the secrets encrypted with the one used before, and encrypts none. There is one entry, not one for every start. | Whoever runs the help desk [gives it the key used before](../deploy.md#the-installations-key). |
| **The installation's key is again the one used before** | The core started with the right key. | Nothing. |

#### Why something does not work

The entry gives one reason, in the same words for everything. The core's own log has what the server
answered, or the error in full.

| The reason | What to do |
|---|---|
| Its name was not found; the connection was refused; there was no answer; anything on its certificate or on encryption; it closed the connection | The same as [for a syslog server](syslog.md#when-the-server-does-not-take-what-it-is-sent): check the address, the port, the firewall, the certificate. If the server that sends mail can be reached, it takes the connection and then drops the messages: look at its log. |
| It did not take the user name or the password | Has the password of the mailbox, or of the database, been changed or has it expired? Give the new one on the server. |
| The mailbox could not be opened | Check the name of the mailbox in `HD_IMAP_URL`, and that the account may read it. |
| It answered that it cannot do it now | The server has a problem of its own, or too many connections: look at its log. |
| It refused several messages, one after the other | The mail server did not take the replies: check that it lets this account send from the address the replies come from. |
| It answered something that was not expected | Check that the address and the port are those of a mail server of that kind. |
| A message that was read could not be kept | Look at the core's log for what message it was, and why. |
| The file of the certificate authorities could not be read | Check the path in `HD_MAIL_CA_FILE`, and restart the core. |

### The work on tickets

Who did what on which ticket, act by act and in one list for the whole help desk. It is off after installing
and after upgrading, and while it is off work on tickets leaves nothing in the record nor on the syslog
server.

It is for a help desk that has to show, later and in one place, who worked on what and when: to look into an
incident, or for a customer or an auditor who asks for it. If you want to know how one ticket went, its
[history](tickets.md#the-conversation-and-the-history) says it already. If you want to know how the help desk
is doing, use the [statistics](statistics.md).

**What it has**: a ticket opened; its state, its waiting reason, its priority, its topic, its assignee or its
customer changed, with the values before and after; a reply sent; a note added. Each has who did it, when,
and the ticket's number. It is so whoever did it: an agent, also on many tickets at once, an add-on, by the
name it is registered with, or a message received by e-mail or in the portal, which opens or reopens a ticket;
the entry says only that it was a message.

**What it never has**: the title or a text of a ticket, the name or the address of a requester, nor the
address the agent worked from. Reading a ticket leaves no entry, nor do drafts, announcements, links between
tickets, and assets or services added to a ticket.

When work on a ticket adds, names or moves a requester, as when a new sender writes, that has [an entry of its
own](#of-customers-requesters-sites-assets-and-services), whether or not the recording is on, written at
almost the same moment. The page shows the requester's current name on it, so the two read together can tell
whose the ticket is. The syslog server gets only the requester's internal identifier.

#### What to consider first

- It shows the work of each agent, act by act and to the minute. Whoever reads the activity record sees it,
  and can filter it on one agent and export it: look at which roles have that permission.
- It goes to the [syslog server](syslog.md#choosing-the-categories) only if you also choose the category
  **Tickets** there. If it is chosen already, the notice says so: the entries leave at once. Whoever reads
  that server then sees it too, for as long as the server keeps it.
- Rules on monitoring at work may ask for more than turning it on, such as telling the agents first, or
  agreeing it with them or with who represents them. The product gives no legal advice and cannot check it:
  **ask your own adviser before**.
- Choose [how long it is kept](#how-long-it-is-kept): the time is that of every category but security, 3
  months unless changed.
- A busy help desk makes many entries: filter by **Category** to read the others.

#### Turning it on and off

Only an agent with the Administrator role does it, in **Administration > Activity record**, on the card **Work
on tickets in the activity record**: press **Record the work on tickets…**, read what it does, and confirm.
From then on every agent reads in **Your account** that it is on and since when.

**Stop recording the work on tickets** ends it. The entries there are stay until their retention time ends.
Turning it on again does not bring back what was done meanwhile. Both leave an entry of security, with who did
it. When the page says that work on tickets that takes long, or another change of the settings, is under way,
nothing was changed: try again in a moment.

#### How it differs

| | The work on tickets | A ticket's history | [Figures per agent](#figures-per-agent) |
|---|---|---|---|
| What it is | Each act, on every ticket, in one list | The changes of state, priority, customer and assignee of one ticket, in its conversation | Totals and times by agent, in the statistics |
| Who sees it | Who may read the activity record | Every agent who can read the ticket | Each agent their own; the others' with a permission |
| At first | Off | Always on | Off |
| How long | Until its retention time ends | As long as the ticket | As long as the tickets it counts |

Each is apart from the others: turning one on or off changes neither of the others. What the record has of a
change agrees with the ticket's history, to the same instant.

### What is not in it

One request may leave two entries, such as a role renamed and given other permissions at once, or an
agent with a list of customers who becomes an Administrator. A change that changes nothing, or that is
refused, leaves none: an SLA saved as it was, or an add-on that gives the display name it has already as it
starts.

**An account no agent has** is shown as such, without what was typed: it may have been a password typed in
the wrong field. The names of agents and roles are those of that moment, also when they have changed
since; of a very long one, as of a very long URL, the entry has the beginning. Customers,
requesters, sites, assets and services are shown by their current name, as the record does not keep it; one
that is no longer there is only said to be so.
Requesters' sign-ins to the portal are not in the record. No entry holds a
password, a token, what a ticket says or who its requester is. Three cases leave no entry: a password typed
while local sign-in is off, which is not checked; a sign-in through the identity provider refused as it
sets out, because too many from its address were begun; and a return from the identity provider that
does not say who signed in.

Nobody changes an entry, and the record cannot be switched off in the product, but for [the work on
tickets](#the-work-on-tickets); when an entry cannot be written, nobody signs in, nothing is exported, and
none of the changes above is made, from the command line or by an add-on either. Whoever controls the database
itself is beyond what the product can hold back, so give that access to few people, and [send a
copy](#a-copy-on-a-syslog-server) elsewhere. Each entry, but for those of the work on tickets, also goes to
the core's own log, with the message `security record`: a platform that collects the logs of the installation
has a copy, which the retention time does not touch. A customer is there by its internal identifier. An `hd`
command writes its entries' lines where it is run, on standard error: the copy of those may not be in the log
that the platform collects, while the record has them all.

### Filter it

Above the entries, choose what to look for. The filters work together:

- **From** and **To**: the first and the last day, both included, by the clock of the help desk's time
  zone. One alone is enough.
- **Category** and **Severity**: one of each. A severity gives the entries of that one alone, not of the more
  severe ones too.
- **Who did it**: an agent, deactivated ones included, any agent, the command line, the core itself, an
  add-on, a message received, or nobody known, as for a failed sign-in.
- **What it concerns**: an agent, a role, also one removed since, or something else, such as any add-on,
  any customer or the accounts no agent has.
- **What happened**: one kind of entry.

The list has the names agents and roles have now, and finds their entries under earlier names too. The
address of the page keeps the filters, so you can save it or send it to someone who may read the record.
**Reset filters** takes them all off.

### Export it

**Export CSV** makes a file of every entry that the filters give, also those the page does not show yet,
the most recent first. It takes the same permission as reading the record.

- Its columns and fixed words are those of the API in every language: `kind` is `agent.signed_in` where
  the page says **Signed in**. Times are by the help desk's clock, with what it is ahead of UTC.
- The columns `category` and `severity` have them in the words of the API, such as `configuration` and
  `notice`.
- The columns `before` and `after` have the values of a change as `name: value`, and `after` has what an
  export was asked for. A value that has names of its own, such as the times of an SLA, is in brackets, as
  in `limit: (amount: 4, unit: hours)`. Customers have the name they have as you make the file; one that is
  no longer there has its internal identifier. So have a requester, a site, an asset and a service, always,
  and the customer an entry concerns, in `concerns_id`: the file has no name of a requester. Semicolons
  stand between the values and commas between the items of a list, such as permissions. A name with either
  in it, with a bracket, or that could be read as something else, is in quotation marks.
- `id` tells each entry from the others, and is `entry` in its line in the core's own log.
- An apostrophe stands before each `=`, `+`, `-` or `@` that would start a cell in a name or a value, so
  that a spreadsheet reads a text and not a formula.

A file has at most 32 MB, over a hundred thousand entries: beyond that, choose a shorter period or a
filter. It waits for its turn, and is given up when it takes too long, as
[that of the statistics](statistics.md#the-csv-file). The export then has an entry of its own, which the
next file has and this one does not.

### How long it is kept

Each entry is kept for its **retention time** and then removed by itself, for good. There are two, and each
removes its own entries only:

| Entries | Unless you change it | From | To |
|---|---|---|---|
| Of security | 12 months | 6 | 120 |
| The others | 3 months | 1 | 24 |

Neither can be switched off, and there is no other way to remove an entry. The
months are the calendar's: an entry of 10 March kept for 12 months goes on 10 March of the next year, and
where the month has no such day, on its last one.

Whoever reads the record sees both times above it. Only an agent with the Administrator role changes them:
write the months of one and **Save**. A longer time holds from then on, also for the entries there are, and
brings back none of those removed. A shorter one asks first, saying how many entries are older than that
and will be removed shortly: this cannot be undone. The change is in the record, with who made it and the
time before and after.

### A copy on a syslog server

An agent with the Administrator role can have the entries sent to a syslog server, of the categories and the
severities they choose, over an encrypted connection unless they choose otherwise: whoever reads the record
sees which server, and is told there when entries do not arrive. [Sending the activity record to a syslog
server](syslog.md) says how to try it and set it up, what each notice means, what the server needs and what
each message says.

## Personal data

Here whoever has the permission **Manage personal data** and access to all customers chooses whether closed
tickets, departed requesters and discarded messages are anonymised by themselves, and after how long.
[Anonymising by itself](personal-data.md#anonymising-by-itself) says what goes and when, what to check before turning
it on, and what **Waiting to be confirmed** means. While one of them is off the other pages of Administration say so,
to who can change it. After an upgrade they ask for [the guided step](personal-data.md#after-an-upgrade) instead.
