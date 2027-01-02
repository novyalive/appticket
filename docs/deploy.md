# Deploying the help desk

The help desk ships as four container images, a Helm chart and an archive for Compose:

| | |
|---|---|
| `ghcr.io/novyalive/hd-core` | The core: API, the agents' UI (served by the core itself), mail reading and sending, add-on events. Runs `hd serve`; any other `hd` command runs the same way. |
| `ghcr.io/novyalive/hd-assistant` | The Assistant add-on (optional). |
| `ghcr.io/novyalive/hd-zabbix` | The Zabbix add-on (optional). |
| `ghcr.io/novyalive/hd-meshcentral` | The MeshCentral add-on (optional). |
| `oci://ghcr.io/novyalive/charts/hd` | The Helm chart `hd` (its source is `deploy/chart`): the core and the add-ons, the database in one of three modes (a PostgreSQL the chart runs itself, a PostgreSQL cluster through CloudNativePG, or one of your own), backups, an optional test mail server for staging. |
| `hd-compose-1.2.3.tar.gz` | The Compose install for a single host (its source is `deploy/compose`), attached to the GitHub release of each version with its SHA-256 checksum (`hd-compose-1.2.3.tar.gz.sha256`): it unpacks into `hd-compose-1.2.3/`, whose `compose.yaml` runs the images of that version. |

All of them are signed, from the first version after 0.14.0, and each image has a bill of materials, the list of
what is in it: [Verifying a release](verifying.md) says how to check one before installing it, and how to search
the other.

The images are published by `.github/workflows/release.yml` when a version tag (`v1.2.3`) is
pushed: tagged with the version and, for a final version, once it is verified, `latest`. They are built from
`deploy/Dockerfile` (`--target core`, `--target assistant`, `--target zabbix`,
`--target meshcentral`), each for amd64 and arm64 under the same tag (those of 0.6.0 and earlier
for amd64 only), run as the non-root user 10001 and stop cleanly on SIGTERM. The same workflow then publishes the chart with the tag's version
(`1.2.3`, or `1.2.3-rc.1` for a pre-release), and last creates the tag's GitHub release, a
pre-release for a pre-release version, with the tag's description as its notes, and the Compose
archive and the bills of materials attached. It publishes nothing when the tag disagrees with the version in
`deploy/chart/Chart.yaml` or has no description, when the archive cannot be built, or when an image has
a known vulnerability of high or critical severity that already has a fix: the images take the newest
packages of Debian at each build, and are scanned before they are published.

## Quick start

From nothing to a help desk that agents use, in this order; each step's section has its commands:

1. Install it, [on Kubernetes](kubernetes.md#quick-start) or
   [with Compose](compose.md#quick-start), each guide's quick start up to the first agent
   ([Where to install](#where-to-install)).
2. Serve it over HTTPS [behind a reverse proxy](#behind-a-reverse-proxy) that accepts imports
   of 10 MiB, and make the core trust that proxy ([Trusted proxies](#trusted-proxies)).
3. Add the help desk's own organization ([First steps](#first-steps)), then the other agents and
   their roles ([Agents and roles](#agents-and-roles)).
4. If agents are to sign in through the organization's identity provider, set it up and check it
   ([Signing in through an identity provider](#signing-in-through-an-identity-provider)).
5. [Import](importing.md) the customers, their sites, requesters and assets, if they are in CSV
   files.
6. Add the add-ons the help desk uses: [the Assistant](#the-assistant),
   [the Zabbix add-on](#the-zabbix-add-on), [the MeshCentral add-on](#the-meshcentral-add-on).

Agents and administrators go on with [their guide](guide/README.md). Later, what changes with each
version is in [Upgrading](upgrading.md), and in each install's guide: [Backups](kubernetes.md#backups) and
[Upgrades](kubernetes.md#upgrades) on Kubernetes, [Backups](compose.md#backups),
[Upgrades](compose.md#upgrades) and [Restore](compose.md#restore) with Compose.

## Where to install

- **On Kubernetes**, with the Helm chart: [Installing on Kubernetes](kubernetes.md) gives the
  prerequisites, the three database modes and how to choose one, the Secrets, the install itself,
  backups, upgrades, and moving from one database mode to another.
- **On a single host**, with Docker Compose or Podman: [Installing with Compose](compose.md) gives
  the install from the release's archive, with its own PostgreSQL or an existing one, HTTPS,
  backups, upgrades, a restore, and moving to Kubernetes.
- **On a PostgreSQL database of your own**, whatever the install:
  [Running on a PostgreSQL database of your own](external-database.md) says what the DBA creates,
  how the core connects and protects the connection, and how secrets are read from files.

The sections below are the same wherever the help desk runs. Their commands are shown for the
Kubernetes install, with the release `hd` in the namespace `helpdesk`, where `hd` runs inside the
core's pod (`kubectl -n helpdesk exec deploy/hd-core -- hd …`), and their settings as values of
the chart beside the environment variables they set. How they read with Compose is in
[First steps](compose.md#first-steps) of the Compose guide.

On Kubernetes, the namespace comes first: [The namespace](kubernetes.md#the-namespace).

## Behind a reverse proxy

The core serves the agents' UI, the requesters' [portal](#the-requesters-portal) and the API over
plain HTTP. HTTPS is the job of a reverse proxy
in front of it: the ingress controller on Kubernetes ([HTTPS](kubernetes.md#https)), the proxy
the host has with Compose, or Caddy of the Compose install
([deploy/compose/reverse-proxy.md](../deploy/compose/reverse-proxy.md)). Whatever the proxy:

- It serves HTTPS at the address of `HD_PUBLIC_URL`, the `https://` address agents open, with no
  path, which the identity provider sends agents back to, and which the links sent by e-mail lead
  to: those for requesters to sign in and those for agents to choose a new password. It passes
  every request on, the UI, `/portal/` and `/api/` alike. The session cookies are marked `Secure`,
  so browsers keep them only over HTTPS (Chrome and Firefox also for `http://localhost`, which
  Safari may not).
- It adds the browser's address on the right of `X-Forwarded-For`. That is the only header the
  core reads from a proxy: it reads neither `X-Forwarded-Proto`, `X-Forwarded-Host` nor
  `Forwarded`, and uses no WebSocket.
- It passes on the browser's `Sec-Fetch-Site` and `Origin` as they are, as proxies do unless told
  otherwise: the core [checks them](#requests-from-other-sites). It may name the core in `Host`,
  as nginx does by default, once `HD_PUBLIC_URL` is set.
- It accepts requests of up to 10 MiB, the size of an [import](importing.md). nginx and
  ingress-nginx accept 1 MiB unless told otherwise (`client_max_body_size`, the annotation
  `nginx.ingress.kubernetes.io/proxy-body-size`).

### Headers for the browser

Every answer of the core, errors and redirects included, tells the browser what it may do with it.
The proxy passes these headers on as they are, and adds only the last one of the table:

| Header | What it does |
|---|---|
| `X-Content-Type-Options: nosniff` | The browser takes each file for what the core says it is and does not guess. |
| `Referrer-Policy: same-origin` | A site opened from the help desk, by a link or in the window of a remote session, is not told the address it was opened from. The help desk's own requests to itself keep it. |
| `Content-Security-Policy`, on the pages | The agents' UI and the portal load scripts, styles, fonts and images from the installation alone and connect to it alone; nothing else loads, a script written inside a page does not run, and no form is sent anywhere by the browser itself. `frame-ancestors` in it names the sites that may show the page in a frame: none, unless [set otherwise](#showing-the-help-desk-inside-another-site). |
| `Content-Security-Policy`, on everything else | In an answer of the API or a file opened by itself nothing runs and nothing loads, and no site shows it in a frame. |
| `X-Frame-Options: DENY` | The same as `frame-ancestors 'none'`, for what does not know that. It cannot name a site, so the pages do not carry it once one is allowed. |
| `Strict-Transport-Security` | **Not sent by the core**, which speaks plain HTTP and cannot know whether the whole host name is on HTTPS for good. It belongs to whatever ends TLS in front of the core: set it there, once HTTPS works. |

A proxy that adds something to the help desk's pages, such as a script or a banner from another
address, finds it stopped by the policy.

### Requests from other sites

A request that comes with a session, an agent's or a requester's, or with a sign-in under way, and
changes something is taken only when it starts from the help desk's own pages. The core checks it on
every route, signing out included, before it reads or changes anything, beside the browser's own rule for
these cookies (`SameSite=Lax`):

| What the browser sends | The core |
|---|---|
| `Sec-Fetch-Site: same-origin`, or `none` (the person's own doing, which no page started) | takes the request |
| any other `Sec-Fetch-Site`: `cross-site`, and `same-site`, another host of the same domain | refuses it |
| no `Sec-Fetch-Site`, and an `Origin` that is the origin of `HD_PUBLIC_URL` | takes it |
| no `Sec-Fetch-Site`, and any other `Origin`, `null` included | refuses it |
| neither, as command-line clients do | takes it |

What it refuses is answered 403 with the `code` `not_from_own_pages`, and the log has a warning with
the two headers. The UI and the portal say so where the person asked for the change, but for the
language a requester chooses, which the portal then speaks in that browser without keeping it for
the next. Reads, among them the returns from an identity
provider and opening a sign-in link, are not checked, nor are add-ons, which come with a token and
no session.

**Set `HD_PUBLIC_URL` to the address the help desk is opened at**, scheme and port included, such
as `https://helpdesk.example.com`: in Compose it is a line of `.env`; in the chart it is
`core.publicUrl`, or `https://` and `ingress.host` when that is empty and the Ingress is on.
Only its scheme, host and port count here. Current browsers send `Sec-Fetch-Site` over HTTPS and
to `localhost`, and work whatever the setting says, also at a second address or through a
port-forward. Older ones (Safari before 16.4) send `Origin` alone, and with those the help desk
can be read but not changed at an address other than that of `HD_PUBLIC_URL`. Without the setting,
or when it is not an `https://` or `http://` address, which the core says in the log at start, the
core compares `Origin` with the `Host` of the request: then the proxy must pass on the browser's
`Host`.

Over plain HTTP, but for `localhost`, browsers send no `Sec-Fetch-Site`; they do not keep the
session cookies there either, so nobody is signed in and there is nothing to check.

### Showing the help desk inside another site

No other site shows the help desk in a frame. For one that is to, such as an intranet, name it in
`HD_FRAME_ANCESTORS`, or in the chart:

```yaml
core:
  frameAncestors:
    - https://intranet.example.com
```

`HD_FRAME_ANCESTORS` separates several with commas. Each is an origin: `https://` or `http://`, the
host name and, if it is not the usual one, the port, with no path and no `*`. The core does not
start with anything else, and says which entry is wrong. When a frame is inside another frame, every
site around the help desk must be named. The setting holds for the agents' UI and the portal alike.

What works in the frame depends on where the site is, because the browser keeps the help desk's
session cookies (`SameSite=Lax`) from the pages of other sites:

- **On the same site as the help desk**, that is with the same scheme and the same registered
  domain, such as `https://intranet.example.com` around `https://helpdesk.example.com`, agents sign
  in with their password inside the frame and work there, and whoever is already signed in, in a
  tab of the same browser, is signed in in the frame too. Signing in through the identity provider
  does not start inside a frame: the core refuses it, and the frame shows the browser's own sign of
  a page it may not show, without a reason. Sign in in a tab of the same browser, then reload the
  page around the frame.
- **On any other site**, the frame shows the sign-in page and nobody can sign in there, nor is
  whoever is signed in elsewhere: link to the help desk instead.

### Trusted proxies

A failed sign-in counts under the address of the connection it comes on, which behind a proxy is
the proxy's: with no proxy trusted, a handful of failures by anyone (nine with the defaults)
refuse every agent for a while ([Failed sign-ins](kubernetes.md#failed-sign-ins)). Every request
for a link to the requesters' [portal](#the-requesters-portal) counts the same way, under the
address of its connection, though apart from agents' failed sign-ins: with no proxy trusted,
every requester counts under the proxy's address, so ordinary use of the portal (nine requests
for links within 15 minutes from all requesters together, with the defaults) holds back every
requester's link for a while, without a word on the portal's page. Agents' sign-ins are not
affected by it. The chart trusts no proxy unless `core.signIn.trustedProxies` is set, so a chart
install whose requesters use the portal must set it
([Failed sign-ins](kubernetes.md#failed-sign-ins)); Compose trusts its own network by default.
`HD_TRUSTED_PROXIES` lists the proxies whose `X-Forwarded-For` the core believes, as addresses or
networks separated by commas (`192.0.2.10, 198.51.100.0/24`); empty, it believes none, and the core
says so in its log at every start, as a warning when `HD_PUBLIC_URL` is `https://`: the core serves
plain HTTP, so a proxy is then in front of it. The [activity
record](guide/administration.md#activity-record) shows the same address: with no proxy trusted, the
proxy's for everyone.

The core reads the header from the right and takes the first address that is not a trusted
proxy; what the browser itself wrote on the left is never believed. With a load balancer in front
of the proxy that adds to `X-Forwarded-For` too, list its addresses as well, and make sure the
proxy passes on what the load balancer added. List only proxies that you run: anything that
connects from a listed address can write `X-Forwarded-For`, and so get round the limit per
address. The limit per account still holds.

## First steps

The `hd` command runs inside the core's pod, with the pod's database settings:

```sh
# The help desk's own organization, with its mail domain.
kubectl -n helpdesk exec deploy/hd-core -- hd customer add "Northgate Studio" --help-desk --domain example.com

# The first agent, who gets the Administrator role; a password is generated and printed once.
kubectl -n helpdesk exec deploy/hd-core -- hd agent add agent@example.com --name "Ada Agent"
```

After [The first sign-in](kubernetes.md#the-first-sign-in) the first agent is there already.
To choose the password yourself instead, pass it through the environment of the command:
`kubectl -n helpdesk exec deploy/hd-core -- env HD_AGENT_PASSWORD='…' hd agent add …`, or name a file
holding it with `HD_AGENT_PASSWORD_FILE` or `--password-file`. It follows
[the rule for agents' passwords](guide/README.md#your-password); when it does not, the command says why
and changes nothing. One the command generates is always taken. Either way the agent replaces it with one
of their own at the first sign-in with it ([Your first sign-in](guide/README.md#your-first-sign-in)).
Customers, their domains, assets and services can then be managed in the UI, and so can agents and
roles, under Administration: [the guide for agents and administrators](guide/README.md) says how to
work with the help desk, and this page how to run it.

A new help desk starts with a list of [asset kinds](guide/administration.md#asset-kinds) and one of
[topics](guide/administration.md#topics), which agents change under Administration. The kinds an
add-on's configuration names, `assets.default_kind` and those of its rules, are names on that list;
an asset of a kind not on it is refused. A help desk whose database was already there keeps its list
of kinds as it is, so add there the kinds its add-ons name; it gets no topics from the upgrade, and
only the Administrator manages them until a role is given the permission (`topics.manage`).

It starts with no SLA, and with Italy and `Europe/Rome` as its country and time zone, by which the
hours of every SLA are read: check the two under Administration, SLA
([The installation's values](guide/slas.md#the-installations-values)). The core carries its own
time-zone database, so the host's time zone and its `TZ` change nothing. When it does not know the
country or the time zone set, or cannot count a time an SLA gives, it logs a warning for each ticket
and deadline ([When a time cannot be counted](guide/slas.md#when-a-time-cannot-be-counted)).

Set both `HD_MAIL_FROM` and `HD_SMTP_URL`, or neither. Without `HD_MAIL_FROM` the help desk sends no
mail, and agents resolve every ticket with an internal note, which the requester does not receive.
With it and without `HD_SMTP_URL` the help desk counts as sending mail: replies are written, resolve
tickets, and wait in the outbox until the server is set.

The core makes each CSV file of the statistics in memory, of 32 MB at most and two at a time
([The CSV file](guide/statistics.md#the-csv-file)): allow for it in the memory you give the core.

When tickets are opened and written on, and the instants of their history, are read from the clock of
the machine the core runs on, not from the database's: keep it set by the network, as Kubernetes nodes
and most systems do, on every machine that runs the core, and on the database's, which gives when a
ticket was last changed. What was written on a ticket while a clock was ahead keeps its instant, as
nothing on a ticket goes back: what follows on that ticket comes just after it, and so does the turn
it is, until the real time has caught up.

### Agents and roles

Every agent has one role ([ADR 0007](adr/0007-roles-and-permissions.md)). The first agent gets
the built-in Administrator role, which allows everything; later agents get the default role
(`Agent`, which works tickets and sorts the inbox) unless `--role` names another. Roles and
agents are managed in the UI by agents whose role allows it, or with the `hd` command:

```sh
hd role permissions                      # the permissions a role can hold
hd role list
hd role add "Front desk" --permission inbox.triage --permission tickets.work
hd role default "Front desk"             # the role new agents get
hd agent add bo@example.com --name "Bo" --role "Front desk"
hd agent set-role bo@example.com Administrator
hd agent set-password bo@example.com     # generated and printed, or from HD_AGENT_PASSWORD(_FILE)
hd agent reset-two-step bo@example.com   # the password alone signs in, until they set it up again
hd agent deactivate bo@example.com       # cannot sign in; their open tickets are unassigned
hd agent reactivate bo@example.com
```

A password set here, with `hd agent add` or `hd agent set-password`, is replaced by the agent at their first
sign-in with it, as is one given in Administration. An agent who has set up [two-step
sign-in](guide/two-step-sign-in.md) is asked for its code with that password too. `hd agent reset-two-step` takes it
away from whoever has lost both the app and the recovery codes, the only Administrator among them: it ends their
sessions, leaves their password as it is, and says when there was nothing to reset.

The core always keeps one active agent with the Administrator role. If nobody who can still sign
in has it, `hd agent set-role <e-mail> Administrator` gives it back; the command line is not
limited by roles. Upgrading from a version without roles makes every existing agent an
Administrator.

A second ready-made role, `Supervisor`, holds what the `Agent` role starts with and the permission
to see the figures of other agents (`agents.view_figures`). Figures per agent, the statistics that
single out an agent, are off after installing and after upgrading
([ADR 0021](adr/0021-figures-per-agent-are-off-until-the-help-desk-turns-them-on.md)); laws on
monitoring workers may apply to turning them on. The guide says what the
[roles](guide/administration.md#roles) hold and
[what to weigh first](guide/administration.md#figures-per-agent).

A third one, `Privacy and security`, holds the permissions to manage personal data
(`personal_data.manage`), which allows removing passages from messages and notes,
[anonymising requesters](guide/personal-data.md) and choosing when closed tickets and departed requesters are
[anonymised by themselves](guide/personal-data.md#anonymising-by-itself), and to read the activity record
(`security_record.view`). Besides it only the Administrator has the first. What removing a passage does not
reach, backups among it, is in [the guide](guide/tickets.md#removing-a-passage).

Controlling assets remotely (`assets.remote_control`) opens the desktop, terminal or files of an
asset, beside its live details, through an add-on that offers remote access
([ADR 0014](adr/0014-remote-access-by-short-lived-links-an-add-on-makes-for-one-device.md)). Only
the Administrator has it: the upgrade that brings it gives it to no other role, the default role
included, so other agents get it from a role that holds it (`hd role set` replaces a role's
permissions, so it names those the role keeps too):

```sh
hd role set Agent --permission tickets.work --permission tickets.reply --permission tickets.open \
  --permission tickets.assign --permission tickets.move --permission inbox.triage \
  --permission assets.remote_control
```

The help desk records every remote session and every refused attempt with its reason
([Remote access](guide/customers-and-assets.md#remote-access)). An add-on offers remote access
only once it is set to, and its account in its own system then needs the rights to control those
devices remotely and to share them: its token and credentials are worth that much. It says when a
session ended with the scope `remote_sessions:write`, which only registering it gives; otherwise a
session ends in the record at the link's end. The MeshCentral add-on offers it with `[remote_access]` in its configuration
([Remote access](../addons/meshcentral/README.md#remote-access)), and never says when a session
ended.

Every agent also has a customer access
([ADR 0012](adr/0012-customer-access-is-on-the-agent-apart-from-the-role.md)): all customers, or
a list of them, set in the UI under Administration, Agents by an agent who manages agents and has
access to all customers. Agents there before the upgrade that brought it have access to all
customers. New agents, added in the UI, with `hd agent add` or at their first sign-in through the
identity provider, get the installation's default customer access, set there too: all customers
unless it is switched to none, in which case a new agent sees no customer until given some. The
Administrator always has access to all customers: an agent added with the Administrator role gets
it whatever the default, and giving an agent the Administrator role, in the UI or with
`hd agent set-role`, gives it to them too. What an agent with a list of customers cannot do is in
[Customer access](guide/administration.md#customer-access).

### Reading the mail

The core reads the new messages of the mailbox in `HD_IMAP_URL` every `HD_IMAP_POLL_SECONDS` (30
by default; `core.mail.pollSeconds` in the chart), one at a time, and leaves them there as they are.

**The original of an e-mail, with its attachments, is only in the mailbox:** the core keeps the sender, the
subject and the text. Keep the mail there for as long as agents may need the originals, back the mailbox up, and
let agents read it.

When the mail server numbers the mailbox anew, as after it was restored or moved to another server, the core
reads it from the start and skips the messages that arrived before the latest one it had read. This holds with the
same user name in `HD_IMAP_URL`: with another, only the messages' identifiers tell what was read.

- Stop the core while mail is copied into another mailbox, and have the copy keep the date each message arrived
  (the IMAP `INTERNALDATE`): with other dates, only the identifiers tell what was read.
- A message with an old date that came into the mailbox while it was being numbered anew, as one moved there
  from another folder, is skipped too. The log then says `the mail server numbered the mailbox anew: messages
  skipped` and how many of them the help desk does not know: look in the mailbox for messages with an old date
  that are not in the help desk.
- While the server does not answer when the messages arrived, or refuses to say, the core asks again at every read
  until an hour after the first failure, and reads no mail meanwhile: **Administration** says that reading fails.
  Then it reads the mail, and only the identifiers tell what was read: the mail that was in the mailbox before
  the help desk first read it comes in too. To prevent that, stop the core within the hour, and start it again
  once the server says when the messages arrived; if the hour is over by then, it asks once more before it goes on.

How much of a message it takes is bounded:

- `HD_MAIL_MAX_MESSAGE_BYTES` (`core.mail.maxMessageBytes` in the chart) is the largest message
  read whole, attachments included, in bytes: 26214400, 25 MiB, by default. Of a larger one the core
  reads only the headers. It joins its ticket, opens one or waits in the inbox as any other, and its
  text says, in place of the body, that it was too large to read and how large it was. The value is a
  positive number, at most 268435456 (256 MiB): with any other the core does not start, and says so. A
  message is held in memory while it is stored, so give the core more memory with a higher limit.
- A message the mail server does not give whole, or gives without its size, is kept with its sender and subject
  in the same way, and its text says so; one whose headers it does not give either waits in the
  inbox without them. When the server says that this is only for now (`[UNAVAILABLE]`), the core
  asks for the message again at the next read.
- Of the headers read alone, only whole ones within the first 256 KiB count.
- The text kept of a message is at most 1 MiB. A longer one is cut there, and its last line says so.
- The subject is kept up to 500 characters and the sender's name up to 200, a longer one cut with an
  ellipsis as the last of them. A ticket opened from the message has the kept subject as its title.
- Of the messages one refers to (its `References` header) the last 100 are read, with all of its
  `In-Reply-To`: by these a reply finds its ticket.
- A message that says it was written by a mail system (`Auto-Submitted` with any value but `no`, or
  else `Precedence: auto_reply`, `bulk` or `junk`), such as an out-of-office reply, neither reopens
  nor opens a ticket: it joins the one it answers, or waits in the inbox. So does the e-mail of a
  device or a monitoring system that sends these headers.

A mail server that stops answering is given up: after 30 seconds to connect and 30 more to agree on
TLS, and then once it has said nothing for 60 seconds. A step, such as logging in or listing the new
messages, has 10 minutes in all, and fetching a message also the time its size takes at 8 KiB a
second, so that a slow server that keeps sending gets it through. The core tries again at the next read, and
the Mail and sign-in tab of Administration shows at which step it stopped.

### Sessions

An agent's session ends at the first of these, the same whether they signed in with a local
password or through the identity provider
([ADR 0013](adr/0013-sessions-end-with-the-browser-on-inactivity-and-within-the-day.md)):

- the browser closing: the session cookie carries no expiry;
- `idleMinutes` without the agent's own activity, 60 unless set otherwise (5 to 480, and not more
  than `maxHours` allows). Opening a page, saving or typing a reply that is saved as a draft is
  activity; the UI's own refreshes of the ticket list, the inbox and an open ticket are not, so a
  help desk left open in a tab still ends;
- `maxHours` after the sign-in, 10 unless set otherwise (1 to 24), whatever the agent does.

```yaml
core:
  session:
    idleMinutes: 60
    maxHours: 10
```

Outside the chart they are `HD_SESSION_IDLE_MINUTES` and `HD_SESSION_MAX_HOURS`. The core keeps
both limits and reads them at every request, so a change applies to the sessions already open
once the core has restarted with it; a value out of bounds keeps the core from starting, and says
which. The UI warns two minutes before the inactivity limit, with a button to stay signed in, and
five minutes before the maximum, saying when the session ends; that one cannot be extended. Once
the session has ended, the sign-in page says why and brings the agent back to the page they were
on. Signing out of a session opened through the identity provider also ends the provider's
session (see below). No setting keeps a session longer, and there is no "remember me".

### The installation's key

The installation's key encrypts the secrets of agents' authenticator apps, which the core needs to check
the codes of their [two-step sign-in](guide/two-step-sign-in.md). Without it no agent sets up two-step sign-in, and
those who have it sign in only with their recovery codes. The key comes with the deployment, in
`HD_INSTALLATION_KEY` or in the file that `HD_INSTALLATION_KEY_FILE` names, and is never in the database. It is
64 hexadecimal digits, 32 random bytes; anything else keeps the core from starting, with a message that says
what a key is and does not repeat what was given.

- On Kubernetes the chart makes it, unless it is given a Secret of your own
  ([The installation's key](kubernetes.md#the-installations-key) of that guide).
- With Compose you make it, once
  ([The installation's key](compose.md#the-installations-key) of that guide).
- Elsewhere, `openssl rand -hex 32` makes one.

**Keep a copy of the key, apart from the database's backups.** No dump or backup of the database holds
it: a dump restored without the key has everything but the secrets encrypted with it. Apart, because
whoever has both reads those secrets: a password manager is a good place. Make it once, and give the
same one to every install that the database moves to.

The core remembers which key it uses by a value in the database derived from it, from which the key
cannot be found. It starts also without a key, or with another one, and everything that needs none goes
on; it encrypts no secret of an app and checks no code of one until the right key is there, and says what is
wrong in its log, under **Mail and sign-in** in Administration, in the [activity
record](guide/administration.md#of-operation) and with

```sh
kubectl -n helpdesk exec deploy/hd-core -- hd installation-key
```

which fails, with the same message, unless the installation has its key. What it says:

- **The installation has no key**: it never had one. Make it, and restart the core with it.
- **The key is missing**: there was one. Give that one back, not a new one.
- **The key is not the one used before**: another one was made, or the database comes from another
  install. Give the one used before, and restart the core.

When the key used before is lost for good, what was encrypted with it is lost too, and nothing brings it
back. Have the key that the core has now take its place, such as the one that the chart made on another
cluster where the database was restored:

```sh
kubectl -n helpdesk exec deploy/hd-core -- hd installation-key replace
```

It works at once, without a restart, and leaves an entry in the activity record. The secrets encrypted
with the lost key stay unreadable: the agents who had two-step sign-in go on having it, with their recovery codes
alone. With one of those each [sets up the app again](guide/two-step-sign-in.md#changing-phone-or-app) in **Your
account**, and with another signs in first, if they are signed out; whoever has too few is
[reset](guide/two-step-sign-in.md#without-the-phone), which needs no key. Should the lost key turn up, the same
command, with the core restarted with that key, puts it back, and the apps set up with the other one are then the
unreadable ones.

To give up a key that is not lost, see first that there is a copy of it for as long as a dump may need it,
then give the core another one and restart it, and run the same command. The Secret that the chart generated
is [deleted for that](kubernetes.md#the-installations-key).

### Agents who have forgotten their password

The sign-in page offers them [a link by e-mail](guide/README.md#when-you-have-forgotten-your-password) to choose a
new one, as soon as the core has what it takes: `HD_PUBLIC_URL`, `HD_MAIL_FROM` and `HD_SMTP_URL`. With one of
them missing, or with a public address on `http://` away from this machine, it does not, and the core says so in
its log as it starts; an agent then gets a new password from Administration or with `hd agent set-password`. It is
not offered either while [local sign-in is off](#switching-local-sign-in-off).

The link leads to `HD_PUBLIC_URL`, never to the address a request came to, and works once within 30 minutes.
Requests are limited as [failed sign-ins](kubernetes.md#failed-sign-ins) are, with their settings, for the e-mail
typed and from the browser's address, and are counted apart from those and from the links of the portal; so the
core has to know its [trusted proxies](#trusted-proxies) here too. The answer is the same whoever's the e-mail
is.

No link goes to an address whose mail the help desk reads, as every agent would find it there: `HD_MAIL_FROM`, the
user of `HD_IMAP_URL` (without an `@`, at the domain of `HD_MAIL_FROM`) and every address the help desk has sent
messages from. The log then says `no link to choose a new password was sent: the help desk reads the mail of the
agent's address`, with the agent's identifier. The core cannot know of an alias of its mailbox that it never wrote
from, nor of another mailbox that is forwarded to it: do not give an agent such an address. A link sent there does
not work any more once the core has taken that e-mail in, so that nobody can use it from the inbox; whoever opens
the mailbox itself with a mail program may find it before.

### The requesters' portal

Requesters have a portal at `/portal/` of the same address, such as
`https://helpdesk.example.com/portal/`
([ADR 0017](adr/0017-requesters-sign-in-to-the-portal-with-an-e-mail-link-or-one-identity-provider.md)).
It needs nothing more from the proxy, which passes every path on, as long as the core
[trusts it](#trusted-proxies): with the chart, set `core.signIn.trustedProxies` to the addresses
the ingress controller connects from, or a handful of requests for links hold back every
requester's link. A requester types one of their addresses and gets a link by e-mail
that signs them in, once and within 15 minutes; a new link voids the ones sent before. An address
of nobody whose domain is registered on a customer gets a link too, and becomes a requester of
that customer when the link is followed, as with a first e-mail. Requests for links are limited
as [failed sign-ins](kubernetes.md#failed-sign-ins) are, with their settings, for the address
asked for and from the browser's address, but counted apart from agents' failed sign-ins: requests
for links to an agent's address do not hold back that agent's password sign-in, nor do wrong
passwords hold back links. Links to addresses of a registered domain that lead to no requester
yet are also limited per domain, to `HD_SIGN_IN_LINKS_PER_DOMAIN` (default 30) within
`HD_SIGN_IN_WINDOW_SECONDS`, so that made-up addresses of one domain do not flood the customer's
mailbox; a requester's addresses are never counted
([Failed sign-ins](kubernetes.md#failed-sign-ins) says how to choose it). The page answers the
same whatever the address, and whether a request was refused or held back for its domain, before
the address is looked up; a slowed one answers later. A failure to send a link is logged without the address. A core that stops waits, once the
requests under way have ended, up to 5 seconds for the links it has answered for to be queued in
the outbox, which a restart keeps; then it logs how many it leaves not on their way, which their
requesters ask for again. People of one office behind one public address share its count of
requests for links, as agents share theirs of failed sign-ins. The link leads to
`HD_PUBLIC_URL`, never to the address a request came to, and the e-mail is sent from
`HD_MAIL_FROM`, named after `HD_MAIL_FROM_NAME` ("Your link to sign in to the Help desk portal"),
through the server of `HD_SMTP_URL` with the replies' retries. Without `HD_PUBLIC_URL`,
`HD_MAIL_FROM` or `HD_SMTP_URL`, or with a public address on
`http://` away from this machine, the core logs at startup that requesters cannot get links, and
the portal says so to whoever asks for one. In the chart, `core.publicUrl` is `https://` and
`ingress.host` when it is empty and the Ingress is on; with the Ingress off, set it.

A requester's session follows the agents' [limits](#sessions), with the same settings and
warnings, apart from the agents': its cookie, `hd_portal_session`, goes to the portal's API
(`/api/portal/`) only, and a person who is both an agent and a requester signs in to each
separately; signing in again in the same browser ends the session it had. Removing an address from
a requester ends the sessions opened with it and voids the links sent to it, at once; a session
opened through the [identity provider](#requesters-signing-in-through-an-identity-provider)
configured, where their account is linked to them, goes on with another of their addresses. The
portal speaks English or Italian, from the requester's browser at their first sign-in, then as they
choose; the e-mail with the link is in the same language. Agents see on a requester's page when they
last signed in to the portal.

What requesters see once signed in is in
[What the requester sees](guide/tickets.md#what-the-requester-sees).

#### Requesters signing in through an identity provider

Requesters can also sign in through an OpenID Connect identity provider for requesters, apart from
the [agents' one](#signing-in-through-an-identity-provider), such as a realm the help desk keeps for
its customers' people. The portal's sign-in page then shows a "Sign in with …" button beside the
e-mail link. The provider says who the person is, and the help desk recognises them by the rule a
link's address follows. The first time, only an address the provider says is verified counts: a
requester's address signs that requester in, and an address of nobody whose domain is registered on
a customer makes a requester of that customer, named as the provider names them. From then on the
provider's stable identifier (`sub`) finds the requester, even after the address changed there or is
someone else's, verified or not. The address they sign in with, which replies to the tickets they
open in the portal go to, is always one of theirs: the provider's when it is verified and theirs,
else the one they were first linked by while it is theirs, else the first of their addresses. The
provider never says which customer someone belongs to and never changes a requester's name or
addresses; the accounts there are the help desk's to make, and the help desk neither creates nor
syncs them. A requester linked to one account of the provider is not linked to another by their
address. Merging requesters passes the account of the one merged away to the one that remains,
unless that one has their own. With an authorized group, only the provider's users in it sign in,
checked at every sign-in, the first and the later ones; being in it makes nobody a requester the
rules above would not make. A departed requester, one of an offboarded customer, someone not in
the authorized group, an address the provider has not verified at the first sign-in and anyone
else are refused, all with the same message on the portal's page; the core's log line "sign-in to
the portal through the identity provider refused" names the rule (`reason`, such as
`not_in_authorized_group`) and the provider's identifier, never the address.

Signing out of the portal also ends the session at the provider, when it offers an end-session
endpoint, as the [agents'](#signing-in-through-an-identity-provider) does: the portal sends the
requester there with the sign-in's ID token, and the provider sends them back to the portal's
sign-in page. A session opened with an e-mail link, or one that ended on its own, ends only the
portal's.

1. At the provider, register a confidential client for the portal (authorization code flow; the
   core uses PKCE with S256) with the redirect URI
   `<public URL>/api/portal/identity-provider/callback`, such as
   `https://helpdesk.example.com/api/portal/identity-provider/callback`, and the post-logout
   redirect URI `<public URL>/portal/`, such as `https://helpdesk.example.com/portal/`, where the
   provider sends the requester back after signing out.
2. Put its secret in a Secret:

   ```sh
   kubectl -n helpdesk create secret generic hd-portal-oidc --from-literal=client-secret='…'
   ```

3. Set the values, and upgrade:

   ```yaml
   core:
     publicUrl: https://helpdesk.example.com   # empty: https:// and ingress.host
     portalOidc:
       issuer: https://login.example.com/realms/customers
       clientId: helpdesk-portal
       existingSecret: hd-portal-oidc
       label: Northgate Accounts               # the button reads "Sign in with Northgate Accounts"
       authorizedGroup: portal-requesters      # empty: everyone the provider signs in
       groupClaim: groups
   ```

Outside the chart the same settings are environment variables: `HD_PORTAL_OIDC_ISSUER`,
`HD_PORTAL_OIDC_CLIENT_ID`, `HD_PORTAL_OIDC_CLIENT_SECRET` or `HD_PORTAL_OIDC_CLIENT_SECRET_FILE`,
`HD_PUBLIC_URL`, `HD_PORTAL_OIDC_LABEL` (default `OpenID Connect`),
`HD_PORTAL_OIDC_AUTHORIZED_GROUP` (none by default) and `HD_PORTAL_OIDC_GROUP_CLAIM` (default
`groups`). They follow the agents' rules: `https://` addresses, `http://` only on the core's own
machine; nothing changes without an issuer, client id and secret, and with only some of them, or
with an authorized group alone, the core does not start, saying which are missing; the provider
is read when a requester signs in, not at startup. The authorized group is looked for in the ID
token as the [agents'](#the-authorized-group) is: in a claim at the token's top level, a list of
strings or a single string, the value compared exactly; the core's log line "the ID token does
not put the person in the authorized group" says what the claim held. Sign-ins begun are limited
per network address as for agents, counted apart from theirs: only a browser navigating to the
sign-in takes a place, and one that starts again takes the place it had. The e-mail link stays on
the page, unless [switched off](#switching-the-e-mail-link-off), and still needs `HD_PUBLIC_URL`,
`HD_MAIL_FROM` and `HD_SMTP_URL`: without them it says that the help desk cannot send links.

The Mail and sign-in tab of Administration shows, under "Signing in to the portal", whether the
e-mail link is on and which identity provider for requesters is configured.

#### Switching the e-mail link off

Once requesters sign in through the identity provider for requesters, the e-mail link can be
switched off for the whole installation, so that the provider decides who comes in. Whether it is
on is kept in the database, not in the deployment, and changed with `hd`, as
[local sign-in](#switching-local-sign-in-off) is. Switching it off is refused while no identity
provider for requesters is configured: `hd` reads the provider's settings, and the
[limits of a session](#sessions) that tell which ones are still open, from its environment, so run it
in the core's container, where the chart sets them.

```sh
kubectl -n helpdesk exec deploy/hd-core -- hd sign-in email-link off   # requesters sign in through the provider only
kubectl -n helpdesk exec deploy/hd-core -- hd sign-in email-link       # says whether it is on or off
kubectl -n helpdesk exec deploy/hd-core -- hd sign-in email-link on    # links work again
```

Switching it off voids the links sent and not yet followed and ends every portal session opened
with one, at once; sessions opened through the provider go on. From then on the portal's sign-in
page shows only the "Sign in with …" button, and the API refuses to send links (403, before
counting the request). The command line can always switch it back on, such as when the provider
cannot be reached.

Should the identity provider for requesters later be removed from the deployment while the e-mail
link is off, requesters sign in with links all the same, so that they always have a way in, and
the core logs a warning at every start; the setting stays off, and applies again once a provider
is configured. When the core starts with the e-mail link off and a provider configured, it ends
any session opened with a link that is still there.

### Signing in through an identity provider

Agents can sign in through the organization's OpenID Connect identity provider (such as
Keycloak, Authentik or Google) next to their local password
([ADR 0008](adr/0008-identity-providers-authenticate-the-product-authorizes.md)). The sign-in
page then shows a "Sign in with …" button. Without an [authorized group](#the-authorized-group)
only existing agents sign in this way: someone the provider knows who is not an agent of the help
desk is refused. With one, only the provider's users in that group sign in, and someone in it who
is not an agent yet becomes one at their first sign-in.

1. At the provider, register a confidential client for the help desk (authorization code flow;
   the core uses PKCE with S256) with the redirect URI
   `<public URL>/api/session/identity-provider/callback`, such as
   `https://helpdesk.example.com/api/session/identity-provider/callback`, and the post-logout
   redirect URI `<public URL>/`, such as `https://helpdesk.example.com/`, where the provider
   sends the agent back after signing out.
2. Put its secret in a Secret:

   ```sh
   kubectl -n helpdesk create secret generic hd-oidc --from-literal=client-secret='…'
   ```

3. Set the values, and upgrade:

   ```yaml
   core:
     publicUrl: https://helpdesk.example.com   # empty: https:// and ingress.host
     oidc:
       issuer: https://login.example.com/realms/staff
       clientId: helpdesk
       existingSecret: hd-oidc
       label: Northgate                        # the button reads "Sign in with Northgate"
       authorizedGroup: helpdesk-agents        # empty: only existing agents sign in
       groupClaim: groups
   ```

4. Check that the provider answers and accepts the client, before any agent signs in
   ([Checking the identity provider](#checking-the-identity-provider)).

Outside the chart the same settings are environment variables: `HD_OIDC_ISSUER`,
`HD_OIDC_CLIENT_ID`, `HD_OIDC_CLIENT_SECRET` or `HD_OIDC_CLIENT_SECRET_FILE` (a file holding
the secret, such as a mounted Secret), `HD_PUBLIC_URL`, `HD_OIDC_LABEL` (default `OpenID
Connect`), `HD_OIDC_AUTHORIZED_GROUP` (none by
default) and `HD_OIDC_GROUP_CLAIM` (default `groups`). The issuer and the public URL
must be `https://` addresses; `http://` is accepted only for a server on the core's own machine
(`localhost` or a loopback address), as for the mail servers. Without an issuer, client id and
secret nothing changes; with only some of them, or an authorized group without them, the core
does not start, and says which are missing (the chart already refuses an issuer without a public
URL). The core reads the provider's configuration and keys when an agent signs in, not at
startup, so a provider that is down does not keep the core or local passwords from working.

#### Checking the identity provider

`hd sign-in check` says whether the configured provider answers and accepts the client, before
any agent tries to sign in. It reads the same settings as the core, needs no database, and is run
where the core runs:

```sh
kubectl -n helpdesk exec deploy/hd-core -- hd sign-in check
```

It reads the provider's configuration and keys from `<issuer>/.well-known/openid-configuration`
as a sign-in does, then asks the provider's token endpoint, with the client id and secret, to
exchange a code the provider never issued. A provider that accepts the client refuses only the
code (`invalid_grant`), and the check passes; the provider may log that refusal as a failed
sign-in. This relies on the provider checking the client before the code, as Keycloak does; it
has been tried against Keycloak only, and a provider that checks the code first would refuse it
the same way whatever the secret, so with another provider a passed check is confirmed by
signing in once. The check fails, exits with 1 and says which of these it found:

- the provider cannot be reached at the issuer (the reason follows: connection refused, a name
  that does not resolve, a timeout, a certificate the core does not trust);
- no OpenID Connect configuration at the issuer, such as a realm that does not exist;
- a wrong issuer: the provider names its issuer otherwise, and `issuer` must match it exactly,
  trailing slash included;
- the client rejected (`invalid_client` or `unauthorized_client`): a wrong client id or secret, or
  a client not allowed to use the authorization code flow;
- an answer that says neither that the provider accepts the client nor that it rejects it, shown
  as the provider gave it.

It also exits with 1, saying so, when no identity provider is configured, or with only some of
its settings. The client secret is never printed. The check does not use the client credentials
grant, which a sign-in client usually may not use. It does not check that the provider accepts the
redirect URI, nor what its ID tokens hold (the e-mail, whether it is verified, the authorized
group's claim): signing in once shows those.

Anyone can open the sign-in through the provider, so at most 20 sign-ins may be begun and not
finished from one address at a time (the address is taken as for
[failed sign-ins](kubernetes.md#failed-sign-ins), so set `core.signIn.trustedProxies` behind a
proxy); beyond that the core answers 429 with `Retry-After` until one ends. A sign-in ends when the
agent comes back from the provider signed in there, or after 10 minutes: one cancelled at the
provider, or refused there, keeps its place until then. What counts against the limit:

- A browser navigating to the sign-in. A request the browser marks as anything else, such as an
  image, a script, a frame or a fetch of some page (`Sec-Fetch-Dest` other than `document`, or
  `Sec-Fetch-Mode` other than `navigate`), starts no sign-in and takes no place: the core answers
  403. A client that does not send these headers counts as a navigation.
- One sign-in for each browser: one that starts again, known by the cookie of the sign-in it has
  begun, takes the place it had, and the earlier sign-in can no longer be completed.

How the provider's sign-in finds the agent:

- With an authorized group, only someone in it goes further, at every sign-in: anyone else is
  refused, even an agent.
- The first time, by e-mail, and only when the provider says the address is verified (the
  `email_verified` claim of the ID token; the core asks for the `openid`, `email` and `profile`
  scopes). The identity is then linked to that agent. A provider that does not send
  `email_verified: true` in the ID token links no existing agent: check that yours does.
- The first time, when no agent has the address and the person is in the authorized group: they
  become an agent with the default role (never the Administrator role, not even on an
  installation without agents) and the default customer access, linked to the identity and
  without a local password, with the name and e-mail the provider sends (the e-mail, verified or
  not, names them when there is no name). Without an e-mail there is nobody to link and nothing
  to make an agent with. Add the first agent with `hd agent add` before anyone signs in: once an
  agent exists, `hd agent add` gives the default role too, and
  `hd agent set-role <e-mail> Administrator` hands out the Administrator role.
- From then on, by the provider's stable identifier (`sub`), even after the address changed
  there. The agent's name and e-mail follow the provider at every sign-in, the e-mail whether or
  not the provider says it is verified (that matters only the first time). When the provider
  sends no name or no e-mail, the agent keeps the one they have. A linked agent's name and e-mail
  cannot be edited in the help desk.
- Refused, with the reason on the sign-in page: someone not in the authorized group, a missing
  e-mail or an unverified one with no link yet (an unverified address never picks an existing
  agent), someone who is not an agent while no authorized group is set, a deactivated agent
  found by their link or address (signing in never reactivates one, nor makes a new agent in
  their place; but see [the authorized group](#the-authorized-group)), and an e-mail, verified
  or not, that belongs to another agent, including the first time an agent already linked to
  another identity of the provider.

A session opened through the provider lasts as one opened with a local password does
([Sessions](#sessions)), so an account disabled there loses access within `maxHours` at most.
Signing out also ends the session at the provider, when it offers an end-session endpoint (its
configuration's `end_session_endpoint`, as Keycloak's does): the help desk sends the agent there
with the sign-in's ID token, and the provider sends them back to the help desk's sign-in page,
the post-logout redirect URI registered in step 1. A provider without that endpoint keeps its
session, and only the help desk's ends; so does a session that ends on its own, through the
browser closing, inactivity or the maximum. Existing agents keep their local password
when they are linked. Agents made by a first sign-in have none: while local sign-in is on, a
password typed for them on the sign-in page is refused as a wrong one is (and counts as a
[failed sign-in](kubernetes.md#failed-sign-ins)), and `hd agent set-password` or Administration
can give them one.

#### The authorized group

`authorizedGroup` (`HD_OIDC_AUTHORIZED_GROUP`) is a value the provider sends in the ID token
claim `groupClaim` (`HD_OIDC_GROUP_CLAIM`, default `groups`) for those who may sign in. The claim
must be in the ID token itself, at its top level, as a list of strings or a single string; the
value is compared exactly, case included. A token without the claim, or without the value in it,
is refused. Being in the group says who may enter, not what they may do: an agent's role is
always managed in the help desk ([ADR 0007](adr/0007-roles-and-permissions.md)), and no group of
the provider maps to a role.

The authorized group applies to signing in through the provider only. An agent with a local
password still signs in with it, in the group or not: deactivate an agent to keep them out, or
[switch local sign-in off](#switching-local-sign-in-off) (`hd sign-in local off`) so that
everyone signs in through the provider, where the group decides.

The group, not deactivation, is what keeps someone out of the provider's sign-in for good. A new
agent takes the address the provider sends, verified or not (with Entra ID always unverified,
since it sends no `email_verified`; guest users included). A deactivated agent is found by their
link, or, if they never signed in through the provider, by their address; if neither matches any
more (they were never linked and their address changed at the provider), someone in the group
comes back as a new agent. When someone leaves the help desk, remove them from the group at the
provider as well as deactivating their agent.

With Keycloak, add a "Group Membership" mapper to the client with the token claim name
`groups`, "Full group path" off and "Add to ID token" on; `authorizedGroup` is then the group's
name.

When people in the group are refused as not in it (`not_in_authorized_group`), the core's log
line "the ID token does not put the person in the authorized group" says what the claim held:
`nothing: the ID token has no such claim` when the token lacks it, or its value, such as the
group's path when "Full group path" is on.

#### Microsoft Entra ID

The recommended setup sends an app role in the `roles` claim rather than the group in `groups`:
`groups` carries the groups' object IDs rather than their names, needs a groups claim configured
on the app, and is left out of the token for users in many groups, so the authorized group could
go missing for exactly those users. An app role is in the ID token whenever it is assigned.

1. In App registrations, register the help desk (accounts in this organizational directory only)
   with a Web redirect URI `<public URL>/api/session/identity-provider/callback`, and create a
   client secret under Certificates & secrets for the `hd-oidc` Secret.
2. Under App roles, create a role for users and groups, such as "Help desk agent" with the value
   `Helpdesk.Agent`.
3. In Enterprise applications, open the help desk and assign the role to the group of agents
   under Users and groups (assigning groups needs Entra ID P1 or P2; otherwise assign users).
   Only the group's direct members get the role: nested groups do not count. Setting
   "Assignment required" under Properties also keeps everyone else from signing in at Entra ID.
4. Set the values:

   ```yaml
   core:
     publicUrl: https://helpdesk.example.com   # empty: https:// and ingress.host
     oidc:
       issuer: https://login.microsoftonline.com/<tenant id>/v2.0
       clientId: <application (client) id>
       existingSecret: hd-oidc
       label: Microsoft
       authorizedGroup: Helpdesk.Agent
       groupClaim: roles
   ```

Entra ID sends the `email` claim for the `email` scope the core asks for, for users with an
address. Its ID tokens carry no `email_verified` claim, though, so no existing agent is linked by
e-mail: people in the group become new agents at their first sign-in, and one whose address an
existing agent already has is refused (`email_not_verified`) until that agent's address changes.
That includes the first Administrator: before
[switching local sign-in off](#switching-local-sign-in-off), give the Administrator role to an
agent made by a first sign-in (`hd agent set-role <e-mail> Administrator`).

#### Switching local sign-in off

Once agents sign in through the provider, local passwords can be switched off for the whole
installation, so that the provider decides who comes in. Whether local sign-in is on is kept in
the database, not in the deployment, and changed with `hd`. Switching it off is refused while no
identity provider is configured: `hd` reads the provider's settings, and the
[limits of a session](#sessions) that tell which ones are still open, from its environment, so run it
in the core's container, as below, where the chart sets them.

1. Make sure an agent with the Administrator role can sign in through the provider;
   [`hd sign-in check`](#checking-the-identity-provider) first tells whether the provider answers
   and accepts the client.
2. Switch it off; the same command says whether it is on, and switches it back on:

   ```sh
   kubectl -n helpdesk exec deploy/hd-core -- hd sign-in local off   # agents sign in through the provider only
   kubectl -n helpdesk exec deploy/hd-core -- hd sign-in local       # says whether it is on or off
   kubectl -n helpdesk exec deploy/hd-core -- hd sign-in local on    # local passwords work again
   ```

Switching it off ends every session opened with a local password, at once; sessions opened
through the provider go on. From then on the sign-in page shows only the "Sign in with …" button,
and the API refuses every local password, right or wrong, with 403 before checking it (nothing is
counted as a failed sign-in). Agents keep their local passwords, unused while it is off.

The command line can always switch local sign-in back on: it needs nothing but the database. If
the provider cannot be reached, or its settings were removed, while local sign-in is off:

1. Switch local sign-in back on, and give an agent a new password:

   ```sh
   kubectl -n helpdesk exec deploy/hd-core -- hd sign-in local on
   kubectl -n helpdesk exec deploy/hd-core -- hd agent set-password agent@example.com   # generated and printed
   ```

2. That agent signs in with the password, and chooses one of their own. One who has [two-step
   sign-in](guide/two-step-sign-in.md) needs the code of the app, or a recovery code, too: should they have neither,
   `hd agent reset-two-step`, with their e-mail address, takes it away.

The core starts even with local sign-in off and no identity provider configured, so that `hd` can
be run in its container; it then logs an error, and the sign-in page says that nobody can sign in
until local sign-in is switched back on. A provider configured in part, or a client secret file
that cannot be read, still stops the core: fix or remove those settings first, then switch local
sign-in on. When the core starts with local sign-in off, it also ends any session opened with a
local password that is still there.

### Outgoing connections

Where the help desk's network lets only some connections out, these are the ones the core opens. It needs
no other:

| To | When |
|---|---|
| the PostgreSQL database | always |
| the mailbox (`HD_IMAP_URL`) and the SMTP server (`HD_SMTP_URL`) | when they are set |
| each add-on, at the URL it is registered at | when it has some |
| the identity providers, of agents and of requesters | when they are set |
| a syslog server, over TLS on port 6514 as a rule, or without encryption on port 514 | when an Administrator tries one or sets one up for the [activity record](guide/syslog.md) |

The syslog server is not a setting of the installation: its name, its port, whether the connection is
encrypted and the authority of its certificate are in Administration and in the database. The chart's
NetworkPolicies let the core out to anywhere.

### Importing customers, sites, requesters and assets

Customers, their sites, their requesters and their assets can be imported from CSV files, in the
UI or with `hd import`, as [Importing customers, sites, requesters and assets](importing.md) says.

### Exporting what is kept about a requester

When a person asks for a copy of what you keep about them, an agent who manages personal data makes it from the
requester's page ([Personal data](guide/personal-data.md#when-a-person-asks-for-a-copy-of-their-data), which says what is
in the file, what is not and what to check before you send it). You can make the same file from the command line, with one
of their addresses or with their identifier, the last part of the address of their page:

```sh
kubectl -n helpdesk exec deploy/hd-core -- hd requester export ada@example.com --output - > personal-data.zip
```

With Compose it is `docker compose exec -T core hd requester export ada@example.com --output - > personal-data.zip`.

- `--output -` writes the file to the standard output, which `>` saves on your computer. It takes a command without a
  terminal: `kubectl exec` without `-t`, and `docker compose exec` with `-T`. Your shell decides who can read the file
  it makes: write it where only you can.
- With a name, as in `--output personal-data.zip`, the command makes that file where it runs, readable by its owner
  alone, and never writes over one that is there.
- The file is in the language the requester chose in the portal, or else in that of `--language`, `en` or `it`:
  English when you leave it out.
- It can be up to 64 MB, where one made from the page is up to 32 MB. The command holds it whole in memory and runs
  in the core's container: with `kubectl exec` and `docker compose exec` it counts against the memory the core is given
  (`core.resources` in the chart, where the limit is 256 MiB unless you change it). Allow 100 MiB for the largest file,
  beside what the core itself takes. For a larger one the command is refused and says so: give the core more memory,
  then say how large the file may be, in megabytes, as in `--max-megabytes 200`, up to 2048. Allow half as much again as
  you say there.
- It is refused, with the reason, for somebody who is anonymised.
- The [activity record](guide/administration.md#activity-record) says that the command line exported it, when, and the
  requester's identifier.
- **Delete the file** once you have handed it over: it has everything the help desk has of the person.

### Anonymising a requester

When a person asks that what you keep of them be removed, or you no longer need it, anonymise them: their name,
addresses and details go for good, with the title, the messages and the notes of all their tickets, and the
statistics stay as they are. Nobody can undo it, and nobody can tell afterwards who they were
([what goes and what stays](domain-rules.md#anonymising)).

An agent who manages personal data does it from the requester's page
([Personal data](guide/personal-data.md), which also says what to do when a person asks for it). You can do it
from the command line too, once an agent has closed their tickets and marked them as departed on their page. Run
the command with one of their addresses, or with their identifier, the last part of the address of their page:

```sh
kubectl -n helpdesk exec -it deploy/hd-core -- hd requester anonymise ada@example.com
```

With Compose it is `docker compose exec core hd requester anonymise ada@example.com`. It shows who they are and
what it concerns, and goes on once you type their name as it is shown:

```text
Ada Fenwright, a requester of Brightfield
What goes for good:
- their name, addresses and details, and how they sign in to the portal
- the title, the messages and the notes of 3 tickets of theirs
- what they wrote on 1 ticket of others: #1042
What stays, and may say who they are:
- what others wrote on those tickets: read them first
- the title of 1 ticket of others, opened from an address of theirs or following a ticket of theirs: #1057
This cannot be undone. To go on, type their name:
```

- Read the tickets of others it names: what other people wrote there stays, and may say who the person is. An
  agent [removes those passages](guide/tickets.md#removing-a-passage). A title cannot be changed: it goes only
  when that ticket is anonymised too.
- On the tickets of others, and in the inbox, only messages known to be theirs are anonymised: those of when they
  had the address. One from or to an address of theirs that may be somebody else's stays, with its sender's name
  and address, and the command names the tickets: read those too. Those on no ticket wait in the inbox, or were
  discarded from it. Only a passage of their text can be removed by hand.
- **The core keeps who had each address from the upgrade that brought this command on.** Of the time before, it
  knows since when each requester has the addresses they have, and it takes nothing older for theirs: it names
  the tickets where such messages are. An address removed or passed on before the upgrade it knows only from a
  ticket it opened, or from a reply sent to it. If there was none, or an agent opened the ticket from the inbox
  before version 0.14, messages from it on the tickets of others stay and the command cannot say so.
- It needs a terminal to type the name in, which `-it` gives. In a script give the name with
  `--name "Ada Fenwright"`, and nothing is asked. Another name changes nothing, and the command fails.
- It is refused, with the reason, for somebody who has not departed or who has a ticket that is not closed.
- It is done all at once: if it stops midway nothing has changed, and you run it again. Run again after it is
  done, with the identifier, it says so and changes nothing.
- The [activity record](guide/administration.md#activity-record) says that the command line, or which
  agent, anonymised a requester, when, and their identifier.
- PostgreSQL keeps in its files what was overwritten, and samples of it for its planner, until it cleans up, which
  it does by itself sooner or later. To have it done at once, run `VACUUM (ANALYZE);` in the help desk's
  database afterwards, with the user the core connects as.
- **The mailbox the help desk reads, the backups, the mail already sent and what an add-on already received are
  not changed.** Remove the person's e-mails from the mailbox yourself. Keep the identifiers of those you
  anonymise for as long as you keep your backups: a restored one brings them back, and you [anonymise them
  again](#after-a-backup-is-restored).

### Anonymising a customer

An offboarded customer whose tickets are all closed is anonymised with its requesters, its tickets, its sites and its
assets ([Personal data](guide/personal-data.md#anonymising-a-customer) says what to do before). An agent who manages
personal data does it from the customer's page, or you do from the command line, with its name or its identifier:

```sh
kubectl -n helpdesk exec -it deploy/hd-core -- hd customer anonymise Brightfield
```

It shows what goes and what stays, such as the names of its SLA and services, which you can change first. It goes on
once you type the name, or with `--name "Brightfield"` in a script. What is said above of
[a requester](#anonymising-a-requester) holds here too, but for this:

- It takes several steps. From when the name is accepted nothing can be added to the customer, and it cannot be brought
  back. If the command is interrupted the core goes on by itself, within seconds, also after a restart; you can run the
  command again too, to see it finish.
- A ticket or a requester that the database refuses to anonymise keeps the customer under way: the log has its number or
  identifier and the code of PostgreSQL's error, and it is tried again a day later, or at once by the command.
- Keep the identifier of the customer, as those of the requesters, for as long as you keep your backups: a restored
  backup brings the customer back, and you [anonymise it again](#after-a-backup-is-restored).

### Anonymising by itself

Closed tickets, departed requesters and discarded messages can also be anonymised by themselves, once a retention
time has passed. Whoever manages personal data chooses it in Administration ([the
guide](guide/personal-data.md#anonymising-by-itself)): it is on from the start in a new installation, with 12
months, and 30 days for discarded messages. One that was upgraded removes nothing until they have chosen, in [the
guided step](upgrading.md#after-choose-what-happens-to-older-personal-data). This says how it is set:

```sh
kubectl -n helpdesk exec deploy/hd-core -- hd personal-data retention
```

After a backup is restored the core goes on by the switches and the times that the backup has, and anonymises again
by itself what is past its time. Check them then: what was turned on, shortened or confirmed after the backup was made
is not so any more. When only the data of another help desk is loaded into a new installation, which
has the switches on by default, nothing is anonymised until whoever manages personal data confirms it in
Administration: the command and the log say that it waits. With originals of e-mails among that data, they do the
guided step.

A backup taken after that step was confirmed and before the last original was removed goes on from there too: the core
removes the originals that it has from its first minute. To have them from such a backup, [write them to
files](upgrading.md#after-choose-what-happens-to-older-personal-data) before you start the core on it.

A ticket or a requester that the database refuses to anonymise is left aside for a day, with a line in the log that
has its number or identifier and the code of PostgreSQL's error. The others go on.

### After a backup is restored

A backup holds whoever was anonymised after it was made. Once it is restored, anonymise them again with their
internal identifiers, which the [activity record](guide/administration.md#activity-record) gave when it was done. In
this order:

1. [Make the list](#the-list-of-whom-to-anonymise-again), before the restore: the core's log goes with its container.
2. [Take off it those that somebody or a ticket had left](#who-or-what-had-left-them) before they were anonymised.
3. Restore, and [anonymise again](#anonymising-again) before the core starts.
4. [Look for what else came back](#what-else-came-back).

This is only for the requesters and the customers anonymised by hand, from their page or from the command line. What is
[anonymised by itself](#anonymising-by-itself) is done again by itself, but by the switches and the times that the
backup has: if they were turned on, or the guided step after an upgrade was done, after the backup was made, nothing
goes until that is done again. Look at **Personal data** in Administration once the core runs.

[Two-step sign-in](guide/two-step-sign-in.md) too is as the backup has it: on for the agents who had it then, with the
recovery codes that they had left. Once the core runs, ask the agents to look at it in **Your account**, and
[reset](guide/two-step-sign-in.md#without-the-phone) whoever has changed app since and is locked out.

#### The list of whom to anonymise again

The restored record does not have those entries, as they are newer than the backup. Take them from a copy outside the
database:

- **The syslog server** that gets [a copy of the
  record](guide/administration.md#a-copy-on-a-syslog-server): the file it keeps them in, as they came. It has all of
  them, whoever did it and from wherever, so it is the copy to rely on. It has to be sent the category security with
  the severity [warning](guide/syslog.md#the-severities).
- **The core's own log**: `docker compose logs --no-log-prefix core > hd.log`, or
  `kubectl -n helpdesk logs deploy/hd-core > hd.log`, before the container is removed, as its log goes with it
  (`docker compose down` removes it, and so does an upgrade): a platform that collects the logs keeps them. Two things
  are not in it: what was anonymised **from the command line**, as the `hd` command wrote that line where it was run,
  on standard error; and anything at all while `HD_LOG` leaves out the level `info`, as `warn` does. If either is so,
  use the syslog server or an export.
- **An export** of the record, [as CSV](guide/administration.md#export-it). If the old database still answers, make one
  now; otherwise one that somebody made before. Without a syslog server, make one each time you anonymise somebody by
  hand, and keep it outside the help desk.

Entries of three kinds have the identifiers, as the value of `concerns_id`:

| Kind | Whose identifier |
|---|---|
| `requester.anonymised` | The requester's |
| `customer.anonymising_began` | The customer's, when somebody confirmed it. Its requesters have no entry of their own: they go with it. |
| `customer.anonymised` | The same customer's, when it was finished |

This makes the list from the log, or from the file of the syslog server, in place of `hd.log`. It takes only whole
lines that the core wrote, never what a text in another line says:

```sh
sed -nE \
  -e 's/^([^ ]+ +\| )?([0-9TZ:.-]+ +)+INFO hd::security_record: security record entry=[0-9a-f-]{36} at=[0-9 :.+-]+ category="security" kind="(requester|customer)\.anonymis(ed|ing_began)" .* concerns="(requester|customer)" concerns_id=([0-9a-f-]{36})( .*)?$/\5 \6/p' \
  -e 's/^(<[0-9]+>1 )?[^ ]+ [^ ]+ hd-core [^ ]+ security_record \[hd-security-record@[0-9]+ id="[0-9a-f-]{36}" category="security" kind="(requester|customer)\.anonymis(ed|ing_began)" .* concerns="(requester|customer)" concerns_id="([0-9a-f-]{36})".*$/\4 \5/p' \
  hd.log > again.txt
```

And this from an export, in place of `security-record.csv`:

```sh
awk '{ row = row $0 " " }
  gsub(/"/, "&", row) % 2 { next }
  { gsub(/"[^"]*"/, "", row); split(row, cell, ";"); row = "" }
  cell[2] == "security" && cell[4] ~ /^(requester|customer)\.anonymis(ed|ing_began)$/ { print cell[9], cell[11] }
' security-record.csv > again.txt
```

The list has one of them a line, and you can write it by hand too. Empty lines and those that begin with `#` are
passed over. Keep those of before the backup too: whoever is anonymised already is left as they are.

```text
requester 0f6c1a52-7b0e-4b51-9c39-6a5d0f7e2c11
customer 5d1f3c6e-2a94-4a0b-8f57-3f0f7d1f9b20
```

#### Who or what had left them

Anonymising takes the tickets of a requester, and the requesters and the tickets of a customer, **as the backup has
them**. What was moved to another customer after the backup and before the anonymising is back where it was, and would
go for good, though nobody asked for that:

- a requester, who moves with all their tickets, is back at the customer they had left;
- a ticket that was moved without its requester is back at the customer, and is that requester's again.

So look for the moves before you anonymise anybody again:

- **Requesters**: this shows the entries of a move that name a customer on the list. One that has it in `before` is of a
  requester (`concerns_id`) who left it, and `after` has where they went.

  ```sh
  sed -n 's/^customer //p' again.txt | sort -u > customers.txt
  grep -F -f customers.txt hd.log | grep '"requester\.moved"'
  ```

  In an export look for the kind `requester.moved`: there `before` and `after` have the customers' names, and an
  anonymised one is called as in the entry of its anonymising.
- **Single tickets**: a move has an entry, `ticket.customer_changed`, only while [the work on
  tickets](guide/administration.md#the-work-on-tickets) is recorded. It is never in the core's log, only in an export
  and, if it is sent that category, on the syslog server. If yours was not recorded, ask the agents who followed that
  customer or that requester; while the old database answers, the history of a ticket has the move too.

  The entry has the ticket's number and the customers, and not whose ticket it was. The command tells you that: run
  without `--end-first`, it changes nothing of whoever has a ticket that is not closed, and names those tickets by
  number. **Every ticket moved without its requester is among them**, as a closed ticket does not move by itself. So
  compare those numbers with the moves before you add `--end-first`.

If somebody or something had left one on the list after the backup:

1. Take that requester or customer off `again.txt`, and go on with the others. A requester whose ticket had left goes
   with their customer too: take it off as well, if it is on the list. What was on its way to them when the backup was
   made leaves as the core starts.
2. Once the core runs, make the move again: of the requester from their page, of the ticket from its own, without its
   requester.
3. Then anonymise whom you had taken off, by themselves: `hd personal-data anonymise-again`, with
   `--requester IDENTIFIER` or `--customer IDENTIFIER`.

Without `--end-first` the command also says how many tickets would go with each that is not ready, and how many
requesters with a customer. **If they are more than you expect, look for a move before you go on.**

#### Anonymising again

Do it once the backup is restored and **before the core starts**: as it starts, the core sends the e-mails and the
events for add-ons that were on their way when the backup was made. With Compose:

```sh
docker compose run --rm -T core personal-data anonymise-again --file - < again.txt
docker compose up -d
```

On Kubernetes, with the core stopped, in a pod of its own
([Anonymising again before the core starts](kubernetes.md#anonymising-again-before-the-core-starts)).

It says what came of each, by identifier, and the record has who was anonymised again, with `repeated` and by the
command line:

```text
customer 5d1f3c6e-2a94-4a0b-8f57-3f0f7d1f9b20: not anonymised: it is active, and 1 ticket is not closed (#1042); with it would go 2 requesters and 9 tickets; nothing was changed
  What stays, and may say who it was:
  - the name of its SLA, to change if it does: Brightfield Gold
requester 0f6c1a52-7b0e-4b51-9c39-6a5d0f7e2c11: anonymised
requester 9b2e7d04-6c35-4f18-8a7e-2d5c1b0f4e63: not anonymised: they have not departed, and 1 ticket is not closed (#1057); with them would go 3 tickets; nothing was changed
1 anonymised, 0 already, 0 skipped, 2 left
```

- **Who was still there when the backup was made** is left as they are, and the command says why: a requester who had
  not departed, a customer that was active, tickets not closed. Run it again with `--end-first` to end that first: it
  marks the requesters as departed, offboards the customers and closes those tickets, and then anonymises them. Nobody
  gets an e-mail about it, and no add-on is told. The history of those tickets says that they were closed, and not by
  whom.
- **It cannot be undone,** and the command asks for no name: check that the list is the one you made, and that [nobody
  and no ticket had left them](#who-or-what-had-left-them).
- **What stays** is said for each, as by `hd requester anonymise` and `hd customer anonymise`: the tickets of others to
  read, and the names of the help desk's that may say which customer it was. They are the names of when the backup was
  made.
- An identifier that the database does not have, as of somebody added after the backup, is skipped. One anonymised
  already is left as it is. Neither stops the others nor makes the command fail, so that you can run it again at any
  time, also when it was interrupted.
- It fails, with exit code 1, when somebody on the list is left to anonymise, and says who. A list with a line that
  is not as above, or with no identifier, changes nothing at all: the command says which lines, by number. It stops at
  once when the database does not answer or has no room.
- A few can be given without a list: `--requester IDENTIFIER` and `--customer IDENTIFIER`, as often as you need.

**When you go back to an older version** with a backup from before an upgrade, run the command with that version only,
the one the core will run: every `hd` command first applies the migrations of its own version, and the older core would
then refuse to start. If that version does not have the command, they stay as the backup has them until the next
upgrade. Keep the list until then, tell your data protection adviser that their data is back meanwhile, and repeat it
as soon as the new version runs. Those who had departed already, and the customers offboarded already, can be
anonymised at once by hand, where that version can.

#### What else came back

It is not in the list, and you look for it in the same copies:

- **Duplicates merged after the backup** (`requester.merged`) are two requesters again. If the one that was kept was
  anonymised later, add the other's identifier to the list too: the entry has it as `merged_requester_id`.
- **A requester moved after the backup to a customer anonymised later** (`requester.moved`) is again at the customer
  they were at before. Add their identifier, the entry's `concerns_id`.
- **The names of SLAs and services changed after the backup** (`sla.renamed`, `service.edited`) are the old ones
  again, and one may say which customer it was of: change it again.
- **Passages removed after the backup** (`ticket.passage_removed`, with the ticket's number) are back: an agent
  [removes them again](guide/tickets.md#removing-a-passage).
- **The e-mails still in the mailbox** the help desk reads, from when the backup was made, are read again, and one
  from somebody anonymised comes in as from somebody new. Delete the e-mails of those you anonymise from the mailbox
  when you do it ([Personal data](guide/personal-data.md#what-it-does-not-reach)).

## The Assistant

The Assistant needs credentials that only exist once it is registered on the core, so it comes
after the install (with `assistant.enabled=false`), in this order. With Compose,
[The Assistant](compose.md#the-assistant) gives these steps.

1. Register it on the core:

   ```sh
   kubectl -n helpdesk exec deploy/hd-core -- hd addon add assistant \
     --url http://hd-assistant:8090 \
     --event message.received --event ticket.opened \
     --scope directory:read --scope tickets:read --scope proposals:write
   ```

   The URL is the add-on's Service, `hd-assistant` for the release `hd`; the chart's notes print
   the command with another release's names. The command prints a token and an event secret once,
   and no command shows them again; the name, the events and the scopes cannot be changed, and
   running the command again is refused (`there is already an add-on called assistant`).
   `hd addon set-url` changes the URL and `hd addon new-token` issues a new token and event
   secret; [Registering](../sdk/README.md#registering) says how, and how the rest is put right.

2. Put the token and event secret in a Secret right away, with the model service's key when it
   needs one:

   ```sh
   kubectl -n helpdesk create secret generic hd-assistant \
     --from-literal=token='…' --from-literal=event-secret='…' --from-literal=api-key='…'
   ```

3. Set the values and upgrade:

   ```yaml
   assistant:
     enabled: true
     secret:
       existingSecret: hd-assistant
     model:
       provider: anthropic          # or openai, mistral, gemini, azure-openai, ollama, openai-compatible
       name: claude-opus-5-5        # the provider's model id
   ```

There is no default provider or model. The Assistant logs a warning at startup when customers'
mail goes to a model service outside its pod's host; with a self-hosted model use
`openai-compatible` (or `ollama`) and `model.url`. Self-hosted servers get one model call at a
time by default (`model.concurrency`). Its README (`addons/assistant/README.md`) describes every
setting.

## The Zabbix add-on

The Zabbix add-on brings Zabbix's hosts into the catalog and opens tickets from its alerts by
rules; its README (`addons/zabbix/README.md`) describes its settings, its user in Zabbix and
how Zabbix is set up to send it the alerts. As for the Assistant, it comes after the install
(with `zabbix.enabled=false`), in this order. With Compose,
[The Zabbix add-on](compose.md#the-zabbix-add-on) gives these steps.

1. Register it on the core:

   ```sh
   kubectl -n helpdesk exec deploy/hd-core -- hd addon add zabbix \
     --url http://hd-zabbix:8091 \
     --scope directory:read --scope catalog:write --scope names:write --scope conflicts:write \
     --scope tickets:read --scope tickets:write --event ticket.state_changed
   ```

   The URL is the add-on's Service, `hd-zabbix` for the release `hd`; the chart's notes print the
   command with another release's names. The command prints a token and an event secret once, and
   no command shows them again; the name, the events and the scopes cannot be changed, and running
   the command again is refused (`there is already an add-on called zabbix`). `hd addon set-url`
   changes the URL and `hd addon new-token` issues a new token and event secret;
   [Registering](../sdk/README.md#registering) says how, and how the rest is put right.

2. Put the token and event secret in a Secret right away, with the API token of the add-on's
   user in Zabbix and a webhook secret of your own, of 16 characters or more, which Zabbix's
   media type sends:

   ```sh
   kubectl -n helpdesk create secret generic hd-zabbix \
     --from-literal=token='…' --from-literal=event-secret='…' --from-literal=api-token='…' \
     --from-literal=webhook-secret="$(openssl rand -hex 32)"
   ```

3. Set the values and upgrade. `zabbix.config` is the add-on's configuration file without the
   sections `[core]`, `[addon]` and `[webhook]`, which the chart writes from the other values:

   ```yaml
   # The core's Ingress at the help desk's host, which the webhook's Ingress below needs.
   ingress:
     enabled: true
     host: helpdesk.example.com
   zabbix:
     enabled: true
     secret:
       existingSecret: hd-zabbix
     config: |
       [zabbix]
       url = "https://zabbix.example.com"

       [assets]
       # A kind on the help desk's list (First steps).
       default_kind = "Server"
     # The webhook at https://<ingress.host>/webhook, for a Zabbix outside the cluster.
     ingress:
       enabled: true
   ```

Zabbix's media type then sends to `https://helpdesk.example.com/webhook`, through the ingress
controller, which passes that path alone on to the add-on; a Zabbix server in the cluster uses
`http://hd-zabbix.helpdesk.svc:8091/webhook`. The add-on starts without a Zabbix that answers, and
tries again at each round.
[Checking an alert against the rules](../addons/zabbix/README.md#checking-an-alert-against-the-rules)
gives its `check` command in its pod. With `networkPolicy.enabled`, the add-on's NetworkPolicy lets
in the core and `networkPolicy.zabbix.webhookFrom` (and `networkPolicy.coreFrom` with the Ingress),
and lets it reach the name service, the core and Zabbix's API (`networkPolicy.zabbix.apiTo` on
`apiPorts`, any address on 443 and 80 by default, so a Zabbix on another port needs it in
`apiPorts`). It reaches the core at the core's pods only: `zabbix.coreUrl` must then be the core's
Service, as it is when left empty, and the chart refuses another address, such as the Ingress's.

`zabbix.ingress` needs the core's Ingress (`ingress.enabled`), whose host, class, TLS and
annotations it takes, but for cert-manager's (`cert-manager.io/…`): the core's Ingress has the
host's certificate issued into `ingress.tls.secretName`, which the webhook's Ingress then uses as
it is, without a second certificate claiming the same Secret.

Unlike the Assistant, which takes its secrets as variables, the Zabbix add-on reads them from
the Secret mounted as files (the `_FILE` variables): its webhook's secret is read only from a
file (`webhook.secret_file`), so the Secret is mounted anyway, and the other three come from the
same mount.

## The MeshCentral add-on

The MeshCentral add-on brings the devices of MeshCentral's device groups into the catalog, with
their live details and the links that open their remote desktop, terminal and files in
MeshCentral; its README (`addons/meshcentral/README.md`) describes its settings and the account
it signs in to MeshCentral with, by a login token of that account and never MeshCentral's server
login key. As for the other add-ons, it comes after the install (with
`meshcentral.enabled=false`), in this order. With Compose,
[The MeshCentral add-on](compose.md#the-meshcentral-add-on) gives these steps.

1. Register it on the core:

   ```sh
   kubectl -n helpdesk exec deploy/hd-core -- hd addon add meshcentral \
     --url http://hd-meshcentral:8092 \
     --scope directory:read --scope catalog:write --scope names:write --scope conflicts:write
   ```

   The URL is the add-on's Service, `hd-meshcentral` for the release `hd`; the chart's notes
   print the command with another release's names. The command prints a token and an event secret
   once, and no command shows them again; the name and the scopes cannot be changed, and running
   the command again is refused (`there is already an add-on called meshcentral`).
   `hd addon set-url` changes the URL and `hd addon new-token` issues a new token and event
   secret; [Registering](../sdk/README.md#registering) says how, and how the rest is put right.

2. Put the token and event secret in a Secret right away, with the user and password of the
   login token of the add-on's MeshCentral account:

   ```sh
   kubectl -n helpdesk create secret generic hd-meshcentral \
     --from-literal=token='…' --from-literal=event-secret='…' \
     --from-literal=login-token-user='~t:…' --from-literal=login-token-password='…'
   ```

3. When MeshCentral's HTTPS certificate is its own, as it is unless given another, put its root
   certificate (`meshcentral-data/root-cert-public.crt` on its server) in a Secret of its own:

   ```sh
   kubectl -n helpdesk create secret generic hd-meshcentral-ca --from-file=ca.crt=root-cert-public.crt
   ```

4. Set the values and upgrade. `meshcentral.config` is the add-on's configuration file without
   the sections `[core]` and `[addon]`, which the chart writes from the other values. The chart
   mounts the certificate of `meshcentral.ca.existingSecret` at `/etc/hd/meshcentral-ca/ca.crt`
   and names it in `HD_MESHCENTRAL_CA_FILE`, as it names the core's in `HD_DATABASE_CA_FILE` and
   `HD_MAIL_CA_FILE`: the configuration has no `ca_file` then, which the chart refuses beside the
   Secret:

   ```yaml
   meshcentral:
     enabled: true
     secret:
       existingSecret: hd-meshcentral
     ca:
       existingSecret: hd-meshcentral-ca
     config: |
       [meshcentral]
       url = "https://meshcentral.example.com/"
       public_url = "https://meshcentral.example.com/"

       [assets]
       # A kind on the help desk's list (First steps).
       default_kind = "Desktop"
   ```

The core reaches the add-on at its Service, `http://hd-meshcentral:8092`, the URL it is
registered with; nothing else does, and the chart exposes it no other way. The add-on starts
without a MeshCentral that answers, and tries again with a backoff;
[Checking the connection](../addons/meshcentral/README.md#checking-the-connection) gives its
`check` command in its pod. With `networkPolicy.enabled`, the add-on's NetworkPolicy lets in the
core alone, and lets the add-on reach the name service, the core and MeshCentral
(`networkPolicy.meshcentral.serverTo` on `serverPorts`, any address on 443 by default, so a
MeshCentral on another port needs it in `serverPorts`; for a MeshCentral inside the cluster, that
is the port of its pods, which a NetworkPolicy sees, not its Service's). It reaches the core at
the core's pods only: `meshcentral.coreUrl` must then be the core's Service, as it is when left
empty, and the chart refuses another address. Like the Zabbix add-on, it reads its secrets from
the Secret mounted as files (the `_FILE` variables).

## Publishing from a fork

What a fork publishes is signed as the fork's: in the commands of [Verifying a release](verifying.md), its
repository and its registry take the place of this project's, and so they do in `docs/verifying.md` itself, whose
commands its release runs.

The release workflow publishes to `ghcr.io/novyalive`, whose images and chart are public. A fork
that publishes its own, with the addresses of `.github/workflows/release.yml` changed to its
registry, finds each package private at first, an image or the chart, as GitHub's container
registry makes every package it receives for the first time. Make it public in the package's
settings once (it cannot be made private again), or install with credentials: sign in with
`helm registry login ghcr.io` for the chart, and for the images create a registry Secret and list
it in `imagePullSecrets`. The same holds here for an image that a release publishes for the first
time, such as a new add-on's: its package is made public once that release has published it.

A final release also publishes the [documentation site](development.md#the-documentation-site) on the
fork's GitHub Pages. Where they are not on, that run fails apart and the release is whole.
