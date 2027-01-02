# Upgrading

What changes with each version for the help desk, for its agents and for scripts of yours that use the
API, from 0.14.0 on. The steps are in each install's guide: [on Kubernetes](kubernetes.md#upgrades),
[with Compose](compose.md#upgrades). For earlier versions, read the notes of each
[release](https://github.com/novyalive/appticket/releases).

Take a backup of the database before every upgrade. A version applies its migrations as it starts, and
the one before may not run on the database they leave: going back then means restoring the backup.

## Next version

### Before

- **Check the URLs the add-ons call.** The add-ons' HTTP client follows no redirect. Where a configured
  URL answers with one, such as from `http` to `https` or to another host name, put the final address in
  its place: that of the core (`HD_ASSISTANT_CORE_URL`, `core.url`), of the model's service
  (`HD_ASSISTANT_MODEL_URL`) and of Zabbix (`zabbix.url`). Otherwise the add-on's calls fail, and its log
  says that it met a redirect. The same holds for add-ons of your own built on the Rust SDK.
- **Check the trusted proxies.** Behind a reverse proxy the core does not know ([Trusted
  proxies](deploy.md#trusted-proxies)), everyone's failed sign-ins count under the proxy's one address. So
  do the requests for links, those of the portal and the new ones for agents who have forgotten their
  password: a handful then hold back everybody's. The chart's notes now warn when the Ingress is enabled and
  `core.signIn.trustedProxies` is empty, and the core's log when `HD_PUBLIC_URL` is `https://` and
  `HD_TRUSTED_PROXIES` is not set.
- **Deliver what an add-on must still get.** An event not delivered within 30 days of when it was made is
  now removed. If an add-on that was switched off, or did not answer, must still get older ones,
  let it get them before the upgrade: switch it on, and where the core had given up, after twelve attempts,
  have them tried again with `hd addon set-url` and the URL the add-on has already. Administration shows how
  many are undelivered.

- **Check what you install, if you want to.** From this version on the images, the chart and the Compose
  archive are signed by the build that made them, and each image has a bill of materials, the list of what is
  in it. [Verifying a release](verifying.md) has the commands. Nothing changes for who does not use them.
  0.14.0 and the versions before it are not signed: a policy in your cluster that asks for signatures refuses
  them, so switch it on after the upgrade, and mind that going back to them needs it off.

- **Give the installation a key.** The core now has an [installation's
  key](deploy.md#the-installations-key), which the secrets of agents' authenticator apps are encrypted
  with. Who has something to do:
  - **With the chart, through a tool that renders it without reading the cluster,** such as Argo CD: before the
    upgrade, create the Secret with the key and name it in `core.installationKey.existingSecret`
    ([the commands](kubernetes.md#the-installations-key)). Otherwise the first sync makes a key, and the next
    ones fail, as each has another key and the cluster refuses it.
  - **With the chart, installed by Helm:** nothing before. The upgrade makes the key, in the Secret
    `hd-installation-key`, and the next ones keep it. After it, keep a copy of the key, apart from the backups
    of the database, which do not hold it.
  - **With Compose:** make the key and name its file in `.env` ([the
    commands](compose.md#the-installations-key)), before the upgrade or after it, and keep a copy.
  - **With a deployment of your own:** give the core `HD_INSTALLATION_KEY` or `HD_INSTALLATION_KEY_FILE`.

  Without a key the core starts and everything works as before. Its log and Administration say that the key is
  missing. Agents need it to set up two-step sign-in.

### What the upgrade does

- The inbox goes on past its 200 oldest messages, and its number in the bar and on the bench is of all that wait, so
  that it can be higher than before. It is searched by sender, and all the messages of an address can be
  [discarded at once](guide/inbox.md#discarding-all-from-one-sender).
- **One address opens at most 20 new tickets by e-mail within an hour.** Its further messages that would open one wait in
  the inbox, which says why, until an agent sorts them; answers to tickets are never held back
  ([the guide](guide/inbox.md#many-messages-from-one-address)). If a system writes you more than that from one
  address, such as a monitoring tool or a form on your site, an agent with the Administrator role sets a higher number,
  up to 1000, right after the upgrade: **Administration**, **Mail and sign-in**. The tickets opened before the upgrade
  do not count. Scripts: in `GET /api/inbox` such a message has `held_back`; the number is read and set at
  `/api/admin/mail/new-ticket-limit`.
- The e-mail with a link to sign in to the portal greets every requester alike, without their name.
- The MeshCentral add-on colours the volumes that are nearly full in an asset's live details: a warning
  from 90% used, a problem from 95%. Those below 90%, which had no state, are now ok. The asset's
  own state stays as it was, by whether the device is online
  ([how they are counted](../addons/meshcentral/README.md#how-full-a-volume-is)).
- Each agent can switch off the shortcuts that are a single key (**J**, **K**, **R**, **N** and **?**)
  in **Your account** ([the guide](guide/README.md#your-single-key-shortcuts)). They stay on for
  everyone until then.
- The core keeps an [activity record](guide/administration.md#activity-record), which Administration
  shows, with every entry in one of four categories. **Security** has agents' sign-ins, failed ones and
  sign-outs, every change to agents, roles, customer access, add-ons, local sign-in, the portal's e-mail
  link and figures per agent, also from the command line, and every export agents make.
  **Configuration** has every change to the other settings, with the values before and after: SLAs, the
  inbox time limit, how many new tickets one address opens by e-mail, topics, asset kinds, the display names of
  add-ons and their order for live details. It
  also has every change to customers, requesters, sites, assets and services, which one and which fields and
  never what they say, with one entry for each import and one for each run of an add-on that changes assets
  ([the guide](guide/administration.md#of-customers-requesters-sites-assets-and-services)).
  **Operation** has how the product runs: the core's starts, stops and upgrades, the settings it lacks, what
  was removed at the end of its time, and one entry when reading or sending mail, an add-on, the syslog
  server or the database stops working and one when it works again
  ([the guide](guide/administration.md#of-operation)).
  **Tickets** has [the work on tickets](guide/administration.md#the-work-on-tickets), act by act, only once an
  agent with the Administrator role turns that on: it is off after the upgrade. Every agent reads in **Your
  account** whether it is on. The record starts empty: nothing from before
  the upgrade is in it. The permission to read it (`security_record.view`) goes to no role
  there before; the Administrator role allows it, as it allows every other. Each entry, but for those of
  tickets, also goes to the core's log, at the level `info` that `HD_LOG` has unless you set it. Its line
  `security record` takes the place of `signed in through the identity provider`, and the one of a sign-in
  refused there keeps the reason but no longer says who the identity provider named. An `hd` command that
  makes one of these changes writes such a line on standard error; what it prints on standard output is as
  before.
- An entry of the activity record is removed by itself after its retention time: 12 months for those of
  security, 3 for the others. An agent with the Administrator role changes the two in Administration, from 6
  to 120 months and from 1 to 24 ([the guide](guide/administration.md#how-long-it-is-kept)). If you must keep
  the entries for longer, set them, or collect the core's log.
- An agent with the Administrator role can have the entries of the activity record sent to a syslog server
  over TLS, or without encryption after a warning ([the guide](guide/syslog.md)). None is sent until a server
  is set up, and then only those made from that moment on. The connection starts from the core, to port 6514
  as a rule ([Outgoing connections](deploy.md#outgoing-connections)). Administration says when entries do not
  arrive.
- **The syslog server gets the entries of configuration and of operation too,** unless you leave them out. One
  set up with a build from before the categories, which was sent the security record alone, gets them from the
  upgrade on; the entries the record had are of security, and those that waited are sent as before. To send
  security only, an agent with the Administrator role presses **Change the syslog server** in Administration,
  Activity record, takes the ticks off **Configuration** and **Operation** and saves
  ([choosing the categories](guide/syslog.md#choosing-the-categories)).
- **Passwords that are easily guessed are refused.** A password set for an agent from now on, in **Your
  account**, through the API or with `hd agent add` and `hd agent set-password`, is refused when it is a
  common one or close to it, contains the agent's name, their e-mail or the help desk's name, or has more
  than 128 characters ([the rule](guide/README.md#your-password)). Those there already go on working,
  and the generated ones are always taken. The help desk's name is that of its own organization and
  `HD_MAIL_FROM_NAME`.
- **A password set by someone else is replaced at the first sign-in with it.** Whoever signs in with a password
  given by another agent, or set with `hd agent add` or `hd agent set-password`, chooses their own before
  anything else ([the guide](guide/README.md#your-first-sign-in)). It holds for the passwords set from now on:
  those there already count as chosen by their agents, and the upgrade asks nobody for a new one. Agents who
  sign in through the identity provider are asked for nothing.
- **Agents can set up two-step sign-in,** in **Your account**: each sign-in with their password then asks for a code
  of an authenticator app, or a recovery code ([the guide](guide/two-step-sign-in.md)). The upgrade turns it on for
  nobody, and nobody has to. It needs the [installation's key](deploy.md#the-installations-key). In their account, with a
  code, an agent changes app or phone, makes new recovery codes or removes it. For one who has lost the app and the codes,
  whoever manages agents resets it in Administration, where the list of agents says who has it, or whoever runs the help
  desk does with `hd agent reset-two-step` ([without the phone](guide/two-step-sign-in.md#without-the-phone)). No role
  changes for it: it takes the permission to manage agents, and the rules for resetting a password.
- **An agent who has forgotten their password gets a link by e-mail** to choose a new one, from **Forgotten
  password?** on the sign-in page ([the guide](guide/README.md#when-you-have-forgotten-your-password)). The page
  offers it, from the upgrade on, where signing in with a password is on and the help desk has what the portal's links
  need: an `https://` address in `HD_PUBLIC_URL`, `HD_MAIL_FROM` and `HD_SMTP_URL` ([how it
  works](deploy.md#agents-who-have-forgotten-their-password)). There is nothing to switch on, and nothing that
  switches it off alone. Whoever reads an agent's mail can then choose their password: two-step sign-in, which the
  link leaves on, still asks for the code. No link goes to an address the core knows the help desk reads the mail of,
  and one that comes into the inbox by an alias or a forwarded mailbox does not work any more. An agent who has such
  an address as their e-mail is better given another.
- **A script that signs in with an agent's e-mail and password** (`POST /api/session`) gets a step to do in place of a
  session, `give_code`, once that agent has set it up: give the code with `POST /api/session/under-way/code`, or use
  an agent who has not set it up. The answer to a right code is 200, and its `next_step` is null once the session is
  open. The step comes before `choose_password`.
- **A browser an agent signs in with has its own count of failed sign-ins,** for 90 days from the last sign-in
  there with a password: wrong passwords typed elsewhere with their e-mail address no longer hold them back in
  it ([the guide](guide/README.md#when-a-password-is-wrong)). It begins with the first sign-in after the
  upgrade. The browser keeps one more cookie for it, `hd_known_browser`, which holds only random values. The
  limits stay as they are set, and so does the one per address.
- The core works out few passwords at a time, up to four and at most half of the processors, each in about
  20 MiB of memory. When many agents sign in at the same moment, the sign-ins over that wait a little and
  hold back no other request.
- Who has the permission to manage personal data (`personal_data.manage`) and access to all customers can
  [remove a passage](guide/tickets.md#removing-a-passage), such as a password, from a message or a note, also
  on a closed ticket. It cannot be undone: everyone reads "[removed]" in its place, and the stored
  original of a received e-mail goes whole, with its attachments, when the passage goes from its text or only
  the original has it. An e-mail already sent is not changed. No role there before gets the permission; the
  Administrator role allows it, as it allows every other.
- It makes the role `Privacy and security`, with that permission and the one to read the activity record,
  unless a role of that name, in whatever case, exists already, which stays as it is. It is given to nobody.
- Who has the same permission and access to all customers can [export what is kept about a
  requester](guide/personal-data.md#when-a-person-asks-for-a-copy-of-their-data) from their page, as a ZIP file to give
  them, and so can whoever runs the help desk, with
  [`hd requester export`](deploy.md#exporting-what-is-kept-about-a-requester).
- Who has the same permission and access to all customers can [anonymise a
  requester](guide/personal-data.md#anonymising-a-requester) who departed, with all their closed tickets, from
  their page, and whoever runs the help desk with
  [`hd requester anonymise`](deploy.md#anonymising-a-requester). It cannot be undone. The upgrade itself anonymises
  nobody. From then on the database keeps who had each e-mail address and when, also once it is removed from a
  requester, to tell whose a message is when they are anonymised. Of the time before, it knows
  [only a part](deploy.md#anonymising-a-requester).
- They can also [anonymise an offboarded customer](guide/personal-data.md#anonymising-a-customer) with its requesters,
  tickets, sites and assets, from its page or with [`hd customer anonymise`](deploy.md#anonymising-a-customer). It cannot
  be undone. From the upgrade on, no customer can be given by hand, or by an import, a name such as
  `Anonymised customer 1`.
- **A restored backup brings back who was anonymised since.** Whoever runs the help desk repeats it with
  [`hd personal-data anonymise-again`](deploy.md#after-a-backup-is-restored), from the identifiers that the activity
  record gave. A restored record does not have the latest, so they have to be somewhere else: [set up the syslog
  server](guide/administration.md#a-copy-on-a-syslog-server), which gets them all, before you anonymise anybody, or make
  an export of the record each time. The core's log has them too, but not those of an `hd` command, which writes them
  where it is run, nor any while `HD_LOG` leaves out the level `info`.
- **Closed tickets, departed requesters and discarded messages can be anonymised by themselves,** once a retention
  time has passed: 12 months for tickets and requesters, 30 days for messages, unless changed ([the
  guide](guide/personal-data.md#anonymising-by-itself)). **After the upgrade nothing is removed until somebody has
  chosen,** in [a guided step](#after-choose-what-happens-to-older-personal-data), however long it takes. This holds
  also for an installation made with a build from before the guided step, where anonymising tickets may have been
  on: it stops until then. In a new installation both are on from the start. A backup of this one restored there
  brings its own settings with it. If you load only its data, nothing is anonymised until somebody confirms it in
  Administration. `hd personal-data retention` says how it is set.
- Administration says when each [add-on's token](guide/administration.md#an-add-ons-token) was made and last used, and
  points out one that is 12 months old. Of the tokens there already nobody kept when they were made: their age counts
  from the upgrade, and the page says so. None of them ends, and the add-ons go on working as they are. To give a
  token an end, such as for a trial, pass `--token-ends` to `hd addon add` or `hd addon new-token`. The end of a token
  is in the activity record.
- The core stores an event only when an add-on receives its kind, and removes it once it is delivered to all
  of them, or 30 days after it was made. When it starts it removes, a few hundred at a time while it works,
  the events from before the upgrade that were delivered to all, those no add-on receives and those older than
  30 days. The other undelivered ones are tried again, also where the core had given up after twelve attempts,
  so an add-on can get events some days old: each is now retried until its 30 days have passed. While an
  add-on does not answer at all, one event at a time is tried, at most five minutes after the one before; when
  it answers, all go, the oldest first, and meanwhile the other add-ons get theirs. Administration
  says for each add-on how many events ended undelivered, those from before the upgrade included, and since
  when ([the guide](guide/administration.md#add-ons)).

- **The original of an e-mail is no longer stored, and neither are its attachments:** they are only in the
  mailbox the help desk reads. Agents see what they saw before, as the originals were never shown. Those stored
  until the upgrade stay in the database until [the guided step](#after-choose-what-happens-to-older-personal-data)
  is confirmed, and then are removed. If somebody took attachments from the column `messages.raw`, it is empty for
  the e-mails received from now on. Keep the mail in the mailbox, and in its backups, for as
  long as the originals may be needed ([Reading the mail](deploy.md#reading-the-mail)).
- A message kept without its text, because it was too large or could not be read, tells agents, in their language,
  to look for the original in the mailbox. So do those there before the upgrade.
- At its first read after the upgrade the core asks the mail server when the last messages it has read arrived, and
  keeps the latest instant alone. When the server numbers the mailbox anew, the core skips what arrived before
  it ([Reading the mail](deploy.md#reading-the-mail)).
- The core's log has `***` in place of the e-mail addresses in the reasons why a reply, or a link to sign in to
  the portal, was not sent. The ticket and Administration show the reason whole. A script that looks in the log
  for the address finds the message's identifier instead.
- While the mail server that sends cannot be reached the core connects to it once a minute, to tell when it is
  back; every 30 minutes, and as it starts, when the server refuses the password, so as not to have the account
  locked. While an add-on does not answer, the core asks it once a minute for its assets' states.
- The start of the new version reads every message once, without the originals, to make two indexes: the core does not
  answer until it is done. With 600,000 messages it took less than a second on a PC.

### After: choose what happens to older personal data

Administration says that the installation was upgraded until somebody who manages personal data, with access to all
customers, has gone through a guided step in **Personal data** ([the guide](guide/personal-data.md#after-an-upgrade)).
The Administrator role can do it. They choose how long closed tickets, departed requesters and discarded messages keep
their texts and names, or that they keep them, and **confirming it also removes the originals of e-mails stored until
the upgrade, which hold the only copy in the product of the attachments, and of the whole content of messages that
could not be read.** None of it can be undone, and nothing is removed by itself before. A requester or a customer
anonymised by hand does not wait for it, and the originals of their e-mails go with them: take the first two steps
below before that too.

1. **Take a backup** once the new version runs, and keep it for as long as somebody may ask for something from it.
   It holds the personal data that goes, so give it an end too.
2. **Keep the attachments, if you want them, and the messages that could not be read.** They are in the mailbox the
   help desk reads, for as long as the e-mails stay there. To have them out of the database as well, write each
   original to a file, which mail programs open and only you can read.
   With Compose, where the database is the service `db`, from the directory of the installation:

   ```sh
   (
   umask 077
   mkdir originals
   cat > originals.sql <<'EOF'
   COPY (SELECT coalesce(t.number::text, 'inbox') || '-' || m.id
                  || CASE WHEN m.text_not_kept->>'why' = 'unreadable' THEN '-unreadable' ELSE '' END,
                translate(encode(m.raw, 'base64'), E'\n', '')
         FROM messages m LEFT JOIN tickets t ON t.id = m.ticket_id
         WHERE m.raw IS NOT NULL) TO STDOUT;
   EOF
   docker compose exec -T db sh -c 'psql -X -q -U "$POSTGRES_USER" "$POSTGRES_DB"' < originals.sql |
   awk -F '\t' '{ write = "base64 -d > originals/" $1 ".eml"; print $2 | write; close(write) }'
   )
   ```

   With the chart's own PostgreSQL it is `kubectl -n helpdesk exec -i hd-postgresql-0 --` in the place of
   `docker compose exec -T db`. Elsewhere, give `originals.sql` to a `psql` that reaches the help desk's database. Each
   file is named after the number of its ticket, or `inbox`, and the message, with `unreadable` for one that could not
   be read. Check that there are as many files as the step counts originals (`ls originals | wc -l`), and open some.
   They take about as much room as the step says, or more, and have everything those people wrote: keep them where few
   can read them, and not for ever.
3. **Go through the step.** The originals are then removed a few at a time, while everybody works, and go on after a
   restart. Administration says how many are left, and when it is done.
4. **The database's files do not get smaller by themselves:** PostgreSQL uses again the room that is freed. To give it
   back to the disk, run `VACUUM FULL messages;` in the help desk's database with the core stopped, which needs as
   much free room as what stays. The dumps taken from then on are smaller all the same.

### Scripts that use the API

- **`PUT /api/admin/agents/{id}` takes the current password where an agent changes their own e-mail address.** Put it
  in `current_password`. Without it the change is refused (409, `current_password_needed`), and a wrong one is
  refused (403) and counts as a failed sign-in, with the limits of those (429). Nothing changes for another
  agent's e-mail address, for a name alone, and for an agent without a local password.
- `GET /api/admin/installation-key` says in `state` how the core's key stands to the one the installation uses:
  `working`, `never_given`, `no_longer_given` or `not_the_one_before`. It needs the permission `mail.view` and
  access to all customers. `hd installation-key` says the same on the command line, and fails unless the key is
  the right one.
- In the activity record an entry `requester.anonymised` or `customer.anonymising_began` has `{"repeated": true}` in
  `after` when it was [done again after a restore](deploy.md#after-a-backup-is-restored). The tickets that were closed
  for it have `made_by` of the `kind` `nobody` on that change of state in `GET /api/tickets/{number}/history`, where
  until now only a change of assignee could have it, and no `ticket.state_changed` is sent for them.
- `GET /api/admin/addons` also gives, for each add-on, `ended_undelivered`, how many events ended undelivered,
  and `ended_undelivered_since`, null while there is none; `not_answering_since`, null while the add-on
  answers; and `token`, with `made_at`, `made_before_upgrade`, `last_used_at`, `ends_at` and `notice` (`old`,
  `ends_soon`, `ended` or null).
- A call of an add-on whose token ended is refused (401) as one with a wrong token, and has the `code`
  `addon_token_ended`. `hd addon add` and `hd addon new-token` print the line `token ends:` after those there were,
  only for a token that is given an end.
- The messages of a ticket and of the inbox also give `text_not_kept`, null but for a received e-mail whose text
  was not kept: `{"why": "too_large", "size": 32925286}`, with its size in bytes, `{"why": "not_given"}` or
  `{"why": "unreadable"}`. Of the e-mails received from now on, the text in its place, in English, no longer says
  `Only its headers were kept.`, and one that could not be read has `[This message could not be read.]` where the
  text was empty.
- Whatever gives a ticket or a requester also gives `anonymised_at`, since when it is
  [anonymised](domain-rules.md#anonymising), null while it is not: the tickets and the requesters themselves and
  in lists, the tickets they refer to, the recipients of an announcement, the portal's tickets, the statistics
  and what an entry of the activity record mentions. So do messages and notes, and a reply has
  `to_anonymised_at` when only whom it was sent to is. The list of tickets has `requester_anonymised_at` too.
  In the place of what is gone there are words in English, such as `Anonymised ticket`, `Anonymised requester`,
  `[anonymised]` and `(anonymised)`, the last where an address was: a script that writes to the addresses it
  reads leaves those out. In the CSV file of the statistics the title says it and since which day, in the
  file's language.
- `GET /api/requesters/{id}/export` gives what is kept about a requester as a ZIP file, and leaves an entry
  `requester.exported` in the activity record. It is refused (409) when they are anonymised, and takes its turn with
  the other exports. It needs the permission `personal_data.manage` and access to all customers.
- `GET /api/requesters/{id}/anonymising-preview` says what anonymising a requester concerns, and
  `POST /api/requesters/{id}/anonymise` does it, given their name and what the preview said. When that is no
  longer so it is refused (409) with the `code` `anonymising_changed`, and with `already_anonymised` when they
  are anonymised already. Both need the permission `personal_data.manage` and access to all customers.
- `GET /api/customers/{id}/anonymising-preview` says what anonymising a customer concerns, and
  `POST /api/customers/{id}/anonymise` begins it, given its name and what the preview said: it answers 202, as the core
  goes on by itself, and is refused as that of a requester. A customer, also in lists, has `anonymising_since` from when
  it begins and `anonymised_at` from when nothing is left. It is then named `Anonymised customer` with a number, its
  sites `Anonymised site` and its assets `Anonymised asset`, in English; the CSV file of the statistics has them in
  its language.
- A note, a message, a draft or a proposal on an anonymised ticket, and a change to an anonymised requester, are
  refused (409). So is any change to a customer from when its anonymising begins, the services it uses and those that
  run on its assets included: `GET /api/services/{id}` lists such customers of it in `unchangeable_customers`.
- `GET /api/admin/mail` also gives `reading_failing_since` and `sending_failing_since`, null while each works.
- `GET /api/admin/security-record` reads the activity record, whose first category gives the routes their
  name, 50 entries at a time. Each has its `category` and its `severity`. It needs the permission
  `security_record.view` and access to all customers. It is filtered with `from`, `to`, `by`, `concerns`,
  `kind`, `category` and `severity`, and `GET /api/admin/security-record/export` gives every entry of the same
  filters as a CSV file.
- **Each `GET /api/statistics/export` leaves an entry in the activity record,** with its period and its
  filters. A script that exports often adds as many. When the entry cannot be written there is no file
  (500). `POST /api/statistics/export/pdf` is what the page records a PDF with.
- **A script that changes customers, requesters, sites, assets or services leaves an entry for each change** in
  the activity record, under the agent whose session it uses. A `PUT` of what is there already changes nothing
  and leaves none. For many rows at once `POST /api/imports` and `hd import` leave one in all.
- An entry about one of these has `concerns_id` and no `concerns_name`; `mentioned` gives, for each identifier
  in the entry but those of customers in its values, which `customers` has, the name of now, the customer it is
  of, and `became`: `offboarded`, `departed`, `merged` or `retired`.
- The changes that leave an entry, those of the settings included, fail when it cannot be written (500, or the
  `hd` command fails): nothing changes then. The core does not start either when it cannot write the entry of
  the sessions it ends as it starts with local sign-in or the portal's e-mail link off.
- An add-on's URL with an `@` after its host, also as `%40`, is refused (409, or the `hd` command fails):
  part of a user name or password may be there, which are written with `/` as `%2F`, `\` as `%5C`, `?` as
  `%3F`, `#` as `%23` and `@` as `%40`. One that an add-on has already goes on working. No refusal repeats
  the URL.
- `hd sign-in local off` and `hd sign-in email-link off` take the limits of a session as `serve` does,
  `HD_SESSION_IDLE_MINUTES` and `HD_SESSION_MAX_HOURS`, and refuse those out of bounds. The sessions they say
  ended are those still open by them.
- In the activity record `by_whom` is `agent`, `command_line`, `core`, `addon`, `message` (a message received
  on a ticket) or `nobody`. `by_name` is also there for an add-on that worked on a ticket.
- `GET /api/ticket-work-recording` says to every agent whether the work on tickets is in the activity record,
  in `on`, and since when, in `since`. `PUT` there switches it, for an agent with the Administrator role:
  `{"on": true, "acknowledged": true}`, which is refused (409) without `acknowledged`, or `{"on": false}`. A 409
  that says to try again found work on tickets under way: nothing was changed.
- `GET /api/admin/security-record/retention` reads how many months its entries are kept, with the same
  permission and access. `PUT` there changes it, for an agent with the Administrator role: `{"months": 24}`
  for the entries of security, and `{"entries": "others", "months": 6}` for the others, which the answer of
  `GET` has as `other_entries_months`. A shorter time also takes `removes`, how many entries it removes, which
  `GET /api/admin/security-record/retention/{months}` says, with `?entries=others` for the others; without it,
  or when it removes more, the change is refused (409, `retention_not_confirmed`).
- `GET /api/admin/personal-data/retention` says whether closed tickets and departed requesters are anonymised
  by themselves, in `on`, after how many months, in `months`, and whether it first waits for somebody to
  confirm it, in `waits_to_be_confirmed`, all in `retention`; `resolved_past_retention` is how many tickets
  were resolved longer ago and never closed, which `GET /api/tickets` lists with
  `resolved_past_retention=true`. It needs the permission `personal_data.manage` and access to all customers,
  as `PUT` there, which takes `{"on": true, "months": 12}` or only one of the two, and leaves the other as it
  is. Turning it on and a shorter time also take `confirmed`, with `on` and `months` as they are set before the
  change and the numbers that `GET /api/admin/personal-data/retention/{months}` gives for the time there is to
  be: `{"on": false, "months": 12, "tickets": 120, "requesters": 8}`. Without it, or when any of it is otherwise by
  then, the change is refused (409, `anonymising_not_confirmed`).
- The same `GET` has how anonymising discarded messages is set in `discarded_messages`, with `days` in the place of
  `months`, and `PUT /api/admin/personal-data/discarded-messages` changes it in the same way, with `messages` in the
  place of the two numbers, which `GET /api/admin/personal-data/discarded-messages/{days}` gives.
- While `upgrade_step_due` is true in that `GET`, nothing is removed by itself and both `PUT` are refused (409,
  `upgrade_step_due`). `POST /api/admin/personal-data/upgrade-step` does the step: `{"months": 12, "days": 30,
  "confirmed": {"tickets": 120, "requesters": 8, "messages": 40, "originals": 5300}}`, without `months` or `days`, or
  with null, for a switch that stays off. `GET` there gives `originals`, `originals_bytes` and `originals_unreadable`.
  With other numbers than those of now it is refused (409, `anonymising_not_confirmed`), and when it is not to be done
  too (409, `upgrade_step_done`). `originals_left` and `originals_removed_at` in the first `GET` say how the removal
  goes.
- `GET /api/admin/security-record/syslog-server` reads the syslog server the entries are sent to, with the
  same permission and access; `syslog_server` is null when there is none. `not_arriving` is null while the
  entries arrive, and otherwise has `since`, `waiting` and `reason`; `ended_unsent` counts those whose
  retention time ended before they could be sent. `PUT` there sets it up or changes it, for an agent with the
  Administrator role: `{"host": "logs.example.com", "port": 6514, "encrypted": true, "certificate_authority":
  null, "lowest_severity": "informational", "categories": ["security", "configuration", "operation"]}`, of
  which only `host` is needed: what is left out has these values, also when a server is there already. With
  `"encrypted": false` it also takes `"unencrypted_acknowledged": true`, or is refused (409,
  `unencrypted_not_acknowledged`). `DELETE` removes it. A server that is replaced, sent less or removed is
  first sent the entry of the change, for which both can take 5 seconds more. Meanwhile another `PUT` or
  `DELETE` is refused (409): read what the server is by then, and try again.
- `POST /api/admin/security-record/syslog-server/try`, with the same body and for the same agents, sends a server
  one test message and saves nothing: `reason` is null when the server took it, or says why it did not. While two
  servers are being tried it is refused (503, `too_many_syslog_tries`), to be tried again.
- `POST /api/tickets/{number}/removed-passages` removes a passage, for an agent with `personal_data.manage` and
  access to all customers: `{"message_id": "…", "start": 12, "passage": "…"}`, or `note_id`, with the place it
  starts at in the text the ticket gives, in characters from 0. It is refused (409, `passage_changed`) when the
  text does not have it there. `still_in` says where the same words are still; `ticket_number` is null there for
  the inbox.
- Messages, notes, drafts and proposals say in `removed_passages` where a passage was removed from their text,
  which has `[removed]` there; it is empty for every other. So do `message.received` events, when a passage was
  removed before they were delivered, and `GET /api/inbox` in `preview_removed_passages`.
- **`GET /api/inbox` comes in pages.** Its answer is still the list of the oldest messages, 200 at most. When more
  wait, it now has the header `hd-next-cursor`: ask again with its value as `cursor`, until an answer comes without
  it. `limit` asks for shorter pages, and `sender` for the messages of a whole address or a whole domain; what
  is neither is refused (400, `sender_not_whole`). A script that only ever read the first 200 goes on working.
- **`GET /api/inbox/count` counts every message that waits,** and how many of them are near the limit or past it, where
  it stopped at 200.
- `GET /api/inbox/from-address?address=ada@example.com` says how many messages from an address wait, in `messages`, and
  `POST /api/inbox/from-address/discard` discards them: `{"address": "ada@example.com", "as_of": "…"}`, with the
  `as_of` that came with the number, so that none that came after is discarded. It answers how many it did, in
  `discarded`, and with `finished` whether it did all: when that is `false` it stopped halfway, and the same request
  does the rest. An `as_of` from before the database was restored can be refused (409, `count_again`): after a
  restore, read the number again. Both are for an agent who sorts the inbox.
- Tickets and drafts have `removals`, how many times passages were removed there. The requests that write a
  text on a ticket (`/replies`, `/notes`, `/draft`, `/announcements` and `/resolve-children`) take it as it was when
  the text was begun, and are refused (409, `passage_removed`) once a passage was removed since. Scripts go on
  working without it: their text is then taken as written after whatever was removed, so one that quotes what
  it read of the ticket had better send it.
- **An agent does not reset their own password.** `POST /api/admin/agents/{id}/password` is refused (409)
  for the agent who asks: they change it with `PUT /api/session/password`, which takes the current one.
  `hd agent set-password` still sets anyone's.
- **A script that sets an agent's password** gets a refusal when the password does not follow the new rule:
  `PUT /api/session/password` answers 409 with a `code`, one of `password_too_short`, `password_too_long`,
  `password_has_name`, `password_has_email`, `password_has_help_desk_name` and `password_easily_guessed`;
  `hd agent add` and `hd agent set-password` fail and say why, and nothing changes. The requests that
  carry a password, those to `/api/session`, `/api/session/password` and
  `/api/session/under-way/password`, are at most 4 KiB.
- **A script that signs in with a password it was given has to replace it first.** `POST /api/session` then
  answers 200 with `{"next_step": "choose_password"}` and the cookie `hd_sign_in`, not 204 and the cookie of
  the session. The script sends that cookie with `PUT /api/session/under-way/password` and `{"new_password":
  "…"}` within 10 minutes: 204 comes with the session's cookie, 409 with a `code` when the password is
  refused, which is also `password_same_as_given` for the one it was given, and 429 with `Retry-After` after
  20 tries in 10 minutes. From then on it signs in with the new one, which answers 204 as before. To leave a
  script as it is, sign in once by hand with the password it was given and give it the one you choose.
  Scripts whose agent had its password before the upgrade go on working.
- Signing in with a password also sets the cookie `hd_known_browser`, and so does `PUT /api/session/password`
  in a browser that has it. A script had better keep it and send it at the next sign-in: its wrong passwords
  are then counted apart from those of others. One that leaves it out signs in as before, but each sign-in
  counts as another browser of its agent, who has at most fifty: when there is one more, those signed in from
  only once go first, from the oldest. An entry of the activity record gives `known_browser`, `true` or
  `false` when attempts at signing in began to be refused, and null for all others.
- **Only an Administrator changes the URL of an add-on.** `PUT /api/admin/addons/{name}/url` is refused
  (403) for an agent whose role only has the permission to manage add-ons (`addons.manage`), which reads
  the URL, switches add-ons on and off and sets their order for live details as before. In Administration
  those agents no longer have the control that changes it. A script that changes it takes an agent with
  the Administrator role, or `hd addon set-url`.

## 0.14.0

A new look, SLAs, waiting reasons, solutions and statistics.

### Before

- **Back up the database.** The migrations write every ticket: on a large installation the first start
  takes longer, with the tickets locked meanwhile. 0.13.0 does not run on the upgraded database.
- **Check the outgoing mail.** The help desk counts as sending mail when `HD_MAIL_FROM` is set. With it
  and without `HD_SMTP_URL`, replies wait in the outbox, those that resolve a ticket included, and
  requesters receive nothing: set both, or neither.
- **Check the roles.** Where the help desk sends mail, resolving a ticket with a requester sends a reply,
  so it takes the permission to reply to requesters (`tickets.reply`) beside the one to work tickets
  (`tickets.work`). Give the first to the roles that resolve tickets and lack it.
- **Change the scripts** that resolve, close or put tickets in Waiting: *Scripts that use the API* below,
  under this version, says how.
- **Check the clocks.** The instants of tickets now come from the clock of the machine the core runs on,
  no longer from the database's: keep both set by the network.
- Upgrade the add-ons together with the core. A page left open across the upgrade needs a reload.

### What the upgrade does

- It makes no SLA and sets no inbox time limit, so nothing has a deadline until the help desk makes the
  first SLA. The tickets there stay without one, also when their customer gets an SLA, until they move to
  another customer. Every customer starts on the default SLA. Only the Administrator manages SLAs
  (`slas.manage`) until a role is given the permission. The country starts at Italy and the time zone at
  `Europe/Rome`: check them in Administration, SLA.
- Every ticket then waiting waits for the customer, which its requester reads in the portal.
- No ticket changes for the rule on solutions: those closed or resolved before stay so. Once mail is set
  up on a help desk that sent none, the tickets resolved before stay so too, their notes are never sent,
  and a ticket with a requester is resolved with a reply.
- The history of tickets is filled with the changes of state recorded since the help desk ran release
  0.5.0. Earlier ones, and every change of priority or of assignee and every move to another customer
  made before the upgrade, were never recorded: they stay unknown. The history of a ticket without
  recorded changes is empty until it changes again, and the statistics say from which day they are
  complete.
- Every agent who can read a ticket reads in its history which agent had it and when, whether or not
  figures per agent are on: consider it with what the help desk tells its agents.
- It makes the role `Supervisor`, unless a role of that name, in whatever case, exists already, which
  stays as it is. It gives the role to no agent, and the permission to see the figures of other agents
  (`agents.view_figures`) to no role there before. No later start makes the role again. Figures per agent
  are off.
- The core keeps when each inbox message was sorted, whether it opened a ticket, was attached to one or
  was discarded, and by when it should have been. For messages sorted before the upgrade it fills in when
  and how only where the database tells: for those discarded, and for those sorted by accepting a
  proposal, not for one a ticket was opened from, or attached to one, by hand.

### Scripts that use the API

A refusal is a 409 with the `code` given here.

- **Resolving takes the solution.** For a ticket with a requester, `POST /api/tickets/{number}/replies`
  with `{"body": "…", "then": "resolved"}`. For one without, `POST /api/tickets/{number}/notes` with
  `{"body": "…", "resolve": true}`. `PUT /api/tickets/{number}/state` with `resolved` is refused
  (`solution_missing`), as is an empty text; on a ticket already resolved it still changes nothing.
- **Only a resolved ticket is closed.** Closing an open or a waiting one is refused
  (`ticket_not_resolved`): resolve it first.
- **Waiting takes a reason.** `PUT /api/tickets/{number}/state` with `waiting` has to give a
  `waiting_reason` and, for an agreed intervention, an `agreed_date`. A script that changes only the
  reason or the date sends `"only_if_waiting": true` too, as the bench does: if the ticket waits no
  longer, because a message reopened it meanwhile for instance, it is left as it is and the answer is a
  refusal (`ticket_not_waiting`). Without it the ticket is put back in Waiting.
- **Without `HD_MAIL_FROM`** every ticket is resolved with an internal note, as one without a requester:
  the same call, and no permission to reply. A reply is refused (`mail_not_configured`). `can_send_mail`
  in `GET /api/tickets/{number}` says whether the help desk sends mail.
- **Resolving the children of a parent**, `POST /api/tickets/{number}/resolve-children`, sends its `body`
  to the children's requesters, and is refused in the same way while the help desk sends no mail. Then
  `"as_note": true` leaves it as an internal note on each child, and writes to nobody; while the help desk
  sends mail that is refused (`mail_configured`). So a script never takes the one for the other.
- **Deadlines:** a ticket, alone and in the list, gives its SLA and every deadline, with where each stands,
  how much of its time is left and which is the nearest. `at_risk=true` narrows the ticket list to those at
  risk or with a deadline missed and not ended, and `GET /api/tickets/at-risk-count` counts them.
  `agreed_date_reached` is `today`, `passed` or null. Requesters and add-ons get neither the SLA nor the
  deadlines.
- **New reads:** `/api/tickets/{number}/history`, `/api/slas`, `/api/sla-settings`,
  `/api/inbox-time-limit`, `GET /api/figures-per-agent`. Every agent reads them. The
  [OpenAPI specification](../web/openapi.json) has them all.

Add-ons are not concerned by the rules on solutions and waiting: they go on resolving the tickets they
opened without a text, and never put a ticket in Waiting. `ticket.state_changed` carries `waiting_reason`
and `agreed_date` when the new state is Waiting; in the Rust SDK, `TicketStateChanged` has two more fields,
which code that builds one by hand has to give.
