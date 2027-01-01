# Personal data

What you can do when a person asks for a copy of what the help desk keeps of them, or for it to be removed, or when
you no longer need what it keeps of a former customer, and how the rest goes by itself, once a time you choose has
passed. All of it
takes the permission **Manage personal data** and access to all customers ([Roles](administration.md#roles)): the role **Privacy and security** is made for it.

## When a person asks for a copy of their data

In the European Union the [General Data Protection
Regulation](https://eur-lex.europa.eu/eli/reg/2016/679/oj) gives people a right to a copy of the data kept about
them (Article 15) and, in some cases, to have what they provided in a form a program can read (Article 20). The copy
must not harm the rights of others (Article 15(4)), and whoever asks is told more than what is in it, such as what the
data is for and how long it is kept (Article 15(1)). What to answer, who answers when you work for a customer, and
whether the internal notes go too, are questions for your own data protection adviser.

1. **Make sure of who is asking.** The file has everything the help desk has of the person.
2. **Find them,** each time they are there: someone who went from one customer to another is a requester of each, and
   has a file for each.
3. On their page, in the card **Copy of their data**, choose **Export**. It works for who departed too. Someone
   [anonymised](#anonymising-a-requester) cannot be exported, as nothing that says who they were is kept.
4. **Read the internal notes**, in `check-before-sending_internal-notes.html`, if that file is there. What agents
   wrote for each other may say something of somebody else. Take the file out of the ZIP file unless you have decided to
   send it: the other two are whole without it, and do not mention it.
5. **Read the page too** before it goes. It has the messages of their tickets as they see them in the portal,
   those of colleagues in copy included, and what people write can name others. Look above all at **What you wrote
   elsewhere**: an answer on the ticket of a colleague often quotes what the colleague wrote.
6. **Look outside the help desk**, as said below.
7. **Send it in a way that only they can read**, and delete your copy.

The ZIP file has:

| File | What is in it |
|---|---|
| `personal-data.html` | A page to read, in the language they chose in the portal, or else in yours. It opens without a network connection. |
| `personal-data.json` | The same, for a program to read, with the identifiers the help desk gives to people and messages. |
| `check-before-sending_internal-notes.html` | The internal notes about them and on their tickets, to be checked. It is there only when there are any. |

The page and the JSON file have:

- their name, phone numbers, job title, customer and site, when they were registered and when they departed;
- their e-mail addresses, those they no longer have too, and when each was theirs;
- the language they chose in the portal, when they last signed in there and the account they do it with;
- their tickets, with the conversation as the portal shows it. A [removed
  passage](tickets.md#removing-a-passage) reads as removed, and an [anonymised ticket](tickets.md#anonymised-tickets)
  as anonymised;
- what they wrote elsewhere, such as on the ticket of a colleague or in a message waiting in the inbox: their own
  messages as they wrote them, with what they quoted, and not the messages of others there;
- the announcements sent to them.

What they wrote, and the replies sent to them, are there also when the address was removed since, or passed to somebody
else, who gets nothing of it in a file of their own.

What is not in it:

- **The mailbox the help desk reads,** where their e-mails are as they came, with the **attachments**. Look for their
  addresses there.
- **The backups.**
- **What the service behind the [Assistant](../../addons/assistant/README.md)'s model keeps,** and what any other
  add-on has received.
- What is theirs for a key requester but of their colleagues: the tickets of others that the portal shows them.
- Replies written but not sent yet, agents' drafts, and what add-ons proposed to agents.
- The assets they hold, which their page lists, and what others wrote of them on other tickets.
- Messages from an address they had, and replies to it, of a time when it is not known whose it was, such as between
  the day they departed and the day the address passed to somebody else: they may be somebody else's. For
  someone who departed, [**See what it concerns**](#anonymising-a-requester) names the tickets they are on, and
  changes nothing by itself.

It is made within the limits of the other exports, such as 32 MB. Whoever runs the help desk can make a larger one
[from the command line](../deploy.md#exporting-what-is-kept-about-a-requester). Each export has an entry in the
[activity record](administration.md#of-security), with who made it and the requester's identifier, and never their
name.

## When a person asks for their data to be removed

In the European Union the [General Data Protection
Regulation](https://eur-lex.europa.eu/eli/reg/2016/679/oj) gives people a right to erasure (Article 17). It
says when it applies and when it does not, and how soon whoever asks gets an answer (Article 12). This page says
what the help desk does, not what the law asks of you: whether to remove the data, who decides it when you work
for a customer, and what else you have to keep, are questions for your own data protection adviser.

1. **Make sure of who is asking**, and that the request goes to whoever decides on it.
2. **Find them.** Look for their name and each of their addresses with **Find or run a command**. Someone who
   went from one customer to another is a requester of each: do the following for every one of them. Two
   requesters of one customer can be [merged](customers-and-assets.md#requesters) first.
3. **Write down what you still need** of their tickets, such as how a problem was solved, without naming anybody.
   Nobody can read it there afterwards.
4. Close their tickets, then choose **Mark as departed** on their page.
5. **[Anonymise them](#anonymising-a-requester).**
6. **Check the tickets of others** that the page lists, and [remove the
   passages](tickets.md#removing-a-passage) that say who the person is.
7. **Look outside the help desk**: [what it does not reach](#what-it-does-not-reach).
8. **Answer them.** If they write to the help desk again, even to thank you, they are somebody new: that
   message is kept as anybody's.

## Anonymising a requester

It takes away for good who the requester was and every text of their tickets. The tickets stay, with their
number, dates, state, topic and history, so the statistics do not change
([what goes and what stays](../domain-rules.md#anonymising)). **It cannot be undone,** by anybody.

On the requester's page, the card **Anonymise** says what is missing, if it cannot be done yet: they have not
departed, or some of their tickets, which it lists, are not closed. Otherwise:

1. Choose **See what it concerns**. Nothing changes yet. You read how many tickets, messages and internal notes
   lose their texts, and what waits in the inbox or has not been sent.
2. Open the tickets under **What stays, and may say who they are**:
   - those of others where the person wrote: their messages go, and what other people wrote stays;
   - those of others whose title may be theirs. A title cannot be changed: it goes only when that ticket is
     anonymised too;
   - those with messages from or to an address the person had, of a time when it is not known whose it was. They
     stay whole, with the sender's name and address, as they may be somebody else's.
3. Type their name as it is shown, and choose **Anonymise for good**.

If something changed while you were reading, such as a message that has just arrived, nothing is done: you see
what it concerns now and confirm again. If it was done already, by somebody else or because the answer did not
reach you the first time, the page says so, and keeps the list of what you were shown.

Their page then says **Requester anonymised on** and the day, and lists what you still have to check. The list
stays there until you close the browser tab, and only for you. Nobody can have it again later, since nothing
says any more where the person wrote: finish with those tickets first.

The [activity record](administration.md#of-security) says who did it, when and the identifier of the requester,
never who they were. Whoever runs the help desk can do the same [from the command
line](../deploy.md#anonymising-a-requester).

## Anonymising a customer

For a customer the help desk no longer serves, when nothing of it is needed any longer. It takes away for good what the
customer, its sites and its assets were called, who its requesters were, and every text of its tickets. The tickets
stay, as those of an anonymised requester do, and the statistics change only in the name
([what goes and what stays](../domain-rules.md#a-customer)). **It cannot be undone,** and once it has begun it cannot be
stopped.

Before you do it:

- [Offboard the customer](customers-and-assets.md#customers), and close its tickets.
- Take the customer out of the systems the [add-ons](administration.md#add-ons) read, such as a monitoring tool. What is still there is
  listed again as a name of nobody you know: the help desk does not remember which names were of the customer.
- If the name of its [SLA](slas.md) or of a [service](customers-and-assets.md#services) it uses says which customer it
  is, such as "Brightfield Gold", give it another name. They are the help desk's and stay as they are. So do the
  [topics](administration.md#topics) and the announcements already sent, where nobody looks for its name for you.
  The [activity record](administration.md#activity-record) keeps the name an SLA had before, until its own retention
  time has passed, and so does a syslog server that gets it.
- Write elsewhere, without personal data, what is worth keeping of how its problems were solved, and export the
  [report for the customer](statistics.md#the-report-for-a-customer) if you need one with its name.

On the customer's page, under **Details**, the card **Anonymise** says what is missing, if it cannot be done yet.
Otherwise choose **See what it concerns**, read what goes and what stays: the names of its SLA and services, the tickets
that were moved to another customer, and the tickets of others to check, as for a
[requester](#anonymising-a-requester). It also counts the messages at its mail domains that were discarded from the
inbox while they were nobody's: they stay, as they may be somebody else's. Then type the customer's name and choose
**Anonymise for good**.

It goes on by itself, a few tickets at a time, also after a restart of the help desk. Until it is finished the page says
**Being anonymised since** and when, with the name the customer still has, and nothing can be added to it or changed.
Then the customer is called **Anonymised customer** with a number, on every page. If it does not finish, the log of the
core says why.

From when you confirm it, a message from one of its requesters or mail domains is from somebody unknown, and waits in
the inbox. Once it is finished, an import that names the customer makes a new one.

Whoever runs the help desk can do the same [from the command line](../deploy.md#anonymising-a-customer).

## Anonymising by itself

Closed tickets and departed requesters can be anonymised by themselves, once a **retention time** has passed, in the
same way and for good, and so can [discarded messages](#discarded-messages). You choose whether, and after how long,
under **Personal data** in Administration. While it is on:

- A closed ticket loses its title, its messages and its notes once the time has passed since it was closed.
- A requester loses their name, their addresses and their details once the same time has passed since they
  departed, and no ticket of theirs has texts left. One who comes back before then keeps them, and so does one
  with a message in the inbox, until it is sorted.

It is done within minutes of when the time passes. In a new help desk it is on from the start, with 12 months. One
that was upgraded asks first, in [the guided step](#after-an-upgrade). While it is off, the other pages of
Administration say so to who can change it.

**Waiting to be confirmed** means that it is on only because a new help desk starts so, and that there are tickets
or requesters older than that, as when they were loaded from another. Nothing is anonymised until you press
**Anonymise automatically…** and confirm the numbers, or save a shorter time and confirm its numbers. **Stop
anonymising automatically** ends the waiting too, and turns it off.

### Before you turn it on

- Check how long you have to keep tickets, by your contracts and by law: the help desk does not know it.
- How a problem was solved goes with the texts. Write elsewhere, without personal data, what is worth keeping.
- Have a [backup](../deploy.md) from before, if you may need what goes at once, and give the backups an end too:
  what is anonymised here is still in them.
- What other people wrote on their own tickets may still name a requester, and nobody is told where when it is
  done by itself. Where that matters, [anonymise them from their page](#anonymising-a-requester) before the time
  passes: it lists the tickets to read.

### Turning it on and off

1. In **Personal data** press **Anonymise automatically…**. The notice says how many closed tickets and
   departed requesters it concerns at once.
2. Press **Anonymise automatically** under the notice. If the numbers have changed meanwhile, or another agent
   has changed something here, nothing happens and you read how it is now first.

With many old tickets the first time takes a while: it goes on by itself, a few at a time, while everybody works.

**Stop anonymising automatically** ends it at once. What is anonymised already stays so.

### How long

Write the months, from 1 to 120, and save. A longer time brings nothing back. A shorter one asks first, saying
how many tickets and requesters it concerns at once. The months are the calendar's: a ticket closed on 10 March
with 12 months goes on 10 March of the next year.

### Resolved tickets that nobody closed

Only a closed ticket is anonymised. The page says how many were resolved longer ago than the retention time and
never closed, and **See them in the ticket list** opens them, to close those that are done with. Every agent can
open that list, and sees the tickets of their own customers.

### Discarded messages

A message [discarded from the inbox](inbox.md) belongs to no ticket, and has a switch and a time of its own, in the
card **Discarded messages**. While it is on, the message loses its sender, its subject and its text 30 days after it
was discarded, or after the days you write there, from 1 to 365. What the statistics count of it stays. The e-mail is
still in the mailbox the help desk reads, until somebody deletes it there.

It works as for tickets: **Anonymise discarded messages automatically…** and a shorter time say first how many
messages they concern at once, **Stop anonymising discarded messages automatically** ends it, and a new help desk has
it on from the start.

### After an upgrade

A help desk that was upgraded removes nothing by itself until somebody has chosen. Until then **Personal data** in
Administration has only this step, and the other pages of Administration lead to it. Take your time: nothing goes by
itself meanwhile, and a step you leave halfway changes nothing and begins again. A requester or a customer that you
anonymise by hand does not wait for it, and the originals of their e-mails go with them: keep those first if you want
them.

1. Have whoever runs the help desk take a [backup](../deploy.md) once the new version runs. If you want the
   attachments of old e-mails, or messages that could not be read, have them [keep the
   originals](../upgrading.md#after-choose-what-happens-to-older-personal-data) first.
2. In **Personal data**, for **Closed tickets and departed requesters** and for **Discarded messages**, read how
   many are past the time already. Change the time if you need, and choose whether to have it done automatically or to
   leave it off. [What to check before you turn it on](#before-you-turn-it-on) holds here too.
3. Read how many **Stored originals of e-mails** there are and how much room they take. Before the upgrade the help
   desk stored each e-mail as it came, and these hold the only copy in the help desk of the attachments, and of
   the whole content of messages that could not be read: the page says how many there are. They are removed when you
   confirm, also if you leave both switches off.
4. Press **Check and confirm…**, read what goes at once, and press **Confirm**. If something has changed meanwhile
   nothing happens, and you read the numbers of now first. **It cannot be undone.**

With many originals it takes a while: the page says how many are left, and then when the last was removed. You can
change both switches and times at any moment afterwards.

### What the activity record says of it

Every change of a switch or of a time has an entry, with who made it and the value before and after, and so has the
guided step. What was anonymised has one entry a day at most, and one of its own after such a change, with how many
tickets, requesters and discarded messages, and never which.

## What it does not reach

Some copies are outside the help desk, and removing them is up to you and to whoever runs it. Set them up once, before
somebody asks, and go through the list each time you anonymise somebody.

- **The mailbox the help desk reads.** The e-mails are still there, with their attachments.
  - Delete the person's e-mails when you anonymise them, from every folder, sent mail and the bin included. The help
    desk never deletes any.
  - Have the mail service delete by itself the e-mails older than a time you choose, which may be as long as the
    retention time here. Leave time for those the help desk has not read yet.
  - Ask whoever runs the mail service how long it keeps deleted e-mails, in backups of its own too.
- **E-mails already sent**, to them or to others, which nobody can take back.
- **Backups.** What you anonymise is still in those made before.
  - Give them an end: how many dumps are kept is `dumps.keep` [on Kubernetes](../kubernetes.md#backups) and
    `HD_DUMPS_KEEP` [with Compose](../compose.md#backups), 7 unless changed, and the backups of CloudNativePG have a
    `retentionPolicy`.
  - Give the same end to whatever no setting here reaches: the copies on another disk or in the cloud, snapshots of a
    volume or of the whole machine, and the dump taken before an upgrade.
  - The time after which the last backup with a person's data is gone is the one to tell them, if they ask.
  - **A restored backup brings the data back.** What you anonymised by hand has to be anonymised again, with the
    identifiers that the activity record has: whoever runs the help desk [does it with a
    command](../deploy.md#after-a-backup-is-restored). Keep a copy of the record outside the help desk for as long as
    you keep the backups, best of all [on a syslog server](administration.md#a-copy-on-a-syslog-server), as a restored
    record does not have the latest. Without one, have an export of the record made each time. What was anonymised by
    itself is done again by itself, by the switches and the times that the backup has: after a restore look at
    [Personal data](#anonymising-by-itself) in Administration, and turn on again, or set again, what was changed since,
    the guided step included.
- **What an [add-on](administration.md#add-ons) already received**, and the system it reads: what a monitoring or
  a remote access tool says of a person or of a customer is removed there.
- **The service behind the [Assistant](../../addons/assistant/README.md#providers)'s model**, which gets the messages
  the Assistant reads, with names and addresses ([what it is sent](../../addons/assistant/README.md#privacy)). The help
  desk cannot ask it to forget anything.
  - With a service on the internet, set there that requests and answers are not kept, or for how long, and that they
    train no model. Where there is no such setting, see what the contract says, and keep that with your other
    agreements on personal data.
  - With a model on your own servers, see what that server writes in its logs, and give them an end.
  - If neither is good enough, leave the Assistant off: the rest of the help desk works without it.
- **Files that somebody exported**, such as the statistics or a [copy of a person's
  data](#when-a-person-asks-for-a-copy-of-their-data), and **the originals** kept before an upgrade.
