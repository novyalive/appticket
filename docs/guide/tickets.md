# Tickets

## The bench

**Tickets** opens the bench: the queue on the left, the ticket you are working on beside it, and
what the ticket is about, its requester, assets, services and related tickets, beside that.

The queue shows **My tickets**, the **Unassigned** ones or **Everyone's**, in groups by whose turn
it is:

- **Waiting for you**: open tickets, on which the help desk owes the next step. The longest wait
  comes first.
- **Waiting**: tickets that cannot go on for now. Those whose agreed date has passed come first, the
  earliest date first.
- **Resolved in the last 7 days**.

**Filters** narrows the queue by state, deadline, assignee, customer, site, asset and topic, or by
words. From [**Personal data**](personal-data.md#anonymising-by-itself) in Administration it also opens
narrowed to the tickets resolved longer ago than the retention time and never closed. Choosing
**All** as the state shows the closed tickets too, and those resolved earlier. The boxes above the
queue count your open tickets, those with a deadline at risk or missed, and the messages in the
inbox; pressing one leads to them.

While you are not writing, **J** and **K** go to the next and the previous ticket, **R** writes a
reply and **N** a note. Ctrl Enter sends. The keys that act alone can be
[switched off](README.md#your-single-key-shortcuts).

## Opening a ticket by hand

**New ticket** is for what no message started, such as a phone call. It needs the permission **Open
tickets by hand**. Choose the customer and write a title. The rest is optional: priority, topic, the
requester's address, the customer's assets it is about, and what was said, which is kept as an
internal note. Leave the requester empty for work nobody asked for, such as planned maintenance.

A new address is registered as a requester of the customer. If your customer access is a list, that
works only for an address at one of the customer's mail domains.

## Replies and notes

- **Reply** goes to the requester by e-mail, at the address they last wrote from on this ticket. Until
  they write by e-mail, it is the one they signed in to the portal with to open the ticket; where
  there is none and they have several, you choose it. On a ticket without a requester it goes to every
  [key requester](../../GLOSSARY.md#organizations-and-people) of the customer.
- **Internal note** is read by agents only, and is never sent.

A reply leaves the ticket waiting for the customer, unless you choose another state beside the send
button. It waits in the outbox until the mail server takes it: the conversation says when it was
sent, or why it was not. What you have not sent yet is kept as your draft, one per ticket.

The Assistant can prepare a draft reply. **Use the draft** puts it in the composer, for you to read,
change and send. Its other proposals on a ticket, a priority, a topic, assets and services, change
nothing until you accept them.

## Priority, topic and assignee

A ticket is Normal unless an agent says otherwise. Changing the priority starts its deadlines again
([SLAs](slas.md#when-the-times-start-again)). The topic says what the ticket is about, and serves
the filters and the statistics: it drives nothing.

A ticket has one assignee at most, and other agents can still write on it. Anyone who works tickets
takes one for themselves; giving it to someone else needs **Assign tickets to others**. Only an
agent with access to the ticket's customer can be its assignee. After a change of state or of
assignee, **Undo** is offered for a few seconds, but not for what cannot be put back, such as resolving,
closing or reopening a resolved ticket.

## Waiting

A ticket waits only for a [reason](../../GLOSSARY.md#work), which the bench asks for:

- **Waiting for the customer**, which a reply sets by itself;
- **Waiting for a supplier or another third party**;
- **Intervention agreed for a date**, today or later.

While the ticket waits its solution time is stopped, and the reason and the date can be changed
beside the state. A message from the requester opens it again, whatever the reason; an automatic one,
such as an out-of-office reply, does not.

A ticket whose agreed date comes goes on waiting, with its time stopped, until an agent changes it
or the requester writes. Its row and its page say that the date is today and, from the day after,
that it has passed. Which day it is goes by the help desk's time zone, set in **Administration**,
**SLA**. While the core does not know that time zone no date is said to have come, and those tickets
are listed by how long they have waited.

## Resolving

A ticket is resolved with its [solution](../../GLOSSARY.md#work) written. Choosing **Resolved** opens
the composer for it:

- a reply to the requester, which needs the permission **Reply to requesters** beside the one to work
  tickets;
- an internal note, when there is nobody to reply to. Where such a ticket has key requesters, the
  solution is a reply to them, kept as a note too;
- an internal note also where the help desk sends no mail. The bench then says that the requester
  will not receive the solution. If mail is set up later the note is still never sent.

A reply from the requester opens a resolved ticket again; resolving it once more takes a new
solution. Add-ons resolve the tickets they opened without a text, and an agent can then close those.

## Closing

Only a resolved ticket can be closed, and closing is final: no more replies or changes, only internal
notes. A new message from the requester opens a new ticket that follows the closed one, and each
shows the other.

## Moving a ticket to another customer

For a ticket opened for the wrong customer, with the permission **Move tickets to another customer**:
**Change**, beside the customer. Choose what happens to the requester:

- they were assigned to the wrong customer: they move too, with all their tickets, closed ones
  included, and the messages they wrote that are [held back](inbox.md#many-messages-from-one-address) in the inbox;
- they stay, and are removed from this ticket.

Assets and services that do not fit the new customer are unlinked, and you see which before
confirming. The ticket takes the new customer's SLA, and loses an assignee who has no access to that
customer. A closed ticket moves only with its requester.

## One failure, several customers

A failure that affects several customers is tracked on a parent ticket, a ticket of the help
desk's own organization. On each customer's ticket, **Attach to a parent ticket** links it by number.
From the parent:

- **Send an announcement** writes to the key requesters of the child tickets' customers, and of the
  customers that use the services the parent links. It can be done as often as needed;
- **Resolve children** resolves every child that is open or waiting. The message is the solution of
  each, and goes to its requester and to its customer's key requesters, once to each person. Where
  the help desk sends no mail it stays on each child as an internal note, and nobody is written to.

A child shows, to every agent who can read it, the announcements its customer's key requesters received,
with those recipients only.

The parent is resolved on its own. Announcements, resolving the children and the parent's internal
notes need access to all customers.

An agent with a list of customers sees, on a child whose parent is outside their access, only the
parent's number and title. On a parent they can open, they see their own customers' children, the
announcements that reached those customers, with only their key requesters among the recipients, and
the messages received from those customers' requesters.

## The conversation and the history

Among the messages, the conversation says who changed the state, the priority, the customer and the
assignee, and when. A ticket that lost its assignee says why: the agent was deactivated, lost access
to the customer, or had none to the customer the ticket moved to. After a deactivation from the
command line it names nobody, and so when a ticket was closed there to [anonymise it
again](../deploy.md#after-a-backup-is-restored) after a backup was restored.

Nobody can change or delete this history. Every agent who can read the ticket reads which agent had
it and when, whether or not [figures per agent](administration.md#figures-per-agent) are on. Changes
older than the version that began to record them stay unknown ([Upgrading](../upgrading.md)).

A help desk may also have [the work on tickets](administration.md#the-work-on-tickets) in its activity record,
which some roles read and which has no titles and no texts. **Your account** says whether yours does. The
history of a ticket is the same either way.

## Attachments and originals

The conversation shows the text of an e-mail. Its attachments, its pictures and the way it was laid out are
only in the original, which the help desk does not keep: look for it in the mailbox the help desk reads, for as
long as the mailbox keeps it.

A message that says it **was too large to read**, or **could not be read**, was kept without its text. It is
whole in the mailbox too: look for it there by its sender, its subject and when it arrived, or by the last
alone when the help desk could not read the others.

## Removing a passage

Someone wrote a password, or something about a person that must not stay? Who has the permission **Manage
personal data** and access to all customers takes it out, also of a closed ticket. The roles **Administrator** and [Privacy and security](administration.md#roles) have the permission.

1. Under the message or the note press **Remove a passage**.
2. Select the words in the text, with the pointer or with the keyboard: the arrows move, and with
   **Shift** held down they select. Press **Continue**.
3. Read what goes, and press **Remove for good**. It cannot be undone.

In its place everyone reads "[removed]", in their language: agents, the requester in the portal and the
add-ons. The state of the ticket, its deadlines and its history do not change.

The passage also goes from the copies of that text and from the messages and notes that quote it, on this
ticket, on those that follow it and on those it follows. Agents' drafts and add-ons' proposals there lose the
same words wherever they have them.

The original of a received e-mail, with its attachments, is only in the mailbox the help desk reads: delete it
there too. Of e-mails received before originals were no longer stored ([Upgrading](../upgrading.md)) the help
desk still has it, and does not show it. It goes whole when the passage goes from the text of its message, or
when only the original has the passage. A message that still has the same words keeps its original too, and you
are told which: remove the words from there and both go. There they may be joined to the words next to them, as
those of a table are.

Were you writing on the ticket meanwhile? Your text is not sent, and a message above it says what became of
it: it is as you wrote it, or without the passage, or it is your draft as it was last saved, without what you
typed after. Check that it does not have the passage, then send it. A text that says **Not saved until you
change it or send it** is only on your page.

What the help desk cannot reach stays:

- **An e-mail already sent is not changed.** Who received it still has the passage, and when they answer
  quoting it, their message brings it again: remove it from there too.
- An add-on that already received the message keeps what it has of it.
- The backups made until then have it, and restoring one brings it back.
- An announcement stays as it was sent, and titles and subjects cannot be changed.
- The same words written another way, as with other capitals, are not looked for. Nor is what is inside a
  picture or a document attached to another e-mail.

If the same words are elsewhere, written apart, the panel says on which tickets, or that they are in the
inbox. Look at each, as they may be about something else; a message in the inbox is first put on a ticket. If the text changed while the panel was open, nothing
is removed: close it and select again.

The [activity record](administration.md#activity-record) says who removed a passage, when and on which ticket,
never what it was.

## Anonymised tickets

Who manages personal data can [anonymise a requester](personal-data.md#anonymising-a-requester) who left their
customer, for good, when they ask for it. Their closed tickets stay, with their number, dates, state, priority,
topic, customer, assignee, links and changes, and every text goes: where the title was you read **Ticket
anonymised on** and the day, and the same for each message and note. You still see that there were messages and
when, and which agent wrote each reply and note.

The same happens to every ticket of a former customer that is [anonymised](personal-data.md#anonymising-a-customer),
and by itself to a closed ticket once its [retention
time](personal-data.md#anonymising-by-itself) has passed, if the help desk has it on. A resolved ticket keeps its texts until somebody closes it.

- Nothing can be added to an anonymised ticket: it has no box to write in.
- On the tickets of other people only the messages the person wrote are gone. What others wrote there stays: if
  it says who the person is, [remove that passage](#removing-a-passage).
- The statistics count these tickets as before.
- If the person writes again, they are somebody new: nothing links them to the tickets there were.

## What the requester sees

In the portal, requesters read their tickets, with the state, the topic, the messages received and
the replies sent to them, once those have left. A key requester sees every ticket of their customer.
On a waiting ticket they read the waiting reason, and the date of an agreed intervention.

They never see internal notes, drafts, the Assistant's proposals, announcements, parent tickets or
deadlines. What they write in the portal counts as an e-mail: it opens a waiting or resolved ticket
again, and on a closed one it opens a new ticket. On an [anonymised ticket](#anonymised-tickets) nothing
can be written, and no conversation is shown.
