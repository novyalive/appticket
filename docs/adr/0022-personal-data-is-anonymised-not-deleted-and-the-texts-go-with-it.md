# Personal data is anonymised, not deleted, and the texts go with it

A help desk must be able to remove what it keeps of a person when they ask for it, of a customer
when it stops serving them, and of anyone once it no longer needs it. Until now the product never
removed anything: a departed requester and an offboarded customer keep their history, a closed
ticket changes no more, a ticket's history is never changed, and an announcement stays as it was
sent.

The product anonymises instead of deleting. A ticket keeps its number, dates, states, priority,
topic, customer, assignee and deadlines, which the statistics count and which other tickets refer
to, and loses every text: its title, messages, notes, drafts and proposals. The requester's name,
addresses and details go too. Afterwards nobody can tell who the person was, the help desk
included, and it cannot be undone.

It happens to one requester, to one customer with all its requesters and tickets, or by itself to
each ticket whose retention time has passed since it was closed. The help desk chooses the
retention time and can switch the automatic part off. It starts on in a new installation; in one
that is upgraded nothing is removed until someone answerable has seen how much it concerns and
chosen. A discarded message, which nobody reads any more, goes in the same way after a shorter time of its own,
with a switch of its own, as a help desk may want the one and not the other.

This is the one exception to the rules that keep a closed ticket and an announcement as they are.
The ticket's history holds no text of a person, and stays unchanged.

The same permission removes one passage, such as a password someone wrote, from a message or a note of a
ticket in any state, and the rest stays. A mark takes its place, kept apart from the text's words, so that
nobody can write one and each reads it in their language. The passage goes from every copy the core keeps.
In the original of an e-mail nothing can be changed, so one still stored goes whole: when the passage goes from
the message's text, or when only the original has it, where somebody would read it. While the message keeps the
same words, as they may be about something else, its original stays with them.

The same permission gives a person a copy of what is kept about them, as one file to read and for a program. Of
their tickets it has what the portal shows them, by the same rules, as those already say what of others they may read.
What agents wrote for each other is in a file apart, which somebody reads before it is sent: it is kept about the
person, and may say something of somebody else, and only a person can tell.

What the product does not use is not kept: the original of an e-mail, with its attachments, is only in the
mailbox, and no longer stored. Those stored until an upgrade may be the only copy of an attachment, or of a message
that could not be read, that somebody still looks for, so they go when whoever chooses the times confirms it,
having read that, and not before. As anonymised messages have no identifier, what the core has read of a mailbox
is known, once the mail server numbers it anew, by when the latest message read arrived: one instant, and
nothing of who wrote. A message not read yet with an old date, as one moved there meanwhile, is skipped with
those read before: it is only in the mailbox, and the log says that some were skipped.

As it cannot be undone, a message on the ticket of somebody else is anonymised only when it is known to be the
person's. So the database keeps who had each address and when, also after it is removed from a requester: that is
one more thing kept of them, which goes when they are anonymised. What may be somebody else's stays, and whoever
anonymises is told where.

A customer can have more tickets than one transaction should hold, so it takes several steps. What lets something
new reach the customer goes in the first, with whether it may be done at all; from then on nobody stops it and
nothing is added to it, as half of it is gone for good. What it is called goes in the last.

## Considered options

- **Deleting tickets with their requester.** Simple to explain, but past statistics would change
  each time someone asked, and tickets that follow or refer to a deleted one would point nowhere.
- **Removing only names and addresses from the texts.** It would keep how a problem was solved,
  but a name, a phone number or a detail about someone's health written in passing would stay, and
  the ticket would pass for anonymous without being so.
- **A mark that hides the data.** It could be undone, which is what it must not be: hidden data is
  still kept.
- **Changing the passage inside the original of an e-mail.** The same words are there in several parts and
  encodings, some of which split them, and the result would be no original any more.
- **Refusing only a text that has the passage still.** To know it the passage would have to be kept, as it is
  or in a form that can be tried against. A count of the removals tells no more than that there was one.
- **Removing the passage's words wherever they are.** They may be a name or a common word: whoever removes
  is told where else they are, and decides on each.
- **Keeping when every message read arrived**, to tell also one moved into the mailbox with an old date
  while it was being numbered anew. It is a list to keep for good, as long as the mailbox, for a rare case.
- **Remembering the addresses of who was anonymised**, to recognise them when they write again. It
  would keep the very data that was to go; they are a new requester.

- **Remembering the names of a customer that was anonymised**, so that an add-on or an import that sends them
  again is ignored. It would keep what was to go; the system that still has them is where to remove them.

## Consequences

- How a problem was solved is lost with the ticket's texts. What is worth keeping for longer has to
  be written elsewhere, without personal data, before then.
- What someone else wrote on the requester's own tickets goes as well. On the tickets of others only
  the requester's own messages go, and whoever anonymises them is shown those tickets to check. Nobody is when
  they are anonymised by themselves: a list of those tickets would keep, for as long as it is there, where that
  person wrote.
- A restored backup brings back what was removed since it was made, so anonymising has to be
  repeated after a restore, and backups need an end of their own. What is anonymised by itself repeats itself.
  The rest is repeated by a command, from the identifiers in the security record: the product keeps no list of
  them outside its database, where a syslog server has one already, and the core's log too but for what is done from
  the command line.
