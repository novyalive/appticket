# The inbox

Most messages never come here: an answer joins its ticket, and a message from a customer's
requester, or from an address at one of a customer's mail domains, opens a ticket. **Inbox** holds
those that need an agent to decide:

- from a sender nobody knows;
- automatic ones, such as an out-of-office reply, that answer no ticket or a closed one;
- from a requester who has departed, or from an offboarded customer, answers included;
- [held back](#many-messages-from-one-address), as their address opened many tickets within the hour.

The oldest comes first. **Show the whole message** opens the text, and **Show more**, at the end, goes on with the
next messages. The number under the title is of all that wait and that you can see.

## Finding the messages of a sender

Write in the search field a whole address, such as `ada@example.com`, or a whole domain, such as `example.com`, and
press **Search**: the inbox shows only those messages. A domain does not include its subdomains. The address on a
message does the same with one press. The page's address keeps the search, so that you can reload the page, go back or
send the link to a colleague. **Show all** ends it.

## Many messages from one address

A faulty device can write every minute. One address opens up to 20 new tickets by e-mail within an hour; its next
messages that would open one wait here, marked **Many from this address**, and each says which customer it would have
opened a ticket for. An hour after the first of those tickets, a new message opens one again.

- The messages that wait do not become tickets later: sort them as any other, one by one, or [discard all those of the
  sender](#discarding-all-from-one-sender). **Open a ticket** has the customer chosen already.
- An answer to a ticket always reaches it, and one to a closed ticket opens a new one, however many come.
- Only the tickets that e-mails open by themselves count: not those opened by hand, in the portal, by an add-on, or by
  an agent from the inbox. Each address of a person counts apart.
- Messages count when the help desk reads them. When it reads many at once, as after the mail server was out of
  reach, more of them may wait here.
- The sender gets no answer that says so. If people write from that address, sort their messages soon.

An agent with the Administrator role sets the number, from 1 to 1000, in **Administration**, **Mail and sign-in**. It
holds from the next message, and leaves those that wait where they are.

## Sorting a message

Sorting needs the permission **Sort the inbox**. For each message, one of:

- **Open a ticket**, for the customer you choose. The sender becomes the ticket's requester, and is
  registered with that customer if new. A sender who is already a requester of another customer is
  refused.
- **Attach to a ticket**, by its number. A waiting or resolved ticket goes back to Open. A closed
  ticket takes no more messages.
- **Discard**: the message becomes part of no ticket. It cannot be brought back, and after some days it is
  [anonymised](personal-data.md#discarded-messages), if the help desk has that on.

A message that was too large, or that could not be read, says so in place of its text, and may have no sender or
subject. Read [the original in the mailbox](tickets.md#attachments-and-originals) before you sort it.

When a message answers a closed ticket, the inbox says which: a ticket opened from it will follow
that one, and each of the two shows the other.

With the Assistant, a message can carry a proposal: a ticket for a customer, a ticket to attach it
to, or to discard it. Nothing happens until an agent presses **Accept**.

### Discarding all from one sender

When the inbox shows the messages of one address, **Discard all from this sender** discards them together, those on
the pages not shown yet too. It says first how many they are, and asks to confirm.

- It discards the messages that were there when it said the number. One that comes after stays in the inbox.
- It discards only messages that you see in the inbox. One that somebody else sorts meanwhile is left as it is.
  One that changes meanwhile, as when a passage is removed from it, stays in the inbox: press the button again to
  discard it. At the end the page says how many were discarded.
- Each is discarded as with **Discard**, and cannot be brought back. If it stops halfway, the page says so: press the button
  again, and it goes on with those left.

The next messages from that sender come to the inbox as before. To refuse a sender's mail altogether, use the filters
of your mail server.

## The time limit

The help desk can set within how long each message should be sorted: the
[inbox time limit](../../GLOSSARY.md#work). Each message then says how much time is left, or by how
much it is past the limit, and the counts in the bar and on the bench say when a message is near
the limit or past it. Nothing else happens to the message.

No limit is set until an agent who manages SLAs, with access to all customers, sets it in
**Administration**, **Mail and sign-in**: in minutes or hours, 720 hours at most.

- It counts from when the message arrived, in the hours of the default SLA, and by the clock while
  there is no SLA.
- It cannot be set while the default SLA has no hours on any day, and one set before is then not
  counted.
- The statistics count the messages sorted in time by the limit each had when it was sorted: a limit
  set or changed later says nothing of them. The messages that still wait go by the limit there is
  now, so a new limit, or another default SLA, changes at once which are past it.

## With access to some customers only

An agent with a list of customers sees in the inbox only the messages of their customers' departed
requesters, and those from an address or a domain of their customers once offboarded. They sort
them towards their own customers and tickets, and nothing about the sender leads to another
customer. They also see the messages held back in place of a ticket of one of their customers. The other
messages wait for an agent with access to all customers.

When nobody knows the sender, and the agent may register that address with none of the customers they
open tickets for, the inbox offers neither to open a ticket nor to accept a proposal that opens one,
and says that only an agent with access to all customers can. The message can still be attached or
discarded. Of the Assistant's proposals they see only those that open a ticket for one of their
customers, attach the message to one of their tickets, or discard it.
