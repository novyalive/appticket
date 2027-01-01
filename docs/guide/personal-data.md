# Personal data

What you can do when a person asks for what the help desk keeps of them to be removed, or when you no longer
need it. It takes the permission **Manage personal data** and access to all customers
([Roles](administration.md#roles)): the role **Privacy and security** is made for it.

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

## What it does not reach

- **The mailbox the help desk reads**, where the person's e-mails still are, with their attachments: delete them
  there.
- **E-mails already sent**, to them or to others.
- **What an add-on already received**, and the service behind the [Assistant](../../addons/assistant/README.md)'s
  model.
- **Backups.** A restored one brings the data back, and it has to be anonymised again. Keep the identifiers of
  those you anonymised, which the activity record has, for as long as you keep the backups, and somewhere else
  than in the help desk: a restored record does not have the latest.
