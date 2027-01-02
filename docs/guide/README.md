# Guide for agents and administrators

How to work with the help desk, one page per task:

| | |
|---|---|
| [Two-step sign-in](two-step-sign-in.md) | A code from an app at each sign-in, beside the password: setting it up, the recovery codes, changing phone, what to do without the phone |
| [The inbox](inbox.md) | Messages that belong to no ticket yet: open a ticket, attach them to one, discard them |
| [Tickets](tickets.md) | The bench, replies and notes, waiting, resolving and closing, one failure that affects several customers |
| [Customers and assets](customers-and-assets.md) | Customers, sites, requesters, assets with their live details, remote access, services |
| [SLAs](slas.md) | Making SLAs, giving them to customers, how a ticket's deadlines are counted |
| [Personal data](personal-data.md) | What to do when a person asks for a copy of their data or for it to be removed, anonymising a requester or a customer, when tickets and requesters are anonymised by themselves, what it does not reach |
| [Statistics](statistics.md) | Reading the figures, CSV and PDF, the report for a customer |
| [Administration](administration.md) | Agents, roles, customer access, figures per agent, topics, asset kinds, add-ons, mail, the activity record |
| [Sending the activity record to a syslog server](syslog.md) | Trying the server and setting it up, choosing what it gets, what to do when entries do not arrive, what the server needs, what each message says and how severe each entry is |

The words in these pages are those of the [glossary](../../GLOSSARY.md). Names in bold, such as
**Tickets**, are those of the UI in English.

## Finding your way

The bar at the top leads to the sections: **Tickets**, **Inbox**, **Assets**, **Customers**,
**Services**, **Statistics** and, for agents who may use it, **Administration**. The number beside
**Inbox** is of the messages waiting, the one beside **Assets** of the assets with a problem now.

**Find or run a command** (Ctrl K, or Command K on a Mac) finds tickets, assets and requesters from
any page, and runs commands such as opening a ticket. **?** lists the keyboard shortcuts.
Those that are a single key can be [switched off](#your-single-key-shortcuts).

Your menu, at the end of the bar, has the language, **Your account**, where you change your
password, set up or change [two-step sign-in](two-step-sign-in.md), switch the single-key shortcuts and read whether
the help desk records what you do on tickets, this guide, and **Sign out**.

## What you see and what you may do

Two things decide it, and whoever manages roles and agents sets them
([Administration](administration.md)):

- your role says what you may do beyond reading, such as replying to requesters;
- your customer access says for which customers: all of them, or a list. A customer outside it
  does not exist for you, in any page or count.

So a button these pages name may be missing for you. Ask whoever manages agents.

## Your session

A session ends when the browser closes, after a time without activity and, whatever you do, some
hours after you signed in: one hour and ten hours, unless whoever runs the help desk chose
otherwise. The UI warns you before, and lets you stay signed in when it is for inactivity. What you
were writing on a ticket is kept as your draft.

## Your first sign-in

A password that someone else gave you, when they added you, reset yours or set it from the command line,
serves only until you choose your own. When you sign in with it, the help desk asks you to **Choose your
own password**, which follows [the rule below](#your-password) and is not the one you were given, and
signs you in. From then on you sign in with yours.

If you have [two-step sign-in](two-step-sign-in.md), the page asks for its code first.

You have 10 minutes from the password to the new one. After that, or if you reload the page meanwhile, you
start again from your e-mail and the password you were given. If your password is reset again in the
meantime, sign in with the latest. After 20 tries in 10 minutes the page says how long to wait.

One browser has one sign-in at a time: reaching this step where another agent is signed in signs them out
of the help desk. It does not sign them out of the identity provider, if they came through it: they do that
there.

If you sign in through the identity provider, nothing of this is asked of you, even when you have a local
password too: only signing in with that one, when someone else has set it, asks for another.

## Your password

If you sign in with a password of the help desk's, you change it in **Your account**, giving the
current one. The new one has from 12 to 128 characters and is hard to guess. It is refused, and the
page says why, when it is:

- a common password or close to one, or made of few common words, repetitions, sequences or dates;
- one that contains your name or your e-mail address, whatever the capitals and the accents. What comes
  before the `@` is enough, and so is a part of it, or of your name, of four letters or more;
- one that contains the help desk's name.

Capitals, numbers and signs are not asked for. A phrase of four or more words that do not usually go
together is easy to remember and hard to guess. The lists of common passwords and words are mostly
English: a word of another language with a year after it may be taken, and is still a poor choice.
Nothing of a password leaves the help desk's core to be checked. A password you had from before this
rule goes on working until you change it.

## When you have forgotten your password

Press **Forgotten password?** on the sign-in page and type the e-mail you sign in with. The help desk sends
you a link, in the language the page is in: open it and choose a new password, which follows [the rule
above](#your-password). Then sign in with it. Wherever you were signed in, you are signed out.

If you were made to wait for [too many wrong passwords](#when-a-password-is-wrong), the new password lets you in at
once, unless the wait is for wrong codes of [two-step sign-in](two-step-sign-in.md) or for the network address you
are at. Those are not forgotten with a link: wait as long as the page says.

- The link works once, within 30 minutes of asking for it, and only the latest one you asked for does. Opening
  it does not use it up: choosing the password does. If your password or your e-mail is changed meanwhile, ask for
  another.
- If you have [two-step sign-in](two-step-sign-in.md), you still give its code afterwards. The link does not take
  the place of the app or of a recovery code.
- The page says the same whatever you type, so that nobody learns from it who is an agent. After several
  requests it waits before it answers, and then sends no more links for a while: give the first one a few
  minutes, and look in the spam too.

No link arrives when you have no password of the help desk's, because you sign in through the identity provider,
when you are deactivated, or when your e-mail is one the help desk itself reads, where your colleagues would find
it. A link that reaches the help desk in another way, by another name of its mailbox or because you forward your
mail there, does not work any more when it comes into the inbox.

**If the page does not offer it**, the help desk cannot send mail, or does not know its own public address. Then,
and whenever no link arrives, ask an agent who manages agents for a new password, from Administration, or whoever runs
the help desk, from [the command line](../deploy.md#agents-and-roles). You replace it with one of your own [as you sign
in](#your-first-sign-in).

If you get such an e-mail and did not ask for it, do nothing: your password has not changed. If it goes on, tell an
Administrator, who sees in the [activity record](administration.md#of-security) where the requests come from.

## When a password is wrong

After five wrong passwords in a quarter of an hour the help desk makes you wait before it checks the next
ones, and after nine it refuses them for a while, the right one too: the page says for how long. Whoever runs
the help desk may have set other numbers. The current password, asked when you change it or set up two-step
sign-in, counts in the same way, and so does a wrong code of [two-step sign-in](two-step-sign-in.md), given to sign in or
to change it.

The browsers you sign in with are counted apart from all others. If somebody elsewhere keeps getting the
password of your e-mail address wrong, you still sign in from the browser you always use. It stays known for
90 days from your last sign-in there with a password, until your password changes, somebody resets your two-step
sign-in or you delete the browser's cookies. Changing the password in **Your account** keeps known only the browser
you change it in. A known browser still asks you for the password, and agents who share one are each counted on their
own, up to the ten who signed in there last. You have at most fifty known browsers: when there is one more, those you
signed in from only once go first, from the oldest.

Too many wrong passwords from one network address are refused in every browser there.

If you do not remember the password, [ask for a link](#when-you-have-forgotten-your-password) instead of trying on:
choosing a new one clears the wrong passwords counted for you. It does not clear wrong codes, which changing the
password in **Your account** does not clear either, nor what is counted for the network address.

## Whether your work on tickets is recorded

A help desk can have the work on tickets in its activity record: who opened, changed or replied on which
ticket, and when, without titles and texts. **Your account** says whether yours does, and since when.
[What it has, and who sees it](administration.md#the-work-on-tickets). The history of each ticket is there
either way.

## Your single-key shortcuts

**J**, **K**, **R** and **N** on the [tickets](tickets.md) and **?** on every page act with a single
press. If you dictate to the computer, or press them unawares, switch **Single-key shortcuts** off in
**Your account**. Those keys then do nothing and the pages no longer suggest them, while Ctrl K, Ctrl
Enter and the keys inside panels and menus go on working. The list of the shortcuts still opens, from
**All shortcuts** under the queue or from **Find or run a command**: it says that they are off and
leads to the switch.

They are on until you switch them off. The choice is yours alone and holds in every browser you sign in
from.
