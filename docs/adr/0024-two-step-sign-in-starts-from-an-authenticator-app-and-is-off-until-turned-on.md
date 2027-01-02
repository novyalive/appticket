# Two-step sign-in starts from an authenticator app, and is off until turned on

An agent with a local password can have each sign-in ask for a second thing: a code of an authenticator
app, or one of ten recovery codes. It is the app that comes first, before passkeys, because it works on
every install there is: the code is checked by the core alone, from a key and the clock, whatever the
address the help desk is reached at, with any app or password manager and no company's service. A passkey
is tied to the domain it was made for, which an install may still change, and needs HTTPS and a device or
a browser that keeps it; it also holds against a page that pretends to be the help desk, which a code typed by
hand does not. So passkeys are meant to come, beside the app and not in its place: what an agent signs in
with beside the password is kept as a list of methods, each of a kind.

It is off until an agent turns it on for themselves, and an upgrade turns it on for nobody. A phone is
needed that day, and whoever turns it on must have had the recovery codes in hand: an upgrade that asked
everyone for a code would lock the whole help desk out. It goes on only once the app has shown a right
code and the agent has confirmed that they keep the recovery codes.

A sign-in through the identity provider asks for no code: there the provider authenticates
([ADR 0008](0008-identity-providers-authenticate-the-product-authorizes.md)), and its own second step is
its to ask for.

The core has to read the app's key back to check a code, so it is encrypted with the installation's key,
which the database does not have. Without that key the app's codes are refused, never skipped, and a
recovery code, of which only a hash is kept, still signs in.

## Considered options

- **Passkeys first.** Stronger against a false sign-in page, but they depend on the address and on HTTPS, and
  still need another way back when the device is lost.
- **Codes by e-mail.** Nothing to set up, but the help desk's own mail is often what an agent reads in the
  help desk, an install may send none, and a mailbox is the first thing lost with a password used twice.
- **Codes by text message.** Needs a paid service outside the install, and a phone number of each agent's.
- **On for everybody, or for Administrators, from the upgrade.** More is protected at once, and somebody is
  locked out the same morning. That a help desk may require it is a choice of its own, to be made when everybody
  has had a way to set it up.
- **Not asking for the code on a known browser.** Fewer codes typed; a browser would then open the help desk with
  the password alone, which is what the code is there to stop.
