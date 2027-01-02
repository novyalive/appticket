# Two-step sign-in

With two-step sign-in, your password alone does not open the help desk: each time you sign in with it, you
also give a code that an app shows, new every 30 seconds. Whoever learns your password still does not get in.

It is off until you set it up, and nobody sets it up for you. You need it only if you sign in with a password of the
help desk's: a sign-in through the identity provider asks for no code here, as the provider has its own.

## What you need

An **authenticator app** on your phone, or a password manager that makes such codes: any that takes time-based
codes of six digits. The help desk needs no particular one, and sends nothing to it.

## Setting it up

1. Open **Your account** from your menu. Under **Two-step sign-in**, give your current password and press **Set up**.
2. In the app, add an account and scan the code on the page. If you cannot scan it, type the key written after it,
   and choose a code based on the time, with 6 digits, every 30 seconds, where the app asks.
3. Type the code the app shows now, and press **Go on**. It proves that the app works.
4. The page shows ten **recovery codes**. **Copy**, **Print** or **Save** them: they are shown only this once.
5. Tick **I have kept my recovery codes** and press **Turn on two-step sign-in**.

Until the last step nothing is on: if you stop, or leave the page, you sign in as before, and the account you added to
the app is of no use. Remove it there, and begin again when you want to. You have 30 minutes from the password.

Turning it on ends your other sessions; the one you do it in stays.

## The recovery codes

Each of the ten signs you in once without the app, as when the phone is lost, broken or at home. Keep them where you
find them without the phone: on paper, or in a password manager that is not on the phone alone. Not in the help desk.

After you sign in with one, the page says how many are left, and so does **Your account**.

**The recovery codes are your way back.** Neither an agent who manages agents nor whoever runs the help desk can turn
two-step sign-in off for you, or give you other codes: a password reset by them, or from the command line, still asks
for the code. If you have lost the app and have no code left, you sign in through the identity provider, where the
help desk has one that knows you, and not with the password. So when you change phone, move the app's accounts
to the new one before you give up the old one.

## Signing in

After your e-mail and password the page asks for the code of the app. To use a recovery code, press **Use a recovery
code**: capitals and dashes make no difference.

- A code is taken once. If you sign in twice within half a minute, wait for the next.
- The page takes the code the app shows, the one before and the one after. If yours are always refused, the phone's
  clock is likely wrong: have the phone set it by itself.
- A wrong code counts as a wrong password does, and after too many the page makes you wait
  ([When a password is wrong](README.md#when-a-password-is-wrong)). After 20 tries in 10 minutes it says how long.
- You have 10 minutes from the password. After that, or if you reload the page, you start again from your e-mail.
- If someone else gave you the password, the page asks for the code first, then for
  [a password of your own](README.md#your-first-sign-in).

If the page says that **the codes of the app cannot be checked now**, the help desk's installation lacks a key it needs.
Sign in with a recovery code, if you have one left, and tell whoever runs the help desk: they [give it back the
key](../deploy.md#the-installations-key). Until they do, nobody can set up two-step sign-in either.

Each wrong code given after your right password is in the [activity record](administration.md#of-security), with the
address it came from. If you think that somebody else knows your password, change it, and ask an Administrator, or
whoever else may read the record, to look there.
