# Two-step sign-in

With two-step sign-in, your password alone does not open the help desk: each time you sign in with it, you
also give a code that an app shows, new every 30 seconds. Whoever learns your password still does not get in.

It is off until you set it up, and nobody sets it up for you. You need it only if you sign in with a password of the
help desk's: a sign-in through the identity provider asks for no code here, as the provider has its own.

If you have lost your phone, go to [without the phone](#without-the-phone).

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

When few are left, or the list may be in somebody else's hands, press **Make new recovery codes** in **Your account**.
Give a code of the app, or one of the recovery codes you have, and keep the ten the page shows. Once you tick that you
have kept them and press **Use the new codes**, all those you had are void. Until then the old ones work and the new
ones do not.

## Changing phone or app

While you still have the old app:

1. In **Your account**, under **Two-step sign-in**, press **Change app or phone** and give the code the old app shows.
2. Add the help desk to the new app, as when you set it up, and type the code that the new one shows.

From then on the help desk takes the codes of the new app only; until then it takes those of the old one, so that
stopping half-way changes nothing. Remove the help desk from the old app. Your recovery codes stay as they are.

Without the old app, give a recovery code in its place: it is used up once the new app has shown a right code. If you
needed another one to sign in, that makes two: with only one left, and signed out, ask for a
[reset](#without-the-phone).

## Removing it

Press **Remove two-step sign-in** in **Your account** and give a code of the app, or a recovery code. From then on your
password alone signs you in. To have it again, set it up anew: the app and the recovery codes of before are void.

Changing app, making new recovery codes and removing two-step sign-in each end your other sessions; the one you do it in
stays. A page left half-way has 30 minutes, and a recovery code given to begin is then still yours. A wrong code given
to ask for a change counts as one given [when you sign in](#signing-in); one of the new app does not.

## Without the phone

**If you have recovery codes:** sign in with one, and then [change app](#changing-phone-or-app) with another. If somebody
else may have your phone, do it at once.

**If you have none left,** ask an agent who manages agents to reset your two-step sign-in. You then sign in with your
password alone, which does not change, and set it up again from **Your account**. Your sessions end. If you have
forgotten the password too, get [a link by e-mail](README.md#when-you-have-forgotten-your-password) for it, or ask
them to reset that as well.

**If you manage agents** and a colleague asks you: be sure first that it is really them, by a way other than an e-mail or
a message that somebody else may have written. In **Administration**, **Agents**, press **Reset two-step sign-in** in
their row ([whose you can reset](administration.md#two-step-sign-in-of-the-agents)).

**If you are the only Administrator,** or nobody who may reset yours can sign in, whoever runs the help desk does it from
the command line, with your e-mail address. On Kubernetes:

```sh
kubectl -n helpdesk exec deploy/hd-core -- hd agent reset-two-step agent@example.com
```

With Compose, in the folder of the installation:

```sh
docker compose exec core hd agent reset-two-step agent@example.com
```

It says that it was reset, or that there was nothing to reset. It needs neither a code nor [the installation's
key](../deploy.md#the-installations-key).

A password reset, from Administration or from the command line, is not enough, and neither is one you choose with a
link by e-mail: both leave two-step sign-in on. An agent whom the help desk's identity provider knows can also sign in
through it, which asks for no code here.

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
key](../deploy.md#the-installations-key). Until they do, nobody can set up two-step sign-in or change app either. If that
key was lost and another has taken its place, **Your account** says that the codes of your app are no longer taken: press
**Change app or phone** there and give a recovery code.

Each wrong code given after your right password, or to ask for a change in your account, is in the [activity
record](administration.md#of-security), with the address it came from. If you think that somebody else knows your
password, change it, and ask an Administrator, or whoever else may read the record, to look there.
