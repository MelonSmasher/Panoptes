# Whose a device is, and who mainly uses it

Panoptes can tell the company's devices from personal ones, and say who has them. It goes by [who signs in to the network](network-signins.md) and by
what administrators say. Only administrators see it.

**Panoptes only says "the company's" or "personal" if something says so.** Everything else is "not known whose it is".

## Whose it is

| | When |
|---|---|
| By hand | An administrator has said so, on the device's page or for many at once in the results. That always counts most. |
| The company's | A computer has signed in on it with its own account, and an administrator has said that only the company's computers are joined to the domain. It stays that way. |
| Personal | Everybody who signed in on it on the last 20 days with a sign-in, within 75 days, did so through a policy that an administrator has marked as only for personal devices, no computer has signed in with its own account, and no account that's left out has either. |
| Not known | Everything else. |

A personal device belongs to whoever signed in on it first, until somebody else is its main user. If somebody else signed in on at least 2 days, and on more
than its owner, nobody is named until there are 5. After that, if its owner has less than 60 % and nobody else has enough, it's nobody's.

## Who mainly uses it

A day counts for each person who signed in on it that day. Of the last 20 days with a sign-in, within 75 days:

| | |
|---|---|
| The main user | has 80 %, over at least 5 days, and stays it until it's less than 60 % |
| Shared | nobody has that |
| Too early to say | fewer than 5 days |

While nobody signs in, the last answer stays, with its date. After a break of more than 75 days, it counts until there are 5 new days with a sign-in, or
until others have signed in on 2 days since. Once a computer was set up again or handed on, only the days since then count.

## Finding them

These filters are only for administrators:

| Search | Finds |
|---|---|
| `person:sam` | Devices that Sam has or mainly uses, by a part of the account or of the name that somebody entered |
| `ownership:company`, `ownership:personal`, `ownership:unknown` | Whose they are. Devices on which nobody has ever signed in have none of these, unless somebody said it by hand |
| `use:main`, `use:shared`, `use:early`, `use:adapter` | One main user, several people, too early to say, or an adapter that several computers use |

A name leads to that person's page, with their devices and those on which they've only signed in. The search leaves out the latter, and devices that nobody
has seen lately. `person.id:` finds exactly one account, whatever it has been called.

You can save such a search for yourself. It can't be shared or tracked, and automatic tags and script keys can't use it.

## What to set up

Under **Settings → Whose devices are**:

1. **Policies for personal devices.** Mark a network policy in NPS if only personal devices use it. One for students can be marked if students only bring their own
   devices. One for employees can't, since the company's devices use it as well. With one policy for everything, leave it as it is. The page says before how many
   devices that changes.
2. **Computers of the domain.** Say whether only the company's computers can join. By default, anybody with an account may join up to 10. The page says how to look
   that up. If you aren't sure, say that others can, too.
3. **Devices with a computer's name.** They said that they're a computer of the domain, and NPS refused them. Nobody has checked that name, so look at each before
   you confirm it. "Don't offer this one again" takes one off the list for good.
4. **Accounts to leave out,** such as a room's, a copier's or the help desk's. Such an account counts nowhere, and a device that it was on never becomes personal by
   itself. If somebody has a device only for that account, say so on its page.

The answers are worked out once an hour, and within a few minutes after you change something here.

## What to know about it

- **PCs that are only joined to Entra ID, Macs and tablets never prove that they're the company's.** If they only use the policy for personal devices, they're called
  personal. Say by hand that they're the company's, for many at once in the results.
- An adapter or a dock has one address, whichever computer it's plugged into. Once a second computer has signed in through it, it has no main user. For the first 14 days,
  it could also be one computer that was set up again, and the page says so. An adapter that only one of the company's computers ever used stays the company's.
- A laptop's cable and its Wi-Fi are two devices until you join them.
- If Windows is set to sign in only as the computer, nobody is seen, and there's no main user.
- **If a server has only retired, revoke its key instead of deleting it.** That keeps everything. If you delete a sign-in server with its records, everything that
  followed from them goes within a few minutes. On each device that it had sign-ins from, only later sign-ins count, so it takes 5 new days until somebody is named.
- **What's missing speaks against "personal":** sign-ins above [the daily limits](network-signins.md), those from when the device was a visitor, and a gap in a server's log
  while the device has fewer than 5 days. Its page says how many more it needs. Who has the device isn't affected.
- If two devices have the same MAC address, in two address spaces, their sign-ins aren't stored. Deleting one of them also takes along who had signed in on that
  address before.
- If you join two devices and take that back, each has its own answer again.
- For each account on a device, Panoptes keeps the last 150 days with a sign-in, for as long as it keeps the device. An account's days go once somebody else has signed
  in there more than 400 days after its last one. When somebody first and last signed in there stays.
