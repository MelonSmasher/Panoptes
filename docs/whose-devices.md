# Whose a device is, and who mainly uses it

Panoptes can tell the company's devices from personal ones, and say who has them. It goes by who signs in to the network, see [Network sign-ins from Windows NPS](network-signins.md), and by what administrators say. All of it is only for administrators.

**Panoptes only says "the company's" or "personal" if something says so.** What's missing proves nothing. Everything else is "not known whose it is", and that's a fine answer.

## Whose it is

| | When |
|---|---|
| By hand | An administrator has said so, on the device's page or for many devices at once in the results, where it can also be left to the sign-ins again. That always counts most. |
| The company's | A computer has signed in on it with its own account, and an administrator has said that only the company's computers are joined to the domain. It stays that way, even if the computer isn't seen for years. |
| Personal | Everybody who signed in on it on the last 20 days with a sign-in, within 75 days, did so through a policy that an administrator has marked as only for personal devices, no computer has signed in with its own account, and no account that's left out has either. |
| Not known | Everything else. |

A personal device belongs to whoever signed in on it first. Somebody else has it once they signed in on enough days, as with a main user below. Fewer than 5 days with a sign-in give it to nobody else. But if somebody else signed in on at least 2 of them, and on more than its owner, nobody is named until there are 5. After that, if its owner has less than 60 % and nobody else has enough, it's nobody's.

## Who mainly uses it

A day counts for each person who signed in on it that day. Of the last 20 days with a sign-in, within 75 days, the main user has 80 %, over at least 5 days, and stays the main user until it's less than 60 %. If nobody is, the device is shared. With fewer than 5 days, it's too early to say. While nobody signs in, the last answer stays, with its date. After a break of more than 75 days, whoever had it before still does until there are 5 new days with a sign-in, unless others have signed in on at least 2 days since the last one of whoever had it, before the break or after. So an old name doesn't come back after the summer. Once a computer was set up again or handed on, only the days since then count.

## Finding them

These filters are only for administrators. Others don't get them offered, and don't see the answers in the results, in downloads or in the raw data.

| Search | Finds |
|---|---|
| `person:sam` | Devices that Sam has or mainly uses, by a part of the account or of the name that somebody entered |
| `ownership:company`, `ownership:personal`, `ownership:unknown` | Whose they are. Devices on which nobody has ever signed in have none of these, unless somebody said it by hand |
| `use:main`, `use:shared`, `use:early`, `use:adapter` | One main user, several people, too early to say, or an adapter that several computers use |

A name leads to that person's page: their devices, and those on which they've only signed in. The search answers with a link to it if you look for a name. From that page, a link leads to exactly that account's devices in the search, whatever the account has been called: it goes by the account's permanent ID, with `person.id:`. The search leaves out devices that nobody has seen lately, and those on which somebody has only signed in. The page has them all.

You can save such a search for yourself. It can't be shared or tracked, a tracked search can't become one, and an automatic tag can't use it, because others would see from that whose a device is. Script keys can't use these filters either.

## What to set up

Under **Settings → Whose devices are**:

1. **Policies for personal devices.** This only helps if there's a network policy in NPS that only personal devices use. Few networks have one made for that. More often, policies go by who signs in: one for students can be marked if students only bring their own devices, and one for employees can't, since the company's devices use it as well. With one policy for everything, leave it as it is: nothing becomes personal by itself then, and you can still say it by hand. Each sign-in server's policies are marked apart. Before you mark one, the page says how many devices that changes, and of which kinds.
2. **Computers of the domain.** Say whether only the company's computers can join. By default, anybody with an account may join up to 10, somebody may have the right to add more, and computers of other domains or from before may sign in as well. The page says how to look that up. If you aren't sure, say that others can, too.
3. **Devices with a computer's name.** They said that they're a computer of the domain, and NPS refused them. Nobody has checked that name, so look at each before you confirm it. "Don't offer this one again" takes one off the list for good. That says nothing about whose the device is.
4. **Accounts to leave out.** A room's, a copier's or the help desk's account says little about whose a device is. You can find and leave out any account that has signed in, and those on more than 10 devices in a week are offered. It counts nowhere then, and isn't named anywhere. If somebody has a device only for that account, such as the help desk's own laptop, say so on its page. A device that it was on never becomes personal by itself, since that sign-in may have been what spoke against it. Nothing is left out by itself, and you can always have an account count again.

The answers are worked out once an hour, and within a few minutes after you change something here.

## What to know about it

- A company device on which somebody only ever signs in through the policy for personal devices is called personal. Say by hand that it's the company's.
- **A PC that's only joined to Entra ID has no account in the domain.** So it never proves that it's the company's, and if its user signs in through the policy for personal devices, it's called personal. The same goes for Macs and tablets. Panoptes doesn't ask a device management system about them. Say it by hand, for many at once in the results.
- An adapter or a dock has one address, whichever computer it's plugged into. Once a second computer has signed in through it, it has no main user. For the first 14 days, it could also be one computer that was set up again, and the page says so. If the first one hasn't come back by then, that's what it was. Two that take turns share the adapter for as long as both have signed in within the 90 days before the newest sign-in on it, a person's included. An adapter that only one of the company's computers ever used stays the company's.
- A laptop's cable and its Wi-Fi are two devices until you join them. If a device has the name of a computer that signs in elsewhere, its page says so.
- A phone that's passed on keeps its owner for some days.
- If Windows is set to sign in only as the computer, nobody is seen, and there's no main user.
- If you delete a sign-in server with its records, everything that followed from them goes within a few minutes. On each device that it had sign-ins from, only later sign-ins count, those of other servers included: whoever is left in what's there may not have been the only one. So it takes 5 new days until somebody is named, and the page says so. **If a server has only retired, revoke its key instead of deleting it.** That keeps everything. What speaks against "personal" outlives a deletion: as long as another policy is among the last 20 days with a sign-in, the device doesn't become personal.
- The sign-ins of visitors aren't stored, and neither are those above [the daily limits](network-signins.md). If the device is one of yours, or becomes that, such a sign-in speaks against "personal" for as long as it would be among the last 20 days, since nobody knows through which policy it was. Who has the device isn't affected.
- A gap in the log of any sign-in server, including one after a restore, speaks against "personal" only for a device with fewer than 5 days with a sign-in in the window. The device's page says how many more days it needs.
- Nothing is lost if Panoptes is switched off for a while, or if a server sends its records days later.
- Two devices can have the same MAC address, in two address spaces. Nobody can tell whose its sign-ins are, so they aren't stored and neither device becomes personal. If you delete one of them or join them, the one that's left can only become personal with its next sign-in. Deleting one also takes along who had signed in on that address before: it could have been the deleted one, and its computer would make the other one the company's for good.
- If you join two devices and take that back, each has the answer that its own sign-ins give. What somebody said by hand about either counts again as well.
- For each account on a device, Panoptes keeps the last 150 days with a sign-in, for as long as it keeps the device. That's what the answers are worked out from. An account's days go once somebody else has signed in there more than 400 days after its last one. When somebody first and last signed in there stays. Two things follow from that:
  - Only the last 150 days with a sign-in count. Somebody who had 80 % only before that, and between 60 and 80 % ever since, stops being the main user then, and the device is shared.
  - Whoever hasn't signed in on a device for more than 400 days doesn't count any more once somebody else does.
