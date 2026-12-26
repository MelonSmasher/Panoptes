# Whose a device is, and who mainly uses it

Panoptes can tell the company's devices from personal ones, and say who has them. It goes by [who signs in to the network](network-signins.md), and only administrators
see it. Their full names and departments come from
[Active Directory](operations.md#computers-from-active-directory), if it reads computers from there.

## What to set up

Under **Settings > Whose devices are**:

1. **Policies for personal devices:** mark a network policy in NPS if only personal devices use it.
2. **Computers of the domain:** say whether only the company's computers are joined to it.
3. **Devices with a computer's name:** confirm those that are the company's.
4. **Accounts to leave out:** add accounts that several people use, such as a copier's.

You can always say yourself whose a device is, on its page or for many at once in the results.

## What it goes by

| | When |
|---|---|
| The company's | A computer of the domain has signed in on it, and only the company's are joined. |
| Personal | People signed in on it only through policies for personal devices. |
| Not known | Nothing says so. |
| Its main user | Somebody signed in on it on at least 80 % of the last 20 days with a sign-in. |
| Shared | Nobody did. |
| Too early to say | It has fewer than 5 days with a sign-in. |

PCs that are only joined to Entra ID, Macs and tablets count as personal if they use such a policy, until you say that they're the company's.

## Finding them

| Search | Finds |
|---|---|
| `person:sam` | devices that Sam has or mainly uses |
| `ownership:company`, `ownership:personal`, `ownership:unknown` | whose they are |
| `use:main`, `use:shared`, `use:early`, `use:adapter` | one main user, several people, too early to say, or an adapter that several computers use |
