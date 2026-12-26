# Signing in with the account from work

With this, people sign in to Panoptes with the account that they already have, for example at Microsoft (Entra ID), Google or your own
Keycloak. The technique behind it is called **OpenID Connect**. You don't need to know it: this page says what to enter where.

- [What you need first](#what-you-need-first)
- [How it goes](#how-it-goes)
- [Entra ID](#entra-id), [Google](#google), [Keycloak](#keycloak), [others](#others)
- [Who gets in, and who waits](#who-gets-in-and-who-waits)
- [Roles by group](#roles-by-group)
- [When somebody leaves](#when-somebody-leaves)
- [When the provider is down, or nobody gets in](#when-the-provider-is-down-or-nobody-gets-in)
- [Changing it, and going back](#changing-it-and-going-back)
- [When something goes wrong](#when-something-goes-wrong)
- [A provider from the files](#a-provider-from-the-files)

**What has been tried:** Keycloak and Dex, all the way. What this page says about Entra ID, Google, Okta, Authentik and AD FS is from their documentation, and
nobody has tried it with Panoptes yet. The test in Panoptes tells you whether it works before anybody depends on it.

**SAML isn't supported.** If your provider offers nothing else, a program such as Keycloak can translate between the two.

If your people are in an Active Directory or LDAP without such a provider, see [Signing in with a directory](operations.md#signing-in-with-a-directory).

## What you need first

- **Somebody who may add an application at the provider.** In a larger company, that's often another team. You can send them the part of this page about it.
- **An owner in Panoptes.** That's the one account that always signs in with a password. It's how you get in when the provider doesn't work. Settings,
  People says who it is. If there's none, [make one](operations.md#the-log-of-changes).
- **An address that people open Panoptes at, and that stays.** After signing in, the provider sends their browser back to exactly this address. The best one is a name
  such as `https://panoptes.example.com`. If people don't use the one that `setup.sh` was given, set `PANOPTES_PUBLIC_URL` in `deploy/compose/.env`, and run
  `docker compose -f deploy/compose/compose.yaml up -d`. **Google takes no IP address here, and no made-up ending such as `.lan` or `.local`.**
- **A way out from the host of Panoptes to the provider,** by HTTPS on port 443. Panoptes doesn't use a proxy for that. If your network only lets you out through one,
  allow this host to reach the provider directly.

**Panoptes doesn't have to be reachable from the internet.** The provider never connects to it. It only tells the browser where to go back to, so an address
that works inside your network is enough.

## How it goes

You go back and forth between two places once. That's because each needs something from the other.

1. **At the provider,** you add Panoptes as an application. You get a **client ID**, which is like a username for Panoptes, and a **client secret**, which is
   its password.
2. **In Panoptes,** under Settings, Signing in, press **Add a provider**. Enter these two and the provider's address, and save it. That's a draft: nobody can sign in with it yet.
3. The draft shows a **return address**. **At the provider,** enter it. That's where browsers are sent back to. Copy it, because every character counts.
4. **In Panoptes,** press **Test**. A window opens, and you sign in there with your own account. After that, the page says who the provider takes you for, what
   works, and what's missing. Nobody is signed in to Panoptes by that.
5. Press **Turn on**. The button is on the sign-in page now. Passwords go on working next to it.

The same things have other names everywhere:

| In Panoptes | Entra ID | Google | Keycloak |
|---|---|---|---|
| Address | `https://login.microsoftonline.com/`, the directory (tenant) ID, and `/v2.0` | nothing to enter | `https://<your Keycloak>/realms/<realm>` |
| Client ID | Application (client) ID | Client ID | Client ID |
| Client secret | the **Value** of a client secret | Client secret | Client secret, in the tab Credentials |
| Return address | Redirect URI, of the platform Web | Authorized redirect URI | Valid redirect URI |

## Entra ID

In the [Microsoft Entra admin center](https://entra.microsoft.com):

1. **Entra ID > App registrations > New registration.** Call it Panoptes. Choose **Single tenant only**, leave the redirect URI empty, and register it.
2. **Overview** has the application (client) ID and the directory (tenant) ID. You need both.
3. **Certificates & secrets > Client secrets > New client secret.** Copy its **Value** right away: it's only shown now. The ID next to it is something else.
4. **Token configuration > Add optional claim > ID > `auth_time`.** That has Entra ID say when somebody signed in. Without it, whoever signs in like this can't confirm
   [changes that need it](operations.md#confirming-who-you-are), such as making a key.
5. In Panoptes, add the provider and choose **Entra ID**. Enter the address with your tenant ID, the client ID and the value. Save the draft, and copy its return address.
6. Back in the app registration, **Authentication > Add Redirect URI > Web**: enter the return address.
7. In Panoptes, test it, and turn it on.

**The secret expires after two years at most, and then nobody can sign in with it.** Put the date into your calendar. [This is how to change it](#changing-it-and-going-back).

Everybody in your tenant can get as far as the list of who waits, and that includes guests. To keep it short, set **Assignment required?** to **Yes** under **Entra ID > Enterprise apps > Panoptes >
Properties**, and choose who may use it under **Users and groups**.

Entra ID doesn't say whether it has checked somebody's e-mail address, so Panoptes always shows it as not confirmed. That's normal here.

## Google

This takes a Google Workspace or Cloud organization. In the [Google Cloud console](https://console.cloud.google.com), in a project that belongs to it:

1. Open the **Google Auth Platform**. If it asks what the app is called and who it's for, call it Panoptes, and choose **Internal** as the audience. Then only people of your organization can use it.
2. **Clients > Create client.** The type is **Web application**. Leave the redirect URIs empty, and create it.
3. Copy the client ID and the **client secret** right away: the secret is only shown now.
4. In Panoptes, add the provider and choose **Google**. Enter your organization's domain, such as `example.com`, the client ID and the secret. Save the draft, and copy its return address.
5. Back in Google, open the client, and add the return address under **Authorized redirect URIs**. According to Google, it can take from 5 minutes to a few hours until that counts. If the test says that the address
   doesn't match, wait and try again.
6. In Panoptes, test it, and turn it on.

**Panoptes only lets in people of the domain that you've entered,** whatever the audience is. Anybody can have a Google account.

Two things Google can't do:

- **It doesn't say which groups somebody is in.** So there are no roles by group, and you let everybody in by hand once.
- **It can't ask somebody again who they are.** Panoptes asks for that before [some changes](operations.md#confirming-who-you-are): making a key, a new
  account or more rights for somebody, deleting a device, adding a switch or changing its login, where alerts go, and how people sign in. **Whoever signs in with Google can't do any of these, also as an administrator.** Everything else works. Administrators who
  need them have a password in Panoptes instead.

## Keycloak

In the admin console, in the realm that your people are in:

1. **Clients > Create client.** The type is OpenID Connect, and the client ID `panoptes`, for example. On the next page, switch **Client authentication** on. Of the flows,
   only **Standard flow** is needed. Leave the redirect URIs empty, and save it.
2. Its tab **Credentials** has the client secret.
3. In Panoptes, add the provider and choose **Keycloak**. The address is `https://<your Keycloak>/realms/<realm>`. If you open it with `/.well-known/openid-configuration`
   behind it, a browser shows it as `issuer`. Enter it exactly like that. Save the draft, and copy its return address.
4. Back in the client, enter it in the tab **Settings**, under **Valid redirect URIs**.
5. In Panoptes, test it, and turn it on.

If Keycloak has a certificate from an authority of your own, put that authority's certificate into `deploy/compose/secrets/extra_ca`, and run
`docker compose -f deploy/compose/compose.yaml up -d`. If it runs on the same host as Panoptes, allow its address with `PANOPTES_NOTIFIER_ALLOW` in `deploy/compose/.env`: Panoptes doesn't
connect to its own host otherwise.

## Others

The form in Panoptes says what each one needs once you choose it.

- **Okta:** for [roles by group](#roles-by-group), the address has to be a custom authorization server's, such as `https://example.okta.com/oauth2/default`, with a claim for the groups that's always in the ID token. In production,
  that takes Okta's product API Access Management. Without groups, `https://example.okta.com` is enough.
- **Authentik:** the address ends with the application's slug and a slash. Its documentation doesn't say whether it asks people again who they are, and there are reports that some versions only do so the first
  time. The test says it.
- **AD FS:** for roles by group, the web API's identifier has to be the client ID, and the client has to be allowed the scope `allatclaims`. Microsoft also asks for a kind of answer (`response_mode=form_post`) that Panoptes doesn't use.
  So it may not work.
- **Any other** that speaks OpenID Connect: choose **Another provider**. It needs a client with a secret, for the authorization code flow.

## Who gets in, and who waits

**Nobody gets in only because they have an account at the provider.** Whoever comes for the first time reads that an administrator has to let them in. They're at the top of Settings, People then, for two weeks after their last try.
**Let in** gives them a role, and they sign in once more. **Turn away** takes them off the list.

- **Viewers** see everything but the settings.
- **Editors** can also change what's said about devices.
- **Administrators** also have the settings.

**Whoever has an account in Panoptes already** shouldn't wait there, or they'd have two. They sign in with their password once more, and switch under Settings, Your account: **Sign in with … instead**. From then on they use
the provider, and their password is gone.

**The owner can't switch.** That account keeps its password, so that somebody always gets in. Keep it where you keep other passwords for emergencies.

## Roles by group

You can leave it to the provider who gets in and with which role. In the draft, press **Add a group**, and say for example: whoever is in `Panoptes.Admin` is an administrator. Whoever is in one of these groups gets in at once, without waiting. In several, the highest role
counts.

- **For administrators, tick "Allow that" as well.** Whoever manages that group at the provider then decides who runs Panoptes. Until you tick it, the group gives no role.
- **A change counts when somebody signs in the next time.** That's after 12 hours at the latest. Panoptes can't ask in between.
- **If somebody has a lower role by then,** the keys that take more pause. **If they're in none of the groups any more,** they're out: signed out everywhere, and all of their keys pause. Everything goes on once they're back in a group and sign in.
- **If the provider doesn't say which groups somebody is in,** whoever has their role by group doesn't get in. The test shows whether it does.
- **A role that you choose under People wins.** Whichever groups they're in, it stays. To leave it to the groups again, choose **By group** there.
- **A group is what it's called at the provider.** If somebody deletes one there and makes another with the same name, that one counts.

Before you turn it on, the page says how many people it's about.

### Groups in Entra ID

Use **app roles**. There are two steps, and the second is easy to miss:

1. In the app registration, **App roles > Create app role**: for **Users/Groups**, with a value such as `Panoptes.Admin`. Make one for each role that you need.
2. **Nobody has it until you assign it:** **Entra ID > Enterprise apps > Panoptes > Users and groups > Add user**. Choose people or groups, and then the role.
   **Assign one to yourself too,** or the test can't tell whether it works.

In Panoptes, enter the values as groups. The claim stays `roles`.

With the claim `groups` instead, Entra ID sends IDs and not names, and leaves them out for whoever is in more than 200 groups. Then these people don't get in. Don't have it send groups as roles (`emit_as_roles`) either: whoever is in more
than 200 would count as in none.

### Groups in Keycloak

The client has to say which groups somebody is in:

1. In the client, **Client scopes > `panoptes-dedicated` > Configure a new mapper > Group Membership**.
2. The name of the claim in the token is `groups`. Switch the full group path off, or every name begins with a slash, such as `/it-admins`. It has to go into the ID token.

In Panoptes, enter the groups as they're called in Keycloak.

## When somebody leaves

**Disable them in Panoptes too,** under Settings, People. That works at once, and shows which keys they've made. Whoever is
linked to the provider can't come back while they're disabled here, whatever it says. Somebody with a password here isn't linked: take them out of
the group there too.

**The keys of servers that report something to Panoptes,** such as [network sign-ins](network-signins.md), aren't on that list, and go on working. The
[log of changes](operations.md#the-log-of-changes) says who made each of them, for two years. Look there before you remove somebody, because you can't choose them there afterwards.

**Removing them takes them off the list for good,** and revokes their keys. The searches that they saved only for themselves are deleted, and shared
ones stay. Their username is free again, and the log still says what they did, with "(removed)" behind their name. But then Panoptes doesn't know them any more: if the provider still
lets them sign in, they wait as somebody new, and if they're still in a group that gives a role here, they come straight back. Take them out
of that group first, or leave them disabled.

If you only shut them out at the provider, they can't sign in any more. But whoever is signed in already stays so for up to 12 hours, **and their keys go on working,** because the provider doesn't tell Panoptes.

## When the provider is down, or nobody gets in

**Sign in as the owner, with the password.** The form for it is on the sign-in page, also while the provider is on. This works without the internet and without the provider.

Whoever is signed in stays so meanwhile, for up to 12 hours after they signed in. Panoptes itself goes on: scans, alerts and keys don't need the provider.

**If you don't have the owner's password,** set a new one on the host of Panoptes, from the top of the repository:

```sh
docker compose -f deploy/compose/compose.yaml exec panoptes /app owner-password
```

**If somebody else has to get in** while it's down, the owner gives them a password, under Settings, People, **Give a password**. After that, they don't use the provider any more, until they switch again.

If it worked until yesterday, look at the client secret first: in Entra ID it expires. The test says so.

## Changing it, and going back

**To change something, such as a new secret:** press **Edit** at the provider. That makes a draft with what it has now. Change it, test it, and turn it on. Until then, everybody signs in as before. The return address stays the same.

**Keep the client ID, though.** With another one, Entra ID and some others call everybody something else. Then nobody here would be known any more, and they'd all wait like strangers. The page says before how many people that's about.

**To stop using a provider:** press **Turn off**. Whoever signs in through it is signed out at once, and can't come back that way. Their accounts stay, and their keys go on working. **Turn on again** makes a draft with the same settings: test it, and turn it on. Then everybody comes back as they were.

**To go back to passwords for good:**

1. Turn the provider off.
2. Under Settings, People, press **Give a password** for everybody who came through it, and tell it to those who stay. Whoever had their role by group gets one from you in the same step.
3. Whoever shouldn't come back: disable them right after that. Whoever is disabled already stays so.
4. Press **Delete** at the provider. It says how many people are left if you've missed some.
5. At the provider itself, delete the application.

**If you go back to an older version of Panoptes** with `upgrade.sh --back`, one from before there was this page, nobody can sign in through these providers. The owner can. It works again once you've upgraded. If somebody was about to link their account in the ten
minutes before, and confirms it there, they can't get in: give them a password.

## When something goes wrong

The test names the problem and what to do. These are the ones that come up most:

| What you see | What it is |
|---|---|
| The provider's page says that the redirect URI or the return address doesn't match, such as `redirect_uri_mismatch` or `AADSTS50011` | It isn't entered at the provider, or not exactly like that. Copy it again from the draft. With Google, it can take a few hours until it counts. |
| "The provider doesn't know this client ID, or its secret is wrong or has expired" | In Entra ID, often the ID of the secret instead of its value. Or it has expired. |
| "It answers, and calls itself something else" | The address isn't exactly the one that the provider uses, for example without `/v2.0` at the end, or with a slash too many. |
| "Nothing answers there in time" | The host of Panoptes can't reach the provider. Look at the firewall. Panoptes doesn't use a proxy. |
| "Panoptes doesn't know the authority of its certificate" | It's from an authority of your own: see [Keycloak](#keycloak). The same comes up if something on the way opens HTTPS connections, as some firewalls do. |
| "It has let you through without asking, or doesn't say when you signed in" | Signing in works. Confirming changes doesn't: in Entra ID, `auth_time` is missing. |
| "Nobody can tell yet whether the claim … is set up" | You have no role there yourself. Assign one to yourself, and test again. |
| Back in Panoptes, it says that it took longer than ten minutes, though it didn't | The browser began at another address than the one that it's sent back to. Open Panoptes at the address in the return address, or set `PANOPTES_PUBLIC_URL`. |
| Somebody reads that an administrator has to let them in | That's how it should be, the first time. They're under Settings, People. |

If that doesn't help, the log on the host says more:

```sh
docker compose -f deploy/compose/compose.yaml logs --tail 50 panoptes
```

## A provider from the files

Before there was a page for it, one provider could be set up in files on the host, and that still works. Its return address has no ID at the end:
`https://<the address of Panoptes>/api/v1/sign-on/return`. The secret is in `deploy/compose/secrets/oidc_client_secret`, and these are in `deploy/compose/.env`:

```sh
PANOPTES_OIDC_ISSUER='https://login.example.com/realms/acme'
PANOPTES_OIDC_CLIENT_ID='panoptes'
PANOPTES_OIDC_NAME='Example Login'
```

`PANOPTES_OIDC_HOSTS` takes other hosts that it has addresses on. After a change, run `docker compose -f deploy/compose/compose.yaml up -d`. This one can't give roles by group.

**To move it to the page,** add a provider there with exactly the same address **and the same client ID**. Enter its new return address at the provider next to the old one, test it, and turn it on. It takes the place of the one from the files, and everybody stays the
same person. If you turn it off, the one from the files stays off too. It only comes back once you delete the one from the page.
