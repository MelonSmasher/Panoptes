# Signing in with the account from work

People can sign in to Panoptes with the account that they already have, for example at Microsoft (Entra ID), Google or your own Keycloak. This is
**OpenID Connect**.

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

**What has been tried:** Keycloak and Dex. What this page says about Entra ID, Google, Okta, Authentik and AD FS is from their documentation. The test in Panoptes
tells you whether it works before anybody depends on it.

**SAML isn't supported.** A program such as Keycloak can translate. For an Active Directory or LDAP without such a provider, see
[Signing in with a directory](operations.md#signing-in-with-a-directory).

## What you need first

- **Somebody who may add an application at the provider.**
- **An owner in Panoptes.** That's the one account that always signs in with a password, also when the provider doesn't work. Settings, People says who it is. If
  there's none, [make one](operations.md#the-log-of-changes).
- **An address that people open Panoptes at, and that stays,** such as `https://panoptes.example.com`. If it isn't the one that `setup.sh` was given, set
  `PANOPTES_PUBLIC_URL` in `deploy/compose/.env`, and run `docker compose -f deploy/compose/compose.yaml up -d`. **Google takes no IP address here, and no made-up
  ending such as `.lan` or `.local`.**
- **A way out from the host of Panoptes to the provider,** by HTTPS on port 443, without a proxy. The provider never connects to Panoptes, so that address only has to
  work inside your network.

## How it goes

1. **At the provider,** add Panoptes as an application. You get a **client ID** and a **client secret**.
2. **In Panoptes,** under Settings, Signing in, press **Add a provider**. Enter these two and the provider's address, and save the draft.
3. **At the provider,** enter the **return address** that the draft shows. Copy it, because every character counts.
4. **In Panoptes,** press **Test**, and sign in with your own account in the window that opens. The page says what works, and what's missing.
5. Press **Turn on**. Passwords go on working next to it.

| In Panoptes | Entra ID | Google | Keycloak |
|---|---|---|---|
| Address | `https://login.microsoftonline.com/`, the directory (tenant) ID, and `/v2.0` | nothing to enter | `https://<your Keycloak>/realms/<realm>` |
| Client ID | Application (client) ID | Client ID | Client ID |
| Client secret | the **Value** of a client secret | Client secret | Client secret, in the tab Credentials |
| Return address | Redirect URI, of the platform Web | Authorized redirect URI | Valid redirect URI |

## Entra ID

In the [Microsoft Entra admin center](https://entra.microsoft.com):

1. **Entra ID > App registrations > New registration.** Choose **Single tenant only**, leave the redirect URI empty, and register it.
2. **Overview** has the application (client) ID and the directory (tenant) ID.
3. **Certificates & secrets > Client secrets > New client secret.** Copy its **Value** right away: it's only shown now. The ID next to it is something else.
4. **Token configuration > Add optional claim > ID > `auth_time`.** Without it, whoever signs in like this can't confirm
   [changes that need it](operations.md#confirming-who-you-are), such as making a key.
5. In Panoptes, add the provider and choose **Entra ID**. Enter the address with your tenant ID, the client ID and the value. Save the draft, and copy its return address.
6. Back in the app registration, **Authentication > Add Redirect URI > Web**: enter the return address.
7. In Panoptes, test it, and turn it on.

**The secret expires after two years at most, and then nobody can sign in with it.** Put the date into your calendar. [This is how to change it](#changing-it-and-going-back).

Everybody in your tenant can get as far as the list of who waits, and that includes guests. To keep it short, set **Assignment required?** to **Yes** under **Entra ID >
Enterprise apps > Panoptes > Properties**, and choose who may use it under **Users and groups**.

## Google

This takes a Google Workspace or Cloud organization. In the [Google Cloud console](https://console.cloud.google.com), in a project that belongs to it:

1. Open the **Google Auth Platform**. If it asks who the app is for, choose **Internal** as the audience.
2. **Clients > Create client.** The type is **Web application**. Leave the redirect URIs empty, and create it.
3. Copy the client ID and the **client secret** right away: the secret is only shown now.
4. In Panoptes, add the provider and choose **Google**. Enter your organization's domain, such as `example.com`, the client ID and the secret. Save the draft, and copy its return address.
5. Back in Google, open the client, and add the return address under **Authorized redirect URIs**. It can take from 5 minutes to a few hours until that counts.
6. In Panoptes, test it, and turn it on.

**Panoptes only lets in people of the domain that you've entered,** whatever the audience is.

- **Google doesn't say which groups somebody is in.** So there are no roles by group, and you let everybody in by hand once.
- **Google can't ask somebody again who they are.** So whoever signs in with it can't make [some changes](operations.md#confirming-who-you-are), also as an
  administrator, such as making a key or deleting a device. Administrators who need them have a password in Panoptes instead.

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
`docker compose -f deploy/compose/compose.yaml up -d`. If it runs on the same host as Panoptes, allow its address with `PANOPTES_NOTIFIER_ALLOW` in `deploy/compose/.env`.

## Others

- **Okta:** for [roles by group](#roles-by-group), the address has to be a custom authorization server's, such as `https://example.okta.com/oauth2/default`, with a claim for the groups that's always in the ID token. In production,
  that takes Okta's product API Access Management. Without groups, `https://example.okta.com` is enough.
- **Authentik:** the address ends with the application's slug and a slash. Some versions may not ask people again who they are. The test says it.
- **AD FS:** for roles by group, the web API's identifier has to be the client ID, and the client has to be allowed the scope `allatclaims`. It may not work, because Microsoft also asks for `response_mode=form_post`, which
  Panoptes doesn't use.
- **Any other** that speaks OpenID Connect: choose **Another provider**. It needs a client with a secret, for the authorization code flow.

## Who gets in, and who waits

**Nobody gets in only because they have an account at the provider.** Whoever comes for the first time waits at the top of Settings, People, for two weeks after their
last try. **Let in** gives them a role, and they sign in once more. **Turn away** takes them off the list.

**Whoever has an account in Panoptes already** shouldn't wait there, or they'd have two. They switch under Settings, Your account, and their password is gone then.

**The owner can't switch.** Keep that password where you keep others for emergencies.

## Roles by group

In the draft, press **Add a group**, and say for example: whoever is in `Panoptes.Admin` is an administrator. Whoever is in one of these groups gets in without waiting. In
several, the highest role counts.

- **For administrators, tick "Allow that" as well.** Whoever manages that group at the provider then decides who runs Panoptes. Until you tick it, the group gives no role.
- **A change counts when somebody signs in the next time.** That's after 12 hours at the latest.
- **If somebody has a lower role by then,** the keys that take more pause. **If they're in none of the groups any more,** they're signed out everywhere, and all of their keys pause until they're back in a group and sign in.
- **If the provider doesn't say which groups somebody is in,** whoever has their role by group doesn't get in.
- **A role that you choose under People wins.** To leave it to the groups again, choose **By group** there.
- **A group is what it's called at the provider.** Another one with the same name counts as well.

### Groups in Entra ID

Use **app roles**:

1. In the app registration, **App roles > Create app role**: for **Users/Groups**, with a value such as `Panoptes.Admin`. Make one for each role that you need.
2. **Nobody has it until you assign it:** **Entra ID > Enterprise apps > Panoptes > Users and groups > Add user**. Choose people or groups, and then the role.
   **Assign one to yourself too,** or the test can't tell whether it works.

In Panoptes, enter the values as groups. The claim stays `roles`.

With the claim `groups` or with `emit_as_roles` instead, whoever is in more than 200 groups doesn't get in.

### Groups in Keycloak

The client has to say which groups somebody is in:

1. In the client, **Client scopes > `panoptes-dedicated` > Configure a new mapper > Group Membership**.
2. The name of the claim in the token is `groups`. Switch the full group path off, or every name begins with a slash, such as `/it-admins`. It has to go into the ID token.

In Panoptes, enter the groups as they're called in Keycloak.

## When somebody leaves

**Disable them in Panoptes too,** under Settings, People. That works at once, and shows which keys they've made. If they had a password here, take them out of
the group at the provider too.

**Servers that they added go on reporting** [network sign-ins](network-signins.md) or [leases](dhcp-leases.md), whether you disable or remove somebody.
The page says which ones these are. If somebody may have kept a key, revoke it or delete the server where it's listed.

**Removing them takes them off the list for good,** and revokes their keys. The searches that they saved only for themselves are deleted, and shared
ones stay. If the provider still
lets them sign in, they wait as somebody new, and if they're still in a group that gives a role here, they come straight back. Take them out
of that group first, or leave them disabled.

If you only shut them out at the provider, whoever is signed in already stays so for up to 12 hours, **and their keys go on working.**

## When the provider is down, or nobody gets in

**Sign in as the owner, with the password.** Whoever is signed in stays so for up to 12 hours. Scans, alerts and keys don't need the provider.

**If you don't have the owner's password,** set a new one on the host of Panoptes, from the top of the repository:

```sh
docker compose -f deploy/compose/compose.yaml exec panoptes /app owner-password
```

**If somebody else has to get in** while it's down, the owner gives them a password, under Settings, People, **Give a password**. After that, they don't use the provider any more, until they switch again.

If it worked until yesterday, look at the client secret first: in Entra ID it expires.

## Changing it, and going back

**To change something, such as a new secret:** press **Edit** at the provider. Change the draft, test it, and turn it on. Until then, everybody signs in as before.

**Keep the client ID.** With another one, Entra ID and some others call everybody something else, and they'd all wait like strangers.

**To stop using a provider:** press **Turn off**. Whoever signs in through it is signed out at once, and can't come back that way. Their accounts stay, and their keys go on working. **Turn on again** makes a draft with the same settings: test it, and turn it on.

**To go back to passwords for good:**

1. Turn the provider off.
2. Under Settings, People, press **Give a password** for everybody who came through it, and tell it to those who stay.
3. Disable whoever shouldn't come back right after that.
4. Press **Delete** at the provider.
5. At the provider itself, delete the application.

**If you go back to a version of Panoptes from before this page** with `upgrade.sh --back`, nobody but the owner can sign in until you've upgraded again.

## When something goes wrong

The test names the problem and what to do. These come up most:

| What you see | What it is |
|---|---|
| The provider's page says that the redirect URI or the return address doesn't match, such as `redirect_uri_mismatch` or `AADSTS50011` | Copy it again from the draft. With Google, it can take a few hours until it counts. |
| "The provider doesn't know this client ID, or its secret is wrong or has expired" | In Entra ID, often the ID of the secret instead of its value. Or it has expired. |
| "It answers, and calls itself something else" | The address isn't exactly the provider's, for example without `/v2.0` at the end, or with a slash too many. |
| "Nothing answers there in time" | A firewall keeps the host of Panoptes from the provider. |
| "Panoptes doesn't know the authority of its certificate" | It's from an authority of your own: see [Keycloak](#keycloak). Or a firewall on the way opens HTTPS connections. |
| "It has let you through without asking, or doesn't say when you signed in" | Signing in works. Confirming changes doesn't: in Entra ID, `auth_time` is missing. |
| "Nobody can tell yet whether the claim … is set up" | You have no role there yourself. Assign one to yourself, and test again. |
| Back in Panoptes, it says that it took longer than ten minutes, though it didn't | Open Panoptes at the address in the return address, or set `PANOPTES_PUBLIC_URL`. |
| Somebody reads that an administrator has to let them in | They're under Settings, People. |

If that doesn't help, the log on the host says more:

```sh
docker compose -f deploy/compose/compose.yaml logs --tail 50 panoptes
```

## A provider from the files

One provider can also be set up in files on the host. Its return address has no ID at the end:
`https://<the address of Panoptes>/api/v1/sign-on/return`. The secret is in `deploy/compose/secrets/oidc_client_secret`, and these are in `deploy/compose/.env`:

```sh
PANOPTES_OIDC_ISSUER='https://login.example.com/realms/acme'
PANOPTES_OIDC_CLIENT_ID='panoptes'
PANOPTES_OIDC_NAME='Example Login'
```

`PANOPTES_OIDC_HOSTS` takes other hosts that it has addresses on. After a change, run `docker compose -f deploy/compose/compose.yaml up -d`. This one can't give roles by group.

**To move it to the page,** add a provider there with exactly the same address **and the same client ID**. Enter its new return address at the provider next to the old one, test it, and turn it on. It takes the place of the one from the files, and everybody stays the
same person. If you turn it off, the one from the files stays off too. It only comes back once you delete the one from the page.
