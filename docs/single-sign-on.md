# Signing in with the account from work

People can sign in with their account at Entra ID, Google, Keycloak or another provider that speaks OpenID Connect. For Active Directory or LDAP without
one, see [Signing in with a directory](operations.md#signing-in-with-a-directory).

- [How it goes](#how-it-goes)
- [Entra ID](#entra-id), [Google](#google), [Keycloak](#keycloak), [others](#others)
- [Who gets in](#who-gets-in)
- [Roles by group](#roles-by-group)
- [When somebody leaves](#when-somebody-leaves)
- [When nobody gets in](#when-nobody-gets-in)
- [Changing it, and going back](#changing-it-and-going-back)
- [When something goes wrong](#when-something-goes-wrong)
- [A provider from the files](#a-provider-from-the-files)

## How it goes

If people don't open Panoptes at the address that `setup.sh` was given, set `PANOPTES_PUBLIC_URL` in `deploy/compose/.env` first, and run
`docker compose -f deploy/compose/compose.yaml up -d`. Google takes no IP address, and no ending such as `.lan`.

1. At the provider, add Panoptes as an application. You get a **client ID** and a **client secret**.
2. In Panoptes, under **Settings > Signing in**, press **Add a provider**. Enter these two and the provider's address, and save the draft.
3. At the provider, enter the **return address** that the draft shows.
4. In Panoptes, press **Test**, and sign in with your own account in the window that opens.
5. Press **Turn on**. Passwords go on working next to it.

## Entra ID

In the [Microsoft Entra admin center](https://entra.microsoft.com):

1. **Entra ID > App registrations > New registration.** Choose **Single tenant only**, and register it.
2. **Overview** has the application (client) ID and the directory (tenant) ID. The address is `https://login.microsoftonline.com/<tenant ID>/v2.0`.
3. **Certificates & secrets > Client secrets > New client secret.** Copy its **Value**, which is only shown now.
4. **Token configuration > Add optional claim > ID > `auth_time`.**
5. **Authentication > Add Redirect URI > Web:** enter the return address from the draft in Panoptes.

**The secret expires after two years at most, and then nobody can sign in with it.** [Change it](#changing-it-and-going-back) before that.

## Google

This takes a Google Workspace or Cloud organization. In the [Google Cloud console](https://console.cloud.google.com), in a project that belongs to it:

1. Open the **Google Auth Platform**. If it asks who the app is for, choose **Internal**.
2. **Clients > Create client**, of the type **Web application**.
3. Copy the client ID and the **client secret**, which is only shown now.
4. Open the client, and add the return address from the draft under **Authorized redirect URIs**. It can take some hours until that counts.

Google doesn't say which groups somebody is in, so you let everybody in by hand. For [some changes](operations.md#confirming-who-you-are), administrators need a
password in Panoptes instead.

## Keycloak

In the admin console, in the realm that your people are in:

1. **Clients > Create client**, of the type OpenID Connect. Switch **Client authentication** on, and leave only **Standard flow**.
2. The tab **Credentials** has the client secret. The address is `https://<your Keycloak>/realms/<realm>`.
3. In the tab **Settings**, enter the return address from the draft under **Valid redirect URIs**.

If its certificate is from an authority of your own, put that authority's certificate into `deploy/compose/secrets/extra_ca`. If it runs on the same host as Panoptes, put
its address into `PANOPTES_NOTIFIER_ALLOW` in `deploy/compose/.env`. Then run `docker compose -f deploy/compose/compose.yaml up -d`.

## Others

| Provider | The address |
|---|---|
| Okta | `https://example.okta.com`. For roles by group, a custom authorization server's, such as `https://example.okta.com/oauth2/default`, with a claim for the groups in the ID token |
| Authentik | the application's, with its slug and a slash at the end |
| AD FS | For roles by group, the web API's identifier has to be the client ID, and the client needs the scope `allatclaims`. |
| Any other | Choose **Another provider**, with a client that has a secret, for the authorization code flow. |

## Who gets in

Whoever comes for the first time waits under **Settings > People** until an administrator presses **Let in**. Whoever has an account here already switches under **Settings > Your
account** instead.

## Roles by group

In the draft, press **Add a group**, and choose its role. Whoever is in one gets in without waiting. For administrators, tick **Allow that** too, because whoever manages the
group then decides who runs Panoptes.

A role that you choose under **Settings > People** wins. **By group** there leaves it to the groups again.

### Groups in Entra ID

1. In the app registration, **App roles > Create app role**, for **Users/Groups**, with a value such as `Panoptes.Admin`.
2. **Entra ID > Enterprise apps > Panoptes > Users and groups > Add user:** choose people or groups, and then the role. Assign one to yourself, so that the test can see it.

In Panoptes, enter the values as groups. The claim stays `roles`.

### Groups in Keycloak

1. In the client, **Client scopes > `panoptes-dedicated` > Configure a new mapper > Group Membership**.
2. The name of the claim is `groups`. Switch the full group path off, and add it to the ID token.

## When somebody leaves

**Disable them under Settings > People too.** If you only shut them out at the provider, their keys go on working.

## When nobody gets in

Sign in as the owner, with the password. If you don't have it, this asks for a new one:

```sh
docker compose -f deploy/compose/compose.yaml exec panoptes /app owner-password
```

## Changing it, and going back

To change something, such as a new secret, press **Edit** at the provider, test the draft, and turn it on. Keep the client ID, or everybody waits like a stranger.

To go back to passwords:

1. Press **Turn off** at the provider.
2. Under **Settings > People**, press **Give a password** for everybody who came through it.
3. Press **Delete** at the provider.

## When something goes wrong

| What you see | What to do |
|---|---|
| `redirect_uri_mismatch` or `AADSTS50011` | Copy the return address from the draft again. |
| "The provider doesn't know this client ID, or its secret is wrong or has expired" | In Entra ID, copy the secret's value, and not its ID. |
| "It answers, and calls itself something else" | Enter the address exactly as the provider writes it. |
| "Nothing answers there in time" | Let the host of Panoptes reach the provider on port 443. |
| "Panoptes doesn't know the authority of its certificate" | Put its certificate into `extra_ca`, as for [Keycloak](#keycloak). |
| "It has let you through without asking, or doesn't say when you signed in" | In Entra ID, add `auth_time`. |
| "Nobody can tell yet whether the claim … is set up" | Assign a role to yourself at the provider, and test again. |
| It says that it took longer than ten minutes, though it didn't | Open Panoptes at `PANOPTES_PUBLIC_URL`. |

The log says more:

```sh
docker compose -f deploy/compose/compose.yaml logs --tail 50 panoptes
```

## A provider from the files

One provider can also be set up on the host. Its return address is `https://<the address of Panoptes>/api/v1/sign-on/return`, its secret goes into
`deploy/compose/secrets/oidc_client_secret`, and these go into `deploy/compose/.env`:

```sh
PANOPTES_OIDC_ISSUER='https://login.example.com/realms/acme'
PANOPTES_OIDC_CLIENT_ID='panoptes'
PANOPTES_OIDC_NAME='Example Login'
```

To move it to the page, add a provider there with the same address and the same client ID.
