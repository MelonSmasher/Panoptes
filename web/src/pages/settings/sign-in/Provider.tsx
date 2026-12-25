import { ConnectError } from "@connectrpc/connect";
import { useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { Away } from "../../../auth/Away";
import { CopyText } from "../../../parts/CopyText";
import { Choice, CodeField, LinesField, NewSecretField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { Entries, Entry, Part, useDone } from "../../../parts/Section";
import type { Fields } from "../../../parts/useSubmit";
import { counted } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { Ago } from "../../search/parts/Ago";
import { useServices } from "../../../services";
import { useChange, useSettingsApi } from "../data/source";
import type { Preset, Provider, ProviderDraft, ProviderSettings, SignInSettings } from "../data/signIn";
import { DeleteDraft, googleCant, GroupRoles, Groups, readGroups, RemoveDirectory, rowsOf, SecretLost, Steps, TurnOff, TurnOn, type GroupRow } from "./parts";

interface Props {
  fromFiles: SignInSettings["fromFiles"];
  providers: Provider[];
  drafts: ProviderDraft[];
  /** The draft whose form is open from the start. */
  editing?: string;
  onEdit(draft: string): void;
}

/** Providers of single sign-on: the one from the files on the host, and those from this page. */
export function Providers({ fromFiles, providers, drafts, editing, onEdit }: Props) {
  // It's the same provider, and the one from here counts, also while it's off.
  const instead = providers.find((p) => p.settings.issuer === fromFiles?.issuer);
  return (
    <Part
      title="Single sign-on (OpenID Connect)"
      intro="People sign in at a provider such as Entra ID, Google or Keycloak, and come back. Whatever you change is a draft first, as with a directory."
      add={{ name: "Add a provider", panel: (close) => <ProviderForm close={close} fromFiles={fromFiles} /> }}
    >
      {fromFiles || providers.length + drafts.length > 0 ? (
        <Entries>
          {fromFiles && (
            <Entry name={fromFiles.name} past={!!instead}>
              <p>
                At <Untrusted text={fromFiles.issuer} />
                {instead && (
                  <>
                    . Not used: <Untrusted text={instead.settings.name} /> has taken its place
                  </>
                )}
              </p>
              {!instead && <OtherAddress returnAddress={fromFiles.returnAddress} />}
              <p className="entry__aside">
                It's set up in the files on this server, and can only be changed there. The provider sends people back to <Untrusted text={fromFiles.returnAddress} />
              </p>
            </Entry>
          )}
          {providers.map((provider) => (
            <ProviderEntry key={provider.id} provider={provider} hides={provider === instead ? fromFiles?.name : undefined} onEdit={onEdit} />
          ))}
          {drafts.map((draft) => (
            <DraftEntry key={draft.id === editing ? `${draft.id}, open` : draft.id} draft={draft} of={providers.find((p) => p.id === draft.directory)} open={draft.id === editing} />
          ))}
        </Entries>
      ) : (
        <Notice title="No provider yet">
          <p>You need its address, and a client ID and a secret that it gives out for Panoptes.</p>
        </Notice>
      )}
    </Part>
  );
}

function ProviderEntry({ provider, hides, onEdit }: { provider: Provider; /** The one from the files that this one has taken the place of. */ hides?: string; onEdit(draft: string): void }) {
  const edit = useChange((api, id: string) => api.editDirectory(id));
  const { settings, on, people, returnAddress } = provider;
  return (
    <Entry
      name={settings.name}
      past={!on}
      actions={[
        { name: on ? "Edit" : "Turn on again", run: async () => onEdit((await edit(provider.id)).id) },
        on
          ? { name: "Turn off", panel: (close) => <TurnOff directory={provider} close={close} /> }
          : {
              name: "Delete",
              panel: (close) => (
                <RemoveDirectory
                  directory={provider}
                  close={close}
                  then={
                    hides && (
                      <p>
                        After that, people can sign in through <Untrusted text={hides} /> again, which is set up in the files.
                      </p>
                    )
                  }
                />
              ),
            },
      ]}
    >
      <Where settings={settings} after={on ? undefined : "Turned off"} />
      <Groups groups={settings.groups} />
      {provider.secretLost && <SecretLost what="client secret" on={on} />}
      <OtherAddress returnAddress={returnAddress} />
      <p className="entry__aside">
        {people === 0 ? "Nobody signs in through it yet. " : `${counted(people, "person signs", "people sign")} in through it. `}
        {returnAddress && (
          <>
            It sends people back to <Untrusted text={returnAddress} />
          </>
        )}
      </p>
    </Entry>
  );
}

/** A browser that isn't at the address that people are sent back to doesn't know there that it has left. */
function OtherAddress({ returnAddress }: { returnAddress?: string }) {
  const { sample } = useServices();
  const here = window.location.origin;
  if (sample || !returnAddress || !URL.canParse(returnAddress) || new URL(returnAddress).origin === here) return null;
  return (
    <p className="entry__alarm">
      You have opened Panoptes at <Untrusted text={here} />, and the provider sends people back to <Untrusted text={new URL(returnAddress).origin} />. Whoever begins here can't sign in with it. Open Panoptes there, or set <span className="mono">PANOPTES_PUBLIC_URL</span> on the server to the address that people use, and then enter the new return address at the provider.
    </p>
  );
}

/** Which one it is, in a line. */
function Where({ settings: { preset, issuer, domain }, after }: { settings: ProviderSettings; after?: string }) {
  return (
    <p>
      {preset !== "other" && `${presets[preset].name}, `}
      <Untrusted text={issuer} />
      {domain && (
        <>
          , only for <Untrusted text={domain} />
        </>
      )}
      {after && `. ${after}`}
    </p>
  );
}

function DraftEntry({ draft, of, open }: { draft: ProviderDraft; /** The provider that it changes. */ of?: Provider; open: boolean }) {
  const { settings, tested, lastTest, returnAddress } = draft;
  const ready = tested?.passed && tested.signedIn;
  // The provider can answer well, and then say something about whoever signs in that won't do.
  const failed = tested && (!tested.passed || lastTest.some((s) => s.outcome === "failed"));
  return (
    <Entry
      name={settings.name}
      startWith={open ? "Edit" : undefined}
      actions={[
        { name: "Test", panel: (close) => <Test draft={draft} close={close} /> },
        ...(ready ? [{ name: "Turn on", panel: (close: () => void) => <TurnOn draft={draft} close={close} /> }] : []),
        { name: "Edit", panel: (close) => <ProviderForm draft={draft} close={close} /> },
        { name: "Delete", panel: (close) => <DeleteDraft draft={draft} close={close} /> },
      ]}
    >
      {draft.secretLost && <SecretLost what="client secret" on={false} />}
      <p>
        {of ? (
          <>
            Changes to <Untrusted text={of.settings.name} />, not turned on yet
          </>
        ) : (
          "Not turned on yet"
        )}
      </p>
      <Where settings={settings} />
      <Groups groups={settings.groups} />
      {returnAddress && !of && (
        <div className="sign-in__return">
          <p>Enter this at the provider as the return address, also called redirect URI:</p>
          <CopyText label="Return address" text={returnAddress} />
        </div>
      )}
      {!of && <OtherAddress returnAddress={returnAddress} />}
      {tested ? (
        <p className={failed ? "entry__alarm" : undefined}>
          {failed ? "Failed its test" : ready ? "Passed its test" : "The provider answered"} <Ago date={tested.at} />
          {!failed && !ready && ". To turn it on, test it and sign in there"}
        </p>
      ) : (
        <p>Not tested since it was saved</p>
      )}
      <div role="status">{lastTest.length > 0 && <Steps steps={lastTest} />}</div>
    </Entry>
  );
}

/** Two steps: Panoptes asks the provider about itself, and then somebody signs in there. The second one only makes sense after the first. */
function Test({ draft, close }: { draft: ProviderDraft; close: () => void }) {
  const api = useSettingsApi();
  const queries = useQueryClient();
  const test = useChange((api, id: string, revision: number) => api.testSignInDraft(id, revision));
  const [answers, setAnswers] = useState(false);
  const { name } = draft.settings;
  return answers ? (
    <div className="sign-in__there" role="group" aria-label={`Sign in at ${name}`}>
      <p>
        <strong>The provider answers.</strong> Now sign in there with your own account, as people will. Nobody is signed in here by that.
      </p>
      <Away
        provider={name}
        then="the result is"
        begin={() => api.startSignInTest(draft.id, draft.revision)}
        onTrip={({ result }, ours) => {
          if (!ours || result !== "tested") return false;
          void queries.invalidateQueries({ queryKey: ["settings", "signIn"] });
          close();
          return true;
        }}
      />
      <button className="button button--quiet" type="button" onClick={close}>
        Cancel
      </button>
    </div>
  ) : (
    <Form
      action="Test"
      busyAction="Testing…"
      onCancel={close}
      submit={async () => {
        const { draft: now } = await test(draft.id, draft.revision);
        if (now.tested?.passed) setAnswers(true);
        else close();
      }}
    >
      <p>First, Panoptes asks the provider about itself. Then you sign in there, in a window of its own.</p>
    </Form>
  );
}

/**
 * Google refuses these as a return address: https://support.google.com/cloud/answer/15549257. Whoever reads that only there has done
 * all the steps for nothing. It takes localhost.
 */
export function refusedByGoogle(address: string): boolean {
  const host = URL.canParse(address) ? new URL(address).hostname : "";
  return /^[\d.]+$|^\[/.test(host) || (host !== "localhost" && !host.includes(".")) || /\.(lan|local|localdomain|internal|intranet|home|corp|private)$/.test(host);
}

function NotForGoogle({ address }: { address: string }) {
  if (!refusedByGoogle(address)) return null;
  return (
    <p className="entry__alarm">
      People open Panoptes at <Untrusted text={new URL(address).origin} />. Google doesn't send anybody back to an IP address, or to a name with an ending that isn't public, such as .lan. Give Panoptes another name first, and set <span className="mono">PANOPTES_PUBLIC_URL</span> on the server to it.
    </p>
  );
}

const googleIssuer = "https://accounts.google.com";

interface PresetWords {
  name: string;
  /** What its address looks like. */
  issuer: string;
  /** Where somebody finds what this form asks for. */
  find: string;
  /** What it takes for roles by group. Not set if it can't say them. */
  groups?: { claim: string; example: string; hint: string };
}

// Where these are from:
// https://learn.microsoft.com/en-us/entra/identity-platform/howto-add-app-roles-in-apps
// https://developers.google.com/identity/openid-connect/openid-connect
// https://developer.okta.com/docs/guides/customize-tokens-groups-claim/main/
// https://www.keycloak.org/docs/latest/server_admin/#_protocol-mappers
// https://docs.goauthentik.io/add-secure-apps/providers/oauth2/
// https://support.okta.com/help/s/article/attribute-claim-missing-from-id-token
// https://learn.microsoft.com/en-us/windows-server/identity/ad-fs/development/ad-fs-openid-connect-oauth-concepts
const presets: Record<Preset, PresetWords> = {
  entra: {
    name: "Entra ID",
    issuer: "https://login.microsoftonline.com/your-tenant-id/v2.0",
    find: "Make an app registration for the web. Its overview has the client ID, and the tenant ID for the address. Under Certificates & secrets, take the secret's value, and not its ID, and note when it expires. Under Token configuration, add the optional claim auth_time to the ID token: without it, nobody who signs in like this can confirm changes.",
    groups: { claim: "roles", example: "Panoptes.Admin", hint: "Use app roles, and enter their values here. Nobody has one until you assign it, under Enterprise apps, Users and groups. With the claim groups instead, Entra ID sends the IDs of groups, and none at all for people who are in more than 200. Test with an account that's in one of them." },
  },
  google: { name: "Google", issuer: googleIssuer, find: "Make an OAuth client for a web application in the Google Cloud console. It shows the client ID and the secret." },
  okta: {
    name: "Okta",
    issuer: "https://example.okta.com",
    find: "Make an app integration for a web application with OpenID Connect. Its General tab has the client ID and the secret. For roles by group, the address has to be a custom authorization server's, such as https://example.okta.com/oauth2/default.",
    groups: { claim: "groups", example: "it-admins", hint: "Okta's own server leaves groups out here. A custom authorization server sends them: under Security, API, give it a claim with this name, for the ID token, always, with the groups as its value. In production, that takes Okta's product API Access Management." },
  },
  keycloak: {
    name: "Keycloak",
    issuer: "https://login.example.com/realms/example",
    find: "Make a client with client authentication and the standard flow. Its Credentials tab has the secret.",
    groups: { claim: "groups", example: "it-admins", hint: "The client needs a mapper of the type Group Membership, with this claim, that adds it to the ID token. It goes under Client scopes, into the client's own scope, whose name ends in dedicated. With full paths, names begin with a slash." },
  },
  authentik: {
    name: "Authentik",
    issuer: "https://auth.example.com/application/o/panoptes/",
    find: "Make an application with a provider for OAuth2 and OpenID Connect. Its address ends with the application's slug and a slash.",
    groups: { claim: "groups", example: "it-admins", hint: "Authentik says them by itself, with the scope profile." },
  },
  adfs: {
    name: "AD FS",
    issuer: "https://adfs.example.com/adfs",
    find: "Make an application group with a server application and a web API. It takes AD FS 2016 or later.",
    groups: { claim: "group", example: "IT-Admins", hint: "The web API's identifier has to be the client ID. It needs a rule that sends this claim, and the client has to be allowed the scope allatclaims: add that below, too. Microsoft's documentation also asks for a kind of answer that Panoptes doesn't use, so only the test says whether it works." },
  },
  other: {
    name: "Another provider",
    issuer: "https://login.example.com",
    find: "Make a client that has a secret, for the authorization code flow.",
    groups: { claim: "groups", example: "it-admins", hint: "The provider has to put them into the ID token." },
  },
};

function ProviderForm({ draft, close, fromFiles }: { draft?: ProviderDraft; close: () => void; fromFiles?: SignInSettings["fromFiles"] }) {
  const create = useChange((api, settings: ProviderSettings, secret: string) => api.createSignInDraft(settings, secret));
  const update = useChange((api, id: string, revision: number, settings: ProviderSettings, secret?: string) => api.updateSignInDraft(id, revision, settings, secret));
  const done = useDone();
  const was = draft?.settings;
  const [preset, setPreset] = useState<Preset>(was?.preset ?? "entra");
  const [groups, setGroups] = useState<GroupRow[]>(() => rowsOf(was?.groups));
  const more = useRef<HTMLDetailsElement>(null);
  const unfold = () => {
    if (more.current) more.current.open = true;
  };
  const words = presets[preset];
  return (
    <Form
      action="Save the draft"
      busyAction="Saving it…"
      onCancel={close}
      submit={async (field) => {
        const settings = read(preset, field, groups);
        if (draft) await update(draft.id, draft.revision, settings, field("secret") || undefined);
        else await create(settings, field("secret"));
        done(draft ? `Saved ${settings.name}. Test it now.` : `Saved ${settings.name}. Enter its return address at the provider, and then test it.`);
        close();
      }}
      explain={(err) => {
        if (/scopes|other hosts/.test(ConnectError.from(err).rawMessage)) unfold();
        return undefined;
      }}
    >
      <Choice
        label="Provider"
        name="preset"
        value={preset}
        onChange={(next) => setPreset(next as Preset)}
        options={(Object.keys(presets) as Preset[]).map((value) => ({ value, label: presets[value].name }))}
        hint={words.find}
      />
      {!draft && <p className="sign-in__limits">Leave out the return address, also called redirect URI, when you make it there. You get it here as soon as this draft is saved.</p>}
      <TextField label="Name" name="name" placeholder="Example Login" autoFocus={!!draft} defaultValue={was?.name} hint="It will be on the sign-in page." maxLength={40} required />
      {preset === "google" ? (
        <CodeField label="Your organization's domain" name="domain" placeholder="example.com" defaultValue={was?.domain} hint="Only accounts of this Google Workspace or Cloud organization come in. Anybody can have one of the others." required />
      ) : (
        <CodeField label="Address" name="issuer" type="url" placeholder={words.issuer} defaultValue={was?.preset === "google" ? undefined : was?.issuer} hint={draft?.directory ? "It stays the same. Another address is another provider." : "Exactly as the provider says it itself, under issuer."} readOnly={!!draft?.directory} required />
      )}
      <CodeField
        label="Client ID"
        name="clientId"
        defaultValue={was?.clientId}
        hint={
          draft?.directory ? (
            "Keep the one that it has. With another one, some providers, such as Entra ID, call everybody something else, and nobody here would know them any more."
          ) : fromFiles ? (
            <>
              To move <Untrusted text={fromFiles.name} /> here, take the same client ID. With another one, some providers, such as Entra ID, call everybody something else.
            </>
          ) : undefined
        }
        required
      />
      <NewSecretField label="Client secret" name="secret" hint={draft && !draft.secretLost ? "Leave this empty to keep the one it has. Another address, client ID or host needs it again." : undefined} required={!draft || draft.secretLost} />
      {preset === "google" ? (
        <>
          <NotForGoogle address={draft?.returnAddress ?? fromFiles?.returnAddress ?? window.location.origin} />
          <p className="sign-in__limits">{googleCant} Google doesn't say either which groups somebody is in, so everybody waits until you give them a role.</p>
        </>
      ) : (
        words.groups && (
          <GroupRoles example={words.groups.example} groups={groups} onChange={setGroups} hint="The provider only says which groups somebody is in when they sign in, so that's when a role changes.">
            <CodeField key={preset} label="Claim with the groups" name="claim" defaultValue={(was?.preset === preset && was.groupsClaim) || words.groups.claim} hint={`${words.groups.hint} The test shows what comes.`} required />
          </GroupRoles>
        )
      )}
      <details className="more sign-in__more" ref={more} open={!!was && was.scopes.length + was.hosts.length > 0} onInvalidCapture={unfold}>
        <summary>Scopes and other hosts</summary>
        <div className="sign-in__details">
          <LinesField label="More scopes" name="scopes" rows={2} defaultValue={was?.scopes.join("\n")} hint="One on each line, up to five. Panoptes always asks for openid, profile and email." />
          <LinesField label="Other hosts" name="hosts" rows={2} placeholder="keys.example.com" defaultValue={was?.hosts.join("\n")} hint="For a provider that has some of its addresses elsewhere. The test says which ones it takes." />
        </div>
      </details>
    </Form>
  );
}

const lines = (text: string) => text.split(/[\s,]+/).filter(Boolean);

function read(preset: Preset, field: Fields, rows: GroupRow[]): ProviderSettings {
  const google = preset === "google";
  const groups = google ? [] : readGroups(rows);
  return {
    kind: "oidc",
    name: field("name").trim(),
    preset,
    issuer: google ? googleIssuer : field("issuer").trim(),
    clientId: field("clientId").trim(),
    hosts: lines(field("hosts")),
    scopes: lines(field("scopes")),
    groupsClaim: groups.length > 0 ? field("claim").trim() : "",
    domain: google ? field("domain").trim() : "",
    groups,
  };
}
