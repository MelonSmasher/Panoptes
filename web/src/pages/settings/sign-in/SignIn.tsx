import { ConnectError } from "@connectrpc/connect";
import { useRef, useState } from "react";
import { CheckField, Choice, CodeField, LinesField, NewSecretField, SelectField, TextField } from "../../../parts/fields";
import { Form } from "../../../parts/Form";
import { useOpened, type Opened } from "../../../parts/useOpened";
import { Entries, Entry, Part, Section, useDone } from "../../../parts/Section";
import type { Fields } from "../../../parts/useSubmit";
import { counted, duration } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { Ago, At } from "../../search/parts/Ago";
import { partQuery, useChange, useSettingsApi } from "../data/source";
import { ofDirectory, ofProvider, usual, type Directory, type DirectoryDraft, type DirectoryKind, type DirectorySettings, type TestStep } from "../data/signIn";
import { Loaded } from "../parts";
import { DeleteDraft, GroupRoles, Groups, groupsSay, readGroups, RemoveDirectory, rowsOf, SecretLost, Steps, TurnOff, TurnOn, type GroupRow } from "./parts";
import { Providers } from "./Provider";
import "./sign-in.css";

/** How people can sign in, apart from the passwords that they have here. */
export function SignIn() {
  // Whoever has just pressed "Edit" at a directory gets the form right away.
  const [editing, setEditing] = useState<string>();
  return (
    <Section
      title="Signing in"
      intro="How people sign in, besides with a password of their own here."
    >
      <Loaded query={partQuery(useSettingsApi(), "signIn")} what="the ways to sign in">
        {({ fromFiles, ...all }) => {
          const drafts = all.drafts.filter(ofDirectory);
          const directories = all.directories.filter(ofDirectory);
          return (
            <>
              <Providers fromFiles={fromFiles} providers={all.directories.filter(ofProvider)} drafts={all.drafts.filter(ofProvider)} editing={editing} onEdit={setEditing} />
              <Part
                title="Directory (LDAP, Active Directory)"
                intro="People sign in with the name and password that they have there."
                add={{ name: "Add a directory", panel: (close) => <AddDraft close={close} /> }}
              >
                <Entries empty={<Notice title="No directory yet" />}>
                  {directories.map((directory) => (
                    <DirectoryEntry key={directory.id} directory={directory} onEdit={setEditing} />
                  ))}
                  {drafts.map((draft) => (
                    <DraftEntry key={draft.id === editing ? `${draft.id}, open` : draft.id} draft={draft} of={directories.find((d) => d.id === draft.directory)} open={draft.id === editing} />
                  ))}
                </Entries>
              </Part>
            </>
          );
        }}
      </Loaded>
    </Section>
  );
}

const kindNames: Record<DirectoryKind, string> = { activeDirectory: "Active Directory", openldap: "OpenLDAP", freeipa: "FreeIPA" };

function DirectoryEntry({ directory, onEdit }: { directory: Directory; onEdit(draft: string): void }) {
  const edit = useChange((api, id: string) => api.editDirectory(id));
  const { settings, on, people, asked, unaskedSince, waitsUntil } = directory;
  return (
    <Entry
      name={settings.name}
      past={!on}
      actions={[
        {
          name: on ? "Edit" : "Turn on again",
          run: async () => onEdit((await edit(directory.id)).id),
        },
        ...(on ? [{ name: "Turn off", panel: (close: () => void) => <TurnOff directory={directory} close={close} /> }] : []),
        // Whoever is linked to one that's on would have no way in, so it's turned off first.
        ...(!on || people === 0 ? [{ name: "Delete", panel: (close: () => void) => <RemoveDirectory directory={directory} close={close} /> }] : []),
      ]}
    >
      <p>
        {kindNames[settings.kind]} at <Untrusted text={settings.servers.join(", ")} />
        {!on && ". Turned off"}
      </p>
      {directory.secretLost && <SecretLost what="service account's password" on={on} />}
      {waitsUntil && (
        <p className="entry__alarm">
          It refuses the service account, so nobody can sign in through it. Enter a new password, or wait for the next try <At date={waitsUntil} />.
        </p>
      )}
      {on && unaskedSince && (
        <p className="entry__alarm">
          Panoptes hasn't been able to ask about everybody for {duration((Date.now() - unaskedSince.getTime()) / 1000)}. Whoever is shut out there still gets in here meanwhile.
        </p>
      )}
      <Groups groups={settings.groups} />
      <p className="entry__aside">
        {people === 0 ? "Nobody signs in through it yet. " : `${counted(people, "person signs", "people sign")} in through it. `}
        {on && asked && <>Asked about them <Ago date={asked} />.</>}
      </p>
    </Entry>
  );
}

function DraftEntry({ draft, of, open }: { draft: DirectoryDraft; /** The directory that it changes. */ of?: Directory; open: boolean }) {
  // The steps are of one revision. After a change, they'd be about something else.
  const [result, setResult] = useState<{ revision: number; steps: TestStep[] }>();
  const steps = result?.revision === draft.revision ? result.steps : undefined;
  const ready = draft.tested?.passed && draft.tested.signedIn;
  const { name, kind, servers } = draft.settings;
  return (
    <Entry
      name={name}
      startWith={open ? "Edit" : undefined}
      actions={[
        {
          name: "Test",
          panel: (close) => (
            <Test
              draft={draft}
              close={close}
              onResult={(steps, revision) => setResult({ revision, steps })}
            />
          ),
        },
        ...(ready ? [{ name: "Turn on", panel: (close: () => void) => <TurnOn draft={draft} close={close} /> }] : []),
        { name: "Edit", panel: (close) => <EditDraft draft={draft} close={close} /> },
        { name: "Delete", panel: (close) => <DeleteDraft draft={draft} close={close} /> },
      ]}
    >
      {draft.secretLost && <SecretLost what="service account's password" on={false} />}
      <p>
        {of ? (
          <>
            Changes to <Untrusted text={of.settings.name} />, not turned on yet
          </>
        ) : (
          "Not turned on yet"
        )}
        . {kindNames[kind]} at <Untrusted text={servers.join(", ")} />
      </p>
      <Groups groups={draft.settings.groups} />
      {draft.tested ? (
        <p className={draft.tested.passed ? undefined : "entry__alarm"}>
          {draft.tested.passed ? "Passed its test" : "Failed its test"} <Ago date={draft.tested.at} />
          {draft.tested.passed && !draft.tested.signedIn && ". To turn it on, test it once more and sign in as somebody"}
        </p>
      ) : (
        <p>Not tested since it was saved</p>
      )}
      <div role="status">{steps && <Steps steps={steps} />}</div>
    </Entry>
  );
}

function Test({ draft: current, close, onResult }: { draft: DirectoryDraft; close: () => void; onResult(steps: TestStep[], revision: number): void }) {
  // Somebody's password goes to the servers that this was opened for. If somebody else has entered others since, it's refused.
  const [draft] = useState(current);
  const test = useChange((api, id: string, revision: number, somebody?: { username: string; password: string }) => api.testSignInDraft(id, revision, somebody));
  return (
    <Form
      action="Test"
      busyAction="Testing…"
      onCancel={close}
      submit={async (field) => {
        const username = field("somebody").trim();
        const { steps, draft: now } = await test(draft.id, draft.revision, username ? { username, password: field("theirs") } : undefined);
        // A test that finds the groups writes down which they are, and that makes it another draft.
        onResult(steps, now.revision);
        close();
      }}
    >
      <p>It can only be turned on once somebody has signed in here with an account from there.</p>
      <TextField label="Your username there" name="somebody" autoCapitalize="off" spellCheck={false} autoFocus />
      <TextField label="Your password there" name="theirs" type="password" autoComplete="off" />
    </Form>
  );
}

const hints: Record<DirectoryKind, { account: string; base: string; group: string }> = {
  activeDirectory: { account: "CN=Panoptes,OU=Services,DC=example,DC=com", base: "OU=Staff,DC=example,DC=com", group: "IT-Admins" },
  openldap: { account: "cn=panoptes,ou=services,dc=example,dc=com", base: "ou=people,dc=example,dc=com", group: "cn=it-admins,ou=groups,dc=example,dc=com" },
  freeipa: { account: "uid=panoptes,cn=sysaccounts,cn=etc,dc=example,dc=com", base: "cn=users,cn=accounts,dc=example,dc=com", group: "it-admins" },
};

function AddDraft({ close }: { close: () => void }) {
  const create = useChange((api, settings: DirectorySettings, password: string) => api.createSignInDraft(settings, password));
  return <DraftForm close={close} save={create} />;
}

function EditDraft({ draft, close }: { draft: DirectoryDraft; close: () => void }) {
  const api = useSettingsApi();
  const update = useChange((api, revision: number, settings: DirectorySettings, password?: string) => api.updateSignInDraft(draft.id, revision, settings, password));
  const opened = useOpened(draft, async () => (await api.signIn()).drafts.filter(ofDirectory).find(({ id }) => id === draft.id), ({ settings: s }) => [
    { label: "Kind", value: kindNames[s.kind] }, { label: "Name", value: s.name }, { label: "Servers", value: s.servers.join("\n") },
    { label: "Encryption", value: s.startTls ? "StartTLS" : "From the start (LDAPS)" }, { label: "Service account", value: s.serviceAccount },
    { label: "Where people are", value: s.base }, { label: "Roles by group", value: groupsSay(s.groups) },
    { label: "Private certificate authority", value: s.ca ? "Yes" : "No" }, { label: "Wrong passwords for an account", value: String(s.tries) },
    { label: "Then wait this many minutes", value: String(s.quietMinutes) }, { label: "Short name of the domain", value: s.domain || "None" },
  ]);
  return <DraftForm draft={opened.first} opened={opened} close={close} save={(settings, password) => update(opened.revision(), settings, password || undefined)} />;
}

function DraftForm({ draft, opened, save, close }: { draft?: DirectoryDraft; opened?: Opened; save(settings: DirectorySettings, password: string): Promise<unknown>; close: () => void }) {
  const done = useDone();
  const was = draft?.settings;
  const [kind, setKind] = useState<DirectoryKind>(was?.kind ?? "activeDirectory");
  // Few people ever change these. Whoever has should see it.
  const [unusual] = useState(!!was && (!!was.ca || !!was.domain || was.tries !== usual.tries || was.quietMinutes !== usual.quietMinutes));
  const more = useRef<HTMLDetailsElement>(null);
  const unfold = () => {
    if (more.current) more.current.open = true;
  };
  const [groups, setGroups] = useState(() => rowsOf(was?.groups));
  return (
    <Form
      action="Save the draft"
      busyAction="Saving it…"
      onCancel={close}
      opened={opened}
      keepsSecret
      submit={async (field) => {
        const settings = read(kind, field, groups);
        await save(settings, field("password"));
        done(`Saved ${settings.name}. Test it now.`);
        close();
      }}
      explain={(err) => {
        if (/certificate|private key|wrong passwords|pause|domain's short name/.test(ConnectError.from(err).rawMessage)) unfold();
        return undefined;
      }}
    >
      <Choice
        label="Kind"
        name="kind"
        value={kind}
        onChange={(next) => setKind(next as DirectoryKind)}
        options={(Object.keys(kindNames) as DirectoryKind[]).map((value) => ({ value, label: kindNames[value] }))}
      />
      <TextField label="Name" name="name" placeholder="Example directory" autoFocus={!!draft} defaultValue={was?.name} maxLength={40} required />
      <LinesField
        label="Servers"
        name="servers"
        placeholder={"dc1.example.com\ndc2.example.com"}
        defaultValue={was?.servers.join("\n")}
        hint="One on each line, as it's called in its certificate."
        required
      />
      <SelectField label="Encryption" name="encryption" defaultValue={was?.startTls ? "starttls" : "tls"}>
        <option value="tls">From the start (LDAPS), on port 636</option>
        <option value="starttls">StartTLS, on port 389</option>
      </SelectField>
      <CodeField label="Service account" name="serviceAccount" placeholder={hints[kind].account} defaultValue={was?.serviceAccount} hint="It only needs to read." required />
      <NewSecretField
        label="Its password"
        name="password"
        hint={draft && !draft.secretLost ? "Empty keeps the one it has." : undefined}
        required={!draft || draft.secretLost}
      />
      <CodeField label="Where people are" name="base" placeholder={hints[kind].base} defaultValue={was?.base} required />
      <GroupRoles
        example={hints[kind].group}
        groups={groups}
        onChange={setGroups}
        hint={kind === "activeDirectory" ? undefined : "Only groups that list their people in the attribute member work."}
      />
      {/* A browser can't point at something that's folded away. */}
      <details className="more sign-in__more" ref={more} open={unusual} onInvalidCapture={unfold}>
        <summary>{kind === "activeDirectory" ? "Certificate, limits and domain" : "Certificate and limits"}</summary>
        <div className="sign-in__details">
          <CheckField label="It uses a private certificate authority" name="ownCa" defaultChecked={!!was?.ca} />
          <LinesField label="Certificate of the authority" name="ca" className="input input--code sign-in__ca" placeholder={"-----BEGIN CERTIFICATE-----"} defaultValue={was?.ca} />
          <div className="form__pair">
            <TextField label="Wrong passwords for an account" name="tries" type="number" min={1} max={usual.tries} defaultValue={was?.tries ?? usual.tries} hint="Fewer than lock it in the directory." required />
            <TextField label="Then wait this many minutes" name="quietMinutes" type="number" min={usual.quietMinutes} max={1440} defaultValue={was?.quietMinutes ?? usual.quietMinutes} hint="Longer than the directory remembers them." required />
          </div>
          {kind === "activeDirectory" && <CodeField label="Short name of the domain" name="domain" placeholder="EXAMPLE" defaultValue={was?.domain} maxLength={15} />}
        </div>
      </details>
    </Form>
  );
}

function read(kind: DirectoryKind, field: Fields, groups: GroupRow[]): DirectorySettings {
  return {
    groups: readGroups(groups),
    kind,
    name: field("name").trim(),
    servers: field("servers").split(/[\s,]+/).filter(Boolean),
    startTls: field("encryption") === "starttls",
    ca: field("ownCa") === "on" ? field("ca").trim() : "",
    serviceAccount: field("serviceAccount").trim(),
    base: field("base").trim(),
    domain: field("domain").trim(),
    tries: Number(field("tries")),
    quietMinutes: Number(field("quietMinutes")),
  };
}
