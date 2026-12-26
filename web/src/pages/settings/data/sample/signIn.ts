import { Code, ConnectError } from "@connectrpc/connect";
import { campus as own } from "../../../../auth/sample";
import { ofProvider, usual, type DirectorySettings, type ProviderSettings, type OwnDirectory, type SignInApi, type SignInDraft, type TestStep, type WaySettings } from "../signIn";

/** Nobody loses anything by most drafts. */
const nobody = { byGroup: 0, loseAdmin: 0, youLoseAdmin: false, otherClient: 0, lastTest: [] };

const returnTo = (id: string) => `https://panoptes.example.com/api/v1/sign-on/return/${id}`;

/** A day so many days from now, as the server writes it. */
const dayIn = (now: number, days: number) => new Date(now + days * 86_400_000).toISOString().slice(0, 10);

const refuse = (message: string, code = Code.InvalidArgument) => new ConnectError(message, code);

/** Directories to try the page with. The one called "Old campus" can't be reached, and the one that works has a warning. */
export function sampleSignIn({ now, empty, newId }: { now: number; empty: boolean; newId(kind: string): string }): SignInApi {
  const campus: DirectorySettings = {
    ...usual, name: own.name, kind: "activeDirectory", servers: ["dc1.fernwood.example", "dc2.fernwood.example"], startTls: false, ca: "", domain: "FERNWOOD",
    serviceAccount: "CN=Panoptes,OU=Services,DC=fernwood,DC=example", base: "OU=Staff,DC=fernwood,DC=example",
    groups: [
      { id: "S-1-5-21-1-2-3-1104", name: "IT", role: "admin", administrators: true },
      { id: "S-1-5-21-1-2-3-1105", name: "Help desk", role: "member", administrators: false },
    ],
  };
  const company: ProviderSettings = {
    kind: "oidc", name: "Fernwood ID", preset: "entra", issuer: "https://login.microsoftonline.com/7f2c1f0e-0000-4000-8000-000000000001/v2.0", clientId: "2b6d9c1a-0000-4000-8000-000000000002", hosts: [], scopes: [], groupsClaim: "roles", domain: "", secretEnds: dayIn(now, 214),
    groups: [{ id: "Panoptes.Admin", name: "Panoptes.Admin", role: "admin", administrators: true }, { id: "Panoptes.Viewer", name: "Panoptes.Viewer", role: "viewer", administrators: false }],
  };
  let drafts: SignInDraft[] = empty
    ? []
    : [
        { ...nobody, byGroup: 14, id: "draft_1", revision: 3, directory: own.id, settings: { ...campus, name: "Fernwood, with a third server", servers: [...campus.servers, "dc3.fernwood.example"] }, updated: new Date(now - 26 * 60_000), tested: { at: new Date(now - 25 * 60_000), passed: true, signedIn: true } },
        {
          ...nobody, id: "draft_2", revision: 1, updated: new Date(now - 3 * 86_400_000),
          settings: { ...usual, name: "Old campus", kind: "openldap", servers: ["ldap.old.example"], startTls: true, ca: "", domain: "", serviceAccount: "cn=reader,dc=old,dc=example", base: "ou=people,dc=old,dc=example" },
        },
        {
          ...nobody, id: "draft_3", revision: 1, updated: new Date(now - 9 * 60_000), returnAddress: returnTo("provider_2"),
          settings: { ...company, name: "Partner login", preset: "keycloak", issuer: "https://login.partner.example/realms/shared", clientId: "panoptes", groupsClaim: "groups", secretEnds: "", groups: [{ id: "it-admins", name: "it-admins", role: "admin", administrators: false }] },
        },
      ];
  let directories: OwnDirectory[] = empty ? [] : [{ id: own.id, settings: campus, on: true, people: 14, keys: 3, asked: new Date(now - 6 * 60_000) }, { id: "provider_1", settings: company, returnAddress: returnTo("provider_1"), on: true, people: 6, keys: 2 }];
  const directory = (id: string) => {
    const found = directories.find((d) => d.id === id);
    if (!found) throw refuse("there's no such directory any more", Code.NotFound);
    return found;
  };
  const change = (one: OwnDirectory) => {
    directories = [...directories.filter((d) => d.id !== one.id), one];
    return one;
  };
  const find = (id: string) => {
    const draft = drafts.find((d) => d.id === id);
    if (!draft) throw refuse("there's no such draft any more", Code.NotFound);
    return draft;
  };
  const current = (id: string, revision: number) => {
    const draft = find(id);
    if (draft.revision !== revision) throw refuse("somebody has changed this draft in the meantime; look at it again", Code.Aborted);
    return draft;
  };
  const put = (draft: SignInDraft) => {
    drafts = [...drafts.filter((d) => d.id !== draft.id), draft].sort((a, b) => a.settings.name.localeCompare(b.settings.name));
    return draft;
  };
  const free = (settings: WaySettings, id?: string) => {
    if (drafts.some((d) => d.id !== id && d.settings.name.toLowerCase() === settings.name.toLowerCase())) throw refuse("another draft has that name", Code.AlreadyExists);
  };
  return {
    signIn: async () => ({
      fromFiles: empty ? undefined : { name: "Example Login", issuer: "https://login.example.com/realms/fernwood", returnAddress: "https://panoptes.example.com/api/v1/sign-on/return" },
      drafts,
      directories,
    }),
    async createSignInDraft(settings, password) {
      free(settings);
      if (!password) throw refuse(settings.kind === "oidc" ? "the client needs its secret" : "the service account needs its password");
      const provider = settings.kind === "oidc" ? { returnAddress: returnTo(newId("provider")) } : {};
      return put({ ...nobody, ...provider, id: newId("draft"), revision: 1, settings, updated: new Date() });
    },
    async updateSignInDraft(id, revision, settings, password) {
      const old = current(id, revision);
      free(settings, id);
      if (password && settings.kind === "oidc" && settings.secretEnds && settings.secretEnds < dayIn(Date.now(), -0.5)) throw refuse(`a secret that ended on ${settings.secretEnds} doesn't work any more; say when the new one ends`);
      if (moved(old.settings, settings) && !password) throw refuse(settings.kind === "oidc" ? "with another address, client ID or host, enter the client's secret again" : "with another server, encryption, authority or service account, enter its password again");
      return put({ ...nobody, byGroup: old.byGroup, returnAddress: old.returnAddress, id, directory: old.directory, revision: revision + 1, settings, updated: new Date() });
    },
    async deleteSignInDraft(id, revision) {
      current(id, revision);
      drafts = drafts.filter((d) => d.id !== id);
    },
    async turnOnDirectory(id, revision) {
      const draft = current(id, revision);
      if (!draft.tested?.signedIn) throw refuse("test it first, and sign in as somebody while you do", Code.FailedPrecondition);
      drafts = drafts.filter((d) => d.id !== id);
      return change({ ...(draft.directory ? directory(draft.directory) : { id: newId("directory"), people: 0, keys: 0, returnAddress: draft.returnAddress }), settings: draft.settings, on: true });
    },
    async editDirectory(id) {
      const { settings, returnAddress } = directory(id);
      free(settings);
      return put({ ...nobody, byGroup: 14, returnAddress, id: newId("draft"), revision: 1, directory: id, settings, updated: new Date() });
    },
    async turnOffDirectory(id, pauseKeys) {
      const one = directory(id);
      change({ ...one, on: false, keys: pauseKeys ? 0 : one.keys });
    },
    async removeDirectory(id) {
      const { people } = directory(id);
      if (people > 0) throw refuse(`${people} people are still linked to it; give them passwords first, under People`, Code.FailedPrecondition);
      directories = directories.filter((d) => d.id !== id);
    },
    async testSignInDraft(id, revision, somebody) {
      const draft = current(id, revision);
      if (ofProvider(draft)) {
        const lastTest = answers(draft.settings);
        return { steps: lastTest, draft: put({ ...draft, lastTest, tested: { at: new Date(), passed: true, signedIn: false } }) };
      }
      if (draft.settings.kind === "oidc") throw refuse("that's no directory");
      const steps = draft.settings.name === "Old campus" ? unreachable(draft.settings) : works(draft.settings, somebody?.username);
      const passed = !steps.some((s) => s.outcome === "failed");
      return { steps, draft: put({ ...draft, tested: { at: new Date(), passed, signedIn: passed && (!!somebody?.username || !!draft.tested?.signedIn) } }) };
    },
    async startSignInTest(id, revision) {
      const draft = current(id, revision);
      if (!ofProvider(draft) || !draft.tested?.passed) throw refuse("test first whether the provider answers", Code.FailedPrecondition);
      // Nobody has to sign in there: the window comes straight back.
      put({ ...draft, lastTest: [...answers(draft.settings), ...cameBack(draft.settings)], tested: { at: new Date(), passed: true, signedIn: true } });
      return "/settings/sign-in?result=tested";
    },
  };
}

/** Whether a password or a secret would go somewhere else. */
function moved(old: WaySettings, now: WaySettings): boolean {
  if (old.kind === "oidc" || now.kind === "oidc") return old.kind !== "oidc" || now.kind !== "oidc" || now.issuer !== old.issuer || now.clientId !== old.clientId || now.hosts.some((h) => !old.hosts.includes(h));
  return now.servers.some((s) => !old.servers.includes(s)) || now.startTls !== old.startTls || now.ca !== old.ca || now.serviceAccount !== old.serviceAccount;
}

const answers = ({ issuer }: ProviderSettings): TestStep[] => [{ name: `Ask ${new URL(issuer).host} about itself`, outcome: "good", text: "It answers, and it's the one that it should be." }];

const cameBack = ({ groups, groupsClaim }: ProviderSettings, gives = groups.find((g) => g.role !== "admin" || g.administrators)): TestStep[] => [
  { name: "Sign you in there", outcome: "good", text: "It works. The provider says that this is Robin Fern, r.fern@fernwood.example. Nobody was signed in here by that." },
  groups[0]
    ? gives
      ? { name: "Look which groups you're in", outcome: "good", text: `You'd be ${{ viewer: "a viewer", member: "an editor", admin: "an administrator" }[gives.role]}, because of ${gives.name}. The provider names ${gives.name}, staff.` }
      : { name: "Look which groups you're in", outcome: "warning", text: `You're in none that gives a role. Somebody like that waits until an administrator lets them in. The provider names ${groups[0].name}, staff.` }
    : { name: "Look which groups you're in", outcome: "good", text: `These settings don't ask. Your ID token has these claims: aud, auth_time, email, exp, ${groupsClaim || "groups"}, iat, iss, name, sub.` },
  { name: "Ask you again who you are", outcome: "warning", text: "It has let you through without asking, or doesn't say when you signed in (auth_time). Then people who sign in like this can't confirm changes that need it, such as making a key." },
];

const unreachable = ({ servers }: DirectorySettings): TestStep[] =>
  servers.map((server) => ({ name: `Connect to ${server}`, outcome: "failed", text: "Nothing answers there within two seconds. Look at the name and the port, and whether a firewall is in between." }));

const works = ({ servers, groups }: DirectorySettings, username?: string): TestStep[] => [
  ...servers.map((server, i): TestStep =>
    i === 1
      ? { name: `Connect to ${server}`, outcome: "warning", text: "Its certificate is for another name. Enter the server as it's called in there." }
      : { name: `Connect to ${server}`, outcome: "good", text: "It answers, and the connection is encrypted." },
  ),
  { name: "Sign the service account in", outcome: "good", text: "Its name and password are right." },
  { name: "Tell which directory it is", outcome: "good", text: "It has a permanent ID, which Panoptes remembers." },
  { name: "Find people below the base", outcome: "good", text: "It sees people. Panoptes looked at the first 20." },
  { name: "Read who is disabled", outcome: "good", text: "It can tell." },
  { name: "Read when passwords were changed", outcome: "good", text: "It can tell." },
  { name: "Compare the limits on wrong passwords", outcome: "good", text: "Panoptes stops after 3 for an account, until there was none for 31 minutes. This domain locks an account after 10 in 15 minutes. Rules for single people can be stricter, and don't show here." },
  ...groups.map((g): TestStep => ({ name: `Find the group ${g.name}`, outcome: "good", text: `Whoever is in it is ${{ viewer: "a viewer", member: "an editor", admin: "an administrator" }[g.role]}.` })),
  ...(username ? [{ name: "Sign somebody in", outcome: "good" as const, text: `It works. The directory says that this is Robin Fern, ${username}@fernwood.example. Nobody was signed in here by that.` }] : []),
  ...(username && groups[0] ? [{ name: "Look which groups they're in", outcome: "good" as const, text: `They'd be an administrator, because of the group ${groups[0].name}.` }] : []),
];
