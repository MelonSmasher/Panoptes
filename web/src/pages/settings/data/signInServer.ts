import { timestampDate, type Timestamp } from "@bufbuild/protobuf/wkt";
import { createClient, type Transport } from "@connectrpc/connect";
import {
  LdapSettings_Kind as Kind,
  OidcSettings_Preset as ApiPreset,
  SignInSettingsService,
  SignInTestStep_Outcome as Outcome,
  type Directory as ApiDirectory,
  type SignInDraft as ApiDraft,
  type LdapGroup,
  type SignInDraftSettings as ApiSettings,
  type SignInTestStep,
} from "../../../gen/panoptes/api/v1/sign_in_pb";
import { Role as ApiRole } from "../../../gen/panoptes/api/v1/session_pb";
import { readRole } from "../../../auth/auth";
import { usual, type DirectoryKind, type GroupRole, type OwnDirectory, type Preset, type SignInApi, type SignInDraft, type TestStep, type WaySettings } from "./signIn";

const kinds: Record<DirectoryKind, Kind> = { activeDirectory: Kind.ACTIVE_DIRECTORY, openldap: Kind.OPENLDAP, freeipa: Kind.FREEIPA };
const presets: Record<Preset, ApiPreset> = {
  entra: ApiPreset.ENTRA, google: ApiPreset.GOOGLE, okta: ApiPreset.OKTA, keycloak: ApiPreset.KEYCLOAK, authentik: ApiPreset.AUTHENTIK, adfs: ApiPreset.ADFS, other: ApiPreset.OTHER,
};

export function signInServer(transport: Transport): SignInApi {
  const service = createClient(SignInSettingsService, transport);
  return {
    async signIn(signal) {
      const { fromFiles, drafts, directories } = await service.getSignInSettings({}, { signal });
      return { fromFiles: fromFiles && { name: fromFiles.name, issuer: fromFiles.issuer, returnAddress: fromFiles.returnAddress }, drafts: drafts.map(read), directories: directories.map(readDirectory) };
    },
    createSignInDraft: async (settings, secret) => read((await service.createSignInDraft({ settings: write(settings), secret })).draft),
    updateSignInDraft: async (draftId, revision, settings, secret) =>
      read((await service.updateSignInDraft({ draftId, revision: BigInt(revision), settings: write(settings), secret })).draft),
    async deleteSignInDraft(draftId, revision) {
      await service.deleteSignInDraft({ draftId, revision: BigInt(revision) });
    },
    async testSignInDraft(draftId, revision, somebody) {
      const { steps, draft } = await service.testSignInDraft({ draftId, revision: BigInt(revision), ...somebody });
      return { steps: steps.map(readStep), draft: read(draft) };
    },
    startSignInTest: async (draftId, revision) => (await service.startSignInTest({ draftId, revision: BigInt(revision) })).url,
    turnOnDirectory: async (draftId, revision) => readDirectory((await service.turnOnDirectory({ draftId, revision: BigInt(revision) })).directory),
    editDirectory: async (directoryId) => read((await service.editDirectory({ directoryId })).draft),
    async turnOffDirectory(directoryId, pauseKeys) {
      await service.turnOffDirectory({ directoryId, pauseKeys });
    },
    async removeDirectory(directoryId) {
      await service.removeDirectory({ directoryId });
    },
  };
}

/** One that this page doesn't know mustn't look like a good one. */
const readOutcome = (outcome: Outcome): TestStep["outcome"] => (outcome === Outcome.GOOD ? "good" : outcome === Outcome.WARNING ? "warning" : "failed");
const readStep = ({ name, outcome, text }: SignInTestStep): TestStep => ({ name, text, outcome: readOutcome(outcome) });

const roles = { viewer: ApiRole.VIEWER, member: ApiRole.MEMBER, admin: ApiRole.ADMIN };

const writeGroups = (groups: GroupRole[]) => groups.map((g) => ({ name: g.name, groupId: g.id ?? "", role: roles[g.role], administrators: g.administrators }));
const readGroups = (groups: LdapGroup[]) => groups.map((g): GroupRole => ({ id: g.groupId || undefined, name: g.name, role: readRole(g.role), administrators: g.administrators }));

function write(settings: WaySettings) {
  if (settings.kind === "oidc") {
    const { name, preset, issuer, clientId, hosts, scopes, groupsClaim, domain, groups, secretEnds } = settings;
    return { name, kind: { case: "oidc" as const, value: { preset: presets[preset], issuer, clientId, hosts, scopes, groupsClaim, domain, groups: writeGroups(groups), secretEnds } } };
  }
  const { name, kind, servers, startTls, ca, serviceAccount, base, domain, tries, quietMinutes, groups } = settings;
  return { name, kind: { case: "ldap" as const, value: { directory: kinds[kind], servers, startTls, ca, serviceAccount, base, domain, tries, quietMinutes, groups: writeGroups(groups) } } };
}

function readSettings(settings?: ApiSettings): WaySettings {
  if (settings?.kind.case === "oidc") {
    const { preset, issuer, clientId, hosts, scopes, groupsClaim, domain, groups, secretEnds } = settings.kind.value;
    return { kind: "oidc", name: settings.name, preset: (Object.keys(presets) as Preset[]).find((p) => presets[p] === preset) ?? "other", issuer, clientId, hosts, scopes, groupsClaim, domain, groups: readGroups(groups), secretEnds };
  }
  if (settings?.kind.case !== "ldap") throw new Error("The server left out some settings, or they have a kind that this page doesn't know.");
  const { directory, servers, startTls, ca, serviceAccount, base, domain, tries, quietMinutes, groups } = settings.kind.value;
  const kind = (Object.keys(kinds) as DirectoryKind[]).find((k) => kinds[k] === directory) ?? "openldap";
  return { name: settings.name, kind, servers, startTls, ca, serviceAccount, base, domain, tries: tries || usual.tries, quietMinutes: quietMinutes || usual.quietMinutes, groups: readGroups(groups) };
}

function readDirectory(d?: ApiDirectory): OwnDirectory {
  if (!d) throw new Error("The server left out a directory.");
  return { id: d.directoryId, settings: readSettings(d.settings), returnAddress: d.returnAddress || undefined, on: d.on, people: d.people, keys: d.keys, asked: maybe(d.askedAt), unaskedSince: maybe(d.unaskedSince), waitsUntil: maybe(d.waitsUntil), secretLost: d.secretLost || undefined };
}

const maybe = (at?: Timestamp) => at && timestampDate(at);

function read(draft?: ApiDraft): SignInDraft {
  if (!draft) throw new Error("The server left out a draft.");
  return {
    id: draft.draftId,
    revision: Number(draft.revision),
    settings: readSettings(draft.settings),
    returnAddress: draft.returnAddress || undefined,
    lastTest: draft.lastTest.map(readStep),
    directory: draft.directoryId || undefined,
    byGroup: draft.byGroup,
    loseAdmin: draft.loseAdmin,
    youLoseAdmin: draft.youLoseAdmin,
    otherClient: draft.otherClient,
    secretLost: draft.secretLost || undefined,
    updated: draft.updatedAt ? timestampDate(draft.updatedAt) : new Date(0),
    tested: draft.testedAt && { at: timestampDate(draft.testedAt), passed: draft.passed, signedIn: draft.signedIn },
  };
}
