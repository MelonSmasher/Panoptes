import type { Role } from "../../../auth/auth";

/** How people can sign in, apart from their passwords. Whatever isn't in the files on the host is a draft, through which nobody can sign in. */
export interface SignInApi extends DirectoryApi {
  signIn(signal?: AbortSignal): Promise<SignInSettings>;
  createSignInDraft(settings: WaySettings, password: string): Promise<SignInDraft>;
  /** Without a password, it keeps the one it has. It fails if somebody else has changed the draft since that revision. */
  updateSignInDraft(id: string, revision: number, settings: WaySettings, password?: string): Promise<SignInDraft>;
  /** Fails like updateSignInDraft if it has changed. */
  deleteSignInDraft(id: string, revision: number): Promise<void>;
  /** With somebody's name and password in the directory, it signs them in there too, without a session here. */
  testSignInDraft(id: string, revision: number, somebody?: { username: string; password: string }): Promise<{ steps: TestStep[]; draft: SignInDraft }>;
  /** For a provider that has just passed that test: returns where to send a window, so that somebody signs in there. What comes of it is in the draft's lastTest. */
  startSignInTest(id: string, revision: number): Promise<string>;
}

export interface DirectoryApi {
  /** Has people sign in as a draft says, which is gone then. It takes a test from the last hour. */
  turnOnDirectory(draftId: string, revision: number): Promise<OwnDirectory>;
  /** Makes a draft of a directory as it is. */
  editDirectory(id: string): Promise<SignInDraft>;
  /** Ends the sessions of its people, and can have their keys pause until it's on again and says that they're still there. */
  turnOffDirectory(id: string, pauseKeys: boolean): Promise<void>;
  /** Fails while anybody is linked to it. */
  removeDirectory(id: string): Promise<void>;
}

/** One that people sign in with, or did: a directory, or a provider of single sign-on. */
export interface OwnDirectory {
  id: string;
  settings: WaySettings;
  /** Where a provider sends people back to. */
  returnAddress?: string;
  on: boolean;
  /** How many people sign in through it. */
  people: number;
  /** How many keys and open tokens these have made that work. */
  keys: number;
  asked?: Date;
  /** Since when it hasn't said about everybody whether they're still there. */
  unaskedSince?: Date;
  /** It has refused the service account, and isn't used again until then. */
  waitsUntil?: Date;
  /** The server can't read its secret any more, so nobody can sign in through it. */
  secretLost?: boolean;
}

export interface SignInSettings {
  /** The provider of single sign-on that's set up in files on the host. */
  fromFiles?: { name: string; issuer: string; returnAddress: string };
  drafts: SignInDraft[];
  directories: OwnDirectory[];
}

export interface SignInDraft {
  id: string;
  revision: number;
  settings: WaySettings;
  /** Where a provider has to send people back to. Somebody has to enter it there. */
  returnAddress?: string;
  /** What the last test of a provider has shown. */
  lastTest: TestStep[];
  updated: Date;
  /** What came of the last test of just these settings. */
  tested?: { at: Date; passed: boolean; signedIn: boolean };
  /** The directory that it would take the place of. */
  directory?: string;
  /** How many people have their role by a group of that directory. */
  byGroup: number;
  /** How many of these stop being administrators right away with this draft, and whether you're one of them. */
  loseAdmin: number;
  youLoseAdmin: boolean;
  /** How many people sign in at this provider with another client ID now. Some providers would call them something else then. */
  otherClient: number;
  /** The server can't read its secret any more. Somebody has to enter it again. */
  secretLost?: boolean;
}

export type WaySettings = DirectorySettings | ProviderSettings;
export type Directory = OwnDirectory & { settings: DirectorySettings };
export type DirectoryDraft = SignInDraft & { settings: DirectorySettings };
export type Provider = OwnDirectory & { settings: ProviderSettings };
export type ProviderDraft = SignInDraft & { settings: ProviderSettings };

export const ofProvider = <T extends { settings: WaySettings }>(one: T): one is T & { settings: ProviderSettings } => one.settings.kind === "oidc";
export const ofDirectory = <T extends { settings: WaySettings }>(one: T): one is T & { settings: DirectorySettings } => !ofProvider(one);

export type Preset = "entra" | "google" | "okta" | "keycloak" | "authentik" | "adfs" | "other";

/** One of single sign-on, with OpenID Connect. */
export interface ProviderSettings {
  kind: "oidc";
  name: string;
  preset: Preset;
  issuer: string;
  clientId: string;
  /** Others that it has some of its addresses on. */
  hosts: string[];
  /** What to ask for besides openid, profile and email. */
  scopes: string[];
  /** What in its ID token has somebody's groups. */
  groupsClaim: string;
  /** Only people from there come in. */
  domain: string;
  groups: GroupRole[];
  /** The last day on which the client's secret works, such as 2027-12-24, if somebody has said so. */
  secretEnds: string;
}

export type DirectoryKind = "activeDirectory" | "openldap" | "freeipa";

export interface DirectorySettings {
  name: string;
  kind: DirectoryKind;
  servers: string[];
  startTls: boolean;
  ca: string;
  serviceAccount: string;
  base: string;
  domain: string;
  /** How many wrong passwords an account can have here, and for how many minutes it then has to be quiet. */
  tries: number;
  quietMinutes: number;
  /** Whoever is in one of these has a role by that. */
  groups: GroupRole[];
}

export interface GroupRole {
  /** What the directory calls it for good. A test finds that out. It has to go once another group is meant. */
  id?: string;
  name: string;
  role: Role;
  /** Whether whoever manages the group may decide who's an administrator here. Without it, one with that role gives none. */
  administrators: boolean;
}

/** What the limits on wrong passwords are if nobody has set any. They can only be stricter. */
export const usual = { tries: 3, quietMinutes: 31, groups: [] as GroupRole[] };

export interface TestStep {
  name: string;
  outcome: "good" | "warning" | "failed";
  text: string;
}
