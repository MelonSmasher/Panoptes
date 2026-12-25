import { timestampDate } from "@bufbuild/protobuf/wkt";
import { createClient, type Transport } from "@connectrpc/connect";
import { Role as ApiRole, SessionService, type Identity as ApiIdentity, type Link as ApiLink, type Release as ApiRelease, type Session as ApiSession } from "../gen/panoptes/api/v1/session_pb";

/** Each may do what those before it may. A member is an editor on the pages: the server's word is older. */
export type Role = "viewer" | "member" | "admin";

export const roleNames: Record<Role, string> = { viewer: "Viewer", member: "Editor", admin: "Administrator" };

export interface Session {
  /** The name the user signs in with. */
  username: string;
  role: Role;
  organization: string;
  /** No other administrator can disable them, or give them another role or password. */
  owner: boolean;
  /** How they sign in, if it isn't with a password. Then they have none here. */
  link?: Link;
  /** The installation does without a search index, so nothing that takes one works. It's meant to be like that. */
  searchOff: boolean;
  /** What the installation runs. */
  version?: Version;
}

export interface Version {
  /** Such as v1.4.0. */
  name: string;
  /** Its commit, which only administrators get, and only if it's known. */
  revision?: string;
  /** When it was started last. */
  since: Date;
}

/** Signing in through a provider of single sign-on. */
export interface Link {
  /** Its address, such as https://login.example.com. */
  issuer: string;
  since: Date;
}

/** Who somebody is at the provider. All but its address and the ID there is what they chose themselves. Each can be empty. */
export interface Identity {
  issuer: string;
  username: string;
  name: string;
  email: string;
  /** The provider has checked that the address is theirs. */
  emailConfirmed: boolean;
}

/** Whether somebody may change what's said about devices, and share and track searches. The server is what refuses it. */
export const mayEdit = ({ role }: Pick<Session, "role">): boolean => role !== "viewer";

/** Who is signed in, and what it takes to be. */
export interface SessionState {
  /** Null if nobody is signed in. */
  session: Session | null;
  /** Set on a new installation, which has no users yet. */
  setupNeeded: boolean;
  /** What the provider of single sign-on is called, if there's one. */
  provider?: string;
  /** Those that people sign in with by typing their name and password from there here, such as Active Directory. */
  directories?: Directory[];
}

export interface Directory {
  id: string;
  name: string;
  /** As in a link. */
  issuer: string;
}

export interface NewInstallation {
  /** The code in the server's log. */
  code: string;
  organization: string;
  username: string;
  password: string;
}

/** The part of the server that signs people in. The session is in a cookie the app can't read. */
export interface Auth {
  state(signal?: AbortSignal): Promise<SessionState>;
  /** Rejects with the code Unauthenticated if the name or the password is wrong. */
  signIn(username: string, password: string): Promise<Session>;
  /** The same with a name and a password from a directory. Without a session, the result says why, in a word: see results. */
  signInWithDirectory(directory: string, username: string, password: string): Promise<Session | string>;
  /** Creates the first user, and signs them in. It works once. */
  setUp(installation: NewInstallation): Promise<Session>;
  signOut(): Promise<void>;
  /** Ends all of the user's sessions, this one too. */
  signOutEverywhere(): Promise<void>;
  /**
   * Ends the user's other sessions. Rejects with the code PermissionDenied if the current
   * password is wrong.
   */
  changePassword(current: string, next: string): Promise<void>;
  /** Says that it's still the user who's there. Rejects with the code PermissionDenied if the password is wrong. */
  confirm(password: string): Promise<void>;
  /** The same for somebody without a password here: returns where to sign in once more. The browser comes back to a path here with result= added. */
  startConfirm(returnTo: string): Promise<string>;

  /** Returns where to send the browser to sign in through the provider. It comes back to a path here, or to /sign-in?result= if that didn't work. */
  startSignIn(returnTo: string): Promise<string>;
  /** The same for whoever is signed in and wants to sign in like that from now on. It comes back to /settings/account?result=. */
  startLink(password: string): Promise<string>;
  /** Links whoever is signed in to an account in a directory, and returns a result. As link, there's a question to answer. */
  startDirectoryLink(current: string, directory: string, username: string, password: string): Promise<string>;
  /** Who came back from there, if somebody did in the last ten minutes. */
  pendingLink(signal?: AbortSignal): Promise<Identity | undefined>;
  /** From now on, whoever that is at the provider is this user here. The password is gone then. */
  confirmLink(): Promise<void>;
  cancelLink(): Promise<void>;
}

/** The shortest password the server takes. */
export const shortestPassword = 12;

export function serverAuth(transport: Transport): Auth {
  const client = createClient(SessionService, transport);
  return {
    async state(signal) {
      const { session, setupNeeded, singleSignOn, providers } = await client.getSession({}, { signal });
      const directories = providers.filter((p) => p.directory).map(({ providerId, name, issuer }) => ({ id: providerId, name, issuer }));
      return { session: session ? read(session) : null, setupNeeded, provider: singleSignOn?.name, directories: directories.length > 0 ? directories : undefined };
    },
    signIn: async (username, password) => read((await client.signIn({ username, password })).session),
    async signInWithDirectory(providerId, username, password) {
      const { result } = await client.signInWithDirectory({ providerId, username, password });
      if (result) return result;
      const { session } = await client.getSession({});
      // The browser has thrown the cookie away, as it does without encryption.
      return session ? read(session) : "failed";
    },
    setUp: async (installation) => read((await client.setUp(installation)).session),
    async signOut() {
      await client.signOut({});
    },
    async signOutEverywhere() {
      await client.signOutEverywhere({});
    },
    async changePassword(currentPassword, newPassword) {
      await client.changePassword({ currentPassword, newPassword });
    },
    async confirm(currentPassword) {
      await client.confirm({ currentPassword });
    },
    startConfirm: async (returnTo) => (await client.startConfirm({ returnTo })).url,
    startSignIn: async (returnTo) => (await client.startSignIn({ returnTo })).url,
    startLink: async (currentPassword) => (await client.startLink({ currentPassword })).url,
    startDirectoryLink: async (currentPassword, providerId, username, password) => (await client.startDirectoryLink({ currentPassword, providerId, username, password })).result,
    async pendingLink(signal) {
      const { identity } = await client.getPendingLink({}, { signal });
      return identity && readIdentity(identity);
    },
    async confirmLink() {
      await client.confirmLink({});
    },
    async cancelLink() {
      await client.cancelLink({});
    },
  };
}

function read(session?: ApiSession): Session {
  return {
    username: session?.username ?? "",
    role: readRole(session?.role),
    organization: session?.organization ?? "",
    owner: session?.owner ?? false,
    link: readLink(session?.link),
    searchOff: session?.searchOff ?? false,
    version: readVersion(session?.release),
  };
}

const readVersion = (release?: ApiRelease): Version | undefined =>
  release?.startedAt && { name: release.version, revision: release.revision || undefined, since: timestampDate(release.startedAt) };

export const readLink = (link?: ApiLink): Link | undefined => link && { issuer: link.issuer, since: link.linkedAt ? timestampDate(link.linkedAt) : new Date(0) };

export const readIdentity = ({ issuer, username, name, email, emailConfirmed }: ApiIdentity): Identity => ({ issuer, username, name, email, emailConfirmed });

/** The host of a provider's address, which is what people know it by. */
/** What to call where somebody signs in. A directory has no address, and only a name while it's on. */
export const placeOf = (issuer: string, directories: Directory[] = []): string =>
  directories.find((d) => d.issuer === issuer)?.name ?? (issuer.startsWith("ldap:") ? "a directory that's turned off" : hostOf(issuer));

export const hostOf = (issuer: string): string => (URL.canParse(issuer) ? new URL(issuer).host : issuer);

/** A role that this app doesn't know is from a newer server. It gets the least, and the server says the rest. */
export const readRole = (role?: ApiRole): Role => (role === ApiRole.ADMIN ? "admin" : role === ApiRole.MEMBER ? "member" : "viewer");
