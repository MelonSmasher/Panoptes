import { failing } from "../api/failing";
import type { Auth, Directory, Identity, Link, Session } from "./auth";

const key = "panoptes.sample-session";
/** Who's signed in from the start, for a demo that opens without asking. Whoever signs out does get the page for signing in. */
const already: string | undefined = import.meta.env.VITE_SAMPLE_USER;
const signedIn = () => sessionStorage.getItem(key) ?? already;
const linkKey = "panoptes.sample-link";
const issuer = "https://login.example.com";

/** The one that's on in the sample's settings. */
export const campus: Directory = { id: "directory_1", name: "Fernwood directory", issuer: "ldap:5a80c06f-d3bd-4131-b2f3-9856b58b267c" };

const started = new Date(Date.now() - 26 * 3_600_000);

const link = (): Link => ({ issuer, since: new Date(Date.now() - 40 * 86_400_000) });

/**
 * One of the sample's users is an editor, and one is a viewer, who signs in through the provider. Anyone else is an administrator.
 * Signing in as "nosearch" shows what an installation looks like that does without a search index.
 */
const read = (username: string): Session => ({
  username,
  role: username === "robin" ? "member" : username.startsWith("kit") ? "viewer" : "admin",
  organization: "Fernwood",
  owner: username === "sam",
  searchOff: username === "nosearch",
  version: { name: "v1.4.0", revision: username === "robin" || username.startsWith("kit") ? undefined : "4f1c2d9be07a5c3318e6d2f49b0a7c51e8d3f620", since: started },
  link: username.startsWith("kit") || sessionStorage.getItem(linkKey) === username ? link() : undefined,
});

function enter(username: string): Session {
  sessionStorage.setItem(key, username);
  return read(username);
}

/** Signing in to the sample as "new" shows what an installation looks like that has nothing yet. */
export const sampleIsNew = () => ["new", "every-new"].includes(sessionStorage.getItem(key) ?? "");

/** As "every", it can try every TCP port, which this version doesn't do yet. As "every-new", there's nothing else yet. */
export const sampleTriesEveryPort = () => sessionStorage.getItem(key)?.startsWith("every") ?? false;

/** As "full", it has many sites, long lists, and a device with everything that's too long. */
export const sampleIsFull = () => sessionStorage.getItem(key) === "full";

/** As "byhand", every switch was set up by hand, and nobody has named a network where they're managed. As "byhand-one", all with one login. */
export const sampleIsByHand = () => {
  const who = sessionStorage.getItem(key);
  return who === "byhand-one" ? "one" : who === "byhand";
};

/** As "broken", nothing answers but the sign-in. */
export const sampled = <T extends object>(api: T): T => (sessionStorage.getItem(key) === "broken" ? failing(api) : api);

let pending: Identity | undefined;

/** Goes with the sample devices. It accepts any name and password. Its provider asks nothing, and leads straight back. */
export const sampleAuth: Auth = {
  async state() {
    const username = signedIn();
    return { session: username ? read(username) : null, setupNeeded: false, provider: "Example ID", directories: [campus] };
  },
  signIn: async (username) => enter(username),
  signInWithDirectory: async (_, username) => (username === "stranger" ? "waiting" : enter(username)),
  setUp: async ({ username }) => enter(username),
  async signOut() {
    sessionStorage.setItem(key, "");
  },
  async signOutEverywhere() {
    sessionStorage.setItem(key, "");
  },
  async changePassword() {},
  async confirm() {},
  startConfirm: async (returnTo) => `${returnTo}&result=confirmed`,
  async startSignIn(returnTo) {
    enter("kit");
    return returnTo;
  },
  async startLink() {
    // The page loads anew on the way back, so it's remembered there.
    sessionStorage.setItem(`${linkKey}-pending`, "1");
    return "/settings/account?result=link";
  },
  async startDirectoryLink(_current, _directory, username) {
    pending = { issuer: campus.issuer, username, name: "Robin Fern", email: "robin@example.com", emailConfirmed: false };
    return "link";
  },
  async pendingLink() {
    if (sessionStorage.getItem(`${linkKey}-pending`)) pending = { issuer, username: "r.fern", name: "Robin Fern", email: "robin@example.com", emailConfirmed: true };
    return pending;
  },
  async confirmLink() {
    sessionStorage.setItem(linkKey, signedIn() ?? "");
    await sampleAuth.cancelLink();
  },
  async cancelLink() {
    pending = undefined;
    sessionStorage.removeItem(`${linkKey}-pending`);
  },
};
