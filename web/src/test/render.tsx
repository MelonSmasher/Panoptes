import { createRouterTransport, type Transport } from "@connectrpc/connect";
import { act, cleanup, configure, render } from "@testing-library/react";
import { createMemoryRouter } from "react-router";
import { afterEach, vi } from "vitest";
import { confirming, questions } from "../api/confirming";
import { App, createQueryClient } from "../App";
import type { Auth, Identity, Session, Directory } from "../auth/auth";
import { NotificationService } from "../gen/panoptes/api/v1/notification_pb";
import type { Services } from "../services";
import type { Page } from "../shell/pages";
import { routes } from "../shell/router";

// The first page of a file takes a while on a busy machine. Waiting costs nothing once it's there.
// A test gets longer than that, so that its error says which element is missing.
configure({ asyncUtilTimeout: 5000 });
vi.setConfig({ testTimeout: 15_000 });

// jsdom has no layout, so it can't scroll.
window.scrollTo = () => {};
// It can't show a dialog either. A browser also moves the focus, and closes one with Escape.
HTMLDialogElement.prototype.showModal ??= function (this: HTMLDialogElement) {
  this.open = true;
};
HTMLDialogElement.prototype.close ??= function (this: HTMLDialogElement) {
  this.open = false;
  this.dispatchEvent(new Event("close"));
};

afterEach(cleanup);

interface FakeAuth {
  /** Who is signed in at first. An administrator, unless it says something else. */
  signedIn?: Partial<Session>;
  /** Makes a new installation, whose setup code is "right". */
  setupNeeded?: boolean;
  /** What the password "wrong" fails with, and any wrong setup code. */
  refusal?: unknown;
  /** What the provider of single sign-on is called, if there's one. */
  directories?: Directory[];
  provider?: string;
  /** Who has just come back from there. */
  pending?: Identity;
}

const sam: Session = { username: "sam", role: "admin", organization: "Fernwood", owner: false, searchOff: false };

/** An Auth that remembers who signed in. */
export function fakeAuth({ signedIn, setupNeeded = false, refusal, provider, directories, pending }: FakeAuth = {}): Auth {
  let session: Session | null = signedIn ? { ...sam, ...signedIn } : null;
  return {
    state: async () => ({ session, setupNeeded: setupNeeded && !session, provider, directories }),
    async signIn(username, password) {
      if (password === "wrong") throw refusal;
      return (session = { ...sam, username });
    },
    async signInWithDirectory(_, username, password) {
      if (password === "wrong") throw refusal;
      if (username === "stranger") return "waiting";
      return (session = { ...sam, username });
    },
    async setUp({ code, username }) {
      if (code !== "right") throw refusal;
      return (session = { ...sam, username });
    },
    async signOut() {
      session = null;
    },
    async signOutEverywhere() {
      session = null;
    },
    async changePassword(current) {
      if (current === "wrong") throw refusal;
    },
    async confirm(password) {
      if (password === "wrong") throw refusal;
    },
    startConfirm: async (returnTo) => `https://login.example.com/?back=${encodeURIComponent(returnTo)}`,
    startSignIn: async (returnTo) => `https://login.example.com/?back=${encodeURIComponent(returnTo)}`,
    async startLink(password) {
      if (password === "wrong") throw refusal;
      return "https://login.example.com/?link";
    },
    async startDirectoryLink(current, _directory, username) {
      if (current === "wrong") throw refusal;
      pending = { issuer: directories![0]!.issuer, username, name: "", email: "", emailConfirmed: false };
      return "link";
    },
    pendingLink: async () => pending,
    async confirmLink() {
      session = { ...session!, link: { issuer: pending!.issuer, since: new Date() } };
      pending = undefined;
    },
    async cancelLink() {
      pending = undefined;
    },
  };
}

export interface Rendered {
  /** Does what the server saying "not signed in" does. */
  endSession(): void;
  /** The path and query the app is at. */
  location(): string;
  /** Goes to another path and query, as a link would. */
  go(to: string): Promise<void>;
  /** Bring the page up to date while a form is open. */
  refresh(): Promise<void>;
}

/** Nobody has set up an alert, and nothing else is asked. */
const calmServer = createRouterTransport(({ service }) => service(NotificationService, { getAlertsState: () => ({}) }));

interface RenderOptions {
  at?: string;
  auth?: Auth;
  transport?: Transport;
  /** Called when the app sends the browser somewhere else. */
  leave?(url: string): void;
  beside?: Services["beside"];
}

/** Renders the whole app with the given pages, at an address. */
export function renderApp(
  pages: Page[],
  { at = "/", auth = fakeAuth({ signedIn: sam }), transport = calmServer, leave = () => {}, beside = async (address) => void (await address()) }: RenderOptions = {},
): Rendered {
  let endSession = () => {};
  const services: Omit<Services, "onQuestion"> = {
    auth,
    transport,
    onSessionEnd(callback) {
      endSession = callback;
      return () => {};
    },
    leave,
    beside,
    sample: false,
  };
  const router = createMemoryRouter(routes(pages), { initialEntries: [at] });
  const { ask, onQuestion } = questions();
  const queries = createQueryClient();
  render(<App services={{ ...services, transport: confirming(services.transport, ask), onQuestion }} router={router} queries={queries} />);
  return {
    refresh: async () => { await act(() => queries.invalidateQueries()); },
    endSession: () => endSession(),
    location: () => router.state.location.pathname + router.state.location.search,
    go: (to) => act(() => router.navigate(to)),
  };
}

/** A page that isn't loaded from a file. */
export function page(path: string, component: () => React.ReactNode, nav?: Page["nav"]): Page {
  return { path, load: async () => ({ default: component }), nav };
}
