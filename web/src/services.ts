import type { Transport } from "@connectrpc/connect";
import { createContext, useContext } from "react";
import { confirming, questions, type Ask } from "./api/confirming";
import { createTransport } from "./api/transport";
import { serverAuth, type Auth } from "./auth/auth";
import { sampleAuth } from "./auth/sample";
import { linkFor, markFor, type Mark } from "./auth/trips";
import { fromTop } from "./base";

/** Everything the app gets from outside the page. Tests supply their own. */
export interface Services {
  auth: Auth;
  transport: Transport;
  /** Calls back when the server says the session is over. Returns a function that stops it. */
  onSessionEnd(callback: () => void): () => void;
  /** Has somebody asked who they are, when the server wants to know. Returns a function that stops it. */
  onQuestion(ask: Ask): () => void;
  /** Sends the browser to another address, such as a provider's of single sign-on. */
  leave(url: string): void;
  /**
   * The same in a window of its own, for what has to be done in the middle of something else. A browser only
   * opens one for a click, so it's there before the address is. Returns where a link has to lead if there's no window.
   * The window remembers which trip it's for (see auth/trips.ts).
   */
  beside(address: () => Promise<string>, trip: Mark): Promise<string | undefined>;
  /** Set if the app shows made-up data instead of asking the server. The frame then says so. */
  sample: boolean;
}

/** VITE_SAMPLE=true makes a build that needs no server and shows made-up devices. */
const sample = import.meta.env.VITE_SAMPLE === "true";

export function createServices(): Services {
  const callbacks = new Set<() => void>();
  const { ask, onQuestion } = questions();
  const transport = confirming(createTransport(() => callbacks.forEach((callback) => callback())), ask);
  return {
    auth: sample ? sampleAuth : serverAuth(transport),
    transport,
    onSessionEnd(callback) {
      callbacks.add(callback);
      return () => callbacks.delete(callback);
    },
    onQuestion,
    leave: (url) => window.location.assign(pageAt(url)),
    beside,
    sample,
  };
}

/** Anything but a page could run in this one. */
export function pageAt(url: string): string {
  const to = new URL(fromTop(url), window.location.href);
  if (to.protocol !== "https:" && to.protocol !== "http:") throw new Error(`the server wants to lead to ${to.protocol}`);
  return to.href;
}

const [width, height] = [560, 720];

export async function beside(address: () => Promise<string>, trip: Mark): Promise<string | undefined> {
  const left = Math.round(window.screenX + (window.outerWidth - width) / 2);
  const top = Math.round(window.screenY + (window.outerHeight - height) / 2);
  const opened = window.open("", "", `popup,width=${width},height=${height},left=${left},top=${top}`);
  if (opened) markFor(trip, opened);
  try {
    const url = pageAt(await address());
    if (!opened || opened.closed) return linkFor(trip, url);
    opened.opener = null; // whatever is there next has no business here
    opened.location.replace(url);
    return undefined;
  } catch (err) {
    opened?.close();
    throw err;
  }
}

const ServicesContext = createContext<Services | null>(null);

export const ServicesProvider = ServicesContext.Provider;

export function useServices(): Services {
  const services = useContext(ServicesContext);
  if (!services) throw new Error("useServices needs a ServicesProvider around it");
  return services;
}
