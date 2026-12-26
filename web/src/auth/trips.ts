// Confirming who somebody is at the provider of single sign-on takes a window of its own, so that nobody
// loses what they were doing. That window says how it went. The two can't reach each other any other way:
// the server keeps every page apart from those that it opens or was opened by.

import { useEffect, useEffectEvent } from "react";
import { fromTop } from "../base";

export interface Trip {
  /** Which one it was, as the window that waits has called it. Empty if nobody can tell. */
  id: string;
  /** The server's word, such as confirmed. It only says where to go on: the server itself decides whether somebody has confirmed anything. */
  result: string;
  /** What the provider is called, if this window remembers. */
  provider?: string;
}

const channel = "panoptes.trips";
/** In the storage of the window that somebody is sent out in, which no other window sees. */
const mark = "panoptes.trip";

/** Where the browser is to come back to. */
export const backFrom = (id: string): string => `/confirmed?trip=${encodeURIComponent(id)}`;

/** What a window is sent out for: which trip, and what the provider is called there. */
export interface Mark {
  id: string;
  provider: string;
}

/** Has a new window remember that, while it's still a page of ours. */
export function markFor(trip: Mark, window: Pick<Window, "sessionStorage">) {
  try {
    window.sessionStorage.setItem(mark, JSON.stringify(trip));
  } catch {
    // Storage is blocked. Then only a trip that the server has lost can't be told from others.
  }
}

/** What this window was sent out for. It says so once, because somebody could go on using it. */
export function takeMark(): Mark | undefined {
  try {
    const kept = sessionStorage.getItem(mark);
    sessionStorage.removeItem(mark);
    return kept === null ? undefined : (JSON.parse(kept) as Mark);
  } catch {
    return undefined;
  }
}

/** Where a link leads that opens the window, if the browser didn't let us do it: to a page of ours, which puts the mark there. */
const gate = "/confirming";
const waiting = (id: string) => `panoptes.trip ${id}`;

/**
 * The address for such a link. The way to the provider isn't in it, or anybody could make one that leads
 * from here to wherever they like. If it can't be kept, the link goes there directly, without a mark.
 */
export function linkFor(trip: Mark, address: string): string {
  try {
    // Those that nobody has followed are no use after ten minutes.
    for (const key of Object.keys(localStorage)) {
      if (key.startsWith(waiting("")) && !(JSON.parse(localStorage.getItem(key)!).at > Date.now() - 600_000)) localStorage.removeItem(key);
    }
    localStorage.setItem(waiting(trip.id), JSON.stringify({ ...trip, address, at: Date.now() }));
    return `${fromTop(gate)}?trip=${encodeURIComponent(trip.id)}`;
  } catch {
    return address;
  }
}

/** For the page at that address: puts the mark there and returns where to go on. Not set anywhere else. Null if somebody has been there already. */
export function throughGate({ pathname, search }: Pick<Location, "pathname" | "search">, window: Pick<Window, "sessionStorage">): string | null | undefined {
  if (pathname !== gate) return undefined;
  try {
    const key = waiting(new URLSearchParams(search).get("trip") ?? "");
    const kept = localStorage.getItem(key);
    localStorage.removeItem(key);
    if (kept === null) return null;
    const { id, provider, address } = JSON.parse(kept) as Mark & { address: string };
    markFor({ id, provider }, window);
    return address;
  } catch {
    return null;
  }
}

/** What came of a trip, if the page is what somebody came back to. */
export function tripAt({ pathname, search }: Pick<Location, "pathname" | "search">, marked?: Mark): Trip | undefined {
  const params = new URLSearchParams(search);
  const result = params.get("result") ?? "";
  if (pathname === "/confirmed") return { id: params.get("trip") ?? "", result, provider: marked?.provider };
  // Too late, or after another trip has begun, the server doesn't know any more where to lead them. Only this window does.
  if (pathname === "/sign-in" && (result === "expired" || result === "busy")) return { id: marked?.id ?? "", result, provider: marked?.provider };
  // A test of a provider that isn't on yet always ends at the page where it began. In a window that wasn't sent out, that page is just shown.
  if (pathname === "/settings/sign-in" && result !== "" && marked) return { id: marked.id, result, provider: marked.provider };
  return undefined;
}

/** What a window is for as it loads a page of ours. */
interface Arrival {
  /** Where it goes on to, if it's on its way out. */
  goTo?: string;
  /** What came of its trip, if it's back from one. */
  trip?: Trip;
  /** It was only opened for that, so it shows nothing else of the app. */
  only: boolean;
}

export function arrival(at: Pick<Location, "pathname" | "search">, window: Pick<Window, "sessionStorage">): Arrival {
  const goTo = throughGate(at, window);
  // The mark that was just put there is for when it's back.
  if (goTo) return { goTo, only: true };
  if (goTo === null) return { trip: { id: "", result: "used" }, only: true };
  const trip = tripAt(at, takeMark());
  return { trip, only: trip !== undefined && (at.pathname === "/confirmed" || trip.id !== "") };
}

/** Tells the windows that wait. */
export function tellOf(trip: Trip) {
  const to = new BroadcastChannel(channel);
  to.postMessage(trip);
  to.close();
}

/** Calls back when a trip has ended, in whichever window. */
export function useTrips(onEnd: (trip: Trip) => void) {
  const ended = useEffectEvent(onEnd);
  useEffect(() => {
    const from = new BroadcastChannel(channel);
    from.onmessage = ({ data }: MessageEvent<Trip>) => ended(data);
    return () => from.close();
  }, []);
}
