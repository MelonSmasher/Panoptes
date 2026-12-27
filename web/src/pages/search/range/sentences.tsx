import type { ReactNode } from "react";
import { Link } from "react-router";
import { utcDayWords } from "../../../parts/dates";
import { called, counted, list } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import { visible } from "../../../text/untrusted";
import { hostOf, type AddressState, type Lack, type RangeAddresses, type Stretch } from "../data/rangeAddresses";
import type { NotWatched } from "../data/watching";
import { Ago } from "../parts/Ago";
import { isHere, notItself } from "../parts/presence";

const day = 86_400_000;
const date = (text: string) => new Date(`${text}T00:00:00Z`);
const onDay = (text?: string) => (text ? ` on ${utcDayWords(date(text))}` : "");

/** As the page has it. The server calls an address in use for a month after somebody was seen there, and that isn't the same as being there. */
export type Shown = AddressState | "away";

export function shownAs({ state, lastSeen, on, remembered }: Pick<Stretch, "state" | "lastSeen" | "on" | "remembered">, notWatched?: NotWatched, now = Date.now()): Shown {
  if (state !== "in_use") return state;
  const seen = lastSeen ?? (on ? new Date(date(on).getTime() + day) : undefined);
  return isHere({ status: "active", lastSeen: seen ?? new Date(now), notWatched, remembered }, now) ? "in_use" : "away";
}

/** How many addresses there are of each. */
export function countOf(stretches: Stretch[], notWatched?: NotWatched): Map<Shown, number> {
  const count = new Map<Shown, number>();
  for (const s of stretches) count.set(shownAs(s, notWatched), (count.get(shownAs(s, notWatched)) ?? 0) + hostOf(s.last) - hostOf(s.first) + 1);
  return count;
}

/** What each state is called, in the order of the list. */
export const states: { state: Shown; name: string }[] = [
  { state: "in_use", name: "In use" },
  { state: "away", name: "Not seen lately" },
  { state: "had", name: "Had by somebody" },
  { state: "reserved", name: "Reserved" },
  { state: "dhcp", name: "For DHCP" },
  { state: "unsure", name: "Can't tell" },
  { state: "silent", name: "No answer" },
];

const Who = ({ who }: { who: Stretch["who"] }) =>
  who.id ? (
    <Link to={`/device/${encodeURIComponent(who.id)}`}>
      <Untrusted text={called(who)} />
    </Link>
  ) : (
    <Untrusted text={called(who)} />
  );

/** On how many of the days since then somebody has looked. All of them is what people expect, and still worth saying. */
export function lookedWords({ since, daysLooked }: Pick<Stretch, "since" | "daysLooked">, now = new Date()): string {
  if (!since) return "";
  // Today isn't over, so nobody has to have looked yet.
  const days = Math.max(daysLooked, Math.floor(now.getTime() / day) - Math.floor(date(since).getTime() / day));
  if (daysLooked >= days) return daysLooked === 1 ? "Looked at on one day so far" : `Looked at on all ${daysLooked} days`;
  return `Looked at on ${daysLooked} of ${days} days`;
}

/** What's known, and what else there is to say about it. It only says what was seen: nobody can know that an address is free. */
export function about(s: Stretch): { said: ReactNode; more?: ReactNode } {
  const seen = s.lastSeen && <Ago date={s.lastSeen} />;
  switch (s.state) {
    case "in_use":
      switch (s.holder) {
        case "eye":
          return { said: <>The eye <Untrusted text={called(s.who, "eye")} /></> };
        case "router":
          return { said: <>The router <Untrusted text={called(s.who, "router")} /></> };
        case "virtual_gateway":
          return { said: "A gateway that several routers share" };
        case "somebody":
          return { said: `Somebody answered${onDay(s.on)}, and nobody knows who` };
        default:
          if (s.remembered) return { said: <Who who={s.who} />, more: notItself(s.remembered) };
          return { said: <Who who={s.who} />, more: seen && <>Last seen {seen}</> };
      }
    case "had":
      return { said: <><Who who={s.who} /> had it</>, more: seen && <>Last seen {seen}{s.mac && `, with ${s.mac}`}</> };
    case "reserved":
      return { said: <>Reserved for <Untrusted text={s.reservation?.purpose ?? "something"} /></>, more: s.reservation && <>By <Untrusted text={s.reservation.by.name} />, <Ago date={s.reservation.at} /></> };
    case "dhcp":
      return { said: "DHCP gives it out", more: "Nobody has it" };
    case "unsure":
      switch (s.doubt) {
        case "listed":
          return { said: `A router still knew somebody there${onDay(s.on)}`, more: "Nobody answered" };
        case "entered":
          return { said: "Somebody has entered it in a router by hand", more: s.mac && `For ${s.mac}` };
        case "leased":
          return { said: `Somebody got it from DHCP, or wanted it${onDay(s.on)}`, more: "Nobody answered" };
        case "asked_for":
          return { said: <><Who who={s.who} /> still asked for it{onDay(s.on)}</>, more: "Nobody answered" };
        case "spoken_for":
          return { said: "Something answers there that answers for others as well", more: s.on && `Last${onDay(s.on)}` };
        case "gateway":
          return { said: "Gateway, by DHCP" };
        case "dns_server":
          return { said: "DNS server, by DHCP" };
        case "left_out":
          return { said: "It's excluded" };
        default:
          return { said: s.on ? `Nobody has looked since ${utcDayWords(date(s.on))}` : "Nobody has looked there yet" };
      }
    default: {
      const looked = lookedWords(s);
      if (s.looksFree) {
        return { said: s.freeSince ? `Looks free since ${utcDayWords(date(s.freeSince))}` : "Looks free", more: looked };
      }
      if (s.noHost) {
        return { said: s.since ? `No answer since ${utcDayWords(date(s.since))}` : "No answer", more: "No host can have it" };
      }
      return { said: s.since ? `No answer since ${utcDayWords(date(s.since))}` : "No answer", more: looked };
    }
  }
}

/** Plain sentence for why no address in the block looks free yet. */
export function lackWords(lack: Lack, daysLeft = 0, byList?: RangeAddresses["dhcpListed"]): string {
  switch (lack) {
    case "no_network":
      return "No eye or router has an interface in a network here";
    case "dhcp_unknown":
      return "Nobody has said which addresses DHCP gives out";
    case "dhcp_outdated":
      if (byList?.servers.length === 0 && byList.others.length > 0) return `The ${byList.others.length === 1 ? "list" : "lists"} of ${visible(list(byList.others))} ${byList.others.length === 1 ? "is" : "are"} too old`;
      return "What was said about DHCP is too old";
    case "dhcp_other":
      if (!byList?.others.length) return "Another DHCP server gives out addresses here too";
      return `${visible(list(byList.others))} ${byList.others.length === 1 ? "gives" : "give"} out addresses here too`;
    case "router_unread":
      return "A router of this network isn't read";
    case "router_startless":
      return "A router doesn't say when it started";
    case "router_other":
      return "There may be another router, which isn't read";
    case "router_untested":
      return "Too few devices answer to tell whether the routers know everybody";
    case "kept_apart":
      return "Some devices here can't reach the eye";
    case "nobody_says_reach":
      return "Nobody has said whether devices here can reach each other";
    case "not_looked_at":
      return "No eye has gone through this range since yesterday";
    case "too_few_days":
      return daysLeft > 0 ? `${daysLeft === 1 ? "1 more day still has" : `${daysLeft} more days still have`} to count` : "Fewer than 30 days have counted so far";
  }
}

/** What's wrong with a reservation: somebody has the address that it's for, or had it. */
export const Taken = ({ stretch: { state, reservation } }: { stretch: Stretch }) =>
  reservation && state !== "reserved" ? (
    <span className="stretch__reserved">
      Reserved for <Untrusted text={reservation.purpose} /> by <Untrusted text={reservation.by.name} />
    </span>
  ) : null;

/** The addresses of a stretch: "192.0.2.6 to .9", and how many that is. */
export function span({ first, last }: Pick<Stretch, "first" | "last">): { from: string; count?: string } {
  if (first === last) return { from: first };
  const [a, b] = [first, last].map((ip) => Number(ip.split(".")[3])) as [number, number];
  return { from: `${first} to .${b}`, count: counted(b - a + 1, "address", "addresses") };
}
