// What to say about something that's pulled. Somebody may be holding the cable while they read it, so it never
// says more than is known, and what isn't known is never left out.

import { called, counted, list } from "../../parts/words";
import { visible } from "../../text/untrusted";
import { forHowLong } from "../search/parts/Ago";
import type { Pulled, PulledMachine, PulledWay } from "./data/types";

/** Names in a sentence. The rest is counted. */
function names(all: string[], more = "more", most = 3): string {
  const shown = all.length > most ? [...all.slice(0, most - 1), `${(all.length - most + 1).toLocaleString("en")} ${more}`] : all;
  return list(shown.map(visible));
}

const nameOf = (m: PulledMachine) => m.name || (m.kind === "access_point" ? "an access point" : "a switch");
const cutOff = ({ behind }: Pulled) => behind.filter((m) => !m.picked && !m.wayUnknown);
const unsureMachines = ({ behind }: Pulled) => behind.filter((m) => !m.picked && m.wayUnknown);
const cant = (p: Pulled) => p.unknown.reduce((n, u) => n + u.devices, 0);
const others = (p: Pulled) => p.anotherWay + p.maybeAnotherWay;
const it = (n: number, one: string, many: string) => (n === 1 ? one : many);

/** Nobody knows who's on it. For access points, that's said in words of its own. */
const doesntSay = (m: PulledMachine) => m.kind !== "access_point" && !m.read && !m.stale && m.devices === 0;

const share = (n: number, all: number, whole: boolean) => (n === all ? (n === 1 ? "that one" : `all ${n.toLocaleString("en")}`) : `${n.toLocaleString("en")}${whole ? ` of the ${all.toLocaleString("en")}` : ""}`);

/** The gateways that somebody loses, the one that most lose first. */
const lostTo = ({ gateways }: Pulled) => gateways.filter((g) => g.lostBy > 0).map((g) => g.name || g.address);

/** The blocked link is the only known way of somebody. So it can have taken over since that was read, and isn't just a backup. */
const onlyWay = (p: Pulled) => p.stpBlocked === true && (unsureMachines(p).length > 0 || p.unknown.some((u) => u.reason === "no_way" && u.devices > 0));

/** What comes of it, in one sentence. */
export function headline(p: Pulled): string {
  if (p.down) return "It's down or switched off, so nothing goes through it now.";
  if (p.stpBlocked && !onlyWay(p)) {
    return p.stpReadAt
      ? `Spanning tree blocked this link when it was last read, ${forHowLong(p.stpReadAt)} ago.`
      : "Spanning tree blocks this link, so nothing goes through it now.";
  }
  if (p.devices > 0) {
    const to = lostTo(p);
    return `${p.atLeast ? "At least " : ""}${counted(p.devices, "device")} would be cut off from ${to.length > 0 ? names(to, "more gateways") : it(p.devices, "its gateway", "their gateway")}.`;
  }
  if (cant(p) > 0) return `${counted(cant(p), "device")} may lose ${it(cant(p), "its", "their")} way to a gateway.`;
  const cut = cutOff(p);
  const mute = cut.filter(doesntSay);
  if (mute.length > 0) return `${names(mute.map(nameOf))} would be cut off, and Panoptes can't tell how many devices are behind ${it(mute.length, "it", "them")}.`;
  if (cut.length > 0) return `${names(cut.map(nameOf))} would be cut off. No device is known to be on ${it(cut.length, "it", "them")}.`;
  const untold = p.goesBy.filter(doesntSay);
  if (untold.length > 0) return `${names(untold.map(nameOf))} ${it(untold.length, "doesn't", "don't")} say who's on ${it(untold.length, "it", "them")}, so Panoptes can't tell who would be cut off.`;
  const unsure = unsureMachines(p);
  if (unsure.length > 0) return `${names(unsure.map(nameOf))} may be cut off.`;
  if (p.anotherGateway > 0) return `${counted(p.anotherGateway, "device loses", "devices lose")} a gateway, and another one is left.`;
  if (others(p) > 0) return `${counted(others(p), "device depends", "devices depend")} on another way.`;
  return "No device loses its way to its gateway.";
}

/** Everything else there is to say, what matters most first. */
export function details(p: Pulled): string[] {
  const out: string[] = [];
  const say = (when: unknown, text: () => string) => when && out.push(text());

  say(p.critical > 0, () => {
    // Not all are listed if there are very many, but these are the first of each switch.
    const listed = p.groups.flatMap((g) => g.list).filter((d) => d.critical).map((d) => called(d.device));
    return `${p.critical.toLocaleString("en")} of them ${it(p.critical, "is", "are")} tagged critical${listed.length === p.critical ? `: ${names(listed)}` : ""}.`;
  });
  const cut = cutOff(p);
  const critical = cut.filter((m) => m.critical);
  say(critical.length > 0, () => `${names(critical.map(nameOf))}, which would be cut off too, ${it(critical.length, "is", "are")} tagged critical.`);
  const full = cut.filter((m) => m.devices > 0);
  const parts = full.slice(0, 3).map((m, i) => `${visible(nameOf(m))} ${i === 0 ? "is behind it with" : "with"} ${share(m.devices, p.devices, i === 0)}`);
  say(full.length > 0, () => `${parts.length > 1 ? `${parts.slice(0, -1).join(", ")}, and ${parts.at(-1)}` : parts[0]}.`);
  say(full.length > 3, () => `${counted(full.length - 3, "more machine")} with devices ${it(full.length - 3, "is", "are")} behind it.`);
  const empty = cut.filter((m) => m.devices === 0 && m.kind !== "access_point" && !doesntSay(m));
  say(p.devices > 0 && empty.length > 0, () => `${names(empty.map(nameOf))} ${it(empty.length, "is", "are")} behind it too, and no device is known to be on ${it(empty.length, "it", "them")}.`);
  say(p.quiet > 0, () => `${p.quiet.toLocaleString("en")} of them ${it(p.quiet, "hasn't", "haven't")} said anything lately, and ${it(p.quiet, "counts", "count")} where ${it(p.quiet, "it was", "they were")} last heard.`);

  say(p.onlyRouterKnows > 0, () => `${p.onlyRouterKnows.toLocaleString("en")} ${p.devices > 0 ? "more" : it(p.onlyRouterKnows, "device", "devices")} ${it(p.onlyRouterKnows, "was", "were")} on it before, and only a router still has ${it(p.onlyRouterKnows, "its", "their")} address.`);

  // Why it's only "at least". What's picked has a part in it, whether or not it's cut off itself.
  const involved = [...p.behind.filter((m) => !m.wayUnknown), ...p.goesBy];
  const mute = involved.filter((m) => m.kind !== "access_point" && !m.read && !m.stale);
  const some = mute.filter((m) => m.devices > 0);
  const none = mute.filter((m) => m.devices === 0);
  say(some.length > 0, () => `${names(some.map(nameOf))} ${it(some.length, "doesn't", "don't")} say who's on ${it(some.length, "it", "them")}, so there can be more than the ${some.reduce((n, m) => n + m.devices, 0).toLocaleString("en")} heard there.`);
  // The headline has said it if that's all there is.
  say(none.length > 0 && (p.devices > 0 || cant(p) > 0 || none.some((m) => m.picked) || (cut.length > 0 && p.goesBy.some(doesntSay))), () => `Panoptes can't tell how many devices are behind ${names(none.map(nameOf))}.`);
  const stale = involved.filter((m) => m.stale);
  const oldest = stale.flatMap((m) => m.lastSeen ?? []).toSorted((a, b) => a.getTime() - b.getTime())[0];
  say(stale.length > 0, () => `${names(stale.map(nameOf))} ${it(stale.length, "has", "have")} stopped answering${oldest ? `. ${it(stale.length, "It was last read", "The first of them was last read")} ${forHowLong(oldest)} ago` : ""}.`);
  const silent = p.behind.filter((m) => m.kind === "access_point" && m.devices === 0);
  say(silent.length > 0, () => `No clients were seen behind ${names(silent.map(nameOf))}.`);

  for (const e of p.eyes.filter((e) => !e.unknown)) {
    const also = p.devices > 0 ? " too" : "";
    say(true, () => `${visible(e.name)} would be cut off${also}${e.networks.length > 0 ? `, so nobody would hear what happens in ${names(e.networks, "more networks")}` : ""}.${e.switches.length > 0 ? ` It's the one that reads ${names(e.switches, "more")}.` : ""}`);
  }
  for (const g of p.gateways.filter((g) => g.pulled)) {
    say(g.onlyFor.length > 0, () => `${visible(g.name)} is the only known gateway of ${names(g.onlyFor, "more networks")}.`);
    say(g.virtual, () => `Several routers share an address of ${visible(g.name)}, so another one may take over.`);
  }
  for (const g of p.gateways.filter((g) => g.guessedFor.length > 0)) {
    say(true, () => `${visible(g.name)} is taken for the gateway of ${names(g.guessedFor, "more networks")}, because it routes.`);
  }
  say(p.stillHasRouter > 0, () => {
    // Only those in a network where somebody loses the gateway can be meant.
    const lost = new Set(p.gateways.filter((g) => g.lostBy > 0).flatMap((g) => g.networks));
    const routers = p.gateways.filter((g) => g.lostBy === 0 && !g.pulled && g.networks.some((n) => lost.has(n))).map((g) => g.name);
    return `For ${p.stillHasRouter.toLocaleString("en")} of them, ${routers.length > 0 ? names(routers) : "something"} ${it(Math.max(1, routers.length), "is still there, but may not be their gateway", "are still there, but may not be their gateways")}.`;
  });
  say(p.anotherGateway > 0, () => `${counted(p.anotherGateway, "device loses", "devices lose")} one gateway, and still ${it(p.anotherGateway, "has", "have")} another.`);

  say(onlyWay(p), () => {
    const says = p.stpReadAt ? `Spanning tree blocked this link when it was last read, ${forHowLong(p.stpReadAt)} ago.` : "Spanning tree blocks this link.";
    return `${says} Traffic can go through it by now.`;
  });
  say(p.stpBlocked && !onlyWay(p) && p.devices === 0, () => "Pulling it removes a backup way.");
  say(p.anotherWay > 0, () => {
    const ways = p.ways.filter((w) => !w.workedOut);
    const tail =
      ways.length > 0 && ways.every((w) => w.stpBlocked)
        ? " It's held in reserve."
        : ways.length > 0 && ways.every((w) => w.stpUnknown === false && !w.stpBlocked)
          ? ""
          : " It depends on spanning tree, which isn't known here.";
    return `There's another way for ${counted(p.anotherWay, "device")}${through(ways)}.${tail}`;
  });
  say(p.maybeAnotherWay > 0, () => `There's maybe another way for ${counted(p.maybeAnotherWay, "device")}${through(p.ways.filter((w) => w.workedOut))}.`);
  say(p.vlansUnknown > 0, () => `For ${counted(p.vlansUnknown, "device")}, it isn't known whether ${it(p.vlansUnknown, "its", "their")} VLAN is on all of the way that's left.`);
  for (const [where, those] of Map.groupBy(p.missingVlans, port)) {
    say(true, () => `${where} would be another way, but VLAN ${list(those.map((v) => String(v.vlan)))} ${it(those.length, "isn't", "aren't")} on it.`);
  }
  say(p.alsoOnAnotherSwitch > 0, () => `${counted(p.alsoOnAnotherSwitch, "device is", "devices are")} also on the other switch, and not counted.`);
  say(p.alsoElsewhere > 0, () => `${counted(p.alsoElsewhere, "device keeps", "devices keep")} another connection, and ${it(p.alsoElsewhere, "isn't", "aren't")} counted.`);
  // If nobody is known to lose anything, the headline has the number already.
  const more = p.devices > 0 ? " more" : "";
  for (const u of p.unknown) {
    const where = u.network ? ` in ${visible(u.network)}` : "";
    say(u.reason === "no_place", () => `Where ${u.devices.toLocaleString("en")}${more} ${it(u.devices, "device", "devices")}${where} ${it(u.devices, "is", "are")} plugged in isn't known, so ${it(u.devices, "it", "they")} can be cut off too.`);
    say(u.reason === "not_ours", () => `${counted(u.devices, "device", "devices")}${where} ${it(u.devices, "is", "are")} only known to a router, at an address on the internet that isn't yours.`);
    say(u.reason === "between", () => `For ${u.devices.toLocaleString("en")}${more} ${it(u.devices, "device", "devices")}${where}, it isn't known whether ${unread(u.notRead)} has another way.`);
    say(u.reason !== "no_place" && u.reason !== "not_ours" && u.reason !== "between", () => `For ${u.devices.toLocaleString("en")}${more} ${it(u.devices, "device", "devices")}${where}, ${why[u.reason as keyof typeof why]}.`);
  }
  const unsure = unsureMachines(p);
  const unsureCritical = unsure.filter((m) => m.critical);
  say(unsureCritical.length > 0, () => `${names(unsureCritical.map(nameOf))} ${it(unsureCritical.length, "is", "are")} tagged critical.`);
  const unsureInHeadline = p.devices === 0 && cant(p) === 0 && cut.length === 0 && !p.goesBy.some(doesntSay);
  const [between, lost] = [unsure.filter((m) => m.notRead), unsure.filter((m) => !m.notRead)];
  say(lost.length > 0 && !unsureInHeadline, () => `${names(lost.map(nameOf))} may be cut off too, because no active way to a gateway is known for ${it(lost.length, "it", "them")} even now.`);
  say(lost.length > 0 && unsureInHeadline, () => `No active way to a gateway is known for ${names(lost.map(nameOf))} even now.`);
  // Machines and eyes that stay connected to a switch that nobody reads. Whether that one has another way is only said once.
  const unsureEyes = p.eyes.filter((e) => e.unknown);
  for (const notRead of new Set([...between, ...unsureEyes].flatMap((m) => m.notRead ?? []))) {
    const machines = between.filter((m) => m.notRead === notRead);
    const asked = unsureInHeadline && machines.length > 0;
    say(asked, () => `It isn't known whether ${unread(notRead)} has another way.`);
    // The headline has them. That one itself is only worth a word if nobody else is behind it.
    const others = asked ? [] : machines.filter((m) => m.name !== notRead);
    const who = [...others.map(nameOf), ...unsureEyes.filter((e) => e.notRead === notRead).map((e) => e.name)];
    if (who.length === 0 && !asked) who.push(notRead);
    const said = asked || p.unknown.some((u) => u.reason === "between" && u.notRead === notRead);
    say(who.length > 0, () => `${names(who, "more", 4)} may be cut off too${said ? "" : `, if ${unread(notRead)} has no other way`}.`);
  }
  for (const e of unsureEyes.filter((e) => !e.notRead)) say(true, () => `Where ${visible(e.name)} is plugged in isn't known, so it can be cut off too.`);

  say(p.sitesRead, () => `Only ${p.sitesRead} sites were looked at.`);

  const { lag } = p;
  say(lag && lag.left > 0, () => `It's one of ${lag!.cables} cables that work as one. ${lag!.left} of them ${it(lag!.left, "stays", "stay")} up.`);
  say(lag && lag.left === 0 && lag.up > 1, () => `This is about all ${lag!.cables} cables that work as one.`);
  say(lag && lag.left === 0 && lag.up === 1 && !p.down, () => `Of the ${lag!.cables} cables that work as one, this is the only one that's up.`);
  say(p.stack > 1, () => `It's a stack of ${p.stack} switches, and this is about all of them.`);
  // If somebody loses it, the headline names it.
  const measured = p.gateways.filter((g) => g.measured);
  say(p.devices === 0 && measured.length > 0, () => `Checked against ${names(measured.map((g) => g.name || g.address), "more gateways")}.`);
  return out;
}

/** A switch that nobody reads, and that others are connected through. */
const unread = (name = "") => (name ? visible(name) : "a switch that no eye reads");

const why: Record<Exclude<Pulled["unknown"][number]["reason"], "between">, string> = {
  no_place: "it isn't known where they're plugged in",
  not_ours: "only a router knows them",
  no_network: "it isn't known which network they're in",
  no_gateway: "no gateway is known",
  gateway_not_placed: "it isn't known where their gateway is plugged in",
  no_way: "no way to their gateway is known even now",
  behind_which: "it isn't known what on their port they're behind",
  which_vlan: "a way is left in one of their VLANs, and it isn't known whether that's their gateway's",
  other_switch: "they're on two switches at once, and it isn't known which the other one is",
  other: "something isn't known",
};

const port = (w: { name: string; port: string }) => (w.port ? `${visible(w.port)} of ${visible(w.name)}` : `a port of ${visible(w.name)}`);
const through = (ways: PulledWay[]) => (ways.length > 0 ? `, through ${list(ways.map((w) => `${port(w)} to ${visible(w.to)}`))}` : "");
