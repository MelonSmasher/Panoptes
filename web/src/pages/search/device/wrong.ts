import { called, capital, list } from "../../../parts/words";
import type { Device, DeviceReading, SharedAddress } from "../data/types";
import type { DeviceVulnerabilities } from "../data/vulnerabilities";
import { likelyAffected } from "../parts/affected";
import { few, twoCards } from "../parts/contest";
import { protocolName } from "../parts/protocols";

export interface Wrong {
  what: string;
  /** What to do about it. */
  then: string;
  tab: string;
  /** Where it leads, if that isn't one of the device's tabs. */
  to?: string;
}

/** Who has an address, and who else uses it. */
const about = (ip: string) => `/address/${encodeURIComponent(ip)}`;

/** The ports with a vulnerability that's being exploited, and that nobody has suppressed. */
export function exploitedPorts(vulnerabilities?: DeviceVulnerabilities): Set<number> {
  if (vulnerabilities?.exploitedPorts) return new Set(vulnerabilities.exploitedPorts);
  return new Set(vulnerabilities?.found.filter((v) => v.exploited).flatMap((v) => v.matches.filter((m) => m.likely && !m.suppressedBy).map((m) => m.port)));
}

/** What's wrong with a device, the worst first, with what to do about it. */
export function wrongWith(device: Device, vulnerabilities?: DeviceVulnerabilities): Wrong[] {
  const exploited = (vulnerabilities?.found ?? []).flatMap((v): Wrong[] => {
    const ports = [...new Set(v.matches.filter((m) => m.likely && !m.suppressedBy).map((m) => m.port))];
    if (!v.exploited || ports.length === 0) return [];
    const rated = v.severity === "unknown" ? "" : `${capital(v.severity)}${v.score === undefined ? "" : `, ${v.score.toFixed(1)}`}. `;
    const all = [...ports.map(String), ...(v.more?.likely ? [`${v.more.likely} more`] : [])];
    return [{ what: `${likelyAffected}: ${v.id} on ${all.length > 1 ? "ports" : "port"} ${list(all)}`, then: `Exploited elsewhere. ${rated}${v.exploited.action}`, tab: "vulnerabilities" }];
  });
  const open = device.services
    .filter((s) => s.noLogin)
    .map((s): Wrong => ({ what: `${protocolName(s.protocol)} on port ${s.port} answers without a password`, then: "Set one, or only let in who needs it.", tab: "services" }));
  return [...onBattery(device), ...exploited, ...open, ...contested(device)];
}

/** How long the battery lasts, said in the same reading. */
export const timeLeft = (readings: readonly DeviceReading[], power?: DeviceReading) =>
  power && readings.find((r) => r.object === "upsEstimatedMinutesRemaining" && r.sequence === power.sequence && !r.stale && r.value !== "Not reported" && r.value !== "Couldn’t read");

/** Somebody has minutes for that, and not days. */
function onBattery({ id, readings = [] }: Device): Wrong[] {
  const power = readings.find((r) => r.onBattery && !r.stale);
  if (!power) return [];
  const left = timeLeft(readings, power);
  return [{ what: "It runs on battery", then: `${left ? `${left.value} left. ` : ""}Look at the power that it's plugged into.`, tab: "", to: `/device/${encodeURIComponent(id)}` }];
}

/** Whoever uses the same addresses. If it's the same one at several of them, that's something else than a mistyped address. */
function contested({ bindings, shared = [] }: Device): Wrong[] {
  const others = Map.groupBy(shared, (s) => s.other.id);
  const known = [...others.values()].flatMap((all): Wrong[] => {
    const [{ other }] = all as [SharedAddress];
    if (all.length > 1) return [{ what: `Shares ${few(all.map((s) => s.ip))} with ${called(other)}`, then: `${twoCards}.`, tab: "timeline" }];
    return all.map(({ ip, hasIt }) => ({ what: hasIt ? `${capital(called(other))} uses ${ip} too` : `Uses ${ip} too, which ${called(other)} has`, then: "Give one of them another address.", tab: "timeline", to: about(ip) }));
  });
  const rest = bindings
    .filter((b) => b.contested && !b.to && !shared.some((s) => s.ip === b.ip && s.space.id === b.space.id))
    .map((b): Wrong => ({ what: `Another device uses ${b.ip} too`, then: "Give one of them another address.", tab: "timeline", to: about(b.ip) }));
  return [...known, ...rest];
}
