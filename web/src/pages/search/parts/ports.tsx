import type { ReactNode } from "react";
import { Link } from "react-router";
import { called, speed } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import type { Attached, Location, Move, PortRef, SwitchOnPort, SwitchPort } from "../data/network";
import type { Named } from "../data/types";
import { searchPath, termFor } from "../query/build";
import { Point } from "./accessPoints";
import { devicesOf } from "./names";
import { Pivot } from "./Pivot";

/** The query for whatever is on a port. */
export const onPort = (switchId: string, port: string): string => `${termFor("switch", switchId)} ${termFor("switch.port", port)}`;

/** A port of a switch: what's on it, and the switch's page. */
export function Port({ at: { device, port } }: { at: PortRef }) {
  if (!device.id) {
    return (
      <>
        <Untrusted text={port} /> of a switch that somebody has deleted since
      </>
    );
  }
  return (
    <>
      <Link className="pivot" to={searchPath(onPort(device.id, port))}>
        <Untrusted text={port} />
      </Link>{" "}
      of{" "}
      <Link className="pivot" to={`/device/${encodeURIComponent(device.id)}/network`}>
        <Untrusted text={called(device, "switch")} />
      </Link>
    </>
  );
}

/**
 * How the port runs that a device is plugged into: "1 Gbit/s, full duplex". What hardly any port does today stands out from that,
 * and leads to the others that do.
 */
export function Runs({ of: { bitsPerSecond, duplex } }: { of: Pick<Location, "bitsPerSecond" | "duplex"> }) {
  const slow = bitsPerSecond && bitsPerSecond <= 10e6;
  return (
    <>
      {bitsPerSecond && (slow ? <span className="odd"><Pivot filter="port.speed" value={String(Math.floor(bitsPerSecond / 1e6))} /></span> : speed(bitsPerSecond))}
      {bitsPerSecond && duplex && ", "}
      {duplex && (duplex === "half" ? <span className="odd"><Pivot filter="port.duplex" value="half" label="half duplex" /></span> : "full duplex")}
    </>
  );
}

const vlan = (id?: number) => (id === undefined ? "no known VLAN" : <>VLAN <Pivot filter="vlan" value={String(id)} /></>);

/** Says how a device moved, as something that it did: "Moved from … to …". */
export function moved(kind: "moved" | "vlan_changed" | "new_on_port", { from, fromVlan, to, toVlan, roamed, fromPoint, toPoint }: Move): ReactNode {
  const where = to ? <Port at={to} /> : "a port that isn't known";
  if (kind === "vlan_changed") {
    return (
      <>
        Changed from {vlan(fromVlan)} to {vlan(toVlan)} {to?.somewhereBehind ? "somewhere behind" : "on"} {where}
      </>
    );
  }
  const newVlan = toVlan !== undefined && <>, in {vlan(toVlan)}</>;
  if (kind === "new_on_port") {
    return (
      <>
        {toPoint ? <>Connected through <Point of={toPoint} /> for the first time</> : <>Showed up for the first time on {where}</>}
        {newVlan}
      </>
    );
  }
  if (roamed && fromPoint && toPoint) {
    if (isSame(fromPoint, toPoint)) {
      return (
        <>
          Went along with <Point of={toPoint} />, which was plugged in somewhere else: on {where}{from && <> instead of <Port at={from} /></>}
        </>
      );
    }
    return (
      <>
        Moved from <Point of={fromPoint} /> to <Point of={toPoint} />
        {toVlan !== fromVlan && newVlan}
      </>
    );
  }
  return (
    <>
      {fromPoint ? <>Moved from <Point of={fromPoint} /> to </> : from ? <>Moved from <Port at={from} /> to </> : "Was plugged into "}
      {toPoint ? <Point of={toPoint} /> : where}
      {newVlan}
      {roamed && ", most likely from one access point to another"}
    </>
  );
}

/**
 * Who of those that are on a port now is on the port itself, and who's behind that. Behind a switch that nobody reads, it's what was known when each of them
 * got there. Behind a phone or an access point, it's everybody but that one. somewhere says that nobody knows more than that. others are all of them
 * but the one that announces itself there.
 */
export function onOrBehind({ attached, leadsOn, neighbors }: Pick<SwitchPort, "attached" | "leadsOn" | "neighbors">): { on: Attached[]; behind: Attached[]; somewhere: boolean; others: Attached[] } {
  // A device that's in several VLANs is there once for each.
  const here = [...new Map(attached.filter((a) => a.current).map((a) => [a.device.id || a.mac, a])).values()];
  const announced = ({ device, mac }: Attached) =>
    neighbors.some((n) => (device.id !== "" && (n.known?.id === device.id || n.device?.device.id === device.id)) || (n.mac !== "" && n.mac.toLowerCase() === mac.toLowerCase()));
  const through = !leadsOn && here.some(announced);
  const { on = [], behind = [] } = Object.groupBy(here, (a) => (announced(a) || (!a.somewhereBehind && !through) ? "on" : "behind"));
  return { on, behind, somewhere: behind.some((a) => a.somewhereBehind), others: here.filter((a) => !announced(a)) };
}

/** Says that a port leads to something with devices of its own now. It's about the switch with the port. */
export function switchOnPort({ port, byCrowd, wasType, computer, leadsTo, unasked }: SwitchOnPort): ReactNode {
  const was = wasType && devicesOf(wasType, 1);
  return (
    <>
      {leadsTo ? <>Seems to have the switch <Link to={`/device/${encodeURIComponent(leadsTo.id)}`}><Untrusted text={called(leadsTo, "switch")} /></Link></> : byCrowd ? "Has something with many devices" : computer ? "Has a computer that forwards for others" : "Has another switch"} on its port {port.device.id ? <Pivot filter="switch.port" value={port.port} /> : <Untrusted text={port.port} />} now{was && `, where ${/^[aeiou]/.test(was) ? "an" : "a"} ${was} was`}
      {leadsTo && `, but ${unasked ? "no eye has been able to read that switch since" : "that switch doesn't confirm it"}`}
    </>
  );
}

export const isSame = (a: Named, b: Named): boolean => a.id === b.id && a.name === b.name;

/** The VLANs of frames without a tag. */
export const untaggedOn = ({ untagged, pvid }: Pick<SwitchPort, "untagged" | "pvid">): number[] => (untagged.length > 0 ? untagged : pvid === undefined ? [] : [pvid]);
