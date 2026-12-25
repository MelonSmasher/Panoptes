import type { ReactNode } from "react";
import { Link } from "react-router";
import { called } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import type { Move, PortRef } from "../data/network";
import type { Named } from "../data/types";
import { searchPath, termFor } from "../query/build";
import { Point } from "./accessPoints";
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

const vlan = (id?: number) => (id === undefined ? "no known VLAN" : <>VLAN <Pivot filter="vlan" value={String(id)} /></>);

/** Says how a device moved, as something that it did: "Moved from … to …". */
export function moved(kind: "moved" | "vlan_changed" | "new_on_port", { from, fromVlan, to, toVlan, roamed, fromPoint, toPoint }: Move): ReactNode {
  const where = to ? <Port at={to} /> : "a port that isn't known";
  if (kind === "vlan_changed") {
    return (
      <>
        Changed from {vlan(fromVlan)} to {vlan(toVlan)} on {where}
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

export const isSame = (a: Named, b: Named): boolean => a.id === b.id && a.name === b.name;
