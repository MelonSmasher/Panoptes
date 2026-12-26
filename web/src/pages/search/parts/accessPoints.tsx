import type { ReactNode } from "react";
import { Link } from "react-router";
import { called, counted, list } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import type { Location } from "../data/network";
import type { Named } from "../data/types";
import { Ago } from "./Ago";
import { Pivot } from "./Pivot";

/** An access point by its name, with its page. One that isn't in the inventory has none, but a search finds who's on it. */
export function Point({ of }: { of: Named }): ReactNode {
  if (!of.id) return of.name ? <Pivot filter="ap" value={of.name} /> : "an access point without a name";
  return (
    <Link className="pivot" to={`/device/${encodeURIComponent(of.id)}`}>
      <Untrusted text={called(of, "access point")} />
    </Link>
  );
}

const namesOf = (points: Named[]): string => {
  const [first = "", ...more] = points.map((p) => called(p, "access point"));
  return list([first, ...(more.length > 1 ? [counted(more.length, "other")] : more)]);
};

/**
 * How far it's known that a device is on Wi-Fi, and on which access point. The switch only sees the port that leads
 * there, so everything else is left open.
 */
export function howSure(location: Location): string | undefined {
  const sentences = [whatItIsOn(location), wifiCalled(location)].filter(Boolean);
  return sentences.length > 0 ? sentences.join(" ") : undefined;
}

/** The name of its Wi-Fi is somebody's word for a VLAN, and nothing that was measured. */
function wifiCalled({ vlan, wifiNames = [], onRadio }: Location): string | undefined {
  if (wifiNames.length === 0) return undefined;
  if (wifiNames.length === 1) return `${onRadio ? "That's" : "If it's on Wi-Fi, that's"} ${wifiNames[0]}, by the name that somebody entered for VLAN ${vlan}.`;
  return `Somebody entered ${wifiNames.length} names for the Wi-Fi of VLAN ${vlan}, ${list(wifiNames)}, so nobody knows which one ${onRadio ? "it's on" : "that would be"}.`;
}

function whatItIsOn({ at, behind, several, onAccessPoint, onRadio }: Location): string | undefined {
  if (several) return "Several devices announce themselves on that port, an access point among them. So there's something in between, and nobody knows what this one is connected through.";
  if (onAccessPoint) return onRadio ? "The access point has it on a radio, so it's on Wi-Fi." : "The access point doesn't say that this port is a radio, so it can be on Wi-Fi or on a cable.";
  if (!behind && at.nothingBetween) return "The switch once seen on this port is no longer visible, so this device may now be plugged in directly.";
  if (!behind && at.crowded) return "Something with many devices is on this port, such as a switch that no eye reads.";
  if (!behind && at.somewhereBehind) return "A switch or something like it is at the other end of that port, and no eye reads it.";
  if (!behind?.accessPoint) return behind?.silent ? `${called(behind.device)} doesn't tell who's connected to it, so nobody knows more than that.` : undefined;
  const { others = [] } = behind;
  const point = called(behind.device, "access point");
  if (others.length > 0) {
    return `${namesOf(others)} ${others.length > 1 ? "are" : "is"} behind it too, so this one can be connected to ${others.length > 1 ? "any" : "either"} of them, on Wi-Fi or by a cable.`;
  }
  return `${behind.notRead ? `No eye reads ${point}` : behind.silent ? `${point} doesn't tell who's connected to it` : "The switch only sees the port"}, so this can be Wi-Fi or a cable.`;
}

/** When the switch, or the access point itself, was last asked. */
export function SawItThere({ location: { lastSeen, onAccessPoint } }: { location: Location }) {
  return (
    <>
      {onAccessPoint ? "The access point" : "The switch"} saw it there <Ago date={lastSeen} />.
    </>
  );
}
