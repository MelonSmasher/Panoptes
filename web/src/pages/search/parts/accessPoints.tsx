import type { ReactNode } from "react";
import { Link } from "react-router";
import { called, capital, counted, either, list } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import type { Location, OwnWifi } from "../data/network";
import type { Named } from "../data/types";
import { Ago, At } from "./Ago";
import { nameBeside } from "./names";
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

/** Whether this is where a device is on a Wi-Fi, by its own sign-in. Then nothing is left to guess. An older place, or another card's, isn't. */
export const isSure = (location: Location, own?: OwnWifi): own is OwnWifi => !!own?.still && location.current && own.mac === location.mac && own.vlan === location.vlan;

/** The access point that a device is connected through. If a switch only has it somewhere behind a port, its own sign-in can say which one. */
export function pointOf(location: Location, own?: OwnWifi): Named | undefined {
  if (location.behind) return location.behind.device;
  const somewhere = !location.onAccessPoint && (location.several || location.at.somewhereBehind);
  return somewhere && isSure(location, own) && own.askedBy.accessPoint ? own.askedBy.device : undefined;
}

/**
 * How far it's known that a device is on Wi-Fi, and on which access point. The switch only sees the port that leads
 * there, so everything else is left open, unless the device has signed in to a Wi-Fi itself.
 */
export function howSure(location: Location, own?: OwnWifi): string | undefined {
  const sure = isSure(location, own);
  const sentences = [
    !location.behind && pointOf(location, own) ? undefined : whatItIsOn(location, sure),
    sure ? undefined : (radioCalled(location) ?? wifiCalled(location) ?? pointCalled(location)),
  ].filter(Boolean);
  return sentences.length > 0 ? sentences.join(" ") : undefined;
}

/** The same in a few words, for a page that's about more than that: "Wi-Fi Guests, or a cable". Its Network tab has all of it. */
export function inShort(location: Location, own?: OwnWifi): string | undefined {
  if (isSure(location, own) || whatItIsOn(location, false) === undefined) return undefined;
  const { behind, onAccessPoint, onRadio, learnedWifiNames = [], taughtWifiNames = [], wifiNames = [], accessPointWifiNames = [] } = location;
  // The first of these that knows a name is the one that knows best.
  const [names = []] = [onAccessPoint && radioCalled(location) ? accessPointWifiNames : [], [...new Set([...learnedWifiNames, ...taughtWifiNames])], wifiNames, accessPointWifiNames].filter((all) => all.length > 0);
  const wifi = `Wi-Fi ${either(names)}`;
  if (onAccessPoint && onRadio) return names.length > 0 ? wifi : "On Wi-Fi";
  // Behind a phone or the like, it's on a cable. And without a name, nothing says that there's any Wi-Fi behind a port.
  if (behind ? !behind.accessPoint : !onAccessPoint && names.length === 0) return undefined;
  const points = behind?.others?.length ? [behind.device, ...behind.others] : [];
  return `${names.length > 0 ? `${wifi}, or` : "Wi-Fi or"} a cable${points.length > 0 ? `, through ${either(points.map((o) => called(o, "access point")))}` : ""}`;
}

/** Its radio has one name, so there's nothing left to guess. */
const radioCalled = ({ onAccessPoint, accessPointWifiNames: names = [], moreAccessPointWifiNames: more }: Location): string | undefined =>
  onAccessPoint && !more && names.length === 1 ? `The Wi-Fi there is ${names[0]}.` : undefined;

/** What the Wi-Fi of a VLAN is called, from sign-ins, from access points or from somebody's word. None of it was measured on this device. */
function wifiCalled({ wifiNames: said = [], learnedWifiNames: learned = [], taughtWifiNames: taught = [] }: Location): string | undefined {
  const heard = taught.filter((name) => !learned.includes(name));
  const more = said.filter((name) => !learned.includes(name) && !taught.includes(name));
  if (learned.length + heard.length === 0) return more.length > 0 ? `Somebody entered ${list(more)} as this VLAN's Wi-Fi.` : undefined;
  const parts = [
    learned.length > 0 && `devices in this VLAN sign in to ${list(learned)}`,
    heard.length > 0 && `access points have ${list(heard)} in this VLAN`,
    more.length > 0 && `somebody entered ${list(more)}`,
  ].filter((p) => p !== false);
  return `${capital(parts.join(", and "))}.`;
}

/** What the access point says itself. With several names, nobody knows which one a device is on, nor if it can have others. */
function pointCalled({ behind, onAccessPoint, accessPointWifiNames: names = [], moreAccessPointWifiNames: more }: Location): string | undefined {
  if (names.length === 0) return undefined;
  const point = onAccessPoint || !behind ? "the access point" : called(behind.device, "access point");
  if (more) return `${onAccessPoint || !behind ? "The access point" : point} has at least the Wi-Fi ${list(names)}.`;
  return `The Wi-Fi of ${point} is ${either(names)}.`;
}

const day = 24 * 60 * 60 * 1000;

/** The VLAN by its number, and by the name that its switch has for it. */
export function Vlan({ id, name }: { id: number; name: string }) {
  return (
    <>
      <Pivot filter="vlan" value={String(id)} />
      {nameBeside(id, name) && (
        <>
          {" "}
          (<Untrusted text={name} />)
        </>
      )}
    </>
  );
}

/** Since when a device signs in to its Wi-Fi, when it last did, and through what, unless the page says already that it's connected through that. */
export function SignedIn({ own, place }: { own: OwnWifi; place?: Location }) {
  const { last, since, askedBy } = own;
  const { device, name, address } = askedBy;
  const through = device && place && device.id === pointOf(place, own)?.id ? undefined : device ? <Point of={device} /> : name || address ? <Untrusted text={name || address} /> : undefined;
  return (
    <>
      {last.getTime() - since.getTime() > day ? (
        <>
          Since <At date={since} />, last signed in <Ago date={last} />
        </>
      ) : (
        <>
          Signed in <Ago date={last} />
        </>
      )}
      {through && <> through {through}</>}.
    </>
  );
}

function whatItIsOn({ at, behind, several, onAccessPoint, onRadio }: Location, wireless: boolean): string | undefined {
  if (several) return "Several devices are on that port, so nobody knows which one this is connected through.";
  if (onAccessPoint) return wireless ? undefined : onRadio ? "The access point has it on a radio, so it's on Wi-Fi." : "It can be on Wi-Fi or on a cable.";
  if (!behind && at.nothingBetween) return "The switch once seen on this port is gone.";
  if (!behind && at.crowded) return "Something with many devices is on this port, such as a switch that no eye reads.";
  if (!behind && at.somewhereBehind) return "A switch or something like it is at the other end of that port, and no eye reads it.";
  if (!behind?.accessPoint) return behind?.silent ? `${called(behind.device)} doesn't tell who's connected to it.` : undefined;
  const { others = [] } = behind;
  const point = called(behind.device, "access point");
  if (others.length > 0) {
    return `${namesOf(others)} ${others.length > 1 ? "are" : "is"} behind it too, so this one can be connected to ${others.length > 1 ? "any" : "either"} of them${wireless ? "" : ", on Wi-Fi or by a cable"}.`;
  }
  if (wireless) return undefined;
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
