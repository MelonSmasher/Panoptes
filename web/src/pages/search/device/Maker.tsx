import { list } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import type { Device, Fact, ProbableMaker } from "../data/types";
import { isMaker } from "../parts/makers";
import { Pivot } from "../parts/Pivot";

/** Who registered its MAC addresses. That can be who made its network card, and not the device. */
export const registeredTo = (macs: Device["macs"]): string[] => [...new Set(macs.flatMap((m) => m.vendor ?? []))];

/** Who made it, as it says itself. If it doesn't, and nobody has registered its address, who probably did, and why. */
export function Maker({ macs, said }: Pick<Device, "macs"> & { said?: Fact }) {
  if (said) {
    const registered = registeredTo(macs).find((name) => isMaker(name, said.value));
    return (
      <>
        {said.probably && <span className="facts__plain">Probably </span>}
        {registered ? <Pivot filter="vendor" value={registered} label={said.value} /> : <Untrusted text={said.value} />}
      </>
    );
  }
  return probableMakers(macs).map((maker) => (
    <div key={maker.name}>
      <span className="facts__plain">Probably</span> <Pivot filter="vendor.probably" value={maker.name} />
      <details>
        <summary>Why</summary>
        <ul className="kind__reasons">
          <li>Its MAC address is one of theirs with one bit changed, as with many routers and access points.</li>
          <li>
            <Untrusted text={evidence(maker)} />
          </li>
        </ul>
      </details>
    </div>
  ));
}

/** Those of its addresses that say nothing about who made it, by what people call the company. */
export const partsBy = (macs: Device["macs"]): string[] => [...new Set(macs.flatMap((m) => m.partBy ?? []))];

/** Why nobody knows who made it, though somebody registered its address. */
export function PartBy({ names }: { names: string[] }) {
  return (
    <>
      Not known
      <div className="facts__aside">
        Its network {names.length > 1 ? "parts are" : "part is"} from <Untrusted text={list(names)} />, {names.length > 1 ? "and theirs are" : "whose parts are"} in devices of many brands.
      </div>
    </>
  );
}

export const probableMakers = (macs: Device["macs"]): ProbableMaker[] =>
  registeredTo(macs).length > 0 ? [] : [...new Map(macs.flatMap((m) => (m.probably ? [[m.probably.name, m.probably] as const] : []))).values()];

/** What speaks for a maker besides the address. A sign that isn't here is shown as the server names it. */
export function evidence({ sign, said }: ProbableMaker): string {
  switch (sign) {
    case "vendor":
      return "Another of its addresses is registered to them.";
    case "upnp.manufacturer":
    case "upnp.model":
      return `It calls itself "${said}" over UPnP.`;
    case "upnp.type":
      return "It says over UPnP that it's a gateway to the internet.";
    case "lldp.description":
      return `It calls itself "${said}" to the switch that it's on.`;
    case "snmp.object_id":
      return `Over SNMP, it gives an ID of theirs, ${said}.`;
    case "snmp.description":
      return `It calls itself "${said}" over SNMP.`;
    case "title":
      return `It has a web page called "${said}".`;
    case "cert":
      return `It has a certificate for "${said}".`;
    case "gateway":
      return "An eye has it for the default gateway of its network.";
    case "routes":
      return "It knows the hosts on several networks, as routers do.";
  }
  return said ? `${sign} is "${said}".` : `${sign}.`;
}
