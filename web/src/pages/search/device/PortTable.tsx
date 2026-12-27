import { Link } from "react-router";
import { errorsSaid } from "../../../parts/portHealth";
import { SocketPlate } from "../../../parts/SocketPlate";
import { Table } from "../../../parts/Table";
import { called, counted } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { allVlans, paceWords, vlanWords } from "../../ports/words";
import type { Attached, SwitchPort } from "../data/network";
import { Ago } from "../parts/Ago";
import { type OtherEnd, otherEnds } from "../parts/otherEnds";
import { Pivot } from "../parts/Pivot";
import { onOrBehind, onPort } from "../parts/ports";
import type { Trouble } from "../parts/trouble";
import { searchPath } from "../query/build";
import { InTrouble, look, state, untaggedOn } from "./portState";
import "./porttable.css";

interface Props {
  /** Of the switch, as a device. */
  id: string;
  ports: SwitchPort[];
  trouble: Map<string, Trouble>;
  chosen?: string;
  onChoose(name: string): void;
}

/** What somebody has to look at comes first: who's new or wrong, then frames that go wrong. The others are in the order of the switch. */
export function worstFirst(ports: SwitchPort[], trouble: Map<string, Trouble>): SwitchPort[] {
  const rank = (p: SwitchPort) => (trouble.has(p.name) ? 0 : p.errors?.count ? 1 : 2);
  return ports.toSorted((a, b) => rank(a) - rank(b));
}

export const isWrong = (port: SwitchPort, trouble: Map<string, Trouble>): boolean => trouble.has(port.name) || Boolean(port.errors?.count);

/** What's in each port of a switch, a line each. */
export function PortTable({ id, ports, trouble, chosen, onChoose }: Props) {
  if (ports.length === 0) return null;
  return (
    <div className="porttable">
      <Table label="What's in each port" columns={["Port", "Written on it", "State", "Speed", "VLAN", "Who's there"]}>
        {worstFirst(ports, trouble).map((p) => {
          const vlans = { untagged: untaggedOn(p), tagged: p.tagged };
          const { untagged, tagged } = vlanWords(vlans);
          const now = look(p);
          return (
            <tr key={p.name}>
              <th scope="row">
                <button type="button" aria-pressed={p.name === chosen} onClick={() => onChoose(p.name)}>
                  <SocketPlate name={p.name} state={now === "off" ? "switched_off" : now} bad={trouble.has(p.name)} />
                  <span className="porttable__name">
                    <Untrusted text={p.name} />
                  </span>
                </button>
              </th>
              <td className="porttable__said">{p.alias && <Untrusted text={p.alias} />}</td>
              <td className="porttable__state">
                {state(p)}
                {p.spanningTree?.state === "blocking" && (
                  <span className="quiet" title="Blocked by spanning tree">
                    , blocked
                  </span>
                )}
                {p.errors?.count ? (
                  <span className="quiet" title={errorsSaid(p.errors)}>
                    , {counted(p.errors.count, "error")}
                  </span>
                ) : null}
              </td>
              <td className="porttable__pace">{now === "up" && paceWords({ bitsPerSecond: p.bitsPerSecond, duplex: p.duplex ?? "" })}</td>
              <td className="porttable__vlans" data-label="VLAN" title={allVlans(vlans)}>
                {untagged}
                {untagged && tagged && ", "}
                {tagged && <span className="quiet">{tagged}</span>}
              </td>
              <td className="porttable__who">
                <div>
                  <Who id={id} port={p} />
                  {trouble.has(p.name) && <InTrouble trouble={trouble.get(p.name)!} alone={p.attachedCount === 1} />}
                </div>
              </td>
            </tr>
          );
        })}
      </Table>
    </div>
  );
}

const Host = ({ of: { device, mac } }: { of: Attached }) =>
  device.id ? (
    <Link to={`/device/${encodeURIComponent(device.id)}`}>
      <Untrusted text={device.name || mac} />
    </Link>
  ) : (
    <Pivot filter="mac" value={mac} />
  );

/** An access point that no eye reads, and that only says that it's there. */
function accessPointOn({ neighbors }: SwitchPort): OtherEnd | undefined {
  const it = neighbors.find((n) => n.name && n.capabilities.includes("wlan_access_point"));
  return it && { name: it.known?.name || it.name, port: it.port, id: it.known?.id, read: false };
}

/** Who's in a port, or where its cable leads. If there's nobody now, it's who was there last. */
function Who({ id, port }: { id: string; port: SwitchPort }) {
  const { on, behind, plugged } = onOrBehind(port);
  const uplink = port.role === "uplink";
  // What announces itself there is what's plugged in, such as an access point, and the others are behind it.
  const far = plugged && !uplink ? undefined : (otherEnds(port)[0] ?? accessPointOn(port));
  // Everybody is behind an uplink, which says nothing about it.
  const host = uplink ? undefined : (plugged ?? on[0] ?? behind[0]);
  const others = port.attachedCount - 1;
  const last = port.attached.find((a) => !a.current);
  const announced = port.neighbors.find((n) => n.name);
  return (
    <span>
      {far &&
        (far.id ? (
          <Link to={`/device/${encodeURIComponent(far.id)}${far.read ? "/network" : ""}`}>
            <Untrusted text={called(far, "switch")} name />
          </Link>
        ) : (
          <Untrusted text={called(far, "switch")} name />
        ))}
      {host ? (
        <>
          {far ? <span className="quiet">, behind it </span> : !on[0] && <span className="quiet">Behind it </span>}
          <Host of={host} />
          {others > 0 && (
            <>
              {" and "}
              <Link to={searchPath(onPort(id, port.name))} aria-label={`${others.toLocaleString("en")} more on ${visible(port.name)}`}>
                {others.toLocaleString("en")} more
              </Link>
            </>
          )}
        </>
      ) : far ? null : uplink ? (
        <span className="quiet">Another switch</span>
      ) : announced ? (
        <Untrusted text={announced.name} name />
      ) : last ? (
        <span className="quiet">
          Last <Host of={last} /> <Ago date={last.lastSeen} />
        </span>
      ) : (
        port.lag && (
          <span className="quiet">
            Part of <Untrusted text={port.lag} />
          </span>
        )
      )}
    </span>
  );
}
