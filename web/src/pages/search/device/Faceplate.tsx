import { useQuery } from "@tanstack/react-query";
import { useId, useMemo, useRef, type ReactNode } from "react";
import { Link } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { frontOf } from "../../../parts/Face";
import { errorsSaid, powerSaid } from "../../../parts/portHealth";
import { PersonLink } from "../../../parts/PersonLink";
import { FactList, Table } from "../../../parts/Table";
import { useArrival, useShown } from "../../../parts/useShown";
import { called, counted, speed } from "../../../parts/words";
import { ErrorNotice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import type { SwitchPort, SwitchPorts } from "../data/network";
import { portsQuery } from "../data/queries";
import { PullButton, PulledAnswer, usePull } from "../../map/Pulled";
import { VlanChoice, VlanOffAnswer } from "../../map/VlanOff";
import { vlansThere } from "../../map/vlanOff";
import { Ago, shortTime } from "../parts/Ago";
import { nameBeside } from "../parts/names";
import { Pivot } from "../parts/Pivot";
import { columnsOf, whatItIs } from "../parts/brief";
import { otherEnds } from "../parts/otherEnds";
import { onPort, untaggedOn } from "../parts/ports";
import { troubleOn, useDevicesOn, type Trouble } from "../parts/trouble";
import { searchPath } from "../query/build";
import { Neighbors } from "./Network";
import { InTrouble, look, looks, state, unreadOn, type Look } from "./portState";
import { isWrong, PortTable, worstFirst } from "./PortTable";
import { SwitchFacts } from "./SwitchFacts";
import { Vlans } from "./Vlans";

/** On a new installation, everybody is new. */
const mostWrong = 10;

interface Props {
  /** Of the switch, as a device. */
  id: string;
  /** For the overview: only the front and the ports with something wrong. The front of a stack fills a phone, so there it's the list first. */
  brief?: "front first" | "list first";
  /** What else there is to say about it, below the heading. */
  children?: ReactNode;
}

/** The front of a switch: every port, how it is, and what's behind it. */
export function Faceplate({ id, brief, children }: Props) {
  const { data, error, refetch } = useQuery(portsQuery(useSearchApi(), id));
  const place = useRef<HTMLElement>(null);
  const { chosen, choose, close } = useShown(place);
  // As on the map: a port that's red there can't be black here.
  const { hits, missing, looking } = useDevicesOn(id);
  const trouble = useMemo(() => troubleOn(id, hits), [id, hits]);
  const detailsId = useId();
  // One at a time: whoever opens a port hasn't asked about that yet.
  const [onIt, everywhere] = [usePull(chosen ?? "all"), usePull("a VLAN")];
  const pull = { ...onIt, ask: (vlan?: number) => (everywhere.leave(), onIt.ask(vlan)) };
  const off = { ...everywhere, ask: (vlan?: number) => (onIt.leave(), everywhere.ask(vlan)) };
  if (!data) return error ? <ErrorNotice error={error} onRetry={() => void refetch()} /> : <p role="status">Loading its ports…</p>;
  const physical = data.ports.filter((p) => p.physical);
  const others = data.ports.filter((p) => !p.physical);
  // What's plugged into the cables of a LAG is listed on the LAG.
  const listed = [...physical, ...others.filter((p) => p.role !== "uplink" && p.attachedCount > 0)];
  const wrong = listed.filter((p) => isWrong(p, trouble));
  const port = data.ports.find((p) => p.name === chosen);
  const list = (
    <>
      <PortTable id={id} ports={brief ? worstFirst(wrong, trouble).slice(0, mostWrong) : listed} trouble={trouble} chosen={chosen} onChoose={choose} />
      {brief && wrong.length > mostWrong && (
        <p>
          <Link className="word" to={`/device/${encodeURIComponent(id)}/network`}>
            All {wrong.length.toLocaleString("en")} ports with something new or wrong
          </Link>
        </p>
      )}
    </>
  );
  // They're wider everywhere that this switch is drawn.
  const wide = new Set(frontOf(data.ports).uplinks.map((p) => p.name));
  return (
    <section ref={place} className="network" aria-labelledby={`${detailsId}-title`}>
      <div className="network__head">
        <h2 id={`${detailsId}-title`}>Its ports</h2>
        {!brief && chosen === undefined && <PullButton pull={pull} />}
      </div>
      {children}
      {!brief && <SwitchFacts of={data} />}
      {pull.asked && chosen === undefined && <PulledAnswer pick={{ deviceId: id }} what={visible(data.name)} close={pull.close} />}
      {missing && <p className="entry__alarm">{missing}</p>}
      {looking && <p className="quiet" role="status">Looking for what's new or wrong…</p>}
      {brief === "list first" && list}
      <div className="faceplates">
        {groups(physical).map(([prefix, ports]) => (
          <div key={prefix} className="faceplate" role="group" aria-label={`Ports ${visible(prefix)}`}>
            {prefix && (
              <span className="faceplate__prefix" aria-hidden="true">
                <Untrusted text={prefix} />
              </span>
            )}
            <div className="faceplate__blocks">
              {blocks(ports).map((block) => (
                <ul key={block[0]!.name}>
                  {block.map((p) => (
                    <li key={p.name}>
                      <button
                        type="button"
                        className={`port port--${look(p)}${wide.has(p.name) ? " port--wide" : ""}${p.role === "uplink" || p.leadsOn ? " port--leads" : ""}${p.spanningTree?.state === "blocking" && !trouble.has(p.name) ? " port--blocked" : ""}${trouble.has(p.name) ? " port--bad" : ""}`}
                        aria-label={`${visible(p.name)}, ${say(p, trouble.get(p.name))}`}
                        aria-expanded={p.name === chosen}
                        aria-controls={p.name === chosen ? detailsId : undefined}
                        title={say(p, trouble.get(p.name))}
                        onClick={() => choose(p.name)}
                      >
                        {visible(p.name.slice(prefix.length))}
                      </button>
                    </li>
                  ))}
                </ul>
              ))}
            </div>
          </div>
        ))}
      </div>
      {physical.length > 0 && (
        <p className="faceplate__legend">
          {["up", "down", "off", "leads"].map((one) => (
            <span key={one}>
              <span className={`port port--${one}`} aria-hidden="true" /> {one === "leads" ? "Leads to another switch" : looks[one as Look]}
            </span>
          ))}
          {physical.some((p) => p.spanningTree?.state === "blocking") && (
            <span>
              <span className="port port--blocked" aria-hidden="true" /> Blocked by spanning tree
            </span>
          )}
          {trouble.size > 0 && (
            <span>
              <span className="port port--bad" aria-hidden="true" /> New or wrong, in that port
            </span>
          )}
        </p>
      )}
      <div id={detailsId}>{port && <Details key={port.name} id={id} port={port} trouble={trouble.get(port.name)} vlans={data.vlans} multipleTrees={data.spanningTree?.multipleTrees ?? false} pull={pull} close={close} />}</div>
      {!brief && (
        <>
          <Leads ports={physical} chosen={chosen} onChoose={choose} />
          <Vlans id={id} vlans={data.vlans} pull={off} />
        </>
      )}
      {brief === "front first" && list}
      {!brief && listed.length > 0 && (
        <section className="on-ports">
          <h3>What's in each port</h3>
          {list}
        </section>
      )}
      {!brief && others.length > 0 && (
        <details className="service__more">
          <summary>{counted(others.length, "other interface")}, such as LAGs and VLANs</summary>
          <Table label="Other interfaces" columns={["Name", "How it is", "On it"]}>
            {others.map((p) => (
              <tr key={p.name}>
                <th scope="row">
                  <button className="faceplate__name" type="button" aria-pressed={p.name === chosen} onClick={() => choose(p.name)}>
                    <Untrusted text={p.name} />
                  </button>
                </th>
                <td>{state(p)}</td>
                <td data-label="On it">{p.attachedCount > 0 ? counted(p.attachedCount, "device") : "Nothing"}</td>
              </tr>
            ))}
          </Table>
        </details>
      )}
    </section>
  );
}

/** What's at the other end of its cables. Most cores have nothing else on their ports. */
function Leads({ ports, chosen, onChoose }: { ports: SwitchPort[]; chosen?: string; onChoose(name: string): void }) {
  const ends = ports.flatMap((p) => otherEnds(p).map((end) => ({ on: p.name, ...end })));
  if (ends.length === 0) return null;
  return (
    <section className="on-ports">
      <h3>Where its cables lead</h3>
      <Table label="Where its cables lead" columns={["Port", "Other end", "Its port"]}>
        {ends.map(({ on, name, port, id, read }) => (
          <tr key={`${on} ${id ?? name} ${port}`}>
            <th scope="row">
              <button className="faceplate__name" type="button" aria-pressed={on === chosen} onClick={() => onChoose(on)}>
                <Untrusted text={on} />
              </button>
            </th>
            <td>
              {id ? (
                <Link to={`/device/${encodeURIComponent(id)}${read ? "/network" : ""}`}>
                  <Untrusted text={called({ name }, "switch")} name />
                </Link>
              ) : (
                <Untrusted text={called({ name }, "switch")} name />
              )}
              {!read && <span className="quiet"> not read</span>}
            </td>
            <td data-label="Its port">{port ? <Untrusted text={port} name /> : "Not known"}</td>
          </tr>
        ))}
      </Table>
    </section>
  );
}

/** Everything that the look of a port says, in words. */
function say(port: SwitchPort, trouble?: Trouble): string {
  const parts = [state(port).toLowerCase()];
  if (port.role === "uplink") parts.push(port.leadsTo ? `leads to ${visible(port.leadsTo.name)}` : "leads to another switch");
  if (port.leadsOn) parts.push(port.crowded ? "something with many devices is on it" : `leads to ${unreadOn(port)}`);
  if (port.spanningTree?.state === "blocking") parts.push("blocked by spanning tree");
  else if (port.spanningTree?.rootPort) parts.push("root port");
  else if (port.spanningTree?.state === "unknown") parts.push("spanning tree state not known");
  if (port.attachedCount > 0) parts.push(counted(port.attachedCount, "device"));
  if (port.alias) parts.push(visible(port.alias));
  if (port.errors?.count) parts.push(errorsSaid(port.errors));
  if (trouble) parts.push(`${visible(trouble.names.join(", "))}: ${trouble.why}`);
  return parts.join(", ");
}

/** Ports whose names only differ in the last number go together, such as those of one switch in a stack. */
export function groups(ports: SwitchPort[]): [prefix: string, ports: SwitchPort[]][] {
  return [...Map.groupBy(ports, (p) => /^(.*?)\d+$/.exec(p.name)?.[1] ?? "")];
}

/** Twelve ports together, as most switches have them. The blocks wrap where there's no room. */
const blocks = (ports: SwitchPort[]): SwitchPort[][] => Array.from({ length: Math.ceil(ports.length / 12) }, (_, i) => ports.slice(i * 12, i * 12 + 12));

const reasons: Record<string, string> = {
  override: "because an administrator said so",
  neighbor: "going by what the switches announce",
  address: "because a switch's own address is behind it",
  waiting: "until it's clear what's behind it",
};

const mostVlans = 12;

const stpLabels: Record<NonNullable<SwitchPort["spanningTree"]>["state"], string> = {
  disabled: "Disabled",
  blocking: "Blocked by spanning tree",
  listening: "Listening",
  learning: "Learning",
  forwarding: "Forwarding",
  broken: "Broken",
  unknown: "Not known",
};

function stpFact(port: SwitchPort, multipleTrees: boolean): ReactNode {
  const st = port.spanningTree!;
  const other = port.leadsTo ? (
    <Link to={`/device/${encodeURIComponent(port.leadsTo.id)}/network`}>
      <Untrusted text={called(port.leadsTo, "switch")} />
    </Link>
  ) : port.neighbors[0]?.name ? (
    <Untrusted text={port.neighbors[0].name} />
  ) : null;
  let words: ReactNode;
  if (st.state === "blocking") {
    words = other ? <>Blocked by spanning tree: a second way to {other}</> : "Blocked by spanning tree";
  } else if (st.state === "forwarding" && st.rootPort) {
    words = "Forwarding, root port";
  } else if (st.state === "unknown") {
    words = multipleTrees ? "Not known (several spanning trees)" : "Not known";
  } else {
    words = stpLabels[st.state];
  }
  return (
    <>
      {words}
      {st.since && (
        <>
          , since <Ago date={st.since} words={shortTime(st.since)} />
        </>
      )}
    </>
  );
}

function Details({ id, port, trouble, vlans, multipleTrees, pull, close }: { id: string; port: SwitchPort; trouble?: Trouble; vlans: SwitchPorts["vlans"]; multipleTrees: boolean; pull: ReturnType<typeof usePull>; close(): void }) {
  const admin = useSession().session.role === "admin";
  const named = (vlan: number) => {
    const name = nameBeside(vlan, vlans.find((v) => v.id === vlan)?.name ?? "");
    return name ? `${vlan} (${name})` : String(vlan);
  };
  const several = (ids: number[]) => `${ids.slice(0, mostVlans).map(named).join(", ")}${ids.length > mostVlans ? ` and ${ids.length - mostVlans} more` : ""}`;
  const untagged = untaggedOn(port);
  const why = reasons[port.roleReason];
  const has = columnsOf(port.attached);
  const power = port.power && powerSaid(port.power);
  return (
    <section {...useArrival(close)} className="faceplate__details" aria-label={`Port ${visible(port.name)}`}>
      <h3>
        <Untrusted text={port.name} />
        {port.alias && (
          <span className="network__aside">
            {" "}
            <Untrusted text={port.alias} />
          </span>
        )}
      </h3>
      {trouble && <InTrouble trouble={trouble} />}
      <FactList
        facts={[
          ["How it is", `${state(port)}${port.status === "up" && port.bitsPerSecond > 0 ? `, at ${speed(port.bitsPerSecond)}` : ""}${port.status === "up" && port.duplex ? `, ${port.duplex} duplex` : ""}`],
          ...(untagged.length + port.tagged.length > 0
            ? ([
                [
                  "VLANs",
                  <Untrusted key="vlans" text={[untagged.length > 0 && several(untagged), port.tagged.length > 0 && `tagged: ${several(port.tagged)}`].filter(Boolean).join("; ")} />,
                ],
              ] as [string, ReactNode][])
            : []),
          ...(port.errors ? ([["Errors", errorsSaid(port.errors)]] as [string, ReactNode][]) : []),
          ...(power ? ([["Power", power]] as [string, ReactNode][]) : []),
          ...(port.lag ? ([["Part of", <Untrusted key="lag" text={port.lag} />]] as [string, ReactNode][]) : []),
          ...(port.spanningTree ? ([["Spanning tree", stpFact(port, multipleTrees)]] as [string, ReactNode][]) : []),
          [
            "What it's for",
            <>
              {port.role === "uplink" ? (
                <>
                  Leads to{" "}
                  {port.leadsTo ? (
                    <Link to={`/device/${encodeURIComponent(port.leadsTo.id)}/network`}>
                      <Untrusted text={called(port.leadsTo, "switch")} />
                    </Link>
                  ) : (
                    "another switch"
                  )}
                </>
              ) : port.leadsOn ? (
                port.crowded ? (
                  "Many devices share this port through something that may be a switch"
                ) : (
                  <Untrusted text={`Leads to ${unreadOn(port)}`} />
                )
              ) : port.role === "edge" ? (
                "Devices are plugged in here"
              ) : (
                "Not known yet"
              )}
              {why && `, ${why}`}. {admin && <Link to={`/settings/switches/edit/${encodeURIComponent(id)}?port=${encodeURIComponent(port.name)}`}>Set it by hand</Link>}
            </>,
          ],
        ]}
      />
      {port.neighbors.length > 0 && <Neighbors neighbors={port.neighbors} />}
      {port.attached.length > 0 ? (
        <Table label={`What's on ${visible(port.name)}`} columns={["Device", ...(has.what ? ["What it is"] : []), ...(has.person ? ["Person"] : []), "MAC address", "VLAN", "Seen there"]}>
          {port.attached.map((a) => (
            <tr key={`${a.mac} ${a.vlan}`} className={a.current ? undefined : "facts__past"}>
              <th scope="row">
                {a.device.id ? (
                  <Link to={`/device/${encodeURIComponent(a.device.id)}`}>
                    <Untrusted text={a.device.name || a.mac} />
                  </Link>
                ) : (
                  "Not in the inventory yet"
                )}
                {a.somewhereBehind && ", somewhere behind it"}
              </th>
              {has.what && <td>{whatItIs(a.about) && <Untrusted text={whatItIs(a.about)} />}</td>}
              {has.person && <td>{a.about?.person && <PersonLink name={a.about.person} fullName={a.about.personFullName} short />}</td>}
              <td>
                <Pivot filter="mac" value={a.mac} />
              </td>
              <td data-label="VLAN">{a.vlan === undefined ? "Not known" : <Pivot filter="vlan" value={String(a.vlan)} />}</td>
              <td>
                <Ago date={a.lastSeen} />
              </td>
            </tr>
          ))}
        </Table>
      ) : (
        port.role !== "uplink" && <p className="network__aside">{port.lag ? "What's behind it is listed on its LAG." : "Nothing is known to be on it."}</p>
      )}
      {port.attachedCount > 0 && (
        <p>
          {port.attachedCount > port.attached.filter((a) => a.current).length && `There are ${port.attachedCount.toLocaleString("en")} on it now, and these are the latest. `}
          <Link to={searchPath(onPort(id, port.name))}>Search for what's on it</Link>
        </p>
      )}
      <p className="faceplate__do">
        <PullButton pull={pull} />
        {pull.vlan === undefined && (
          <button className="word" type="button" onClick={close}>
            Close
          </button>
        )}
      </p>
      <VlanChoice vlans={vlansThere([{ port, names: vlans }])} pull={pull} />
      {pull.vlan !== undefined ? (
        <VlanOffAnswer pick={{ deviceId: id, port: port.name, vlan: pull.vlan }} on={`port ${visible(port.name)}`} close={pull.close} />
      ) : (
        pull.asked && <PulledAnswer pick={{ deviceId: id, port: port.name }} what={`port ${visible(port.name)}`} close={pull.close} />
      )}
    </section>
  );
}
