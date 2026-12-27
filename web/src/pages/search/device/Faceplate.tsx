import { useQuery } from "@tanstack/react-query";
import { Fragment, useId, useMemo, useRef } from "react";
import { Link } from "react-router";
import { useSession } from "../../../auth/SessionGate";
import { frontOf } from "../../../parts/Face";
import { errorsSaid, powerSaid, unitsSaid } from "../../../parts/portHealth";
import { FactList, Table } from "../../../parts/Table";
import { useArrival, useShown } from "../../../parts/useShown";
import { called, counted, speed } from "../../../parts/words";
import { ErrorNotice } from "../../../shell/Notice";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import type { Attached, SwitchPort, SwitchPorts } from "../data/network";
import { portsQuery } from "../data/queries";
import { PullButton, PulledAnswer, usePull } from "../../map/Pulled";
import { Ago, shortTime } from "../parts/Ago";
import { Pivot } from "../parts/Pivot";
import { otherEnds } from "../parts/otherEnds";
import { onOrBehind, onPort } from "../parts/ports";
import { namesOf, troubleOn, useDevicesOn, type Trouble } from "../parts/trouble";
import { searchPath } from "../query/build";
import { Neighbors } from "./Network";
import { Vlans } from "./Vlans";

/** The front of a switch: every port, how it is, and what's behind it. */
export function Faceplate({ id }: { id: string }) {
  const { data, error, refetch } = useQuery(portsQuery(useSearchApi(), id));
  const place = useRef<HTMLElement>(null);
  const { chosen, choose, close } = useShown(place);
  // As on the map: a port that's red there can't be black here.
  const { hits, missing, looking } = useDevicesOn(id);
  const trouble = useMemo(() => troubleOn(id, hits), [id, hits]);
  const detailsId = useId();
  // One at a time: whoever opens a port hasn't asked about that yet.
  const pull = usePull(chosen ?? "all");
  if (!data) return error ? <ErrorNotice error={error} onRetry={() => void refetch()} /> : <p role="status">Loading its ports…</p>;
  const physical = data.ports.filter((p) => p.physical);
  const others = data.ports.filter((p) => !p.physical);
  const port = data.ports.find((p) => p.name === chosen);
  // They're wider everywhere that this switch is drawn.
  const wide = new Set(frontOf(data.ports).uplinks.map((p) => p.name));
  return (
    <section ref={place} className="network" aria-labelledby={`${detailsId}-title`}>
      <h2 id={`${detailsId}-title`}>Its ports</h2>
      <About ports={data} />
      {chosen === undefined && !pull.asked && (
        <p>
          <PullButton pull={pull} />
        </p>
      )}
      {pull.asked && chosen === undefined && <PulledAnswer pick={{ deviceId: id }} what={visible(data.name)} close={pull.close} />}
      {missing && <p className="entry__alarm">{missing}</p>}
      {looking && <p className="quiet" role="status">Looking for what's new or wrong…</p>}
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
      <Leads ports={physical} chosen={chosen} onChoose={choose} />
      <Vlans vlans={data.vlans} />
      <OnPorts id={id} ports={data.ports} trouble={trouble} chosen={chosen} onChoose={choose} />
      {others.length > 0 && (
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

function About({ ports: { description, location, contact, portsRead, hostsRead, spanningTree, ports, powerUnits } }: { ports: SwitchPorts }) {
  return (
    <>
      {description && (
        <p>
          <Untrusted text={description} />
        </p>
      )}
      {(location || contact) && (
        <p>
          {location && (
            <>
              At <Untrusted text={location} />
            </>
          )}
          {location && contact && ". "}
          {contact && (
            <>
              Contact: <Untrusted text={contact} />
            </>
          )}
        </p>
      )}
      {powerUnits && powerUnits.length > 0 && <p>{unitsSaid(powerUnits)}</p>}
      {spanningTree && (
        <p>
          {spanningTree.isRoot ? (
            // With several trees, only one of them is read that far.
            spanningTree.multipleTrees ? "This switch is the root of one of its spanning trees." : "This switch is the spanning tree root."
          ) : spanningTree.root ? (
            <>
              Spanning tree root:{" "}
              {spanningTree.root.id ? (
                <Link to={`/device/${encodeURIComponent(spanningTree.root.id)}/network`}>
                  <Untrusted text={called(spanningTree.root, "switch")} />
                </Link>
              ) : (
                <Untrusted text={spanningTree.root.name} />
              )}
              {spanningTree.rootPort && (
                <>
                  , through port <Untrusted text={spanningTree.rootPort} />
                </>
              )}
              .
            </>
          ) : spanningTree.rootMac ? (
            <>
              Spanning tree root: <Untrusted text={spanningTree.rootMac} />
              {spanningTree.rootPort && (
                <>
                  , through port <Untrusted text={spanningTree.rootPort} />
                </>
              )}
              .
            </>
          ) : null}
          {spanningTree.topologyChanged && (
            <>
              {" "}
              Topology last changed <Ago date={spanningTree.topologyChanged} />.
            </>
          )}
          {spanningTree.multipleTrees && " Runs several spanning trees."}
          {spanningTree.readAt && (
            <>
              {" "}
              As of <Ago date={spanningTree.readAt} />.
            </>
          )}
        </p>
      )}
      <p className="network__aside">
        {portsRead ? (
          <>
            Its ports were read <Ago date={portsRead} />
          </>
        ) : (
          "Its ports haven't been read yet"
        )}
        {hostsRead ? (
          <>
            , and what's plugged in <Ago date={hostsRead} />.
          </>
        ) : ports.length > 0 ? (
          ". It hasn't said yet what's plugged in."
        ) : (
          "."
        )}
      </p>
    </>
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

const mostNames = 3;

/** Who's plugged in, port by port. There can be many on one: behind an access point, or another box. */
function OnPorts({ id, ports, trouble, chosen, onChoose }: { id: string; ports: SwitchPort[]; trouble: Map<string, Trouble>; chosen?: string; onChoose(name: string): void }) {
  const used = ports.filter((p) => p.role !== "uplink" && p.attachedCount > 0);
  if (used.length === 0) return null;
  const listed = (devices: Attached[]) =>
    devices.map(({ device, mac }, i) => (
      <Fragment key={mac}>
        {i > 0 && ", "}
        {device.id ? (
          <Link to={`/device/${encodeURIComponent(device.id)}`}>
            <Untrusted text={device.name || mac} />
          </Link>
        ) : (
          <Pivot filter="mac" value={mac} />
        )}
      </Fragment>
    ));
  return (
    <section className="on-ports">
      <h3>{used.some((p) => onOrBehind(p).behind.length > 0) ? "What's plugged in, or somewhere behind" : "What's plugged in"}</h3>
      <Table label="What's plugged in" columns={["Port", "Devices", "Who"]}>
        {used.map((p) => {
          const { on, behind, somewhere } = onOrBehind(p);
          const first = on.slice(0, mostNames);
          const then = behind.slice(0, mostNames - first.length);
          const more = Math.max(0, p.attachedCount - mostNames);
          return (
            <tr key={p.name}>
              <th scope="row">
                <button className="faceplate__name" type="button" aria-pressed={p.name === chosen} onClick={() => onChoose(p.name)}>
                  <Untrusted text={p.name} />
                </button>
              </th>
              <td className="num" data-label="Devices">
                {p.attachedCount.toLocaleString("en")}
              </td>
              <td>
                {listed(first)}
                {then.length > 0 && (first.length === 0 ? "Somewhere behind it: " : somewhere ? ", and somewhere behind it " : ", and behind it ")}
                {listed(then)}
                {more > 0 && (
                  <>
                    {" and "}
                    <Link to={searchPath(onPort(id, p.name))} aria-label={`${more} more on ${visible(p.name)}`}>
                      {more.toLocaleString("en")} more
                    </Link>
                  </>
                )}
                {trouble.has(p.name) && <InTrouble trouble={trouble.get(p.name)!} alone={p.attachedCount === 1} />}
              </td>
            </tr>
          );
        })}
      </Table>
    </section>
  );
}

/** What's new or wrong on a port, and with whom if there's more than one. */
function InTrouble({ trouble, alone = false }: { trouble: Trouble; alone?: boolean }) {
  return (
    <span className="faceplate__trouble">
      <span className="flag">{trouble.why}</span>
      {!alone && <Untrusted text={namesOf(trouble)} />}
    </span>
  );
}

type Look = "up" | "down" | "off" | "unknown";

function look({ admin, status }: SwitchPort): Look {
  if (admin === "down") return "off";
  if (status === "up") return "up";
  return status === "" || status === "unknown" ? "unknown" : "down";
}

const looks: Record<Look, string> = { up: "Up", down: "Down", off: "Switched off", unknown: "It doesn't say" };

const state = (port: SwitchPort) => looks[look(port)];

/** The switch on a port that nobody reads, by its name if there's only one. */
function unreadOn(port: SwitchPort): string {
  const [end, ...others] = otherEnds(port).filter((e) => !e.read);
  return end && others.length === 0 ? `${visible(end.name)}, which no eye reads` : "a switch that no eye reads";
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

function stpFact(port: SwitchPort, multipleTrees: boolean): React.ReactNode {
  const st = port.spanningTree!;
  const other = port.leadsTo ? (
    <Link to={`/device/${encodeURIComponent(port.leadsTo.id)}/network`}>
      <Untrusted text={called(port.leadsTo, "switch")} />
    </Link>
  ) : port.neighbors[0]?.name ? (
    <Untrusted text={port.neighbors[0].name} />
  ) : null;
  let words: React.ReactNode;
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
    const name = vlans.find((v) => v.id === vlan)?.name;
    return name ? `${vlan} (${name})` : String(vlan);
  };
  const several = (ids: number[]) => `${ids.slice(0, mostVlans).map(named).join(", ")}${ids.length > mostVlans ? ` and ${ids.length - mostVlans} more` : ""}`;
  const untagged = port.untagged.length > 0 ? port.untagged : port.pvid !== undefined ? [port.pvid] : [];
  const why = reasons[port.roleReason];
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
              ] as [string, React.ReactNode][])
            : []),
          ...(port.errors ? ([["Errors", errorsSaid(port.errors)]] as [string, React.ReactNode][]) : []),
          ...(power ? ([["Power", power]] as [string, React.ReactNode][]) : []),
          ...(port.lag ? ([["Part of", <Untrusted key="lag" text={port.lag} />]] as [string, React.ReactNode][]) : []),
          ...(port.spanningTree ? ([["Spanning tree", stpFact(port, multipleTrees)]] as [string, React.ReactNode][]) : []),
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
        <Table label={`What's on ${visible(port.name)}`} columns={["Device", "MAC address", "VLAN", "Seen there"]}>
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
        <button className="word" type="button" onClick={close}>
          Close
        </button>
      </p>
      {pull.asked && <PulledAnswer pick={{ deviceId: id, port: port.name }} what={`port ${visible(port.name)}`} close={pull.close} />}
    </section>
  );
}
