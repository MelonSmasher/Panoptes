import type { ReactNode } from "react";
import { Link } from "react-router";
import { Face, type Front } from "../../parts/Face";
import { QueryLink } from "../../parts/QueryLink";
import { counted, speed } from "../../parts/words";
import { visible } from "../../text/untrusted";
import { Untrusted } from "../../text/Untrusted";
import { Pivots } from "../../parts/Pivots";
import { useArrival } from "../../parts/useShown";
import type { Attached, SwitchPort } from "../search/data/network";
import { Ago } from "../search/parts/Ago";
import { onOrBehind } from "../search/parts/ports";
import { namesOf, type Trouble } from "../search/parts/trouble";
import type { LinkEnd, MapNode } from "./data/types";
import { endQuery, workedOut } from "./links";
import { PullButton, type usePull } from "./Pulled";
import { VlanChoice } from "./VlanOff";
import type { VlanThere } from "./vlanOff";
import { kinds, nameOf, type Beyond, type Connection } from "./view";

interface CableProps {
  /** Who is behind the other end, if nobody reads that. */
  beyond: Beyond[];
  root: MapNode;
  front?: Front;
  otherFront?: Front;
  connection: Connection;
  /** What's new or wrong there, or behind it. */
  trouble?: Trouble;
  /** Puts the other end at the top. */
  onTop(node: MapNode): void;
  /** Works out who'd be cut off without it. Not set if it isn't there any more. */
  pull?: ReturnType<typeof usePull>;
  /** What's on it, and the only one that the map is about now. */
  vlans: VlanThere[];
  only?: number;
  close(): void;
}

/** Its model and version. If nobody knows those, what it says of itself, unless it has a page for that. */
const about = ({ model, system, description, device }: MapNode): string => [model, system].filter(Boolean).join(", ") || (device ? "" : description);

/** The chosen cable: both of its ends, what it is, and who says so. */
export function ChosenCable({ beyond, root, front, otherFront, connection, trouble, onTop, pull, vlans, only, close }: CableProps) {
  const { here, there, node, link } = connection;
  const hardware = about(node);
  return (
    <section {...useArrival(close)} className="chosen chosen--cable bleed" aria-label={`The cable between ${visible(nameOf(root))} and ${visible(nameOf(node))}`}>
      <End node={root} end={here} front={front} />
      <div className="chosen__link">
        <How connection={connection} bothRead={root.polled && node.polled} />
      </div>
      <End node={node} end={there} front={otherFront} right>
        <p className="chosen__more">
          {node.polled && node.devices > 0 && <strong>{counted(node.devices, "device")}, </strong>}
          {hardware ? <Untrusted text={hardware} multiline /> : kinds[node.kind].one}
          {/* Anything else is on its own page, if it has one. */}
          {!node.device && node.addresses.length > 0 && (
            <>
              , <Pivots filter="ip" of={node.addresses} />
            </>
          )}
          {!node.polled && node.kind !== "eye" && ", nobody reads it"}
          {node.stale && node.lastSeen && (
            <>
              , {node.polled ? "last answered" : "last heard"} <Ago date={node.lastSeen} />
            </>
          )}
        </p>
      </End>
      {trouble && (
        <p className="chosen__note">
          {trouble.names[0] !== nameOf(node) && "Behind it, "}
          <Untrusted text={namesOf(trouble)} />: <strong>{trouble.why}</strong>
        </p>
      )}
      {beyond.map(({ node: far, port }) => (
        <p className="chosen__note" key={`${far.id} ${port}`}>
          Leads on to{" "}
          <button className="word" type="button" onClick={() => onTop(far)}>
            <Untrusted text={nameOf(far)} />
          </button>
          , at <Untrusted text={far.otherSite!.name} />
          {port && <Untrusted text={`, on its port ${port}`} />}.
        </p>
      ))}
      <div className="chosen__actions">
        {pull && <PullButton pull={pull} />}
        {pull && <VlanChoice vlans={vlans} only={only} pull={pull} />}
        <div className="chosen__do">
          {node.polled && (
            <button className="word" type="button" onClick={() => onTop(node)}>
              View cables
            </button>
          )}
          {node.device && (
            <Link className="word" to={`/device/${encodeURIComponent(node.device.id)}${node.polled ? "/network" : ""}`}>
              {node.polled ? "View ports" : "View device"}
            </Link>
          )}
          {pull?.vlan === undefined && <CloseIt close={close} />}
        </div>
      </div>
    </section>
  );
}

/** Not there while there's an answer about a VLAN: that has its own right below. */
const CloseIt = ({ close }: { close(): void }) => (
  <button className="word" type="button" onClick={close}>
    Close
  </button>
);

function End({ node, end, front, right = false, children }: { node: MapNode; end: LinkEnd; front?: Front; right?: boolean; children?: ReactNode }) {
  const query = endQuery(end, node);
  return (
    <div className={right ? "chosen__end chosen__end--right" : "chosen__end"}>
      {front && <Face front={front} chosen={end.members[0] ?? end.port} />}
      <div className="chosen__identity">
        <strong className="loud">
          <Untrusted text={nameOf(node)} name />
        </strong>
        <span>
          {end.port && "Port "}
          {end.port ? (
            <QueryLink query={query} label={`${visible(end.port)} of ${visible(nameOf(node))}`}>
              <Untrusted text={end.port} />
            </QueryLink>
          ) : (
            "A port that isn't known"
          )}
          {end.members.length > 0 && <Untrusted text={` (${new Intl.ListFormat("en").format(end.members)})`} />}
        </span>
        {children}
      </div>
    </div>
  );
}

/** What a cable is made of, and who says so. */
export function How({ connection: { link, node }, bothRead }: { connection: Connection; bothRead: boolean }) {
  const heard = new Intl.ListFormat("en").format(link.sources.filter((s) => s !== "forwarding").map((s) => s.toUpperCase()));
  const speeds = link.a.bitsPerSecond || link.b.bitsPerSecond;
  return (
    <>
      {link.cables > 1 && <span>{link.cables} cables working as one</span>}
      {speeds > 0 && <strong className="chosen__speed">{speed(speeds)}{link.cables > 1 && " each"}</strong>}
      <span>
        {!link.current ? (
          <>
            It isn't there any more{link.lastSeen && <>. It was last seen <Ago date={link.lastSeen} /></>}.
          </>
        ) : workedOut(link) ? (
          "Worked out from where addresses are seen."
        ) : link.bothEnds ? (
          `${heard} at both ends`
        ) : (
          `${heard} at one end${bothRead ? ", though both are read" : ""}`
        )}
      </span>
      {link.current && link.stpState === "blocked" && (
        <span>
          Blocked by spanning tree: a second way to <Untrusted text={nameOf(node)} />.
          {link.stpReadAt && (
            <>
              {" "}
              That was read <Ago date={link.stpReadAt} />.
            </>
          )}
        </span>
      )}
      {link.current && link.stpState === "unknown" && " Spanning tree state isn't known here."}
    </>
  );
}

interface PortProps {
  root: MapNode;
  front?: Front;
  port: string;
  /** What the switch says about it. Not set if its ports couldn't be read. */
  details?: SwitchPort;
  trouble?: Trouble;
  pull: ReturnType<typeof usePull>;
  vlans: VlanThere[];
  only?: number;
  close(): void;
}

const mostNames = 5;

/** The chosen port, if nothing on the map is connected there: who's plugged in. */
export function ChosenPort({ root, front, port, details, trouble, pull, vlans, only, close }: PortProps) {
  const known = root.ports.find((p) => p.name === port);
  const { on, behind, somewhere } = details ? onOrBehind(details) : { on: [], behind: [], somewhere: false };
  const first = on.slice(0, mostNames);
  const then = behind.slice(0, mostNames - first.length);
  const listed = (devices: Attached[]) =>
    devices.map((a, i) => (
      <span key={a.mac}>
        {i > 0 && ", "}
        {a.device.id ? (
          <Link to={`/device/${encodeURIComponent(a.device.id)}`}>
            <Untrusted text={a.device.name || a.mac} />
          </Link>
        ) : (
          <Untrusted text={a.mac} />
        )}
      </span>
    ));
  const count = details?.attachedCount ?? known?.devices ?? 0;
  const query = endQuery({ node: root.id, port, members: [], bitsPerSecond: 0 }, root);
  return (
    <section {...useArrival(close)} className="chosen chosen--port bleed" aria-label={`Port ${visible(port)} of ${visible(nameOf(root))}`}>
      <End node={root} end={{ node: root.id, port, members: [], bitsPerSecond: 0 }} front={front} />
      <div className="chosen__words">
        <p>
          {first.length + then.length > 0 ? (
            <>
              {listed(first)}
              {then.length > 0 && (first.length === 0 ? "Somewhere behind it: " : somewhere ? ", and somewhere behind it " : ", and behind it ")}
              {listed(then)}
              {count > mostNames && ` and ${(count - mostNames).toLocaleString("en")} more`}
            </>
          ) : count > 0 ? (
            `${counted(count, "device")}${details?.leadsOn ? " somewhere behind it" : ""}`
          ) : (
            "Nothing is known to be on it"
          )}
          {/* If it's the only one there, its name was said right before. */}
          {trouble && (
            <>
              {count > 1 && (
                <>
                  . <Untrusted text={trouble.names[0]!} />
                </>
              )}
              : <strong>{trouble.why}</strong>
            </>
          )}
        </p>
        <p className="chosen__more">
          {[
            details && (details.status === "up" ? `Up${details.bitsPerSecond > 0 ? `, at ${speed(details.bitsPerSecond)}` : ""}` : "Down"),
            details?.alias && `Labelled ${visible(details.alias)}`,
            known && known.neighbors.length > 0 && `Behind ${visible(new Intl.ListFormat("en").format(known.neighbors))}`,
          ]
            .filter(Boolean)
            .map((part, i) => (
              <span key={i}>{part}. </span>
            ))}
          {known && known.vlans.length > 0 && (
            <>
              VLAN{" "}
              {known.vlans.map((v, i) => (
                <span key={v.id ?? "none"}>
                  {i > 0 && ", "}
                  <QueryLink query={v.query} label={`${v.id} on ${visible(port)}`}>
                    {v.id ?? "not known"}
                  </QueryLink>
                  {known.vlans.length > 1 && ` (${v.devices.toLocaleString("en")})`}
                </span>
              ))}
              {known.moreVlans > 0 && `, and ${known.moreVlans.toLocaleString("en")} more`}
            </>
          )}
        </p>
        <p className="chosen__do">
          <PullButton pull={pull} />
          {query && <QueryLink className="word" query={query}>Search for what's on it</QueryLink>}
          {pull.vlan === undefined && <CloseIt close={close} />}
        </p>
        <VlanChoice vlans={vlans} only={only} pull={pull} />
      </div>
    </section>
  );
}
