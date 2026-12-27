import { useQueries, useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { Link, Navigate, useNavigate, useParams, useSearchParams } from "react-router";
import { useSession } from "../../auth/SessionGate";
import { Face, frontsOf, type Front } from "../../parts/Face";
import { QueryLink } from "../../parts/QueryLink";
import { SearchBar } from "../../parts/SearchBar";
import { useChoices } from "../../parts/useChoices";
import { useShown } from "../../parts/useShown";
import { useWidth } from "../../parts/useWidth";
import { Words } from "../../parts/Words";
import { counted, list } from "../../parts/words";
import { ErrorNotice, Notice } from "../../shell/Notice";
import { useTitle } from "../../shell/useTitle";
import { visible } from "../../text/untrusted";
import { Untrusted } from "../../text/Untrusted";
import { useSearchApi } from "../search/data/context";
import { portsQuery } from "../search/data/queries";
import { forHowLong } from "../search/parts/Ago";
import { namesOf, troubleOn, useDevicesOn, type Trouble } from "../search/parts/trouble";
import { Loaded } from "../settings/parts";
import { Board, portKey } from "./Board";
import { layOutBoard } from "./board";
import { ChosenCable, ChosenPort } from "./Chosen";
import { mapQuery, pullQuery, sitesQuery, useMapApi } from "./data/source";
import type { MapNode, MapSite, Pick, SiteMap } from "./data/types";
import { endQuery, inVlan, linkKey, look } from "./links";
import { SwitchChooser } from "./SwitchChooser";
import { cutBy, PullButton, PulledAnswer, usePull, type Cut } from "./Pulled";
import { VlanOffAnswer } from "./VlanOff";
import { vlansThere } from "./vlanOff";
import { aboutNode, addressOf, beyondOf, connectionsOf, isGear, kinds, mostFaces, mostOf, nameOf, onPort, portRanges, portsOf, portWords, rootOf, topOf, troubleAt, wiring, wrongWith, type Beyond, type Connection } from "./view";
import "../../parts/section.css";
import "./map.css";

const mapPath = (siteId: string) => `/map/${encodeURIComponent(siteId)}`;

/** How the switches, routers and access points of a site are wired. */
export default function MapPage() {
  const { site: chosen } = useParams();
  return (
    <div className="map">
      <SearchBar />
      <Loaded query={sitesQuery(useMapApi())} what="the sites">
        {(sites) => {
          const busiest = sites.toSorted((a, b) => b.polled - a.polled || b.devices - a.devices)[0];
          if (!busiest || sites.every((s) => s.polled === 0)) return <NothingRead />;
          const site = sites.find((s) => s.id === chosen);
          return site ? <Site key={site.id} site={site} sites={sites} /> : <Navigate to={mapPath(busiest.id)} replace />;
        }}
      </Loaded>
    </div>
  );
}

/** Named like the page it leads to. */
const AddGear = () => (
  <Link className="button" to="/settings/switches/find">
    Add networks
  </Link>
);

function NothingRead() {
  const admin = useSession().session.role === "admin";
  useTitle("Map");
  return (
    <Notice
      title="No switch is read yet"
      heading="h1"
      actions={
        admin && (
          <AddGear />
        )
      }
    >
      <p>The map is made of what switches know about their neighbors. {!admin && "An administrator can add the first one."}</p>
    </Notice>
  );
}

function Site({ site, sites }: { site: MapSite; sites: MapSite[] }) {
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const { data: map, error, refetch } = useQuery(mapQuery(useMapApi(), site.id));
  const admin = useSession().session.role === "admin";
  useTitle(`Map of ${site.name}`);
  const root = map && rootOf(map, params.get("switch"));
  const vlans = map?.vlans.filter((v) => v.id !== undefined) ?? [];
  const [chosen, choose] = useChoices("vlan");
  const vlan = vlans.some((v) => String(v.id) === chosen.vlan) ? chosen.vlan : "";
  const only = vlan === "" ? undefined : Number(vlan);
  const starts = map?.nodes.filter((n) => n.polled && !n.otherSite) ?? [];
  const onTop = (node: MapNode) => (node.otherSite ? void navigate(`${mapPath(node.otherSite.id)}?${new URLSearchParams({ switch: addressOf(node) })}`) : setParams((was) => new URLSearchParams([...[...was].filter(([name]) => name !== "switch"), ["switch", addressOf(node)]])));
  return (
    <>
      <header className="map__head bleed">
        <h1>
          <Untrusted text={site.name} />
        </h1>
        <div className="map__choices">
          {sites.length > 1 && (
            <Words
              label="Site"
              value={site.id}
              onChange={(id) => void navigate(mapPath(id))}
              options={sites.map((s) => ({ value: s.id, name: s.polled === 0 ? `${s.name}, where nothing is read` : s.name }))}
            />
          )}
          {root && starts.some((n) => n.id !== root.id) && <SwitchChooser nodes={starts} root={root} onChoose={onTop} />}
          {vlans.length > 0 && (
            <Words label="VLAN" value={vlan} onChange={(id) => choose("vlan", id)} options={[{ value: "", name: "Every VLAN" }, ...vlans.map(({ id, name }) => ({ value: String(id), name: name ? `${id} ${name}` : String(id) }))]} />
          )}
        </div>
      </header>
      {error && !map ? (
        <ErrorNotice error={error} onRetry={() => void refetch()} />
      ) : !map ? (
        <p role="status">Drawing the map…</p>
      ) : !root ? (
        <Notice title="There's nothing to draw here" actions={admin && <AddGear />}>
          <p>No switch at this site is read, and none was heard by one that is.</p>
        </Notice>
      ) : (
        <Switch
          key={root.id}
          map={map}
          root={root}
          vlan={only}
          onTop={onTop}
        />
      )}
    </>
  );
}

/** Below this, a list says more than cables do, even of a small switch. In pixels, for the window minus its edges. */
const leastDrawn = 640;

interface SwitchProps {
  map: SiteMap;
  root: MapNode;
  vlan?: number;
  /** Puts another switch at the top. */
  onTop(node: MapNode): void;
}

/** One switch with everything that's connected to it, which is where the map can go on from. */
function Switch({ map, root, vlan, onTop }: SwitchProps) {
  const search = useSearchApi();
  const [box, width] = useWidth<HTMLDivElement>(1360);
  const { chosen, choose, close } = useShown(box);
  const [open, setOpen] = useState<string[]>([]);
  const all = useMemo(() => connectionsOf(map, root), [map, root]);
  const beyond = useMemo(() => beyondOf(map, root), [map, root]);

  // Its own ports, and those of the switches that it leads to. Without them, there are still the ones that the map knows.
  const { data: ports } = useQuery({ ...portsQuery(search, root.device?.id ?? ""), enabled: root.polled && root.device !== undefined, retry: false });
  const others = [...new Map(all.filter((c) => c.node.polled && c.node.device).map((c) => [c.node.device!.id, c.node])).values()].slice(0, mostFaces);
  const faces = useQueries({ queries: others.map((node) => ({ ...portsQuery(search, node.device!.id), retry: false })) });
  const { hits, missing, looking } = useDevicesOn(root.polled ? root.device?.id : undefined);

  const many = Map.groupBy(new Map(all.map((c) => [c.node.id, c.node])).values(), (node) => node.kind);
  const folded = [...many].flatMap(([kind, nodes]) => (nodes.length > mostOf(kind) ? [{ kind, nodes }] : []));
  const connections = all.filter((c) => !folded.some((f) => f.kind === c.node.kind));
  const frontOf = new Map(others.flatMap((node, i): [string, Front][] => (faces[i]?.data ? frontsOf(faces[i].data.ports).slice(0, 1).map((front) => [node.id, front]) : [])));
  const fronts = useMemo(() => topOf(root, connectionsOf(map, root), ports), [map, root, ports]);
  const leadsOn = useMemo(() => new Set(ports?.ports.filter((p) => p.leadsOn).map((p) => p.name)), [ports]);
  const trouble = useMemo(() => troubleOn(root.device?.id, hits), [root, hits]);
  const only = vlan === undefined ? undefined : new Set(root.ports.filter((p) => p.vlans.some((v) => v.id === vlan)).map((p) => p.name));

  const cable = all.find((c) => c.key === chosen);
  const port = chosen?.startsWith(portKey("")) ? chosen.slice(portKey("").length) : undefined;
  // What it's about goes with it: whoever chooses something else hasn't asked about that yet.
  const whole = "all";
  const pull = usePull(chosen ?? whole);
  const at = { siteId: map.site.id, node: root.id };
  const picked = cable ? { ...at, port: cable.here.port, other: { node: cable.node.id, port: cable.there.port } } : { ...at, port };
  const pick: Pick = pull.vlan === undefined ? picked : { ...picked, vlan: pull.vlan };
  const { data: pulled } = useQuery({ ...pullQuery(useMapApi(), pick), enabled: pull.asked });
  const cut = pull.asked && pulled ? cutBy(pulled, map, root.id) : undefined;
  const pulling = cable && cable.link.cables > 1 ? `all ${cable.link.cables} cables` : "the cable";
  const what = cable ? `${pulling} to ${visible(nameOf(cable.node))}` : port !== undefined ? `port ${visible(port)}` : visible(nameOf(root));
  // What's on it, from both ends if both are read.
  const names = new Map(others.map((node, i) => [node.id, faces[i]?.data]));
  const own = cable?.here.port ?? port;
  const there = [{ of: ports, port: own, heard: root.ports.find((p) => p.name === own)?.vlans }, ...(cable ? [{ of: names.get(cable.node.id), port: cable.there.port, heard: undefined }] : [])];
  const onIt = vlansThere(there.map(({ of, port, heard }) => ({ port: of?.ports.find((p) => p.name === port), names: of?.vlans, heard })));
  const { neighbors, cables } = wiring(connections, fronts, (node) => frontOf.get(node.id), (node) => beyond.get(node.id)?.length ?? 0);
  // A drawing that's wider than the page hides what's at its right end, and the list hides nothing.
  const board = width >= leastDrawn ? layOutBoard({ fronts, neighbors, cables, width }) : undefined;
  const drawn = board !== undefined && board.width <= width;
  // Every socket that's drawn, as on the switch's own page.
  const sockets = fronts.flatMap((f) => [...f.ports, ...f.uplinks]);
  const looks = new Set(connections.map((c) => look(c.link)));
  const about = (c: Connection) => aboutNode(c.node, onPort(root, c, vlan, ports?.ports), vlan);
  return (
    <>
      {cable ? (
        <ChosenCable key={cable.key} beyond={beyond.get(cable.node.id) ?? []} root={root} front={faceWith(fronts, cable.here.members[0] ?? cable.here.port)} otherFront={frontOf.get(cable.node.id)} connection={cable} trouble={troubleAt(cable, trouble)} onTop={onTop} pull={root.polled && cable.link.current ? pull : undefined} vlans={onIt} only={vlan} close={close} />
      ) : port !== undefined ? (
        <ChosenPort key={port} root={root} front={faceWith(fronts, port)} port={port} details={ports?.ports.find((p) => p.name === port)} trouble={trouble.get(port)} pull={pull} vlans={onIt} only={vlan} close={close} />
      ) : null}
      {pull.vlan !== undefined ? (
        <VlanOffAnswer key={`off ${chosen ?? whole}`} pick={{ ...picked, vlan: pull.vlan }} on={cable ? what : `${visible(port ?? "")} of ${visible(nameOf(root))}`} close={pull.close} />
      ) : (
        pull.asked && <PulledAnswer key={`pull ${chosen ?? whole}`} pick={pick} what={what} close={pull.close} />
      )}
      <About map={map} vlan={vlan} />
      <div className={root.stale ? "map__board map__board--was" : "map__board"} ref={box}>
        <header className="map__top">
          <h2>
            <Untrusted text={nameOf(root)} />
          </h2>
          {root.stale && <p className="flag">{root.lastSeen ? `Hasn't answered for ${forHowLong(root.lastSeen)}` : "Doesn't answer"}</p>}
          <p className="quiet">
            {!root.polled ? "Not read" : <><QueryLink query={root.query}>{counted(root.devices, "device")}</QueryLink>, {sockets.filter((p) => p.used).length} of {counted(sockets.length, "port")} {root.stale ? "were in use then" : "in use"}</>}
          </p>
          {root.polled && chosen === undefined && !pull.asked && (
            <p>
              <PullButton pull={pull} />
            </p>
          )}
          <SystemDescription key={root.id} node={root} />
          {missing && <p className="map__missing">{missing}</p>}
          {looking && <p className="quiet" role="status">Looking for what's new or wrong…</p>}
        </header>
        {drawn ? (
          <div className="map__scroll">
            <Board beyond={beyond} onTop={onTop} root={root} fronts={fronts} board={board} all={all} connections={connections} trouble={trouble} leadsOn={leadsOn} only={only} vlan={vlan} cut={cut} about={about} chosen={chosen} onChoose={choose} />
          </div>
        ) : (
          <PortList beyond={beyond} wide={width >= leastDrawn} root={root} fronts={fronts} all={all} connections={connections} trouble={trouble} cut={cut} about={about} chosen={chosen} onChoose={choose} />
        )}
        {folded.length > 0 && (
          <ul className="map__folded">
            {folded.map(({ kind, nodes }) => {
              const own = all.filter((c) => c.node.kind === kind);
              const shown = open.includes(kind);
              return (
                <li key={kind}>
                  <button className={cut && nodes.every((node) => cut.node(node.id)) ? "map__group map__cut" : "map__group"} type="button" aria-expanded={shown} onClick={() => setOpen(shown ? open.filter((k) => k !== kind) : [...open, kind])}>
                    <strong className="loud">
                      {nodes.length} {kinds[kind].many}
                    </strong>
                    {/* They have no cables on the drawing, so this says where they'd start. */}
                    <span>{whereOf(own, fronts)}</span>
                  </button>
                  {shown && (
                    <ul className="map__rows map__rows--wide" aria-label={`The ${kinds[kind].many}`}>
                      {rowsOf(own, fronts, trouble).map(({ key, ...row }) => (
                        <PortRow key={key} {...row} beyond={beyond} fronts={fronts} cut={cut} about={about} chosen={chosen === key} onChoose={choose} />
                      ))}
                    </ul>
                  )}
                </li>
              );
            })}
          </ul>
        )}
        {drawn && connections.length > 0 && <Legend looks={looks} many={connections.some((c) => c.link.cables > 1)} blocked={connections.some((c) => c.link.current && c.link.stpState === "blocked")} bad={trouble.size > 0} gone={looks.has("old")} />}
      </div>
      <Elsewhere map={map} root={root} />
    </>
  );
}

/** The one of a stack that has a port. */
const faceWith = (fronts: Front[], port: string) => fronts.find((f) => [...f.ports, ...f.uplinks].some((p) => p.name === port)) ?? fronts[0];

/** On which ports some neighbors are. Empty if nobody says. */
function whereOf(connections: Connection[], fronts: Front[]): string {
  const on = new Set(connections.flatMap(portsOf));
  const uplinks = new Set(fronts.flatMap((f) => f.uplinks.map((p) => p.name)));
  const ports = fronts.flatMap((f) => [...f.ports, ...f.uplinks]).filter((p) => on.has(p.name)).map((p) => portWords(p.name, uplinks.has(p.name), fronts.length > 1));
  return ports.length === 0 ? "" : `on ${ports.length > 1 ? "ports" : "port"} ${portRanges(ports)}`;
}

const mostNames = 12;

/** Where a VLAN is, and what isn't on the map. */
function About({ map, vlan }: { map: SiteMap; vlan?: number }) {
  const found = map.vlans.find((v) => v.id === vlan);
  const where = vlan === undefined ? [] : map.nodes.flatMap((node) => {
    const n = inVlan(node, vlan);
    return n ? [`${n.toLocaleString("en")} on ${visible(nameOf(node))}`] : [];
  });
  // These have more VLANs than the server lists, and this one isn't among those that it does.
  const unsure = vlan === undefined ? [] : map.nodes.filter((node) => node.polled && inVlan(node, vlan) === undefined).map((node) => visible(nameOf(node)));
  return (
    <div className="map__about">
      {vlan !== undefined && found && (
        <p>
          {counted(found.devices, "device is", "devices are")} in VLAN {vlan} now
          {where.length > 0 && <>: {list(where.length > mostNames ? [...where.slice(0, mostNames), `more on ${where.length - mostNames} others`] : where)}</>}.
          {found.query && (
            <>
              {" "}
              <QueryLink query={found.query}>Search for them</QueryLink>
            </>
          )}
        </p>
      )}
      {unsure.length > 0 && (
        <p className="entry__alarm">
          {list(unsure)} {unsure.length === 1 ? "has" : "have"} more VLANs than are listed here, so {unsure.length === 1 ? "it" : "they"} may have this one too.
        </p>
      )}
      {map.moreVlans > 0 && <p className="entry__alarm">This site has {counted(map.moreVlans, "more VLAN")} than can be chosen here.</p>}
      {map.moreNodes + map.moreLinks > 0 && (
        <p className="entry__alarm">
          This site is larger than the map: {counted(map.moreNodes, "machine")} and {counted(map.moreLinks, "link")} aren't on it.
        </p>
      )}
    </div>
  );
}

function Legend({ looks, many, blocked, bad, gone }: { looks: Set<ReturnType<typeof look>>; many: boolean; blocked: boolean; bad: boolean; gone: boolean }) {
  const entries: [className: string, words: string][] = [
    ...(looks.has("one") ? [["wire--one", "Only one end says so"] as [string, string]] : []),
    ...(looks.has("guess") ? [["wire--guess", "Worked out from where addresses are seen"] as [string, string]] : []),
    ...(many ? [["wire--many", "Several cables as one"] as [string, string]] : []),
  ];
  return (
    <ul className="map__legend" aria-label="What the lines mean">
      {entries.map(([className, words]) => (
        <li key={className}>
          <svg className={`wire ${className}`} viewBox="0 0 38 8" width="38" height="8" aria-hidden="true">
            <path d="M0 4H38" />
          </svg>
          {words}
        </li>
      ))}
      {blocked && (
        <li>
          <svg className="wire wire--blocked" viewBox="0 0 38 12" width="38" height="12" aria-hidden="true">
            <path d="M0 6H38" />
            <path className="wire__gap" d="M16 6H22" />
            <path className="wire__break" d="M16 1V11M22 1V11" />
          </svg>
          Blocked by spanning tree
        </li>
      )}
      {bad && (
        <li>
          <span className="socket socket--bad" aria-hidden="true" />
          New or wrong, in that port
        </li>
      )}
      {gone && (
        <li>
          <span className="socket socket--gone" aria-hidden="true" />
          What was there is gone
        </li>
      )}
    </ul>
  );
}

interface PortListProps {
  beyond: Map<string, Beyond[]>;
  /** There's room for several columns. */
  wide: boolean;
  root: MapNode;
  fronts: Front[];
  /** All of its cables, and those that aren't put together with others of their kind. */
  all: Connection[];
  connections: Connection[];
  trouble: Map<string, Trouble>;
  cut?: Cut;
  about(connection: Connection): string;
  chosen?: string;
  onChoose(id: string): void;
}

/** A switch can report several lines of support and build information. */
function SystemDescription({ node: { description, model, system } }: { node: MapNode }) {
  const summary = [model, system].filter(Boolean).join(", ");
  const multiple = description.includes("\n");
  const short = multiple ? summary : description || summary;
  if (!short && !multiple) return null;
  return (
    <div className="map__system">
      {short && <p className="quiet"><Untrusted text={short} /></p>}
      {multiple && (
        <details>
          <summary>System description</summary>
          <Untrusted text={description} multiline />
        </details>
      )}
    </div>
  );
}

/** How sure it is that a cable is there. Without room for cables, it takes words. */
const doubts: Partial<Record<ReturnType<typeof look>, string>> = { one: "Only one end says so", guess: "Worked out from where addresses are seen" };

interface Row {
  key: string;
  ports: string[];
  connection?: Connection;
  trouble?: Trouble;
}

/** In the order of the switch's ports, after what's new or wrong, and after what the network is made of. */
function rowsOf(connections: Connection[], fronts: Front[], trouble: Map<string, Trouble>, more: Row[] = []): Row[] {
  const order = new Map(fronts.flatMap((f) => [...f.ports, ...f.uplinks]).map((p, i) => [p.name, i]));
  const place = ({ ports }: Row) => order.get(ports[0]!) ?? Infinity;
  const isWrong = ({ connection: c, trouble: found }: Row) => found !== undefined || (c !== undefined && wrongWith(c) !== undefined);
  const leadsOn = ({ connection: c }: Row) => c !== undefined && isGear(c.node);
  return [...connections.map((c): Row => ({ key: c.key, ports: portsOf(c), connection: c, trouble: troubleAt(c, trouble) })), ...more].toSorted(
    (a, b) => Number(isWrong(b)) - Number(isWrong(a)) || Number(leadsOn(b)) - Number(leadsOn(a)) || place(a) - place(b) || 0,
  );
}

/**
 * The same without room for cables: the switch, and then what's on its ports, the new and wrong things first.
 * A port has one line. What it leads to comes first, or somebody would take a device behind an access point for
 * what's plugged in.
 */
function PortList({ beyond, wide, root, fronts, all, connections, trouble, cut, about, chosen, onChoose }: PortListProps) {
  const gone = connections.filter((c) => !c.link.current).flatMap(portsOf);
  // Something at the other end says so, whatever the switch calls the port.
  const wired = new Set(all.filter((c) => c.link.current).flatMap(portsOf));
  const disconnected = new Set(all.filter((c) => cut?.node(c.node.id)).flatMap(portsOf));
  const mark = (front: Front): Front => {
    const own = (p: Front["ports"][number]) => {
      const off = cut?.port(p.name) || disconnected.has(p.name);
      return { ...p, used: (p.used || wired.has(p.name)) && !off, marked: trouble.has(p.name) || gone.includes(p.name), off: off && !gone.includes(p.name) };
    };
    return { ports: front.ports.map(own), uplinks: front.uplinks.map(own) };
  };
  // Nobody should take somebody behind an access point for what's plugged in, only because that one is with its kind.
  const shown = all.filter((c) => connections.includes(c) || troubleAt(c, trouble));
  const cabled = new Set(shown.flatMap((c) => [c.here.port, ...c.here.members]));
  const rows = rowsOf(shown, fronts, trouble, [...trouble].filter(([port]) => !cabled.has(port)).map(([port, found]) => ({ key: portKey(port), ports: [port], trouble: found })));
  // Those that share a box say below on which ports they are.
  const listed = new Set([...rows.flatMap((r) => r.ports), ...all.flatMap(portsOf)]);
  const others = fronts.flatMap((f) => [...f.ports, ...f.uplinks]).filter((p) => p.used && !listed.has(p.name)).length;
  const more = `${counted(others, "more port")} ${root.stale ? "were in use" : "in use"}`;
  return (
    <div className="map__list">
      {fronts.map((front, i) => (
        <Face key={i} front={mark(front)} size="medium" />
      ))}
      <ul className={wide ? "map__rows map__rows--wide" : "map__rows"}>
        {rows.map(({ key, ...row }) => (
          <PortRow key={key} {...row} beyond={beyond} fronts={fronts} cut={cut} about={about} chosen={chosen === key} onChoose={onChoose} />
        ))}
        {others > 0 && (
          <li className="map__others">
            {root.device ? <Link to={`/device/${encodeURIComponent(root.device.id)}/network`}>{more}</Link> : more}
          </li>
        )}
      </ul>
    </div>
  );
}

interface PortRowProps extends Omit<Row, "key"> {
  beyond: Map<string, Beyond[]>;
  fronts: Front[];
  cut?: Cut;
  about(connection: Connection): string;
  chosen: boolean;
  onChoose(id: string): void;
}

/** One port, and what it leads to. */
function PortRow({ ports: own, connection: c, trouble: found, beyond, fronts, cut, about, chosen, onChoose }: PortRowProps) {
  const uplinks = new Set(fronts.flatMap((f) => f.uplinks.map((p) => p.name)));
  const socket = (port: string) => (port ? portWords(port, uplinks.has(port), fronts.length > 1) : "?");
  const wrong = c && wrongWith(c);
  const left = c && !c.link.current;
  const off = cut && (c ? cut.node(c.node.id) : own.every(cut.port));
  // A port of a switch that's pulled is hollow too, also if whoever is at the other end goes on without it.
  const hollow = off || (cut && own.every(cut.port));
  // The neighbor itself, or somebody behind it.
  const itself = !c || found?.names[0] === nameOf(c.node);
  const doubt = c && doubts[look(c.link)];
  return (
    <li>
      <button type="button" aria-pressed={chosen} onClick={() => onChoose(c ? c.key : portKey(own[0]!))}>
        <span className={["plate", found && "plate--bad", left && "plate--was plate--bad", hollow && !left && "plate--was"].filter(Boolean).join(" ")}>{own.map(socket).join(", ")}</span>
        <span className="map__who">
          <strong>
            <Untrusted text={c ? nameOf(c.node) : found!.names[0]!} name />
            {!c && found!.names.length > 1 && ` and ${found!.names.length - 1} more`}
          </strong>
          {c && (
            <span className="quiet">
              <Untrusted text={about(c)} />
              {doubt && `. ${doubt}`}
              {c.link.current && c.link.stpState === "blocked" && ". Blocked by spanning tree"}
              {c.link.current && c.link.stpState === "unknown" && ". Spanning tree state isn't known"}
            </span>
          )}
          {c && beyond.get(c.node.id)?.map(({ node, port }) => (
            <span key={`${node.id} ${port}`}>
              Leads on to <Untrusted text={nameOf(node)} />, at <Untrusted text={node.otherSite!.name} />
            </span>
          ))}
          {off && <span>Would be cut off</span>}
          {found && !itself && (
            <span>
              Behind it: <Untrusted text={namesOf(found)} />
            </span>
          )}
        </span>
        {(wrong || found) && (
          <span className="map__flags">
            {wrong && <span className="flag">{wrong}</span>}
            {found && <span className="flag">{found.why}</span>}
          </span>
        )}
      </button>
    </li>
  );
}

/** What nobody finds by going from switch to switch: what's gone somewhere else, and what no switch that's read leads to. */
function Elsewhere({ map, root }: { map: SiteMap; root: MapNode }) {
  const nodeOf = new Map(map.nodes.map((n) => [n.id, n]));
  const linked = new Set(map.links.flatMap((l) => [l.a.node, l.b.node]));
  const far = map.nodes.filter((n) => !linked.has(n.id) && !n.polled);
  const links = map.links.filter((l) => l.a.node !== root.id && l.b.node !== root.id && (!l.current || ![l.a, l.b].some((end) => nodeOf.get(end.node)?.polled)));
  if (links.length + far.length === 0) return null;
  return (
    <section className="map__rest" aria-labelledby="rest">
      <h2 id="rest">The rest of this site</h2>
      {links.length > 0 && (
        <ul className="map__links" aria-label="Other cables">
          {links.map((link) => {
            const [a, b] = [nodeOf.get(link.a.node), nodeOf.get(link.b.node)];
            if (!a || !b) return null;
            const end = (node: MapNode, side: typeof link.a) => (
              <>
                <strong>
                  <Untrusted text={nameOf(node)} />
                </strong>{" "}
                {side.port && (
                  <QueryLink query={endQuery(side, node)} label={`${visible(side.port)} of ${visible(nameOf(node))}`}>
                    <Untrusted text={side.port} />
                  </QueryLink>
                )}
              </>
            );
            return (
              <li key={linkKey(link)}>
                <span>
                  {end(a, link.a)} to {end(b, link.b)}
                </span>
                {link.current ? (
                  <span className="quiet">
                    {[
                      { both: "Both ends say so", one: "Only one end says so", guess: "Worked out from where addresses are seen", old: "" }[look(link)],
                      link.stpState === "blocked" && "Blocked by spanning tree",
                    ]
                      .filter(Boolean)
                      .join(". ")}
                  </span>
                ) : (
                  <span className="flag">{wrongWith({ key: "", link, here: link.a, there: link.b, node: b })}</span>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {far.length > 0 && (
        <p>
          Nobody knows what these are connected to: <Untrusted text={list(far.map(nameOf))} />
        </p>
      )}
    </section>
  );
}
