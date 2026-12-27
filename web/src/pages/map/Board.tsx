import { useRef, type CSSProperties, type KeyboardEvent } from "react";
import { memberOf, type Front } from "../../parts/Face";
import { counted } from "../../parts/words";
import { visible } from "../../text/untrusted";
import { Untrusted } from "../../text/Untrusted";
import { breakAt, sizes, type Board as Drawing, type Cell, type Point } from "./board";
import { look } from "./links";
import { aboutNode, carries, hasVlan, kinds, labelOf, mostBeyond, nameOf, onPort, portsOf, portWords, wrongWith, type Beyond, type Connection } from "./view";
import type { Trouble } from "../search/parts/trouble";
import type { MapNode } from "./data/types";
import type { Cut } from "./Pulled";

interface Props {
  /** Who is behind each switch that nobody reads. */
  beyond: Map<string, Beyond[]>;
  root: MapNode;
  fronts: Front[];
  /** Where everything is. */
  board: Drawing;
  /** All of its cables, also those that aren't drawn because there are so many of the kind. */
  all: Connection[];
  connections: Connection[];
  trouble: Map<string, Trouble>;
  /** Ports that lead to a switch that nobody reads, or something crowded. */
  leadsOn?: Set<string>;
  /** Ports that somebody asked for, with a VLAN. The others step back. */
  only?: Set<string>;
  vlan?: number;
  /** What would be cut off, if somebody asked. */
  cut?: Cut;
  /** The key of a cable, or a port as portKey writes it. */
  chosen?: string;
  onChoose(id: string): void;
  /** Puts another switch at the top, here or at its own site. */
  onTop(node: MapNode): void;
}

export const portKey = (port: string): string => `port ${port}`;

const line = (path: Point[]) => path.map(({ x, y }, i) => `${i === 0 ? "M" : "L"}${x} ${y}`).join("");
const at = ({ x, y, width, height }: { x: number; y: number; width: number; height: number }) => ({ left: x, top: y, width, height }) as CSSProperties;

/** The switch as it is, with a cable from each port to what's connected there. */
export function Board({ beyond, root, fronts, board, all, connections, trouble, leadsOn, only, vlan, cut, chosen, onChoose, onTop }: Props) {
  const by = new Map(connections.map((c) => [c.key, c]));
  const wires = board.wires.map((wire) => ({ ...wire, connection: by.get(wire.id)! }));
  // What's in a port, whether or not its cable is drawn. The first one has it, if two say the same port.
  const cabled = new Map([...connections, ...all.filter((c) => !by.has(c.key))].toReversed().flatMap((c) => portsOf(c).map((port) => [port, c] as const)));
  const somebody = chosen !== undefined;
  // The chosen one is drawn last, over the others where they cross.
  const inOrder = wires.toSorted((a, b) => Number(a.id === chosen) - Number(b.id === chosen));
  const names = trouble.size > 0 || wires.some((w) => !w.connection.link.current) ? overPorts(only ? board.cells.filter((c) => only.has(c.name)) : board.cells, board.banks, trouble, new Map(all.flatMap((c) => portsOf(c).map((port) => [port, c] as const))), leadsOn, fronts.length > 1) : [];
  return (
    <div className="board" role="group" aria-label={`${visible(nameOf(root))}, and what's connected to it`} style={{ width: board.width, height: board.height }}>
      <svg width={board.width} height={board.height} aria-hidden="true">
        {inOrder.map(({ id, path, stems, connection }) => {
          const { link } = connection;
          const blocked = link.current && link.stpState === "blocked";
          const half = link.cables > 1 ? 8 : 6;
          const brk = blocked ? breakAt(id, board, half) : undefined;
          const className = ["wire", `wire--${look(link)}`, blocked && "wire--blocked", link.cables > 1 && "wire--many", id === chosen ? "wire--chosen" : (somebody || cut?.node(connection.node.id) || cut?.node(root.id) || (vlan !== undefined && !carries(root, connection, vlan))) && "wire--rest"].filter(Boolean).join(" ");
          // Below the switch, where the cable is by itself.
          const [start, end] = [{ x: path.find((p) => p.y >= board.faceHeight)?.x ?? path[0]!.x, y: board.faceHeight }, path.at(-1)!];
          return (
            <g key={id} className={className}>
              {stems.map((stem, i) => (
                <path key={i} className="wire__stem" d={line(stem)} />
              ))}
              <path d={line(path)} />
              {brk && (
                <>
                  <path className="wire__gap" d={`M${brk.x} ${brk.y - 4}V${brk.y + 4}`} />
                  <path className="wire__break" d={`M${brk.x - half} ${brk.y - 3}H${brk.x + half}M${brk.x - half} ${brk.y + 3}H${brk.x + half}`} />
                </>
              )}
              {id === chosen && [start, end].map(({ x, y }, i) => <rect key={i} className="wire__end" x={x - 6} y={i === 0 ? y + 3 : y - 15} width="12" height="12" />)}
              {/* The line is too thin to hit. Whoever has no pointer uses the box that it leads to. */}
              <path className="wire__hit" d={line(path)} onClick={() => onChoose(id)} />
            </g>
          );
        })}
      </svg>
      {names.map(({ text, x, y }) => (
        <span key={`${x} ${y}`} className="board__name" style={{ left: x, top: y }}>
          {text}
        </span>
      ))}
      {fronts.length > 1 && <Units fronts={fronts} cells={board.cells} />}
      <Ports cells={board.cells} cabled={cabled} trouble={trouble} only={only} cut={cut} chosen={chosen} onChoose={onChoose} root={root} />
      {board.unknown && (
        <span className="board__unknown" style={at(board.unknown)} title="Ports that nobody says">
          ?
        </span>
      )}
      <ul>
        {board.boxes.map((box) => {
          const own = connections.filter((c) => c.node.id === box.id);
          const [first] = own;
          if (!first) return null;
          const { node } = first;
          const wrong = own.every((c) => !c.link.current) ? wrongWith(first) : node.stale ? "Doesn't answer" : undefined;
          const gone = own.every((c) => !c.link.current);
          const off = cut?.node(node.id) ?? false;
          const on = own.some((c) => c.key === chosen);
          const behind = beyond.get(node.id) ?? [];
          const about = aboutNode(node, onPort(root, first, vlan), vlan);
          return (
            <li key={box.id} className={vlan !== undefined && !hasVlan(root, node, own, vlan) ? "neighbor neighbor--dim" : "neighbor"} style={{ left: box.x, top: box.y, width: Math.max(box.width, box.cells.length > 0 ? 150 : 0) }}>
              <button
                type="button"
                className={["neighbor__button", box.cells.length > 0 && "neighbor__button--face", (gone || (off && box.cells.length === 0)) && "neighbor__button--gone"].filter(Boolean).join(" ")}
                aria-pressed={on}
                onClick={() => onChoose((own.find((c) => c.key === chosen) ?? first).key)}
              >
                {box.cells.length > 0 && (
                  <svg width={box.width} height={box.height} aria-hidden="true">
                    {box.cells.map((c) => {
                      const solid = c.used && !off;
                      return <rect key={c.name} className={solid ? "face__used" : "face__free"} x={c.x - box.x + (solid ? 0 : 1)} y={c.y - box.y + (solid ? 0 : 1)} width={c.width - (solid ? 0 : 2)} height={c.height - (solid ? 0 : 2)} />;
                    })}
                  </svg>
                )}
                <span className="neighbor__name loud" style={narrow(nameOf(node), 9, 125)}>
                  <Untrusted text={nameOf(node)} name />
                </span>
                <span className="neighbor__about" style={narrow(about, 16, 100)}>
                  <Untrusted text={about} />
                </span>
                <span className="visually-hidden">, {wired(own)}{off && ", would be cut off"}</span>
              </button>
              {cut?.measured(node.id) && <span className="neighbor__measured">Checked against this</span>}
              {wrong && <span className="neighbor__wrong">{wrong}</span>}
              {behind.slice(0, mostBeyond).map(({ node: far, port }) => (
                <button key={`${far.id} ${port}`} className="neighbor__beyond" type="button" onClick={() => onTop(far)}>
                  <span className="neighbor__name loud" style={narrow(nameOf(far), 9, 125)}>
                    <Untrusted text={nameOf(far)} name />
                  </span>
                  <span className="neighbor__about">
                    <Untrusted text={far.otherSite!.name} />
                  </span>
                  <span className="visually-hidden">, behind {visible(nameOf(node))}{port && `, on its port ${visible(port)}`}</span>
                </button>
              ))}
              {behind.length > mostBeyond && <span className="neighbor__measured">and {behind.length - mostBeyond} more</span>}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

/** Letters get narrower where a box has no room for so many of them. It's how many fit as they are, and how wide they are then. */
const narrow = (text: string, fit: number, wide: number): CSSProperties | undefined => (text.length > fit ? { fontStretch: `${Math.max(70, Math.floor((wide * fit) / text.length))}%` } : undefined);

/** What the lines to a neighbor say, in words. */
export function wired(connections: Connection[]): string {
  const ports = connections.map(({ here, link }) => `${here.port ? visible(here.port) : "a port that isn't known"}${!link.current ? ", but not any more" : link.stpState === "blocked" ? ", blocked by spanning tree" : ""}`);
  return `${kinds[connections[0]!.node.kind].one.toLowerCase()} on ${new Intl.ListFormat("en").format(ports)}`;
}

/** Which one of a stack each switch is, right after its last port. Its ports are called that too, as in Gi2/0/14. */
function Units({ fronts, cells }: { fronts: Front[]; cells: Cell[] }) {
  return fronts.map((front) => {
    const own = cells.filter((c) => !c.uplink && front.ports.some((p) => p.name === c.name));
    const unit = memberOf(front.ports[0]?.name ?? "");
    if (own.length === 0 || !unit) return null;
    const top = Math.min(...own.map((c) => c.y));
    return (
      <span key={unit} className="board__unit loud" title={`Unit ${unit} of the stack`} style={{ left: Math.max(...own.map((c) => c.x + c.width)) + 20, top, height: sizes.height * 2 + sizes.down }}>
        {unit}
      </span>
    );
  });
}

/**
 * The names of what's new or wrong, above its ports. Those that would touch the one to the left are only
 * counted there. Those of upper ports go to the upper line if they'd touch one of a lower port.
 */
function overPorts(cells: Cell[], banks: number[], trouble: Map<string, Trouble>, cabled: Map<string, Connection>, leadsOn: Set<string> | undefined, stacked: boolean): { text: string; x: number; y: number }[] {
  const out: { text: string; x: number; y: number }[] = [];
  for (const [bank, top] of banks.entries()) {
    const taken: { from: number; to: number }[] = [];
    for (const above of [false, true]) {
      const groups: Name[] = [];
      for (const cell of cells.filter((c) => c.bank === bank && c.above === above).toSorted((a, b) => a.x - b.x)) {
        const wire = cabled.get(cell.name);
        const names = trouble.get(cell.name)?.names ?? (wire && !wire.link.current ? [nameOf(wire.node)] : []);
        if (names.length === 0) continue;
        const last = groups.at(-1);
        // What the port leads to is at the end of its cable, and somebody else's name here is behind that.
        const behind = wire?.link.current ? (names[0] !== nameOf(wire.node) ? "behind it: " : "") : leadsOn?.has(cell.name) ? "behind it: " : "";
        const text = `${portWords(cell.name, cell.uplink, stacked)} ${behind}${visible(names[0]!)}`;
        if (last && cell.x < last.x + widthOf(last) + 10) last.ports++;
        else groups.push({ x: cell.x, text: text.length > 26 + behind.length ? `${text.slice(0, 25 + behind.length)}…` : text, more: names.length - 1, ports: 0 });
      }
      // All on the same line, or they'd look like steps.
      const touch = above && groups.some((g) => taken.some(({ from, to }) => g.x < to + 10 && from < g.x + widthOf(g) + 10));
      for (const group of groups) {
        if (!above) taken.push({ from: group.x, to: group.x + widthOf(group) });
        out.push({ text: textOf(group), x: group.x, y: top - (touch ? 32 : 17) });
      }
    }
  }
  return out;
}

interface Name {
  x: number;
  text: string;
  /** How many more there are on that port, and how many ports next to it have no room for their own. */
  more: number;
  ports: number;
}

const textOf = ({ text, more, ports }: Omit<Name, "x">) => [text, more > 0 && ` and ${more} more`, ports > 0 && `, and ${counted(ports, "more port")}`].filter(Boolean).join("");
/** Roughly, in pixels. A little more than it takes, so that names never touch. */
const widthOf = (group: Name) => textOf(group).length * 7.6;

interface PortsProps {
  root: MapNode;
  cells: Cell[];
  cabled: Map<string, Connection>;
  trouble: Map<string, Trouble>;
  only?: Set<string>;
  cut?: Cut;
  chosen?: string;
  onChoose(id: string): void;
}

/** The plates. They're one stop for the keyboard, and the arrow keys go from port to port. */
function Ports({ root, cells, cabled, trouble, only, cut, chosen, onChoose }: PortsProps) {
  const group = useRef<HTMLDivElement>(null);
  const known = new Map(root.ports.map((p) => [p.name, p]));
  const open = cells.filter((c) => c.used || cabled.has(c.name));
  const keyOf = (c: Cell) => cabled.get(c.name)?.key ?? portKey(c.name);
  const current = Math.max(0, open.findIndex((c) => keyOf(c) === chosen));

  function onKeyDown(event: KeyboardEvent) {
    const buttons = [...(group.current?.querySelectorAll("button") ?? [])];
    const from = buttons.indexOf(document.activeElement as HTMLButtonElement);
    const to = { ArrowRight: from + 1, ArrowLeft: from - 1, Home: 0, End: buttons.length - 1 }[event.key];
    if (from < 0 || to === undefined) return;
    event.preventDefault();
    buttons[Math.max(0, Math.min(buttons.length - 1, to))]!.focus();
  }

  return (
    <div ref={group} role="group" aria-label={`The ports of ${visible(nameOf(root))}`} onKeyDown={onKeyDown}>
      {cells.map((cell) => {
        const at_ = open.indexOf(cell);
        const wire = cabled.get(cell.name);
        const wrong = trouble.get(cell.name);
        const gone = wire !== undefined && !wire.link.current;
        const devices = known.get(cell.name)?.devices ?? 0;
        // What's new or wrong stays red: that's so, and this is only a thought.
        const off = cut !== undefined && (cut.port(cell.name) || (wire !== undefined && cut.node(wire.node.id)));
        // Something else can be in it by now. Solid is what's there.
        const className = ["socket", ((off && !wrong && !gone) || (!cell.used && (!wire || gone))) && "socket--free", wrong && "socket--bad", gone && "socket--gone", only && !only.has(cell.name) && "socket--dim"].filter(Boolean).join(" ");
        if (at_ < 0) {
          return (
            <span key={cell.name} className={className} style={at(cell)} aria-hidden="true">
              {labelOf(cell.name, cell.uplink)}
            </span>
          );
        }
        const says = [
          cell.uplink && labelOf(cell.name, cell.uplink), // it's what's written there
          visible(cell.name),
          wire && `leads to ${visible(nameOf(wire.node))}${!wire.link.current ? ", which is gone" : wire.link.stpState === "blocked" ? ", blocked by spanning tree" : ""}`,
          !wire && devices > 0 && counted(devices, "device"),
          wrong && `${visible(wrong.names.join(", "))}: ${wrong.why}`,
          off && "would be cut off",
        ];
        return (
          <button key={cell.name} type="button" className={className} style={at(cell)} tabIndex={at_ === current ? 0 : -1} aria-pressed={keyOf(cell) === chosen} aria-label={says.filter(Boolean).join(", ")} onClick={() => onChoose(keyOf(cell))}>
            {labelOf(cell.name, cell.uplink)}
          </button>
        );
      })}
    </div>
  );
}
