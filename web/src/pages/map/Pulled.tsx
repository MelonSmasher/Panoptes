import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useEffect, useEffectEvent, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { OpeningRow } from "../../parts/OpeningRow";
import { QueryLink } from "../../parts/QueryLink";
import { useArrival } from "../../parts/useShown";
import { Table } from "../../parts/Table";
import { capital, called } from "../../parts/words";
import { ErrorNotice } from "../../shell/Notice";
import { visible } from "../../text/untrusted";
import { Untrusted } from "../../text/Untrusted";
import { pullQuery, useMapApi } from "./data/source";
import { devicesOf } from "../search/parts/names";
import { addTerm, termFor } from "../search/query/build";
import type { Pick, Pulled, SiteMap } from "./data/types";
import { headline, lines, notKnown, rowsOf, vlanWords, type Row } from "./pulled";
import "./pulled.css";

/** Asks the question. While there's an answer it's gone: the bar above that, which stays in sight, has the only way back. */
export function PullButton({ pull }: { pull: ReturnType<typeof usePull> }) {
  const button = useRef<HTMLButtonElement>(null);
  const { asked, returning } = pull;
  useEffect(() => {
    if (asked || returning.current !== "pull") return;
    returning.current = undefined;
    button.current?.focus();
  }, [asked, returning]);
  if (asked) return null;
  return (
    <button ref={button} className="word" type="button" onClick={() => pull.ask()}>
      What if I pull this?
    </button>
  );
}

/** Whether somebody has asked about what's chosen now, and about which VLAN if it's only that. Once something else is chosen, they haven't yet. */
export function usePull(about: string) {
  const [asked, setAsked] = useState<{ about: string; vlan?: number }>();
  /** Set once somebody has put it back: the focus goes to the button that they asked with. For a VLAN's, that's its number. */
  const returning = useRef<number | "pull">(undefined);
  const now = asked?.about === about ? asked : undefined;
  return {
    asked: now !== undefined,
    vlan: now?.vlan,
    returning,
    ask(vlan?: number) {
      returning.current = undefined;
      setAsked({ about, vlan });
    },
    close() {
      returning.current = now?.vlan ?? "pull";
      setAsked(undefined);
    },
    /** Because somebody asks about something else. */
    leave: () => setAsked(undefined),
  };
}

/** What turns hollow on the drawing of a switch. */
export interface Cut {
  node(id: string): boolean;
  /** One of the switch's own. */
  port(name: string): boolean;
}

export function cutBy({ behind, groups, eyes, off: vlan }: Pulled, map: SiteMap, root: string): Cut {
  const off = new Set(eyes.filter((e) => !e.unknown && !e.onlyHears).map((e) => e.name));
  const nodes = new Set([...behind.filter((m) => !m.wayUnknown).map((m) => m.node), ...map.nodes.filter((n) => n.kind === "eye" && off.has(n.name)).map((n) => n.id)]);
  const ports = new Set(groups.filter((g) => g.node === root && !g.may).flatMap((g) => g.ports));
  // Without a VLAN, every machine is still there.
  if (vlan) return { node: () => false, port: (name) => ports.has(name) };
  return { node: (id) => nodes.has(id), port: (name) => nodes.has(root) || ports.has(name) };
}

interface Props {
  pick: Pick;
  /** What it's about, for whoever can't see where this is. */
  what: string;
  close(): void;
}

/** Who would be cut off, and where they are. */
export const PulledAnswer = ({ pick, what, close }: Props) => (
  <Asked pick={pick} title={`If you pull ${what}`} back="Put it back" waiting="Working out who would be cut off…" close={close}>
    {(data) => <Answer data={data} />}
  </Asked>
);

interface AskedProps {
  pick: Pick;
  title: string;
  /** What the button that ends it is called. */
  back: string;
  waiting: string;
  close(): void;
  children(data: Pulled): ReactNode;
}

/**
 * What would be if something were gone. The bar stays in sight for as long as things are hollow that are there, because hollow means gone
 * everywhere else.
 */
export function Asked({ pick, title, back, waiting, close, children }: AskedProps) {
  // Asking about another part of the same VLAN doesn't empty the page meanwhile.
  const { data, error, refetch, isPlaceholderData } = useQuery({ ...pullQuery(useMapApi(), pick), placeholderData: pick.vlan === undefined ? undefined : keepPreviousData });
  // Escape ends it from anywhere, also from the drawing.
  const end = useEffectEvent(close);
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => event.key === "Escape" && !event.defaultPrevented && end();
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, []);
  // It arrives after the focus does, and can be longer than what's left of the window below that.
  const section = useRef<HTMLElement | null>(null);
  const arrived = data !== undefined || error !== null;
  useEffect(() => {
    if (arrived) section.current?.scrollIntoView?.({ block: "nearest" });
  }, [arrived]);
  const arrival = useArrival(close);
  return (
    <>
      <div className="pulled__bar bleed">
        <p>
          <strong>{title}</strong>
        </p>
        <button className="word" type="button" onClick={close}>
          {back}
        </button>
      </div>
      <section
        {...arrival}
        ref={(element) => {
          section.current = element;
          arrival.ref(element);
        }}
        className="pulled" aria-label={title} aria-busy={isPlaceholderData}>
        {data ? (
          children(data)
        ) : error ? (
          <ErrorNotice error={error} onRetry={() => void refetch()} />
        ) : (
          <p role="status">{waiting}</p>
        )}
      </section>
    </>
  );
}

function Answer({ data }: { data: Pulled }) {
  const rows = rowsOf(data);
  const first = lines(data);
  const open = notKnown(data);
  const [cut, may] = [rows.filter((r) => !r.may), rows.filter((r) => r.may)];
  return (
    <>
      <div className="pulled__head">
        <p className="pulled__says loud">{whole(headline(data))}</p>
        {first.map((line) => (
          <p key={line}>{line}</p>
        ))}
      </div>
      {cut.length > 0 && <Rows title="Cut off" rows={cut} startOpen={data.devices <= mostOpen} />}
      {may.length > 0 && <Rows title="May be cut off" rows={may} startOpen={rows.length === may.length && may.reduce((n, r) => n + r.list.length + r.more, 0) <= mostOpen} />}
      {open && (
        <details className="pulled__open">
          <summary>{open.title}</summary>
          {open.lines.map((line) => (
            <p key={line}>{line}</p>
          ))}
        </details>
      )}
    </>
  );
}

/** Names such as gw-office stay on one line, unless they're longer than a phone is wide. */
export const whole = (sentence: string) => sentence.split(/([^\s,]*-[^\s,]*)/).map((part, i) => (i % 2 && part.length <= 16 ? <span key={i} className="pulled__name">{part}</span> : part));

/** With more devices than this, only the switches are listed until somebody opens one. */
export const mostOpen = 12;
export const mostRows = 10;

function Rows({ title, rows, startOpen }: { title: string; rows: Row[]; startOpen: boolean }) {
  const [all, setAll] = useState(false);
  const shown = all || rows.length <= mostRows + 1 ? rows : rows.slice(0, mostRows);
  const columns = [title, "Port", "What's on it", "VLAN"];
  return (
    <div className="pulled__rows">
      <Table label={title} columns={columns}>
        {shown.map((row) => (
          <OneRow key={row.key} row={row} columns={columns.length} startOpen={startOpen} />
        ))}
      </Table>
      {shown.length < rows.length && (
        <button className="word" type="button" onClick={() => setAll(true)}>
          Show {(rows.length - shown.length).toLocaleString("en")} more
        </button>
      )}
    </div>
  );
}

function OneRow({ row, columns, startOpen }: { row: Row; columns: number; startOpen: boolean }) {
  const { name, device, critical, at, what, vlans, list, more, query } = row;
  const label = (
    <>
      <Untrusted text={name} />
      {critical ? <> <span className="plate">{critical === true ? "critical" : `${critical} critical`}</span></> : null}
    </>
  );
  const cells = (
    <>
      <td data-label={at ? "Port" : undefined}>{at && <PortLink of={at.device} port={at.port} on={at.on} />}</td>
      <td>{what}</td>
      <td data-label={vlans.length > 0 ? "VLAN" : undefined}>{vlanWords(vlans)}</td>
    </>
  );
  if (list.length === 0) {
    return (
      <tr>
        <th scope="row" className="pulled__closed">
          {device ? <Link to={`/device/${encodeURIComponent(device)}`}>{label}</Link> : label}
        </th>
        {cells}
      </tr>
    );
  }
  return (
    <OpeningRow name={label} cells={cells} columns={columns} startOpen={startOpen}>
      <Table label={`On ${visible(name)}`} columns={["Device", "Port", "What it is", "VLAN"]}>
        {list.map((d) => (
          <tr key={d.device.id}>
            <th scope="row">
              <Link to={`/device/${encodeURIComponent(d.device.id)}`}>
                <Untrusted text={called(d.device)} />
              </Link>{" "}
              {d.critical && <span className="plate">critical</span>}
            </th>
            <td data-label={d.port ? "Port" : undefined}>{d.port && <PortLink of={row.portsOf} port={d.port} on={row.portsOn} />}</td>
            <td>{d.type ? capital(devicesOf(d.type, 1) ?? visible(d.type)) : <span className="quiet">Not known</span>}</td>
            <td data-label={d.vlans.length > 0 ? "VLAN" : undefined}>{vlanWords(d.vlans)}</td>
          </tr>
        ))}
      </Table>
      {(more > 0 || device) && (
        <p className="pulled__more">
          {more > 0 && <span>And {more.toLocaleString("en")} more</span>}
          {query && more > 0 && (
            <QueryLink className="word" query={query}>
              Search for them
            </QueryLink>
          )}
          {device && (
            <Link className="word" to={`/device/${encodeURIComponent(device)}`}>
              Go to {visible(name.replace(/^Plugged into /, ""))}
            </Link>
          )}
        </p>
      )}
    </OpeningRow>
  );
}

/** What's on that port, as everywhere a port is named. */
export const PortLink = ({ of, port, on }: { of: string; port: string; on: string }) => (
  <QueryLink query={of && addTerm(termFor("switch", of), termFor("switch.port", port))} label={`${visible(port)} of ${visible(on)}`}>
    <Untrusted text={port} />
  </QueryLink>
);
