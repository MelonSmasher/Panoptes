import { useEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import { Link } from "react-router";
import { OpeningRow } from "../../parts/OpeningRow";
import { QueryLink } from "../../parts/QueryLink";
import { Table } from "../../parts/Table";
import { counted, list } from "../../parts/words";
import { visible } from "../../text/untrusted";
import { Untrusted } from "../../text/Untrusted";
import { Chooser } from "./Chooser";
import type { Pick, Pulled, VlanOff } from "./data/types";
import { Asked, mostOpen, mostRows, PortLink, whole } from "./Pulled";
import { findVlans, headlineOff, lineOff, notKnownOff, rowsOff, type OffRow, type VlanThere, type Where } from "./vlanOff";
import "./vlanoff.css";

interface Props {
  pick: Pick & { vlan: number };
  /** On which port or cable. Not set if it's everywhere. */
  on?: string;
  close(): void;
}

/** Who would lose a VLAN, and what else hangs on it. */
export function VlanOffAnswer({ pick, on, close }: Props) {
  // Somebody can go on to another part of it, and that's another question.
  const [part, setPart] = useState<Pick>();
  const where: Where = on === undefined ? "all" : "port";
  return (
    <Asked pick={part ?? pick} title={`If VLAN ${pick.vlan} were off${on === undefined ? "" : ` on ${on}`}`} back="Close" waiting="Working out who would lose it…" close={close}>
      {(data) => data.off && <Answer data={data} off={data.off} where={where} home={part === undefined && "siteId" in pick ? pick.siteId : undefined} onPart={(deviceId) => setPart({ deviceId, vlan: pick.vlan })} />}
    </Asked>
  );
}

function Answer({ data, off, where, home, onPart }: { data: Pulled; off: VlanOff; where: Where; home?: string; onPart(deviceId: string): void }) {
  const rows = rowsOff(data, off, where);
  const line = lineOff(data, off, where, home);
  const open = notKnownOff(data, off);
  const inside = rows.reduce((n, r) => n + r.inside.length + r.more, 0);
  const vlan = `VLAN ${off.vlan}`;
  const tables: [title: string, rows: OffRow[]][] = off.twoParts ? [["In one part", rows.filter((r) => r.part !== 2)], ["In the other part", rows.filter((r) => r.part === 2)]] : [[`Loses ${vlan}`, rows]];
  return (
    <>
      {off.otherParts.length > 0 && <Parts off={off} devices={data.devices + off.lose + off.loseRestUnknown + off.mayLose} onPart={onPart} />}
      <div className="pulled__head">
        <p className="pulled__says loud">{whole(headlineOff(data, off, where))}</p>
        {line && <p>{line}</p>}
      </div>
      {tables.map(([title, rows]) => rows.length > 0 && <Rows key={title} title={title} vlan={vlan} rows={rows} startOpen={inside <= mostOpen} />)}
      {off.othersUnknown && rows.length > 0 && <p className="vlanoff__others">Who else uses these isn't known.</p>}
      {open.length > 0 && (
        <details className="pulled__open">
          <summary>What isn't known</summary>
          {open.map((line) => (
            <p key={line}>{line}</p>
          ))}
        </details>
      )}
    </>
  );
}

/** The same number can be in several places that aren't connected. The answer is about one of them. */
function Parts({ off, devices, onPart }: { off: VlanOff; devices: number; onPart(deviceId: string): void }) {
  const places = (sites: { name: string }[]) => (sites.length > 3 ? counted(sites.length, "site") : list(sites.map((s) => visible(s.name))));
  const here = places(off.sites);
  // They keep their order while somebody goes from one to the next.
  const all = [{ id: "", at: here, devices }, ...off.otherParts.map((p) => ({ id: p.switch.id, at: places(p.sites) === here ? `${here}, with ${visible(p.switch.name)}` : places(p.sites), devices: p.devices }))].toSorted((a, b) => b.devices - a.devices);
  return (
    <p className="vlanoff__parts">
      {all.map((p) =>
        p.id === "" ? (
          <strong key="here">At {p.at}</strong>
        ) : (
          <button key={p.id} className="word" type="button" onClick={() => onPart(p.id)}>
            At {p.at}, {counted(p.devices, "device")}
          </button>
        ),
      )}
    </p>
  );
}

/** The first of them, and the rest for whoever asks. */
function useSome<T>(all: T[]): [shown: T[], more: ReactNode] {
  const [every, setEvery] = useState(false);
  if (every || all.length <= mostRows + 1) return [all, null];
  return [
    all.slice(0, mostRows),
    <button key="more" className="word" type="button" onClick={() => setEvery(true)}>
      Show {(all.length - mostRows).toLocaleString("en")} more
    </button>,
  ];
}

function Rows({ title, vlan, rows, startOpen }: { title: string; vlan: string; rows: OffRow[]; startOpen: boolean }) {
  const [shown, more] = useSome(rows);
  const columns = [title, "Port", "What's on it", `In ${vlan}`];
  return (
    <div className="pulled__rows vlanoff__rows">
      <Table label={title} columns={columns}>
        {shown.map((row) => (row.inside.length + row.more + row.needs.length > 0 ? <Opens key={row.key} row={row} vlan={vlan} columns={columns} startOpen={startOpen && row.needs.length === 0} /> : <Line key={row.key} row={row} vlan={vlan} within={row.name} closed />))}
      </Table>
      {more}
    </div>
  );
}

/** What's special about it, after its name. */
const Marks = ({ row: { critical, may }, vlan }: { row: OffRow; vlan: string }) => (
  <>
    {critical ? <> <span className="plate">{critical === true ? "critical" : `${critical} critical`}</span></> : null}
    {may && <> <span className="vlanoff__may">May lose {vlan}</span></>}
  </>
);

/** within: the switch of the row that it's in, which its port doesn't have to say again. */
const Cells = ({ row: { at, what, inVlan }, within }: { row: OffRow; within?: string }) => (
  <>
    <td data-label={at ? "Port" : undefined}>
      {at && (
        <>
          <PortLink of={at.device} port={at.port} on={at.on} />
          {at.on !== "" && at.on !== within && (
            <>
              {" of "}
              {at.device ? (
                <Link to={`/device/${encodeURIComponent(at.device)}`}>
                  <Untrusted text={at.on} />
                </Link>
              ) : (
                <Untrusted text={at.on} />
              )}
            </>
          )}
        </>
      )}
    </td>
    <td>
      <Untrusted text={what} />
    </td>
    <td>
      <Untrusted text={inVlan} />
    </td>
  </>
);

function Line({ row, vlan, within, closed }: { row: OffRow; vlan: string; within?: string; closed?: boolean }) {
  return (
    <tr>
      <th scope="row" className={closed ? "pulled__closed" : undefined}>
        {row.device ? (
          <Link to={`/device/${encodeURIComponent(row.device)}`}>
            <Untrusted text={row.name} />
          </Link>
        ) : (
          <Untrusted text={row.name} />
        )}
        <Marks row={row} vlan={vlan} />
      </th>
      <Cells row={row} within={within} />
    </tr>
  );
}

function Opens({ row, vlan, columns, startOpen }: { row: OffRow; vlan: string; columns: string[]; startOpen: boolean }) {
  const [shown, more] = useSome(row.inside);
  const { needs, device, query } = row;
  return (
    <OpeningRow name={<><Untrusted text={row.name} /><Marks row={row} vlan={vlan} /></>} cells={<Cells row={row} />} columns={columns.length} startOpen={startOpen}>
      {needs.map((need) => (
        <div key={need.says}>
          <p className="vlanoff__need">{need.says}</p>
          {need.networks.length > 0 && (
            <Table label={need.says} columns={columns}>
              {need.networks.map(({ cidr, says }) => (
                <tr key={cidr}>
                  <th scope="row">
                    <Untrusted text={cidr} />
                  </th>
                  <td />
                  <td>{says}</td>
                  <td />
                </tr>
              ))}
            </Table>
          )}
          {need.more > 0 && <p className="pulled__more">And {need.more.toLocaleString("en")} more</p>}
        </div>
      ))}
      {shown.length > 0 && (
        <Table label={visible(row.name)} columns={columns}>
          {shown.map((one) => (
            <Line key={one.key} row={one} vlan={vlan} within={row.name} />
          ))}
        </Table>
      )}
      {(more || row.more > 0 || device) && (
        <p className="pulled__more">
          {more}
          {!more && row.more > 0 && <span>And {row.more.toLocaleString("en")} more</span>}
          {!more && row.more > 0 && query && (
            <QueryLink className="word" query={query}>
              Search for them
            </QueryLink>
          )}
          {device && (
            <Link className="word" to={`/device/${encodeURIComponent(device)}`}>
              Go to {visible(row.name)}
            </Link>
          )}
        </p>
      )}
    </OpeningRow>
  );
}

/** Whether somebody has asked, as usePull has it, or a page's address. */
export interface Asking {
  asked: boolean;
  returning: RefObject<number | "pull" | undefined>;
  ask(vlan: number): void;
}

/** Asks what if one VLAN were off. While there's an answer it's gone, and gets the focus back after that. */
export function OffButton({ vlan, pull, label, children }: { vlan: number; pull: Asking; label?: string; children: ReactNode }) {
  const button = useRef<HTMLButtonElement>(null);
  const { asked, returning } = pull;
  useEffect(() => {
    if (asked || returning.current !== vlan) return;
    returning.current = undefined;
    button.current?.focus();
  }, [asked, returning, vlan]);
  if (asked) return null;
  return (
    <button ref={button} className="word vlanoff__button" type="button" aria-label={label} onClick={() => pull.ask(vlan)}>
      {children}
    </button>
  );
}

/** More than these are a list to type into. */
const mostWords = 6;

/** Which of the VLANs on a port. Whoever looks at one of them already is asked about that one. */
export function VlanChoice({ vlans, only, pull }: { vlans: VlanThere[]; only?: number; pull: Asking }) {
  const field = useRef<HTMLDivElement>(null);
  const { asked, returning } = pull;
  useEffect(() => {
    if (asked || !field.current || typeof returning.current !== "number") return;
    returning.current = undefined;
    field.current.querySelector("input")?.focus();
  }, [asked, returning]);
  if (asked || vlans.length === 0) return null;
  if (vlans.some((v) => v.id === only)) {
    return (
      <p>
        <OffButton vlan={only!} pull={pull}>
          What if VLAN {only} is off here?
        </OffButton>
      </p>
    );
  }
  const question = "What if one VLAN is off here?";
  if (vlans.length > mostWords) {
    return (
      <div ref={field} className="vlanoff__find">
        <Chooser
          label={question}
          listed="VLANs"
          placeholder="Its number or name"
          find={(typed) => (typed ? findVlans(vlans, typed) : vlans).map((v) => ({ id: String(v.id), says: <VlanName of={v} />, note: v.devices === undefined ? undefined : v.devices > 0 ? counted(v.devices, "device") : "nobody seen" }))}
          none="No VLAN here is like that."
          onChoose={(id) => pull.ask(Number(id))}
        />
      </div>
    );
  }
  return (
    <div className="vlanoff__ask" role="group" aria-label={question}>
      <p>{question}</p>
      {vlans.map((v) => (
        <OffButton key={v.id} vlan={v.id} pull={pull} label={`${v.id} ${v.name ? visible(v.name) : "No name"}. What if this VLAN is off here?`}>
          <VlanName of={v} />
        </OffButton>
      ))}
    </div>
  );
}

const VlanName = ({ of: { id, name } }: { of: VlanThere }) => (
  <span className="vlanoff__name">
    <span className="vlanoff__id">{id}</span> {name ? <Untrusted text={name} /> : <span className="quiet">No name</span>}
  </span>
);
