import { useMemo } from "react";
import { Link } from "react-router";
import { momentWords } from "../../parts/dates";
import { DeviceName } from "../../parts/DeviceName";
import { useOpeningRow } from "../../parts/OpeningRow";
import { QueryLink } from "../../parts/QueryLink";
import { errorsSaid } from "../../parts/portHealth";
import { called, counted } from "../../parts/words";
import { visible } from "../../text/untrusted";
import { Untrusted } from "../../text/Untrusted";
import { SocketPlate } from "../../parts/SocketPlate";
import { Ago } from "../search/parts/Ago";
import { shortNames } from "../search/results/shortNames";
import type { Named } from "../search/data/types";
import type { ListedPort, OtherEnd, PortNeighbor } from "./data/types";
import { Story } from "./Story";
import { allVlans, asOfWords, differWords, hostName, onlyItsWord, paceWords, portKey, sinceExactly, sinceWords, stateWords, switchKey, vlansApart, vlanWords } from "./words";

const columns = ["Switch", "Port", "Written on it", "State", "Speed", "VLANs", "Who's there", "Neighbor"];

interface Props {
  ports: ListedPort[];
  /** These are of what was asked for before. */
  stale: boolean;
  /** What somebody looks for in a port's name and in what's written on it. */
  text: string;
  /** For how many days they have to be free, if that's what somebody asks for. */
  freeDays?: number;
  /** Something is wrong with all of them, so none of them is red. */
  calm: boolean;
  /** They're listed for their errors, so those are on the line. */
  errors: boolean;
  /** They're all of one switch. */
  narrowed: boolean;
  onSwitch(id: string): void;
}

/** One line for each port. It opens to who was there, and when it went up and down. */
export function Lines({ ports, stale, ...rest }: Props) {
  // Without the domain that all of them have, which would take the room of what tells them apart.
  const names = useMemo(() => {
    const all = [...new Set(ports.map((p) => called(p.switch, "switch")))];
    const short = shortNames(all);
    return new Map(all.map((name, i) => [name, short[i]!]));
  }, [ports]);
  return (
    <table className={stale ? "portlist portlist--stale" : "portlist"} aria-label="Ports" aria-busy={stale}>
      <thead>
        <tr>
          {columns.map((c) => (
            <th key={c} scope="col">
              {c}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {ports.map((port, i) => (
          <Line key={portKey(port)} port={port} first={i === 0 || switchKey(port) !== switchKey(ports[i - 1]!)} names={names} {...rest} />
        ))}
      </tbody>
    </table>
  );
}

/** The name of a switch is loud where its ports begin, and quiet on the lines after that. */
function Line({ port, first, names, text, freeDays, calm, errors, narrowed, onSwitch }: { port: ListedPort; first: boolean; names: Map<string, string> } & Omit<Props, "ports" | "stale">) {
  const { open, id, button, onRow } = useOpeningRow();
  const { switch: of, site, name, alias, description, state, since, lastHost, devices, query, mismatches, asOf } = port;
  const far = mismatches.length > 0 ? port.otherEnd : undefined;
  const here = lastHost?.current && !asOf;
  // What's plugged in itself, such as an access point, comes before whoever is behind it.
  const it = asOf ? undefined : port.pluggedIn;
  const more = it ? it.behind : here ? devices - 1 : 0;
  const word = onlyItsWord(port, freeDays);
  const canOpen = of.id !== "";
  // It was found by something that isn't on the line otherwise.
  const has = (where: string) => where.toLowerCase().includes(text.toLowerCase());
  const said = alias || (text && !has(name) && has(description) ? description : "");
  const wrong = errors ? port.errors : undefined;
  const pace = state === "up" || mismatches.length > 0 ? paceWords(port) : "";
  return (
    <>
      <tr className={["portlist__line", first && "portlist__line--first", canOpen && "portlist__line--opens", open && "portlist__line--open", asOf && "portlist__line--old"].filter(Boolean).join(" ")} onClick={canOpen ? onRow : undefined}>
        <th scope="row" className="portlist__switch" title={visible(`${called(of, "switch")}, at ${site.name}`)}>
          <SwitchLink of={of} names={names} />
        </th>
        <td className="portlist__port">
          {canOpen ? (
            <button {...button}>
              <Socket port={port} /> <span className="visually-hidden">of {visible(called(of, "switch"))}, its history</span>
            </button>
          ) : (
            <Socket port={port} />
          )}
        </td>
        <td className="portlist__said" title={visible(said) || undefined}>
          {said && <Untrusted text={said} />}
        </td>
        <td className="portlist__state" title={wrong ? errorsSaid(wrong) : asOf ? `Its switch last said so on ${momentWords(asOf)}` : since && `${sinceExactly(since)}${word ? ", says the switch" : ""}`}>
          {state ? stateWords[state] : "It doesn't say"}
          {wrong ? `, ${counted(wrong.count, "error")}` : asOf ? <span className="quiet">{asOfWords(asOf)}</span> : since && <span className="quiet">{word ?? ` ${sinceWords(since)}`}</span>}
        </td>
        <td className="portlist__pace">{pace}</td>
        <td className="portlist__vlans" data-label="VLAN" title={allVlans(port)}>
          <Vlans of={port} />
        </td>
        <td className="portlist__who">
          {it ? (
            it.device.id ? (
              <Link to={`/device/${encodeURIComponent(it.device.id)}${it.read ? "/network" : ""}`}>
                <DeviceName text={called(it.device, "device")} />
              </Link>
            ) : (
              <DeviceName text={it.device.name} />
            )
          ) : (
            lastHost && (
              <>
                {!here && <span className="quiet">Last </span>}
                {lastHost.device.id ? (
                  <Link to={`/device/${encodeURIComponent(lastHost.device.id)}`}>
                    <DeviceName text={hostName(lastHost)} />
                  </Link>
                ) : (
                  <span className="mono">{lastHost.mac}</span>
                )}
                {!here && (
                  <span className="quiet">
                    {" "}
                    <Ago date={lastHost.lastSeen} />
                  </span>
                )}
              </>
            )
          )}
          {more > 0 && (
            <>
              {" and "}
              <QueryLink query={query} label={`${more} more on ${visible(name)}`}>
                {more.toLocaleString("en")} more
              </QueryLink>
            </>
          )}
        </td>
        {/* The line below says it already if the two ends don't match. */}
        <td className={isWho(port) ? "portlist__near portlist__near--same" : "portlist__near"}>{!far && <Near port={port} same={isWho(port)} />}</td>
      </tr>
      {far && <Far port={port} end={far} names={names} calm={calm} />}
      {open && (
        <tr className="portlist__more" id={id}>
          <td colSpan={columns.length}>
            <Story port={port} narrowed={narrowed} onSwitch={() => onSwitch(of.id)} />
          </td>
        </tr>
      )}
    </>
  );
}

/** Of twenty switches at a site, only the number behind the last dash is different. */
const lastPart = /^(.+)([-_]\w{1,8}|\.\d{1,8})$/su;
/** Where a port is, as in TwentyFiveGigE1/0/14, qsfpplus1-2 or 2:14. What comes before that only says what kind it is. */
const numbers = /^(.*[^\d/:.-])(\d[\d/:.-]*)$/su;

/** A name that keeps its end where it's cut off, because that's what tells it apart. */
function Cut({ name, at = lastPart }: { name: string; at?: RegExp }) {
  const [, start, end] = at.exec(name) ?? [];
  return (
    <span className="portlist__called">
      <span className="portlist__start">
        <Untrusted text={start ?? name} />
      </span>
      {end && <span>{end}</span>}
    </span>
  );
}

function SwitchLink({ of, names }: { of: Named; names: Map<string, string> }) {
  const name = called(of, "switch");
  const shown = <Cut name={names.get(name) ?? name} />;
  if (!of.id) return shown;
  return (
    <Link to={`/device/${encodeURIComponent(of.id)}/network`} aria-label={visible(name)}>
      {shown}
    </Link>
  );
}

/** Its two parts are only for the eye. Read aloud, it's one name. */
const PortName = ({ name }: { name: string }) => (
  <>
    <span className="portlist__name" aria-hidden="true">
      <Cut name={name} at={numbers} />
    </span>
    <span className="visually-hidden">{visible(name)}</span>
  </>
);

/** A port as on the front of its switch, and the switch's own name for it. */
function Socket({ port: { name, state, asOf } }: { port: Pick<ListedPort, "name" | "state" | "asOf"> }) {
  return (
    <>
      <SocketPlate name={name} state={state} old={asOf !== undefined} />
      <PortName name={name} />
    </>
  );
}

function Vlans({ of }: { of: Pick<ListedPort, "untagged" | "tagged"> }) {
  const { untagged, tagged } = vlanWords(of);
  return (
    <>
      {untagged}
      {untagged && tagged && ", "}
      {tagged && <span className="quiet">{tagged}</span>}
    </>
  );
}

/** Who announces itself on the port, or else where it leads to. If it's the one that's there, only its port is new. */
function Near({ port: { neighbors, leadsTo, uplink }, same }: { port: ListedPort; same: boolean }) {
  const [near] = neighbors;
  const all = visible(neighbors.map((n) => [nameOf(n), n.port].filter(Boolean).join(" ")).join(", "));
  if (same) {
    return near?.port ? (
      <span className="quiet" title={all}>
        Port <Untrusted text={near.port} />
      </span>
    ) : null;
  }
  if (near) {
    return (
      <span className="portlist__neighbor" title={all}>
        {near.device?.id ? (
          <Link to={`/device/${encodeURIComponent(near.device.id)}`} aria-label={visible(nameOf(near))}>
            <Cut name={nameOf(near)} />
          </Link>
        ) : (
          <Cut name={nameOf(near)} />
        )}{" "}
        <span className="quiet">{neighbors.length > 1 ? `and ${neighbors.length - 1} more` : <Untrusted text={near.port} />}</span>
      </span>
    );
  }
  if (leadsTo) {
    return (
      <Link to={`/device/${encodeURIComponent(leadsTo.id)}/network`} aria-label={visible(called(leadsTo, "switch"))}>
        <Cut name={called(leadsTo, "switch")} />
      </Link>
    );
  }
  return uplink ? <span className="quiet">Another switch</span> : null;
}

/** The one that announces itself is the one that's there. */
const isWho = ({ neighbors: [near, ...others], leadsTo, pluggedIn: it, lastHost, asOf }: ListedPort): boolean => {
  const who = (!asOf && it?.device) || lastHost?.device;
  if (!who || others.length > 0) return false;
  return near ? (near.device?.id ? near.device.id === who.id : nameOf(near) === who.name) : leadsTo?.id === who.id;
};

const nameOf = ({ device, name, mac }: PortNeighbor): string => device?.name || name || mac || "Somebody without a name";

/** The other end of a cable, below the port that it doesn't match, and what's different. */
function Far({ port, end, names, calm }: { port: ListedPort; end: OtherEnd; names: Map<string, string>; calm: boolean }) {
  const differ = port.mismatches;
  const pace = differ.includes("speed") || differ.includes("duplex");
  return (
    <tr className="portlist__line portlist__far">
      <th scope="row" className="portlist__switch" title={visible(called(end.at.device, "switch"))}>
        <SwitchLink of={end.at.device} names={names} />
      </th>
      <td className="portlist__port">
        <PortName name={end.at.port} />
      </td>
      <td className="portlist__said" />
      <td className="portlist__state quiet" title={end.asOf && `Its switch last said so on ${momentWords(end.asOf)}`}>
        The other end{end.asOf && asOfWords(end.asOf)}
      </td>
      <td className={pace ? "portlist__pace portlist__pace--other" : "portlist__pace"}>{paceWords(end)}</td>
      <td className={differ.includes("vlan") ? "portlist__vlans portlist__vlans--other" : "portlist__vlans"} data-label="VLAN" title={allVlans(end)}>
        <Vlans of={end} />
      </td>
      <td className="portlist__why" colSpan={2}>
        <span className={calm ? "portlist__differ" : "flag"}>{differWords(differ)}</span>
        {differ.includes("vlan") && <span className="quiet"> {vlansApart({ ...port, of: port.switch }, { ...end, of: end.at.device })}</span>}
      </td>
    </tr>
  );
}
