import { useInfiniteQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { dayWords } from "../../parts/dates";
import { DeviceName } from "../../parts/DeviceName";
import { errorsSaid } from "../../parts/portHealth";
import { QueryLink } from "../../parts/QueryLink";
import { explainFailure } from "../../parts/useSubmit";
import { called, counted } from "../../parts/words";
import { visible } from "../../text/untrusted";
import { Untrusted } from "../../text/Untrusted";
import { At } from "../search/parts/Ago";
import { Pivot } from "../search/parts/Pivot";
import { portChangesQuery, portHostsQuery, usePortsApi } from "./data/source";
import type { ListedPort, PortHost } from "./data/types";
import { changeWords, hostName, sinceExactly } from "./words";

/** What there is to know about a port that has no room on its line. It's only asked for once the line is open. */
export function Story({ port, narrowed, onSwitch }: { port: ListedPort; narrowed: boolean; onSwitch(): void }) {
  const api = usePortsApi();
  const at = { switchId: port.switch.id, port: port.name };
  const hosts = useInfiniteQuery(portHostsQuery(api, at));
  const changes = useInfiniteQuery(portChangesQuery(api, at));
  const who = hosts.data?.pages.flatMap((page) => page.hosts) ?? [];
  const when = changes.data?.pages.flatMap((page) => page.changes) ?? [];
  const leftOut = changes.data?.pages[0]?.leftOut ?? 0;
  const { description, lag, site, lastHost, query, asOf, errors } = port;
  return (
    <div className="portstory" role="group" aria-label={visible(`${port.name} of ${called(port.switch, "switch")}`)}>
      <p className="portstory__about">
        At <Untrusted text={site.name} />
        {lag && (
          <>
            , part of <Untrusted text={lag} />
          </>
        )}
        {description && description !== port.name && (
          <>
            , <Untrusted text={description} />
          </>
        )}
        .{errors && errors.count > 0 && ` ${errorsSaid(errors)}.`}
      </p>
      <p className="portstory__do">
        {lastHost?.current && (
          <QueryLink className="word" query={query}>
            Search for what's on it
          </QueryLink>
        )}
        {!narrowed && (
          <button className="word" type="button" onClick={onSwitch}>
            Only this switch
          </button>
        )}
      </p>
      <Part title="Who was there" of={hosts} none="Nobody, as far as Panoptes knows." empty={who.length === 0}>
        <ul>
          {who.map((h) => (
            <li key={`${h.mac} ${h.vlan} ${h.from.getTime()} ${h.lastSeen.getTime()}`} className={h.current && !asOf ? undefined : "portstory__past"}>
              <span className="portstory__who">
                {h.device.id ? (
                  <Link to={`/device/${encodeURIComponent(h.device.id)}`}>
                    <DeviceName text={hostName(h)} />
                  </Link>
                ) : (
                  <span className="mono">{h.mac}</span>
                )}
              </span>
              <span>{stay(h, asOf)}</span>
              <span>{h.vlan !== undefined && <>VLAN {h.current ? <Pivot filter="vlan" value={String(h.vlan)} /> : h.vlan}</>}</span>
            </li>
          ))}
        </ul>
      </Part>
      <Part title="Up and down" of={changes} none="Nothing has changed since it was first read." empty={when.length === 0}>
        <ul className="portstory__changes">
          {when.map(({ what, since }, i) => (
            <li key={`${since.by.getTime()} ${i}`} title={sinceExactly(since)}>
              <span className="portstory__what">{changeWords[what]}</span>
              <span>
                <At date={since.by} />
              </span>
            </li>
          ))}
        </ul>
        {leftOut > 0 && <p className="quiet">{counted(leftOut, "more change")} weren't kept.</p>}
      </Part>
    </div>
  );
}

/** From when to when somebody was there, as far as the switch has told. */
function stay({ from, lastSeen, current }: PortHost, asOf?: Date): string {
  if (current && !asOf) return `Since ${dayWords(from)}`;
  const [first, last] = [dayWords(from), dayWords(lastSeen)];
  return first === last ? first : `${first} to ${last}`;
}

interface PartProps {
  title: string;
  of: { error: unknown; isPending: boolean; hasNextPage: boolean; isFetchingNextPage: boolean; fetchNextPage(): unknown };
  empty: boolean;
  none: string;
  children: ReactNode;
}

function Part({ title, of: { error, isPending, hasNextPage, isFetchingNextPage, fetchNextPage }, empty, none, children }: PartProps) {
  return (
    <section className="portstory__part">
      <h2>{title}</h2>
      {isPending ? <p role="status">Loading…</p> : !error && empty ? <p>{none}</p> : !empty && children}
      {error ? (
        <p role="alert">
          <Untrusted text={explainFailure(error).message} />
        </p>
      ) : null}
      {hasNextPage && (
        <button className="word" type="button" disabled={isFetchingNextPage} onClick={() => void fetchNextPage()}>
          {isFetchingNextPage ? "Loading…" : "Show earlier ones"}
        </button>
      )}
    </section>
  );
}
