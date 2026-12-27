import { Before } from "../parts/Screenshot";
import { PageChanged } from "../parts/PageChange";
import { SiteChanged } from "../parts/SiteChange";
import { useInfiniteQuery } from "@tanstack/react-query";
import { Fragment, type ReactNode } from "react";
import { Link } from "react-router";
import { describeError } from "../../../api/errors";
import { dayWords, momentWords, whenWords } from "../../../parts/dates";
import { Table } from "../../../parts/Table";
import { called, counted } from "../../../parts/words";
import { ErrorNotice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { vulnerabilities } from "../../monitor/events/vulnerabilities";
import { useSearchApi } from "../data/context";
import type { TimelineEntry, Together } from "../data/types";
import { Point } from "../parts/accessPoints";
import { At } from "../parts/Ago";
import { kindName } from "../parts/names";
import { Pivot } from "../parts/Pivot";
import { few, gatewayName, interception, isRouters, twoCards } from "../parts/contest";
import { moved, switchOnPort } from "../parts/ports";
import { protocolName } from "../parts/protocols";
import { sumUp, type Roaming } from "../parts/roaming";
import { takeTurns, type Turns } from "../parts/turns";
import { WhoseNow } from "../parts/WhoseNow";

/** What changed about the device, newest first. */
export function Timeline({ id }: { id: string }) {
  const api = useSearchApi();
  const { data, error, refetch, fetchNextPage, hasNextPage, isFetchingNextPage } = useInfiniteQuery({
    queryKey: ["timeline", id],
    queryFn: ({ pageParam, signal }) => api.timeline(id, pageParam, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next,
  });
  if (!data) {
    if (error) return <ErrorNotice error={error} onRetry={() => void refetch()} />;
    return <p role="status">Loading the timeline…</p>;
  }
  const entries = takeTurns(sumUp(data.pages.flatMap((page) => page.entries), hasNextPage), hasNextPage);
  const pictures = entries.some((e) => pictureOf(e) !== undefined);
  return (
    <div className="timeline">
      <Link className="word" to={`/monitor/events?device=${encodeURIComponent(id)}`}>
        Filter its events
      </Link>
      {entries.length > 0 && (
        <Table label="What changed" columns={["Day", "Time", "What happened", ...(pictures ? ["Before"] : [])]}>
          {entries.map((entry, i) => {
            const day = dayOf(entry.at);
            const again = i > 0 && day === dayOf(entries[i - 1]!.at);
            const before = pictureOf(entry);
            return (
              <tr key={i}>
                {/* It's there once for each day. Read aloud, each line has its own. */}
                <th scope="row" className={again ? "timeline__again" : undefined}>
                  <span className={again ? "visually-hidden" : undefined}>{day}</span>
                </th>
                <td className="timeline__time">
                  <time dateTime={entry.at.toISOString()}>{clock.format(entry.at)}</time>
                </td>
                <td className="timeline__what">
                  {entry.kind === "roaming" ? <Roamed roaming={entry} /> : entry.kind === "turns" ? <TookTurns turns={entry} /> : urgent.has(entry.kind) ? <span className="flag">{sentence(entry)}</span> : sentence(entry)}
                </td>
                {pictures && <td className="timeline__before">{before && <Before {...before} />}</td>}
              </tr>
            );
          })}
        </Table>
      )}
      {error && <p role="alert">{describeError(error).title}.</p>}
      {hasNextPage && (
        <button className="word" type="button" disabled={isFetchingNextPage} onClick={() => void fetchNextPage()}>
          {isFetchingNextPage ? "Loading…" : "Show earlier changes"}
        </button>
      )}
    </div>
  );
}

/** How a page looked before it changed. */
const pictureOf = (entry: TimelineEntry | Roaming | Turns) => (entry.kind === "page_changed" && entry.before ? { url: entry.before, port: entry.port } : undefined);

function dayOf(at: Date): string {
  const now = new Date();
  if (at.toDateString() === now.toDateString()) return "Today";
  if (at.toDateString() === new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1).toDateString()) return "Yesterday";
  return dayWords(at);
}

/** What went back and forth, how often and since when. Each time is there for whoever asks. */
function TookTurns({ turns: { entries, since, more } }: { turns: Turns }) {
  const [last] = entries;
  if (!last) return null;
  const times = Math.floor(entries.length / 2);
  const often = `${more ? "at least " : ""}${times === 2 ? "twice" : `${times.toLocaleString("en")} times`} since ${whenWords(since).replace(/^(at|on) /, "")}`;
  const isPort = "port" in last;
  const speaks = isPort && announced.has(last.protocol);
  return (
    <>
      {!isPort ? (
        <>
          Got and gave up the address <Pivot filter="ip" value={last.ip} /> in <Untrusted text={last.space.name} />
        </>
      ) : speaks ? (
        <>
          Started and stopped announcing <Pivot filter="protocol" value={last.protocol} label={protocolName(last.protocol)} /> on port <Pivot filter="port" value={String(last.port)} />/{last.transport}
        </>
      ) : (
        <>
          Port <Pivot filter="port" value={String(last.port)} />/{last.transport} opened and closed
        </>
      )}{" "}
      {often}
      <details className="timeline__each">
        <summary>When</summary>
        <ul>
          {entries.map(({ kind, at }) => (
            <li key={`${kind} ${at.getTime()}`}>
              <time dateTime={at.toISOString()}>{momentWords(at)}</time> {speaks ? (kind === "service_started" ? "started" : "stopped") : turned[kind]}
            </li>
          ))}
        </ul>
      </details>
    </>
  );
}

const turned = { service_started: "opened", service_ended: "closed", address_gained: "got it", address_lost: "gave it up" };

/** A phone goes from one access point to another all day, so all of that is one entry. */
function Roamed({ roaming: { moves, points, more } }: { roaming: Roaming }) {
  return (
    <>
      Moved between {points.map((point, i) => <Fragment key={`${point.id} ${point.name}`}>{i > 0 && (i === points.length - 1 ? " and " : ", ")}<Point of={point} /></Fragment>)}{" "}
      {more && "at least "}{moves.length === 2 ? "twice" : `${moves.length} times`}, and ended up on <Point of={moves[0]!.move.toPoint!} />
      <details className="timeline__each">
        <summary>When</summary>
        <ul>
          {moves.map(({ at, move }) => (
            <li key={at.getTime()}>
              <time dateTime={at.toISOString()}>{clock.format(at)}</time> to <Untrusted text={called(move.toPoint!, "access point")} />
            </li>
          ))}
        </ul>
      </details>
    </>
  );
}

const clock = new Intl.DateTimeFormat("en", { timeStyle: "short" });

/** These are red in the log of all devices too. */
const urgent = new Set<TimelineEntry["kind"]>(["address_contested", "exploited"]);

const editNames: Record<string, string> = { reverse_proxy: "whether it works as a reverse proxy", known: "whether it belongs here", type: "what kind of device it is", ownership: "whose it is", person: "who has it" };

/** What devices say by themselves. Everything else was found by probing their ports. */
const announced = new Set(["mdns", "upnp", "netbios"]);

function sentence(entry: TimelineEntry): ReactNode {
  switch (entry.kind) {
    case "appeared":
      return entry.visitorSince ? (
        <>
          In a network that isn't for visitors. It had been a visitor since <At date={entry.visitorSince} />
        </>
      ) : (
        "Seen for the first time"
      );
    case "went_stale":
      return entry.unwatchedBy.length > 0 ? (
        <>
          Nobody looks for it any more since <Untrusted text={list(entry.unwatchedBy.map((eye) => called(eye, "eye")))} /> left
        </>
      ) : (
        "Not seen for a while"
      );
    case "returned":
      return (
        <>
          Came back, after being away since <At date={entry.since} />
        </>
      );
    case "address_gained":
    case "address_lost":
      return (
        <>
          {entry.kind === "address_gained" ? "Got" : "Gave up"} the address <Pivot filter="ip" value={entry.ip} /> in{" "}
          <Untrusted text={entry.space.name} />
        </>
      );
    case "address_contested":
      return (
        <>
          {entry.others.length > 0 ? "Another device started using" : "Uses the address of a router:"} <Pivot filter="ip" value={entry.ip} />
          {entry.others.map((other, i) => (
            <Fragment key={other.id || i}>
              {i === 0 ? ": " : ", "}
              {other.id ? (
                <Link to={`/device/${encodeURIComponent(other.id)}`}>
                  <Untrusted text={called(other)} />
                </Link>
              ) : (
                "one that somebody has deleted since"
              )}
            </Fragment>
          ))}
          {isRouters(entry) && `. It belongs to ${entry.gateways.length > 0 ? `a virtual gateway, ${list(entry.gateways.map(gatewayName))}` : "a switch or router"}. ${interception}`}
          {entry.also && `. They share ${few(entry.also)} too. ${twoCards}`}
        </>
      );
    case "hostname_changed":
      return entry.to ? (
        <>
          Changed its name from <Untrusted text={entry.from} /> to <Pivot filter="hostname" value={entry.to} />
        </>
      ) : (
        <>
          Lost its name, <Untrusted text={entry.from} />
        </>
      );
    case "service_started":
    case "service_ended":
      if (!announced.has(entry.protocol)) {
        const silent = entry.kind === "service_ended" && entry.silent;
        return (
          <>
            {entry.kind === "service_started" ? "Opened" : silent ? "Stopped answering on" : "Closed"} port <Pivot filter="port" value={String(entry.port)} />/{entry.transport}
            {(entry.label || entry.protocol) && ": "}
            {entry.label ? <Untrusted text={entry.label} /> : entry.protocol && <Pivot filter="protocol" value={entry.protocol} label={protocolName(entry.protocol)} />}
            {silent && ", maybe filtered"}
          </>
        );
      }
      return (
        <>
          {entry.kind === "service_started" ? "Started" : "Stopped"} announcing{" "}
          <Pivot filter="protocol" value={entry.protocol} label={protocolName(entry.protocol)} /> on port <Pivot filter="port" value={String(entry.port)} />/
          {entry.transport}
          {entry.label && (
            <>
              {" as "}
              <Untrusted text={entry.label} />
            </>
          )}
        </>
      );
    case "classified":
      // Somebody may have said so. That's an edit, with an entry of its own.
      return entry.from ? (
        <>
          Is a different kind of device now: <Pivot filter="device.type" value={entry.to} />, and not <Untrusted text={kindName(entry.from)} />
        </>
      ) : (
        <>
          It's known now what kind of device it is: <Pivot filter="device.type" value={entry.to} />
        </>
      );
    case "whose":
      return <WhoseNow {...entry} />;
    case "edited":
      if (entry.together) return together(entry.by, entry.together);
      return (
        <>
          <Untrusted text={entry.by ?? "Somebody"} /> changed {list(entry.fields.map((f) => editNames[f] ?? f))}
        </>
      );
    case "merged":
      return (
        <>
          Turned out to be the same device as <Untrusted text={entry.other} />
        </>
      );
    case "decided":
      return decided(entry);
    case "page_changed":
      return <PageChanged kind={entry.kind} ip={entry.ip} port={entry.port} from={entry.from} to={entry.to} passedOn={entry.passedOn} />;
    case "site_changed":
      return <SiteChanged {...entry} />;
    case "moved":
    case "vlan_changed":
    case "new_on_port":
      return moved(entry.kind, entry.move);
    case "switch_on_port":
      return switchOnPort(entry);
    case "ports_found":
      return found(entry);
    case "retired":
      return "Hidden from the lists, because nobody had seen it for a while";
    case "vulnerable":
    case "exploited":
    case "likely_exploited":
      // The log says the same, about whichever device it is.
      return vulnerabilities(logTypes[entry.kind], { kind: "vulnerabilities", worst: entry.worst, total: entry.total });
  }
}

/** More ports than these are only counted. */
const mostFound = 8;

/** What trying every port was good for. They may have been open for long, so nobody can say that they opened. */
function found({ ports, total }: Extract<TimelineEntry, { kind: "ports_found" }>): ReactNode {
  const named = ports.slice(0, mostFound);
  return (
    <>
      Scanning every port found {counted(total, "open one", "open ones")} that nobody had looked at before:{" "}
      {named.map(({ port, protocol, label }, i) => (
        <Fragment key={port}>
          {i > 0 && ", "}
          <Pivot filter="port" value={String(port)} />
          {label ? (
            <>
              {" "}
              (<Untrusted text={label} />)
            </>
          ) : (
            protocol && ` (${protocolName(protocol)})`
          )}
        </Fragment>
      ))}
      {total > named.length && ` and ${(total - named.length).toLocaleString("en")} more`}
    </>
  );
}

/** What somebody did to this device and others at once. */
function together(by: string | undefined, { others, change, undone }: Together): ReactNode {
  const who = <Untrusted text={by ?? "Somebody"} />;
  const what =
    "addTag" in change ? (
      <>gave it the tag <Pivot filter="tag" value={change.addTag} />{undone && " again"}</>
    ) : "removeTag" in change ? (
      <>took the tag <Untrusted text={change.removeTag} /> off{undone && " again"}</>
    ) : "whose" in change ? (
      // Those aren't made together, as far as the timeline knows.
      <>said whose it is</>
    ) : (
      // What's undone is the opposite of what it's like now.
      <>{undone ? "took back" : "said"} that it {change.known !== undone ? "belongs" : "doesn't belong"} here</>
    );
  return (
    <>
      {who} {what}
      {others > 0 && `, together with ${counted(others, "other device")}`}
    </>
  );
}

/** What somebody said about this device and another one, in words that also fit after it was undone. */
function decided({ what, other, by, undone, itself }: Extract<TimelineEntry, { kind: "decided" }>): ReactNode {
  const who = itself ? "Panoptes" : <Untrusted text={by ?? "Somebody"} />;
  const name = <Untrusted text={called(other)} />;
  const it = other.id ? <Link to={`/device/${encodeURIComponent(other.id)}`}>{name}</Link> : name;
  switch (what) {
    case "merged":
      return undone ? <>{who} undid the merge with {it}, so they're two devices again</> : <>{who} merged {it} into it</>;
    case "merged_into":
      return undone ? <>{who} undid the merge with {it}, so it's a device of its own again</> : <>{who} merged it into {it}</>;
    case "split_off":
      return undone ? <>{who} undid the split, so {it} is a part of it again</> : <>{who} split off {it}</>;
    case "split_from":
      return undone ? <>{who} undid the split from {it}</> : <>{who} split it off from {it}</>;
    case "kept_apart":
      return undone ? <>{who} took back that it isn't the same device as {it}</> : <>{who} said that it isn't the same device as {it}</>;
  }
}

const logTypes = { vulnerable: "vuln.new", exploited: "vuln.kev", likely_exploited: "vuln.epss" };

const list = (items: string[]) => new Intl.ListFormat("en").format(items);
