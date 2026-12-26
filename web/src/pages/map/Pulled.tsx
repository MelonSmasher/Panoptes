import { useQuery } from "@tanstack/react-query";
import { useEffect, useEffectEvent, useRef, useState } from "react";
import { Link } from "react-router";
import { QueryLink } from "../../parts/QueryLink";
import { useArrival } from "../../parts/useShown";
import { called, counted } from "../../parts/words";
import { ErrorNotice } from "../../shell/Notice";
import { visible } from "../../text/untrusted";
import { Untrusted } from "../../text/Untrusted";
import { pullQuery, useMapApi } from "./data/source";
import type { Pick, Pulled, PulledGroup, SiteMap } from "./data/types";
import { always, details, headline } from "./pulled";
import "./pulled.css";

/** Asks the question. While there's an answer it's gone: the bar above that, which stays in sight, has the only way back. */
export function PullButton({ pull }: { pull: ReturnType<typeof usePull> }) {
  const button = useRef<HTMLButtonElement>(null);
  const { asked, returning } = pull;
  useEffect(() => {
    if (asked || !returning.current) return;
    returning.current = false;
    button.current?.focus();
  }, [asked, returning]);
  if (asked) return null;
  return (
    <button ref={button} className="word" type="button" onClick={pull.ask}>
      What if I pull this?
    </button>
  );
}

/** Whether somebody has asked about what's chosen now. Once something else is, they haven't yet. */
export function usePull(about: string) {
  const [asked, setAsked] = useState<string>();
  /** Set once somebody has put it back: the focus goes to the button that they asked with. */
  const returning = useRef(false);
  return {
    asked: asked === about,
    returning,
    ask() {
      returning.current = false;
      setAsked(about);
    },
    close() {
      returning.current = true;
      setAsked(undefined);
    },
  };
}

/** What turns hollow on the drawing of a switch. */
export interface Cut {
  node(id: string): boolean;
  /** One of the switch's own. */
  port(name: string): boolean;
  /** It's a gateway that the answer goes by. */
  measured(id: string): boolean;
}

export function cutBy({ behind, groups, gateways, eyes }: Pulled, map: SiteMap, root: string): Cut {
  const off = new Set(eyes.filter((e) => !e.unknown).map((e) => e.name));
  const nodes = new Set([...behind.filter((m) => !m.wayUnknown).map((m) => m.node), ...map.nodes.filter((n) => n.kind === "eye" && off.has(n.name)).map((n) => n.id)]);
  const ports = new Set(groups.filter((g) => g.node === root).flatMap((g) => g.ports));
  const measured = new Set(gateways.filter((g) => g.port === "" && g.measured).map((g) => g.node));
  return { node: (id) => nodes.has(id), port: (name) => nodes.has(root) || ports.has(name), measured: (id) => measured.has(id) };
}

interface Props {
  pick: Pick;
  /** What it's about, for whoever can't see where this is. */
  what: string;
  close(): void;
}

/**
 * Who would have no way to their gateway any more, and what isn't known about that. The bar stays in sight for as
 * long as things are hollow that are there, because hollow means gone everywhere else.
 */
export function PulledAnswer({ pick, what, close }: Props) {
  const { data, error, refetch } = useQuery(pullQuery(useMapApi(), pick));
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
          <strong>If you pull {what}</strong>
        </p>
        <button className="word" type="button" onClick={close}>
          Put it back
        </button>
      </div>
      <section
        {...arrival}
        ref={(element) => {
          section.current = element;
          arrival.ref(element);
        }}
        className="pulled" aria-label={`If you pull ${what}`}>
        {data ? (
          <>
            <p className="pulled__says loud">{whole(headline(data))}</p>
            <ul className="pulled__details">
              {details(data).map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
            {data.groups.length > 0 && (
              <ul className="pulled__groups" aria-label="Who would be cut off">
                {data.groups.map((g) => (
                  <li key={`${g.node} ${g.through}`}>
                    <Group group={g} open={data.devices <= mostOpen} />
                  </li>
                ))}
              </ul>
            )}
            <p className="quiet">{always}</p>
          </>
        ) : error ? (
          <ErrorNotice error={error} onRetry={() => void refetch()} />
        ) : (
          <p role="status">Working out who would be cut off…</p>
        )}
      </section>
    </>
  );
}

/** Names such as gw-office stay on one line, unless they're longer than a phone is wide. */
const whole = (sentence: string) => sentence.split(/(\S*-\S*)/).map((part, i) => (i % 2 && part.length <= 16 ? <span key={i} className="pulled__name">{part}</span> : part));

/** With more devices than this, only the switches are listed until somebody opens one. */
const mostOpen = 12;
const mostPorts = 4;

function Group({ group: { name, through, devices, list, more, query, ports }, open }: { group: PulledGroup; open: boolean }) {
  const where = ports.length > mostPorts ? counted(ports.length, "port") : ports.map(visible).join(", ");
  return (
    <details open={open}>
      <summary>
        <strong>
          <Untrusted text={name} />
        </strong>{" "}
        {counted(devices, "device")}
        {through && (
          <>
            {" "}
            through <Untrusted text={through} />
          </>
        )}
        , on {where}
      </summary>
      <ul>
        {list.map(({ device, critical, port }) => (
          <li key={device.id}>
            <Link to={`/device/${encodeURIComponent(device.id)}`}>
              <Untrusted text={called(device)} />
            </Link>
            {critical && <span className="plate">critical</span>}
            <span className="quiet">
              <Untrusted text={port} />
            </span>
          </li>
        ))}
      </ul>
      {more > 0 && <p>And {more.toLocaleString("en")} more that aren't listed here.</p>}
      {query && (
        <p>
          <QueryLink query={query}>Search for them</QueryLink>, which also finds those that were last seen there and have left.
        </p>
      )}
    </details>
  );
}
