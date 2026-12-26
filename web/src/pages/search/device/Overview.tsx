import { mayEdit } from "../../../auth/auth";
import { useSession } from "../../../auth/SessionGate";
import { useLeases, type Lease } from "../../../api/dhcpLeases";
import { describeError } from "../../../api/errors";
import { useMutation, useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { Face, frontOf } from "../../../parts/Face";
import { called, capital, counted, list as listed } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import type { Location } from "../data/network";
import { portsQuery } from "../data/queries";
import type { Device, DeviceReading, Service } from "../data/types";
import { Ago, shortTime } from "../parts/Ago";
import { excerpt } from "../parts/excerpt";
import { howSure, Point, SawItThere } from "../parts/accessPoints";
import { Pivot } from "../parts/Pivot";
import { Runs } from "../parts/ports";
import { isHere } from "../parts/presence";
import { protocolName } from "../parts/protocols";
import type { Deciding } from "../parts/Same";
import { Thumbnail, pictured } from "../parts/Screenshot";
import { about, isBad, PortPlate, ServiceName } from "../results/ServiceLine";
import { Belongs } from "./Belongs";
import { ConnectedInShort } from "./Connected";
import { Edits, ToNotes, useSaving } from "./Edits";
import { Provenance } from "./Provenance";
import { cardsOf, WhatItIs } from "./WhatItIs";
import { Whose } from "./Whose";
import { RefusedLately } from "../../../parts/RefusedLately";

/**
 * Where it is, how it's doing, what it is and at which addresses, who has signed in on it, and what answers. It's the same order
 * for every device, so that nobody has to look for the port on a printer.
 */
export function Overview({ device, title, exploited, deciding }: { device: Device; title: string; exploited: Set<number>; deciding: Deciding }) {
  const here = device.locations.filter((l) => !l.to);
  return (
    <>
      <div className="overview">
        <div className="overview__about">
          {device.polled ? <Front device={device} /> : here.length > 0 && <Plugged locations={here} />}
          {device.accessPoint && <ConnectedInShort id={device.id} />}
          <Readings device={device} />
          <Facts device={device} title={title} />
          <Whose id={device.id} />
          <RefusedLately deviceId={device.id} />
          <ToNotes device={device} />
        </div>
        <Answers device={device} title={title} exploited={exploited} />
        {/* What people do here comes after what there is to know, also on a phone. */}
        <div className="overview__ours">
          <Edits device={device} />
          <Belongs device={device} deciding={deciding} />
        </div>
      </div>
      <Provenance device={device} />
    </>
  );
}

/** The socket that the device is in, on the switch itself, or the one that leads to what it's connected through. */
function Plugged({ locations }: { locations: Location[] }) {
  const [first, ...others] = locations;
  const { data } = useQuery({ ...portsQuery(useSearchApi(), first!.at.device.id), retry: false });
  const { at, vlan, vlanName, from, current, behind, several, onAccessPoint, bitsPerSecond, duplex, written } = first!;
  const sure = howSure(first!);
  const socket = (
    <>
      <Link to={`/device/${encodeURIComponent(at.device.id)}/network`}>
        <Untrusted text={called(at.device, "switch")} />
      </Link>{" "}
      <Untrusted text={at.port} />
    </>
  );
  const somewhere = several || at.somewhereBehind;
  const how = onAccessPoint ? "connected to" : behind ? "connected through" : somewhere ? "connected somewhere behind" : "plugged in at";
  return (
    <section aria-labelledby="plugged">
      <h2 id="plugged">{current ? capital(how) : `Last ${how}`}</h2>
      {data && !onAccessPoint && <Face front={frontOf(data.ports, at.port)} chosen={at.port} size="large" />}
      <p className="overview__at">{behind ? <Point of={behind.device} /> : socket}</p>
      {written && (
        <p>
          <Pivot filter="port.description" value={written} />
        </p>
      )}
      <p className="quiet">
        {behind && <>On {socket}, </>}
        {vlan !== undefined && (
          <>
            VLAN <Pivot filter="vlan" value={String(vlan)} />
            {vlanName && <Untrusted text={` ${vlanName}`} />},{" "}
          </>
        )}
        {(bitsPerSecond || duplex) && (
          <>
            <Runs of={first!} />,{" "}
          </>
        )}
        since <time dateTime={from.toISOString()}>{shortTime(from)}</time>
      </p>
      {sure && (
        <p className="quiet">
          <SawItThere location={first!} /> <Untrusted text={sure} />
        </p>
      )}
      {others.map((l) => (
        <p key={`${l.at.device.id} ${l.at.port} ${l.vlan}`} className="quiet">
          Also {l.at.somewhereBehind ? "somewhere behind" : "at"} <Untrusted text={`${called(l.at.device, "switch")} ${l.at.port}`} />
          {l.vlan !== undefined && `, VLAN ${l.vlan}`}
        </p>
      ))}
    </section>
  );
}

/** A switch shows its own ports. */
function Front({ device }: { device: Device }) {
  const { data } = useQuery({ ...portsQuery(useSearchApi(), device.id), retry: false });
  if (!data) return null;
  const front = frontOf(data.ports);
  const used = [...front.ports, ...front.uplinks].filter((p) => p.used).length;
  return (
    <section aria-labelledby="ports">
      <h2 id="ports">Its ports</h2>
      <Face front={front} size="large" />
      <p className="overview__at">
        <Link to={`/device/${encodeURIComponent(device.id)}/network`}>
          {used} of {counted(front.ports.length + front.uplinks.length, "port")} in use
        </Link>
      </p>
      {data.started && isHere(device) && <Running since={data.started} />}
    </section>
  );
}

/** For how long a switch has been running, in days: that's what the search counts it in. */
function Running({ since }: { since: Date }) {
  const days = Math.floor((Date.now() - since.getTime()) / 86_400_000);
  if (days < 1) {
    return (
      <p className="quiet">
        Started <Ago date={since} />
      </p>
    );
  }
  return (
    <p className="quiet">
      Running for {counted(days, "day")}, since <time dateTime={since.toISOString()}>{shortTime(since)}</time>
    </p>
  );
}

/** The first few, and the others behind how many there are. A gateway can have dozens. */
function Few({ what, children }: { what: string; children: ReactNode[] }) {
  if (children.length <= mostFew + 1) return children;
  return (
    <>
      {children.slice(0, mostFew)}
      <details>
        <summary>
          {children.length - mostFew} more<span className="visually-hidden"> {what}</span>
        </summary>
        {children.slice(mostFew)}
      </details>
    </>
  );
}

const mostFew = 4;

/** What DHCP servers have leased to it or set aside for it. That's their word, and no sign that it's there. */
function Leases({ id }: { id: string }) {
  const api = useLeases();
  const { data } = useQuery({ queryKey: ["dhcp-leases", "device", id], queryFn: ({ signal }) => api.device(id, signal), refetchInterval: 60_000, retry: false });
  const rows = (leases: Lease[]) => (
    <dd>
      <Few what="leases">
        {leases.map(({ ip, mac, space, server, until }) => (
          <div key={`${space.id} ${ip} ${mac}`}>
            <Pivot filter="ip" value={ip} />
            <span className="facts__plain">
              {" "}
              by <Untrusted text={server} />
              {until && <>, until <time dateTime={until.toISOString()}>{shortTime(until)}</time></>}
            </span>
          </div>
        ))}
      </Few>
    </dd>
  );
  const leased = data?.filter((l) => l.inUse) ?? [];
  const aside = data?.filter((l) => !l.inUse) ?? [];
  return (
    <>
      {leased.length > 0 && <><dt>Leased</dt>{rows(leased)}</>}
      {aside.length > 0 && <><dt>Set aside</dt>{rows(aside)}</>}
    </>
  );
}

function Facts({ device, title }: { device: Device; title: string }) {
  const held = device.bindings.filter((b) => !b.to);
  // One that only answers at somebody else's addresses has none of its own, but it isn't quiet either.
  const borrowed = held.length > 0 ? [] : (device.shared ?? []).filter((s) => !s.hasIt);
  const last = held.length > 0 || borrowed.length > 0 ? held : device.bindings.slice(0, 1);
  const list = (values: ReactNode[]) => values.map((value, i) => <span key={i}>{i > 0 && ", "}{value}</span>);
  // The page is called like one of them already.
  const names = device.hostnames.filter((h) => h.name !== title);
  const registered = cardsOf(device);
  return (
    <>
      <WhatItIs device={device} />
      <dl className="facts">
        <dt>{last.length + borrowed.length > 1 ? "Addresses" : "Address"}</dt>
        <dd>
          <Few what="addresses">
            {last.map((b) => (
              <div key={`${b.space.id} ${b.ip}`}>
                <Pivot filter="ip" value={b.ip} />
                <Link className="facts__since" to={`/address/${encodeURIComponent(b.ip)}`}>
                  {b.to ? `until ${shortTime(b.to)}` : `since ${shortTime(b.from)}`}
                  <span className="visually-hidden">, who else had {b.ip}</span>
                </Link>
              </div>
            ))}
          </Few>
          {borrowed.map(({ ip, space, other }) => (
            <div key={`${space.id} ${ip} ${other.id}`}>
              <Pivot filter="ip" value={ip} />
              <span className="facts__plain">
                , which{" "}
                <Link to={`/device/${encodeURIComponent(other.id)}`}>
                  <Untrusted text={called(other)} />
                </Link>{" "}
                has
              </span>
            </div>
          ))}
          {last.length + borrowed.length === 0 && (
            <span className="facts__plain">{device.locations.some((l) => !l.to) ? "None that anybody has seen" : "None yet"}</span>
          )}
        </dd>
        <Leases id={device.id} />
        <dt>MAC</dt>
        <dd>
          <Few what="MAC addresses">
            {device.macs.map((m) => (
              <div key={m.mac}>
                <Pivot filter="mac" value={m.mac} />
                {m.randomized && <span className="facts__plain"> randomized by the device</span>}
              </div>
            ))}
          </Few>
          {registered.length > 0 && (
            <div>
              <span className="facts__plain">Registered to </span>
              {list(registered.map((name) => <Pivot key={name} filter="vendor" value={name} />))}
            </div>
          )}
          {device.macs.length === 0 && <span className="facts__plain">Not seen, because it's behind a router</span>}
        </dd>
        {names.length > 0 && (
          <>
            <dt>Also called</dt>
            <dd>{list(names.map((h) => <Pivot key={h.name} filter="hostname" value={h.name} />))}</dd>
          </>
        )}
      </dl>
      {(device.visitorSince || device.joined) && (
        <dl className="facts">
          <dt>Visitor</dt>
          <dd>
            <span className="facts__plain">
              {device.visitorSince ? (
                <>
                  Since {shortTime(device.visitorSince)}. Searches and alerts leave it out.
                </>
              ) : (
                <>Until {shortTime(device.joined!)}</>
              )}
            </span>
          </dd>
        </dl>
      )}
    </>
  );
}

const mostAnswers = 8;
const mostQuiet = 60;
const bannerLines = 6;

/** The open ports with what they said, the worst first. */
function Answers({ device, title, exploited }: { device: Device; title: string; exploited: Set<number> }) {
  const active = device.services.filter((s) => s.source !== "passive");
  const announced = device.services.filter((s) => s.source === "passive");
  const bad = (s: Service) => exploited.has(s.port) || isBad(s);
  const talks = (s: Service) => s.data !== "" || s.product !== undefined || bad(s) || about(s).length > 0;
  // A port that only answered has nothing to say besides its number.
  const [said, quiet] = [active.filter((s) => talks(s)), active.filter((s) => !talks(s))];
  const sorted = said.toSorted((a, b) => Number(exploited.has(b.port)) - Number(exploited.has(a.port)) || Number(isBad(b)) - Number(isBad(a)) || a.port - b.port);
  const path = `/device/${encodeURIComponent(device.id)}/services`;
  // All of this is from when somebody last saw it.
  const was = !isHere(device);
  return (
    <section className="overview__answers" aria-labelledby="answers">
      <h2 id="answers">{was ? "What answered" : "What answers"}</h2>
      {active.length === 0 && <p>No open port that anyone has found.</p>}
      {sorted.slice(0, mostAnswers).map((s) => {
        const part = excerpt(s.data, [], bannerLines);
        const words = about(s);
        return (
          <article key={s.key} className={bad(s) ? "answer answer--bad" : "answer"}>
            <Link className="answer__port loud num" to={`${path}#${s.key}`} aria-label={`Port ${s.port}`}>
              {s.port}
            </Link>
            <div>
              <h3>
                <ServiceName service={s} />
              </h3>
              {(words.length > 0 || exploited.has(s.port)) && (
                <p>
                  {exploited.has(s.port) && <Link to={`/device/${encodeURIComponent(device.id)}/vulnerabilities`}>Exploited elsewhere</Link>}
                  {words.map((word, i) => (
                    <span key={i}>
                      {(i > 0 || exploited.has(s.port)) && ". "}
                      {word}
                    </span>
                  ))}
                </p>
              )}
              <div className={s.screenshot ? "answer__both" : undefined}>
                {s.screenshot && <Thumbnail screenshot={s.screenshot} port={s.port} of={pictured(s.protocol)} device={title} path={`${path}#${s.key}`} />}
                {part.text && (
                  <pre className="banner answer__said">
                    <Untrusted text={part.text} multiline />
                    {part.after && "\n…"}
                  </pre>
                )}
              </div>
            </div>
          </article>
        );
      })}
      {quiet.length > 0 && (
        <div className="answers__quiet">
          <p>
            {counted(quiet.length, said.length > 0 ? "more port" : "port")} {was ? `${quiet.length === 1 ? "was" : "were"} open, and said nothing` : quiet.length === 1 ? "is open, and says nothing" : "are open, and say nothing"}
          </p>
          <div className="plates">
            {quiet.slice(0, mostQuiet).map((s) => (
              <PortPlate key={s.key} port={s.port} was={was} small />
            ))}
          </div>
        </div>
      )}
      {announced.length > 0 && <p className="answers__more">It {active.length > 0 && "also "}{was ? "announced" : "announces"} itself over {listed([...new Set(announced.map((s) => protocolName(s.protocol)))])}.</p>}
      {device.services.length > 0 && (
        <p className="answers__more">
          <Link className="word" to={path}>
            {said.length > mostAnswers || quiet.length > 0 ? `All ${counted(active.length, "port")}` : "Everything it said"}
          </Link>
        </p>
      )}
    </section>
  );
}

/** The disk cut-off follows Doctor. A supply is low below 15% of capacity.
 * Compare the measured share before rounding it for the page. */
function warning(r: DeviceReading) {
  if (r.stale || r.percent === undefined) return "";
  if (r.kind === "storage" && r.percent > 90) return "Nearly full";
  if (r.kind === "printer" && r.percent < 15) return r.percent === 0 ? "Empty" : "Low";
  return "";
}

// Put the main measurement before counters and identification within each poll.
function priority(r: DeviceReading) {
  switch (r.object) {
    case "upsOutputSource":
    case "prtMarkerSuppliesTable":
    case "hrStorageTable": return 0;
    case "upsEstimatedMinutesRemaining": return 1;
    case "hrSystemUptime":
    case "sysUpTime": return 3;
    case "prtGeneralTable": return 4;
    default: return 2;
  }
}

function readingTitle(rows: readonly DeviceReading[]) {
  const kind = rows[0]!.kind;
  if (kind === "ups") return "Battery backup";
  const measured = rows.filter((r) => r.value !== "Not reported" && r.value !== "Couldn’t read");
  if (kind === "storage") {
    return measured.some((r) => r.object === "hrStorageTable" && r.label !== "Memory") ? "Disks" : "Storage";
  }
  const supplies = measured.filter((r) => r.object === "prtMarkerSuppliesTable");
  if (supplies.some((r) => /\bink\b/i.test(r.label))) return "Ink and pages";
  return supplies.length || measured.some((r) => r.object === "prtMarkerTable") ? "Toner and pages" : "Printer";
}

function Readings({ device }: { device: Device }) {
  const { readings } = device;
  const { session } = useSession();
  const edit = mayEdit(session);
  const change = useMutation(useSaving(device));
  const toggle = (r: DeviceReading) => r.diskToken && edit && (
    <button type="button" className="word" disabled={change.isPending}
      onClick={() => change.mutate({ disk: { token: r.diskToken!, hidden: !r.hidden } })}>
      {r.hidden ? "Show disk" : "Hide disk"}
    </button>
  );
  if (!readings?.length || (!edit && readings.every((r) => r.hidden))) return null;
  const title = readingTitle(readings);
  const power = readings.find((r) => r.onBattery && !r.stale);
  const left = power && readings.find((r) => r.object === "upsEstimatedMinutesRemaining" && r.sequence === power.sequence && !r.stale && r.value.startsWith("About "));
  const hidden = readings.filter((r) => r.hidden);
  const rest = readings.filter((r) => !r.hidden && r !== power && r !== left);
  const other = rest.filter((r) => r.other);
  const disks = readings.filter((r) => r.diskToken);
  const alert = session.role === "admin" && (
    rest.some((r) => r.object === "upsOutputSource") || power
      ? <Link to="/monitor/rules/add?reading=power">Alert me when it runs on battery</Link>
      : disks.some((r) => !r.hidden) && <Link to="/monitor/rules/add?reading=volume">Alert me when it’s nearly full</Link>
  );
  return (
    <section aria-labelledby="readings">
      <h2 id="readings">{title}</h2>
      {power && (
        <div className="reading-alert">
          <strong>On battery</strong>
          {left && <p><Untrusted text={left.value} /> left</p>}
          <p className="quiet">Read <Ago date={power.at} /></p>
        </div>
      )}
      <ReadingRows list={rest.filter((r) => !r.other)} shown={power?.sequence} />
      {other.length > 0 && <details className="other-disks"><summary>Other disks</summary><ReadingRows list={other} /></details>}
      {alert && <p><span className="quiet">{alert}</span></p>}
      {edit && disks.length > 0 && (
        <details className="other-disks">
          <summary>{hidden.length ? `Choose disks (${hidden.length} hidden)` : "Choose disks"}</summary>
          {hidden.length > 0 && <p className="quiet">Hidden disks stay out of searches and alerts.</p>}
          <ul className="disk-choices">
            {disks.map((r) => (
              <li key={r.diskToken}>
                <span><Untrusted text={r.label} />, <Untrusted text={r.value} /></span>
                {toggle(r)}
              </li>
            ))}
          </ul>
        </details>
      )}
      {change.error && <p role="alert">{describeError(change.error).title}. {describeError(change.error).detail}</p>}
    </section>
  );
}

function ReadingRows({ list, shown }: { list: DeviceReading[]; shown?: bigint }) {
  const polls = Map.groupBy(list.toSorted((a, b) => Number(a.stale) - Number(b.stale) || priority(a) - priority(b)), (r) => r.sequence);
  return Array.from(polls, ([sequence, group]) => {
    const at = new Date(Math.min(...group.map((r) => r.at.getTime())));
    const stale = group.some((r) => r.stale);
    return (
      <div key={sequence.toString()} className={stale ? "reading reading-old" : "reading"}>
        {sequence !== shown && <p className="quiet">{stale ? <strong>Last reading </strong> : "Read "}<Ago date={at} /></p>}
        {group.filter((r) => r.object === "poll").map((r, index) => (
          <p key={index}><Untrusted text={r.value} /></p>
        ))}
        <dl>
          {group.filter((r) => r.object !== "poll").map((r, index) => {
            const alert = warning(r);
            return (
              <div key={index} className={alert ? "reading-low" : undefined}>
                <dt>
                  <Untrusted text={r.label} />
                  {alert && <strong>{alert}</strong>}
                </dt>
                <dd>
                  {r.percent !== undefined && <span className="reading-bar" aria-hidden="true"><span style={{ width: `${r.percent}%` }} /></span>}
                  <Untrusted text={r.value} />
                </dd>
              </div>
            );
          })}
        </dl>
      </div>
    );
  });
}
