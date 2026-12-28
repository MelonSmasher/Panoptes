import { allTimes, deviceConnectionsQuery, fewTimes, useConnections } from "../../../api/connections";
import { useLeases, type Lease } from "../../../api/dhcpLeases";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Fragment, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { Face, frontOf } from "../../../parts/Face";
import { called, capital, counted, list as listed } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import { useSearchApi } from "../data/context";
import type { Location, OwnWifi } from "../data/network";
import { portsQuery } from "../data/queries";
import type { Device, Service } from "../data/types";
import { Ago, shortTime } from "../parts/Ago";
import { alike } from "../parts/alike";
import { excerpt } from "../parts/excerpt";
import { inShort, isSure, Point, pointOf, SawItThere, SignedIn, Vlan } from "../parts/accessPoints";
import { OnTheNetwork } from "../parts/OnTheNetwork";
import { nameBeside } from "../parts/names";
import { Pivot } from "../parts/Pivot";
import { Runs } from "../parts/ports";
import { isHere } from "../parts/presence";
import { protocolName } from "../parts/protocols";
import type { Deciding } from "../parts/Same";
import { Thumbnail, pictured } from "../parts/Screenshot";
import { isIt, Technologies } from "../parts/Technologies";
import { about, isBad, PortPlate, ServiceName } from "../results/ServiceLine";
import { Belongs } from "./Belongs";
import { ConnectedInShort } from "./Connected";
import { Edits, ToNotes } from "./Edits";
import { Faceplate } from "./Faceplate";
import { InDirectory } from "./InDirectory";
import { Provenance } from "./Provenance";
import { Readings } from "./Readings";
import { useReadOverSnmp } from "./ReadOverSnmp";
import { cardsOf, saysNothing, WhatItIs } from "./WhatItIs";
import { useNobodys, Whose } from "./Whose";
import { RefusedLately } from "../../../parts/RefusedLately";
import { usePhone } from "../../../parts/usePhone";

/**
 * Where it is, how it's doing, what it is and at which addresses, who has signed in on it, and what answers. It's the same order
 * for every device, so that nobody has to look for the port on a printer. If nothing answers, as on nearly every laptop and phone,
 * these stand next to each other in the room that the answers would take.
 */
export function Overview({ device, title, exploited, deciding }: { device: Device; title: string; exploited: Set<number>; deciding: Deciding }) {
  const here = device.locations.filter((l) => !l.to);
  const snmp = useReadOverSnmp(device);
  const phone = usePhone();
  // An access point has one or two sockets, which are no front. Where it's plugged in says more.
  const isSwitch = device.polled && !device.accessPoint;
  const front = isSwitch && <Front device={device} phone={phone} />;
  const quiet = !isSwitch && device.services.every((s) => s.source === "passive");
  const nobodys = useNobodys(device.id);
  const read = Boolean(device.readings?.length);
  const hasPlace = Boolean(device.ownWifi || here.length > 0 || device.wifiNames?.length || device.accessPoint || read || snmp.first);
  const where = (
    <>
      {!isSwitch && (
        <>
          {device.ownWifi && <OnWifi own={device.ownWifi} place={here.find((l) => isSure(l, device.ownWifi))} />}
          {here.length > 0 && <Plugged locations={here} own={device.ownWifi} />}
        </>
      )}
      {device.wifiNames && device.wifiNames.length > 0 && <ItsWifi names={device.wifiNames} more={device.moreWifiNames} />}
      {device.accessPoint && <ConnectedInShort id={device.id} plugged={here.length > 0} />}
      {/* That nobody reads it any more comes before what was read. */}
      <Readings device={device} trouble={snmp.first} />
      {!read && snmp.first}
    </>
  );
  const whose = (
    <>
      <Whose id={device.id} />
      <RefusedLately deviceId={device.id} />
      <InDirectory id={device.id} />
    </>
  );
  return (
    <>
      <div className={["overview", isSwitch && "overview--switch", quiet && "overview--quiet", quiet && !hasPlace && "overview--nowhere", quiet && nobodys && "overview--nobodys"].filter(Boolean).join(" ")}>
        {phone && front}
        {quiet ? (
          <>
            {hasPlace && <div className="overview__where">{where}</div>}
            <section className="overview__what" aria-labelledby="what">
              <h2 id="what">What it is</h2>
              <Facts device={device} title={title} />
              <Silence device={device} />
            </section>
            <div className="overview__whose">{whose}</div>
            <Times id={device.id} />
          </>
        ) : (
          <>
            <div className="overview__about">
              {where}
              <Facts device={device} title={title} />
              <MadeWith services={device.services} />
              {whose}
              <ToNotes device={device} />
            </div>
            {isSwitch ? (
              <div className="overview__right">
                {!phone && front}
                <Answers device={device} title={title} exploited={exploited} />
              </div>
            ) : (
              <Answers device={device} title={title} exploited={exploited} />
            )}
          </>
        )}
        {/* What people do here comes after what there is to know, also on a phone. It stays the same if something starts to answer meanwhile, with what was typed. */}
        <div key="ours" className="overview__ours">
          <Edits device={device} />
          <Belongs device={device} deciding={deciding} />
          {snmp.last}
        </div>
      </div>
      <Provenance device={device} />
    </>
  );
}

/** What its web pages are made with, all of them together. */
function MadeWith({ services }: { services: Service[] }) {
  if (!services.some((s) => s.technologies?.some((t) => !isIt(s, t)))) return null;
  return (
    <section className="made-with" aria-labelledby="made-with">
      <h2 id="made-with">Web technologies</h2>
      <Technologies of={services} most={mostFew} />
    </section>
  );
}

/** That nothing answers, in a line, and what it announces all the same. */
function Silence({ device }: { device: Device }) {
  const announced = [...new Set(device.services.map((s) => protocolName(s.protocol)))];
  // Its system says so already if nothing at all is known.
  if (saysNothing(device)) return null;
  return (
    <dl className="facts">
      <dt>Open ports</dt>
      <dd>
        <span className="facts__plain">None that anyone has found</span>
      </dd>
      {announced.length > 0 && (
        <>
          <dt>{isHere(device) ? "Announces" : "Announced"}</dt>
          <dd>
            <Link to={`/device/${encodeURIComponent(device.id)}/services`}>{listed(announced)}</Link>
          </dd>
        </>
      )}
    </dl>
  );
}

/** How many times are there at first. The page has more to say. */
const someTimes = 5;

/** When it was on the network lately. */
function Times({ id }: { id: string }) {
  const [limit, setLimit] = useState(someTimes);
  const { data, isPlaceholderData } = useQuery({ ...deviceConnectionsQuery(useConnections(), id, limit), placeholderData: keepPreviousData });
  if (!data || data.list.length === 0) return null;
  return (
    <div className="overview__times">
      <OnTheNetwork of={data} waits={isPlaceholderData} onMore={() => setLimit(limit === someTimes ? fewTimes : allTimes)} />
    </div>
  );
}

/** The Wi-Fi that it has signed in to itself. That's what its access point told the sign-in server, so there's nothing to guess. */
function OnWifi({ own, place }: { own: OwnWifi; place?: Location }) {
  return (
    <section aria-labelledby="wifi">
      <h2 id="wifi">{own.still ? "On the Wi-Fi" : "Last on the Wi-Fi"}</h2>
      <p className="overview__at">
        <Pivot filter="wifi" value={own.name} />
      </p>
      <p className="quiet">
        {own.vlan !== undefined && (
          <>
            In VLAN <Vlan id={own.vlan} name={own.vlanName} />.{" "}
          </>
        )}
        <SignedIn own={own} place={place} />
      </p>
    </section>
  );
}

/** What an access point says its Wi-Fi is called. */
function ItsWifi({ names, more }: { names: string[]; more?: boolean }) {
  return (
    <section aria-labelledby="its-wifi">
      <h2 id="its-wifi">Its Wi-Fi</h2>
      <p className="overview__at">
        {more && "At least "}
        {names.map((name, i) => (
          <Fragment key={name}>
            {i > 0 && ", "}
            <Pivot filter="wifi" value={name} />
          </Fragment>
        ))}
      </p>
    </section>
  );
}

const hour = 3_600_000;

/** The socket that the device is in, on the switch itself, or the one that leads to what it's connected through. */
function Plugged({ locations, own }: { locations: Location[]; own?: OwnWifi }) {
  const [first, ...others] = locations;
  const { data } = useQuery({ ...portsQuery(useSearchApi(), first!.at.device.id), retry: false });
  const { at, vlan, vlanName, from, current, lastSeen, behind, several, onAccessPoint, bitsPerSecond, duplex, written } = first!;
  const on = inShort(first!, own);
  const point = pointOf(first!, own);
  const socket = (
    <>
      <Link to={`/device/${encodeURIComponent(at.device.id)}/network`}>
        <Untrusted text={called(at.device, "switch")} />
      </Link>{" "}
      <Untrusted text={at.port} />
    </>
  );
  const somewhere = several || at.somewhereBehind;
  const how = onAccessPoint ? "connected to" : point ? "connected through" : somewhere ? "connected somewhere behind" : "plugged in at";
  return (
    <section aria-labelledby="plugged">
      <h2 id="plugged">{current ? capital(how) : `Last ${how}`}</h2>
      {data && !onAccessPoint && <Face front={frontOf(data.ports, at.port)} chosen={at.port} size="large" />}
      <p className="overview__at">{point ? <Point of={point} /> : socket}</p>
      {written && (
        <p className="overview__description">
          <Pivot filter="port.description" value={written} />
        </p>
      )}
      <p className="quiet">
        {point && <>{behind ? "On" : "Somewhere behind"} {socket}, </>}
        {vlan !== undefined && !isSure(first!, own) && (
          <>
            VLAN <Pivot filter="vlan" value={String(vlan)} />
            {nameBeside(vlan, vlanName) && <Untrusted text={` ${vlanName}`} />},{" "}
          </>
        )}
        {(bitsPerSecond || duplex) && (
          <>
            <Runs of={first!} />,{" "}
          </>
        )}
        since <time dateTime={from.toISOString()}>{shortTime(from)}</time>
      </p>
      {on && (
        <p className="quiet">
          <Untrusted text={on} />
        </p>
      )}
      {/* Switches are read every few minutes, so only an old word is worth a word. */}
      {current && Date.now() - lastSeen.getTime() > hour && (
        <p className="quiet">
          <SawItThere location={first!} />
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

/** A switch shows its own ports, and which of them somebody has to look at. */
function Front({ device, phone }: { device: Device; phone: boolean }) {
  const { data } = useQuery({ ...portsQuery(useSearchApi(), device.id), retry: false });
  if (!data) return null;
  const sockets = data.ports.filter((p) => p.physical);
  const used = sockets.filter((p) => p.attachedCount > 0 || p.status === "up").length;
  return (
    <div className="overview__front">
      <Faceplate id={device.id} brief={phone ? "list first" : "front first"}>
        <div className="overview__use">
          <p className="overview__at">
            <Link to={`/device/${encodeURIComponent(device.id)}/network`}>
              {used} of {counted(sockets.length, "port")} in use
            </Link>
          </p>
          {data.started && isHere(device) && <Running since={data.started} />}
        </div>
      </Faceplate>
    </div>
  );
}

/** Since when one without a front here has been running. */
function Started({ id }: { id: string }) {
  const { data } = useQuery({ ...portsQuery(useSearchApi(), id), retry: false });
  if (!data?.started) return null;
  return (
    <>
      <dt>Started</dt>
      <dd>
        <Ago date={data.started} />
      </dd>
    </>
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
              <div className="facts__address" key={`${b.space.id} ${b.ip}`}>
                <Pivot filter="ip" value={b.ip} />
                <Link className="facts__since" to={`/address/${encodeURIComponent(b.ip)}`}>
                  {b.to ? `until ${shortTime(b.to)}` : `since ${shortTime(b.from)}`}
                  <span className="visually-hidden">, who else had {b.ip}</span>
                </Link>
              </div>
            ))}
          </Few>
          {borrowed.map(({ ip, space, other }) => (
            <div className="facts__address" key={`${space.id} ${ip} ${other.id}`}>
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
              <div className="facts__address" key={m.mac}>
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
        {device.polled && device.accessPoint && isHere(device) && <Started id={device.id} />}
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
  const each = alike(active).map(({ service }) => service);
  // A port that only answered has nothing to say besides its number.
  const [said, quiet] = [each.filter((s) => talks(s)), each.filter((s) => !talks(s))];
  // The same on one port over TCP and over UDP, as DNS is, would look like two of the same.
  const once = [...Map.groupBy(said, (s) => JSON.stringify([s.port, s.protocol, s.product, s.version, s.data])).values()].map(([first]) => first!);
  const sorted = once.toSorted((a, b) => Number(exploited.has(b.port)) - Number(exploited.has(a.port)) || Number(isBad(b)) - Number(isBad(a)) || a.port - b.port);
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
            {once.length > mostAnswers || quiet.length > 0 ? `All ${counted(each.length, "port")}` : "Everything it said"}
          </Link>
        </p>
      )}
    </section>
  );
}
