import { DeviceName } from "../../../parts/DeviceName";
import { Fragment, useContext, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { Face, type Front } from "../../../parts/Face";
import { called, capital } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import type { Hit, Service } from "../data/types";
import { Point } from "../parts/accessPoints";
import { excerpt } from "../parts/excerpt";
import { isMaker } from "../parts/makers";
import { lineOf } from "../parts/line";
import { maybe, saidOf } from "../parts/said";
import { Logo } from "../parts/Logo";
import { nameOf } from "../parts/names";
import { keysOf, proxies } from "../parts/reverseProxy";
import { NarrowsQuery, Pivot } from "../parts/Pivot";
import { Absence, isHere } from "../parts/presence";
import { RuleTags } from "../parts/RuleTags";
import { Symbol } from "../parts/Symbol";
import { isMachine, isVirtual } from "../parts/virtual";
import { VirtualMachine } from "../parts/VirtualMachine";
import { Thumbnail, WordsLine, pictured } from "../parts/Screenshot";
import { Asked } from "./Asked";
import { Box } from "./Choosing";
import { flagOf } from "./flag";
import { FoundWords } from "./FoundWords";
import { knowsWhose, WhoseIs } from "./People";
import { about, nameIn, PortPlate, ServiceName, wrongWords } from "./ServiceLine";

const shownAddresses = 3;
const bannerLines = 8;
/** Two rows of plates are enough for what has nothing more to say. */
const mostPlates = 16;

/** How bad it is if nothing is known to be exploited: that has a flag, and this is only words. */
function vulnerable(worst: Hit["worstVulnerability"]): string {
  if (!worst) return "Possible vulnerabilities";
  return worst.severity === "unknown" ? "Known vulnerabilities" : `${capital(worst.severity)} vulnerabilities`;
}

/** The banner of the service that the search was about, if it was about one. */
export const matchedService = (hit: Hit) => hit.services.find((s) => s.matched && s.service.data);

/** A result with everything that matters about it: what and where it is, what answers, and what that said. */
export function DeviceCard({ hit, front, banners }: { hit: Hit; front?: Front; banners: boolean }) {
  const path = `/device/${encodeURIComponent(hit.id)}`;
  const [place] = hit.locations;
  const flag = flagOf(hit);
  const worst = hit.worstVulnerability;
  const besides = hit.asked.length > 0 && worst?.exploited && !hit.asked.some((v) => v.id === worst.id) ? worst.id : undefined;
  return (
    <article className={banners ? "result result--banner" : "result"}>
      <div className="result__device">
        <Box hit={hit} />
        <div className="result__name">
          <Symbol type={hit.type} facts={hit.facts} here={isHere(hit)} label={lineOf(hit)} />
          <h2>
            <Link to={path}>
              <DeviceName text={nameOf(hit)} />
            </Link>
          </h2>
        </div>
        <Addresses hit={hit} path={path} />
        {place && (
          <div className="result__plug">
            {front && <Face front={front} chosen={place.port} />}
            <p>
              {place.behind && (
                <>
                  Behind <Point of={place.behind.device} />, on{" "}
                </>
              )}
              {!place.behind && place.somewhereBehind && "Somewhere behind "}
              <Pivot filter="switch" value={place.switch.id} label={called(place.switch, "switch")} /> <Untrusted text={place.port} />
              {place.vlan !== undefined && (
                <>
                  , VLAN <Pivot filter="vlan" value={String(place.vlan)} />
                </>
              )}
            </p>
          </div>
        )}
        <div className="result__about">
          <What hit={hit} />
          {knowsWhose(hit) && (
            <p className="result__whose">
              <WhoseIs hit={hit} />
            </p>
          )}
          <FoundWords hit={hit} />
          {hit.readingSummary && <p><strong><Untrusted text={hit.readingSummary.join(", ")} /></strong></p>}
          {hit.tags.length > 0 && (
            <ul className="result__tags quiet" aria-label="Tags">
              {hit.tags.map((tag) => (
                <li key={tag}>
                  <Pivot filter="tag" value={tag} />
                </li>
              ))}
            </ul>
          )}
          <RuleTags tags={hit.ruleTags} />
        </div>
        {!isHere(hit) && (
          <p className="result__gone">
            <Absence of={hit} />
          </p>
        )}
        <Asked hit={hit} />
        {/* Something else that's worse is said too, but not as if that were what somebody searched for. */}
        {besides && (
          <p>
            <Link className="result__besides" to={`${path}/vulnerabilities#${encodeURIComponent(besides)}`}>
              Also likely affected by <Untrusted text={besides} />
            </Link>
          </p>
        )}
        {flag && !(hit.asked.length > 0 && hit.worstVulnerability?.exploited) && (
          <p>
            <Link className="flag" to={hit.worstVulnerability?.exploited ? `${path}/vulnerabilities#${encodeURIComponent(hit.worstVulnerability.id)}` : path}>
              <Untrusted text={flag.which ? `${flag.text}: ${flag.which}` : flag.text} />
            </Link>
          </p>
        )}
        {!hit.worstVulnerability?.exploited && hit.hasVuln && hit.asked.length === 0 && (
          <p>
            <Link className={hit.worstVulnerability ? undefined : "quiet"} to={`${path}/vulnerabilities`}>
              {vulnerable(hit.worstVulnerability)}
            </Link>
          </p>
        )}
      </div>
      <div className="result__services">
        <div className="result__found">
          <div>
            <Services hit={hit} path={path} />
          </div>
          <Shots hit={hit} path={path} />
        </div>
      </div>
      {banners && <Answer hit={hit} />}
    </article>
  );
}

/** What it is and where, as one phrase: "Northgate NG-48, switch, Office". */
function What({ hit }: { hit: Hit }) {
  const { maker, model, line, system } = saidOf(hit.facts);
  const certain = maker && !maker.probably ? maker.words : "";
  const own = hit.vendors.find((name) => isMaker(name, certain));
  // Who a MAC address is registered to can be the maker of the network card.
  const others = hit.vendors.filter((name) => name !== own);
  const probably = [...new Set([...(maker?.probably ? [maker.words] : []), ...(hit.vendors.length === 0 && !maker ? hit.probableVendors : [])])];
  const named = [certain && (own ? <Pivot filter="vendor" value={own} label={certain} /> : <Untrusted text={certain} />), model && !model.probably && model.words !== certain && <Untrusted text={model.words} />].filter(Boolean);
  const parts: ReactNode[] = [];
  if (named.length > 0) parts.push(<>{named.map((n, i) => <Fragment key={i}>{i > 0 && " "}{n}</Fragment>)}</>);
  if (model?.probably && model.words !== certain) parts.push(<Untrusted text={maybe(model)} />);
  const { virtual } = hit.facts;
  if (hit.type && !isMachine(hit.type, virtual)) parts.push(<>{line && !line.probably && <><Untrusted text={line.words} /> </>}<Pivot filter="device.type" value={hit.type} /></>);
  if (line?.probably) parts.push(<Untrusted text={maybe(line)} />);
  // What it runs, and then where. If neither is certain, one "probably" is for both.
  const both = system?.probably && isVirtual(virtual) && virtual.probably;
  if (both) parts.push(<><Untrusted text={maybe(system)} /> in a <VirtualMachine of={{ ...virtual, probably: false }} /></>);
  else {
    if (system) parts.push(<Untrusted text={maybe(system)} />);
    if (isVirtual(virtual)) parts.push(<VirtualMachine of={virtual} />);
  }
  const proxy = hit.facts.reverseProxy;
  if (proxy && proxy.key !== "no") {
    // Keep the role even if the service line already names the program.
    const words = (s: string) => ` ${s.toLowerCase().replace(/[^a-z0-9]+/g, " ")} `;
    const labels = hit.services.flatMap(({ service }) => [service.product, service.page?.title]).map((name) => words(name ?? ""));
    const keys = keysOf(proxy).filter((key) => !labels.some((label) => label.includes(words(proxies[key]!))));
    if (hit.type?.toLowerCase() !== "reverse proxy") {
      parts.push(<Pivot filter="reverse_proxy" value="yes" label={proxy.probably ? "Probably a reverse proxy" : "Reverse proxy"} />);
    }
    for (const key of keys) parts.push(<Pivot filter="reverse_proxy" value={key} label={proxies[key]} />);
  }
  for (const name of probably) parts.push(<>probably by {hit.probableVendors.includes(name) ? <Pivot filter="vendor.probably" value={name} /> : <Untrusted text={name} />}</>);
  for (const name of others) parts.push(<>MAC registered to <Pivot filter="vendor" value={name} /></>);
  if (hit.notOurs) parts.push("probably not yours");
  else if (hit.site) parts.push(<Pivot filter="site" value={hit.site.name} />);
  if (hit.randomized) parts.push("with a randomized address");
  return (
    <p className="result__what quiet">
      <Logo of={hit.facts} here={isHere(hit)} />
      {parts.map((part, i) => (
        <Fragment key={i}>
          {i > 0 && ", "}
          {part}
        </Fragment>
      ))}
    </p>
  );
}

function Addresses({ hit, path }: { hit: Hit; path: string }) {
  // A device without a name goes by its address, which is right above this.
  const unsaid = hit.addresses.filter((a) => a.ip !== nameOf(hit));
  const shown = unsaid.slice(0, shownAddresses);
  const more = hit.addressCount - (hit.addresses.length - unsaid.length) - shown.length;
  const [first, ...others] = shown.map(({ ip, space, lastKnown }) => (
    <li key={`${space.id} ${ip}`} className={lastKnown ? "quiet" : undefined}>
      <Pivot filter="ip" value={ip} />
      {lastKnown && " last known"}
    </li>
  ));
  return (
    <ul className="result__addresses">
      {first}
      {others}
      {hit.macs.slice(0, 1).map((mac) => (
        <li key={mac} className="quiet">
          <Pivot filter="mac" value={mac} />
        </li>
      ))}
      {more > 0 && (
        <li>
          <Link to={path}>{more} more</Link>
        </li>
      )}
    </ul>
  );
}

function Services({ hit, path }: { hit: Hit; path: string }) {
  const query = useContext(NarrowsQuery);
  // All of this is from when somebody last saw it.
  const was = !isHere(hit);
  const active = hit.services.filter((s) => s.service.source !== "passive");
  // The list of open ports knows about vulnerabilities, and the services know the rest even if it was cut.
  const wrongAt = new Map(hit.open.flatMap((p) => (p.wrong ? [[`${p.port}/${p.transport}`, p.wrong] as const] : [])));
  const wrongOf = ({ port, transport, noLogin, certificate }: Service) => wrongAt.get(`${port}/${transport}`) ?? (noLogin ? "login" : certificate?.expired ? "certificate" : undefined);
  const isWrong = (service: Service) => wrongOf(service) !== undefined;
  // The match first, then what's wrong, and then by port.
  const said = active
    .filter((s) => s.matched || isWrong(s.service) || about(s.service).length > 0 || s.service.product)
    .toSorted((a, b) => Number(b.matched) - Number(a.matched) || Number(isWrong(b.service)) - Number(isWrong(a.service)) || a.service.port - b.service.port);
  const told = new Set(said.map((s) => s.service.port));
  // Those with something wrong first, or they could be among those that there's no room for.
  const quiet = [...Map.groupBy(hit.open.filter((p) => !told.has(p.port)), (p) => p.port)]
    .map(([port, both]) => ({ port, wrong: both.find((p) => p.wrong)?.wrong }))
    .toSorted((a, b) => Number(Boolean(b.wrong)) - Number(Boolean(a.wrong)));
  // Many announce the same name for each of their ports.
  const announced = [...Map.groupBy(hit.services.filter((s) => s.service.source === "passive" && !told.has(s.service.port)), ({ service }) => `${service.protocol} ${nameIn(service)?.value}`).values()].map((same) => same.find((s) => s.matched) ?? same[0]!);
  const unlisted = hit.moreOpen;
  const proxy = hit.facts.reverseProxy !== undefined && keysOf(hit.facts.reverseProxy).length > 0;
  return (
    <>
      {said.length > 0 && (
        <table>
          <tbody>
            {said.map(({ service, matched }) => (
              <tr key={service.key}>
                <th scope="row">
                  <PortPlate port={service.port} hit={matched} bad={isWrong(service)} was={was} label={isWrong(service) ? [service.port, matched && "which matched", wrongWords[wrongOf(service)!]].filter(Boolean).join(", ") : undefined} />
                </th>
                <td>
                  <ServiceName service={service} />
                </td>
                <td>
                  {about(service, proxy, query).map((part, i) => (
                    <span key={i}>
                      {i > 0 && ". "}
                      {part}
                    </span>
                  ))}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {(quiet.length > 0 || unlisted > 0) && (
        <p className="result__also">
          <span className="quiet">{said.length > 0 ? (was ? "Also open then" : "Also open") : was ? "Was open" : "Open"}</span>
          {quiet.slice(0, mostPlates).map(({ port, wrong }) => (
            <PortPlate key={port} port={port} small bad={wrong !== undefined} was={was} label={wrong && `${port}, ${wrongWords[wrong]}`} />
          ))}
          {(quiet.length > mostPlates || unlisted > 0) && (
            <Link className="word" to={`${path}/services`}>
              +{Math.max(quiet.length - mostPlates, 0) + unlisted}
            </Link>
          )}
        </p>
      )}
      {announced.length > 0 && (
        <p className="result__also quiet">
          {was ? "Announced" : "Announces"}{" "}
          {announced.map(({ service, matched }, i) => (
            <span key={service.key} className={matched ? "result__matched" : undefined}>
              {i > 0 && ", "}
              <ServiceName service={service} />
              {about(service).map((part, k) => (
                <span key={k}> {part}</span>
              ))}
            </span>
          ))}
        </p>
      )}
      {said.length === 0 && quiet.length === 0 && announced.length === 0 && unlisted === 0 && <p className="quiet">No open port that anyone has found</p>}
    </>
  );
}

const mostShots = 2;

/** What its web pages look like, the matched ones first. The words in one can be why it matched. */
function Shots({ hit, path }: { hit: Hit; path: string }) {
  const shown = hit.services.filter((s) => s.service.screenshot).toSorted((a, b) => Number(b.matched) - Number(a.matched)).slice(0, mostShots);
  if (shown.length === 0) return null;
  return (
    <ul className="result__shots">
      {shown.map(({ service }) => (
        <li key={service.key}>
          <Thumbnail screenshot={service.screenshot!} port={service.port} of={pictured(service.protocol)} device={nameOf(hit)} path={`${path}/services#${service.key}`} />
          <WordsLine text={service.screenshot!.text} />
        </li>
      ))}
    </ul>
  );
}

/** What the matched service said. On a phone, it's behind a button. */
function Answer({ hit }: { hit: Hit }) {
  const [open, setOpen] = useState(false);
  const found = matchedService(hit);
  if (!found) return <div className="result__answer result__answer--none" />;
  const part = excerpt(found.service.data, found.marks, bannerLines);
  return (
    <div className={open ? "result__answer result__answer--open" : "result__answer"}>
      <button className="word" type="button" aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? "Hide what it answered" : "Show what it answered"}
      </button>
      <pre className="banner">
        {part.before && "…\n"}
        <Untrusted text={part.text} marks={part.marks} multiline />
        {part.after && "\n…"}
      </pre>
    </div>
  );
}
