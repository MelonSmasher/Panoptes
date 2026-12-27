import { useQuery } from "@tanstack/react-query";
import { Fragment, useState, type ReactNode } from "react";
import { Link, useLocation } from "react-router";
import { whenWords } from "../../../parts/dates";
import { OpeningRow } from "../../../parts/OpeningRow";
import { Part } from "../../../parts/Section";
import { FactList, Table } from "../../../parts/Table";
import { counted } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { visible } from "../../../text/untrusted";
import { useSearchApi } from "../data/context";
import { scansQuery } from "../data/queries";
import type { BusyPort, Certificate, Service } from "../data/types";
import { Ago, At } from "../parts/Ago";
import { alike } from "../parts/alike";
import { Banner } from "../parts/Banner";
import { fieldWords, sortFields, type Group } from "../parts/fields";
import { isExpiring, shortly } from "../parts/expiry";
import { PageLine } from "../parts/Page";
import { Pivot } from "../parts/Pivot";
import { protocolName, usuallyAt } from "../parts/protocols";
import { Thumbnail, Words, pictured } from "../parts/Screenshot";
import { As, Software, Speaks, unknown } from "../parts/ServiceHead";
import { Technologies } from "../parts/Technologies";
import { isBad } from "../results/ServiceLine";
import { Outdated, Untried } from "./Outdated";
import { HowManySites, Sites } from "./Sites";

interface Props {
  services: Service[];
  /** The device's name and its ID. */
  device: string;
  id: string;
  /** The ports with something that's exploited elsewhere. */
  exploited?: Set<number>;
  /** The device isn't here any more, so all of this is how it was. */
  was?: boolean;
  /** What goes between what's open and what it announces. */
  children?: ReactNode;
}

const inOrder = (services: Service[]) => services.toSorted((a, b) => a.port - b.port || a.transport.localeCompare(b.transport));

/** Everything that runs on the device: what answers on its ports, and what it announces itself. One line each, which opens to what it said. */
export function Services({ services, device, id, exploited = new Set(), was = false, children }: Props) {
  const busy = useBusy(id, !was && services.some((s) => s.source === "active" && !s.protocol));
  const { hash } = useLocation();
  const [all, setAll] = useState(false);
  if (services.length === 0) {
    return (
      <>
        <Notice title="Nothing known yet">
          <p>
            Services appear once a scan finds one, or the device announces one.
          </p>
        </Notice>
        {children}
      </>
    );
  }
  const isHere = (s: Service) => hash === `#${s.key}`;
  const active = inOrder(services.filter((s) => s.source !== "passive"));
  const open = alike(active, isHere);
  const announced = inOrder(services.filter((s) => s.source === "passive"));
  // At more than one address, two lines can have the same port.
  const several = new Set(active.map((s) => s.ip)).size > 1;
  const isBusy = (s: Service) => busy.some((b) => s.source === "active" && s.transport === "tcp" && b.port === s.port && b.ip === s.ip);
  const silent = open.filter(({ service: s, all }) => isSilent(s) && !exploited.has(s.port) && !isBad(s) && !all.some(isBusy));
  const quiet = new Set(silent.length > fewSilent ? silent.filter(({ service: s }) => !isHere(s)) : []);
  const heard = all ? announced : announced.filter((s, i) => i < shown || isHere(s));
  return (
    <>
      {open.length > 0 && (
        <Part title={`${was ? "Was open" : "Open"} (${open.length.toLocaleString("en")})`}>
          <div className="services">
            <Table label="Open ports" columns={["Port", "Software", "What it shows", ...(several ? ["Address"] : []), "Certificate", "Last answer"]}>
              {open.filter((one) => !quiet.has(one)).map(({ service: s, all }) => (
                <Open
                  key={s.key} service={s} all={all} device={device} vulnerabilities={exploited.has(s.port) ? `/device/${encodeURIComponent(id)}/vulnerabilities` : undefined} was={was} several={several} here={isHere(s)}
                  busy={all.some(isBusy)} twice={isTwice(s, services)}
                />
              ))}
            </Table>
            {quiet.size > 0 && (
              <div className="services__silent">
                <p>
                  {counted(quiet.size, quiet.size < open.length ? "more port" : "port")} {was ? "were open, and said nothing" : "are open, and say nothing"}
                </p>
                <ul className="plates">
                  {[...quiet].map(({ service: s }) => (
                    <li key={s.key}>
                      <Link className={was ? "plate plate--was" : "plate"} to={`#${s.key}`}>
                        {s.port}/{s.transport}
                      </Link>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        </Part>
      )}
      {children}
      {announced.length > 0 && (
        <Part title={`Announced (${announced.length.toLocaleString("en")})`}>
          {wasCut(services) && (
            <p>
              <strong>There may be more.</strong> Panoptes keeps {mostAnnounced} announced services of a device.
            </p>
          )}
          <div className="services">
            <Table label="Announced services" columns={["Port", "Protocol", "What it says", "Last heard"]}>
              {heard.map((s) => (
                <Announced key={s.key} service={s} here={isHere(s)} />
              ))}
            </Table>
            {heard.length < announced.length && (
              <button className="button button--quiet services__more" type="button" onClick={() => setAll(true)}>
                Show {(announced.length - heard.length).toLocaleString("en")} more
              </button>
            )}
          </div>
        </Part>
      )}
    </>
  );
}

/** How many announced ones are there from the start. */
const shown = 10;

/** With more ports than these that say nothing, each one's line would only repeat the one before. */
const fewSilent = 5;

/** Nobody knows more about it than that it's open, and not even what's usually there. Even nothing at all has a fingerprint. */
function isSilent(s: Service): boolean {
  const { about, tls } = sortFields(s.fields);
  return !s.protocol && !s.product && !s.data && !s.screenshot && usuallyAt(s) === undefined && about.length + tls.length === 0;
}

/** Which ports refused the last look, most likely because somebody else was connected. Only ports that say nothing can be, so mostly nobody asks. */
function useBusy(id: string, some: boolean): BusyPort[] {
  const api = useSearchApi();
  return useQuery({ ...scansQuery(api, id), enabled: some }).data?.busy ?? [];
}

/** The server doesn't keep more of what one device announces. What workers find on its ports has no limit. */
const mostAnnounced = 512;

/** Whether a device can have more services than are here. */
export const wasCut = (services: Service[]): boolean => services.filter((s) => s.source === "passive").length >= mostAnnounced;

/** Windows has the same file sharing on two ports. What there is to say about it is said on the one that everybody uses. */
const isTwice = (service: Service, services: Service[]): boolean =>
  service.port === 139 && service.protocol === "smb" && services.some((s) => s.port === 445 && s.protocol === "smb" && s.source === service.source && s.ip === service.ip);

/** Whether the software says it already, as PostgreSQL does, which speaks PostgreSQL. */
const isSaid = ({ product, protocol }: Service): boolean => product !== undefined && product.toLowerCase() === protocolName(protocol).toLowerCase();

const newest = (dates: Date[]): Date => new Date(Math.max(...dates.map((d) => d.getTime())));

/** What of an announcement is for machines only. */
const forMachines = new Set(["upnp.usn", "upnp.location"]);

/** Anybody can get at what's in it. For a screen or a camera, that's known by the picture that somebody got. */
const isBare = ({ noLogin, protocol, screenshot }: Service) => noLogin || (screenshot !== undefined && (protocol === "vnc" || protocol === "rtsp"));

interface OpenProps {
  service: Service;
  /** With those that say the same at the device's other addresses. */
  all: Service[];
  device: string;
  /** Where to read about what's exploited elsewhere on this port, if there's something. */
  vulnerabilities?: string;
  was: boolean;
  several: boolean;
  here: boolean;
  busy: boolean;
  /** Its other port has the rest. */
  twice: boolean;
}

/** One port that answers. What somebody has to look at is there while the line is closed. */
function Open({ service: s, all, device, vulnerabilities, was, several, here, busy, twice }: OpenProps) {
  const bad = vulnerabilities !== undefined || isBad(s);
  const { page, certificate } = s;
  return (
    <OpeningRow
      here={here}
      columns={several ? 6 : 5}
      name={
        <span className={["plate services__port", was && "plate--was", bad && "plate--bad"].filter(Boolean).join(" ")}>
          {s.port}/{s.transport}
        </span>
      }
      cells={
        <>
          <td className="services__software">
            <Software service={s} /> {!isSaid(s) && <span className={s.product || s.version ? "services__speaks" : undefined}><Speaks service={s} /></span>}<As service={s} />
          </td>
          <td className="services__shows">
            {vulnerabilities && (
              <Link className="flag" to={vulnerabilities}>
                Exploited elsewhere
              </Link>
            )}
            {isBare(s) && <span className="flag">Answers without a password</span>}
            <HowManySites of={s.sites} />
            {page?.title ? <Untrusted text={page.title} /> : page?.location && <>Leads to <Untrusted text={page.location} /></>}
          </td>
          {several && <td className={all.length > 1 ? undefined : "mono"}>{all.length > 1 ? counted(all.length, "address", "addresses") : s.ip && visible(s.ip)}</td>}
          <td>{certificate && <span className={certificate.expired ? "flag" : isExpiring(certificate) ? "certificate-line__alarm" : "quiet"}>{shortly(certificate)}</span>}</td>
          <td className="services__when">
            <Ago date={newest(all.map((one) => one.lastSeen))} />
          </td>
        </>
      }
    >
      <Said service={s} all={all} device={device} busy={busy} twice={twice} />
    </OpeningRow>
  );
}

/** Something that the device says it has. Nobody has tried it, so its port isn't solid. */
function Announced({ service: s, here }: { service: Service; here: boolean }) {
  const { about, fingerprints } = sortFields(s.fields);
  return (
    <OpeningRow
      here={here}
      columns={4}
      name={
        <span className="plate plate--was services__port">
          {s.port}/{s.transport}
        </span>
      }
      cells={
        <>
          <td className="services__software">
            <Speaks service={s} />
          </td>
          <td className="services__says">
            <Untrusted text={about.filter(({ filter }) => !forMachines.has(filter)).flatMap(({ values }) => values).join(", ")} />
          </td>
          <td className="services__when">
            <Ago date={s.lastSeen} />
          </td>
        </>
      }
    >
      <section className="service" aria-label={`Port ${s.port}, ${visible(s.protocol) || unknown(s)}, announced`}>
        <FactList facts={[...fieldFacts(about), ...fieldFacts(fingerprints), ["First heard", <Ago key="first" date={s.firstSeen} />]]} />
        <Banner data={s.data} />
      </section>
    </OpeningRow>
  );
}

type Fact = [name: string, value: ReactNode];

const fieldFacts = (groups: Group[]): Fact[] =>
  groups.map(({ filter, values }) => [
    fieldWords(filter),
    values.map((value) => (
      <p key={value}>
        <Pivot filter={filter} value={value} />
      </p>
    )),
  ]);

/** All that a port said, and what follows from it: what's wrong first, then the facts, and beside them how it looked and its own words. */
function Said({ service: s, all, device, busy, twice }: { service: Service; all: Service[]; device: string; busy: boolean; twice: boolean }) {
  const { about, tls, fingerprints } = sortFields(s.fields);
  // For machines, and not for whoever wants to know what this is.
  const [ids, facts] = [about.filter(({ filter }) => filter === "cpe"), about.filter(({ filter }) => filter !== "cpe")];
  const more = [...ids, ...tls.filter(({ filter }) => !inCertificate.has(filter)), ...fingerprints];
  return (
    <section className="service" aria-label={`Port ${s.port}, ${visible(s.protocol) || unknown(s)}`}>
      <Sites service={s} />
      <div className="service__facts">
        {s.passedOn && <p><strong>Passed on by this proxy,</strong> so it may run on another machine.</p>}
        {busy && <p>It refused the last look.</p>}
        {!twice && <Outdated service={s} />}
        <FactList
          facts={[
            ...pageFacts(s),
            ...itself(s),
            ...(s.readings ? [["Supplies", <Readings key="readings" of={s.readings} />] satisfies Fact] : []),
            ...sameKey(s),
            ...fieldFacts(facts),
            ...(s.certificate ? certificateFacts(s.certificate) : []),
            ...(s.ip ? [[all.length > 1 ? "Addresses" : "Address", <Fragment key="ip">{all.map(({ key, ip }, i) => <Fragment key={key}>{i > 0 && ", "}<Pivot filter="ip" value={ip!} /></Fragment>)}</Fragment>] satisfies Fact] : []),
            ["First seen", <Ago key="first" date={new Date(Math.min(...all.map((one) => one.firstSeen.getTime())))} />],
          ]}
        />
        <Technologies of={[s]} />
        {more.length > 0 && (
          <details className="service__more">
            <summary>{tls.length > 0 ? "Encryption and fingerprints" : "Fingerprints"}</summary>
            <Untried service={s} />
            {fingerprints.length > 0 && <p className="quiet">These find whatever else has the same page, key or banner.</p>}
            <FactList facts={fieldFacts(more)} />
          </details>
        )}
      </div>
      <div className="service__own">
        {s.screenshot && (
          <>
            <Thumbnail screenshot={s.screenshot} port={s.port} device={device} of={pictured(s.protocol)} />
            {s.screenshot.text && <Words text={s.screenshot.text} />}
          </>
        )}
        <Banner data={s.data} />
      </div>
    </section>
  );
}

/** What a web server shows, and what that belongs to. The server that serves it is the service's name. */
function pageFacts({ page, fields }: Service): Fact[] {
  const [name, version] = ["app", "app.version"].map((filter) => fields.find((f) => f.filter === filter)?.value);
  return [
    ...(page && (page.title || page.location) ? [["Page", <PageLine key="page" page={page} />] satisfies Fact] : []),
    ...(name ? [["Belongs to", <Fragment key="app"><Pivot filter="app" value={name} />{version && <> <Pivot filter="app.version" value={version} /></>}</Fragment>] satisfies Fact] : []),
  ];
}

/** What the device says of itself when it's asked. Nobody has checked that, and it stands with the port that said it. */
function itself({ fields }: Service): Fact[] {
  const said = ([["self.maker", "Maker"], ["self.model", "Model"], ["self.serial", "Serial number"], ["self.firmware", "Firmware"]] as const).flatMap(([filter, name]) => {
    const value = fields.find((f) => f.filter === filter)?.value;
    return value ? [{ filter, name, value }] : [];
  });
  return said.map(({ filter, name, value }): Fact => [`${name}, it says`, <Pivot key={filter} filter={filter} value={value} />]);
}

/** Whoever has the key of one of them can pass for the others. */
function sameKey({ fields, sameKey: others }: Service): Fact[] {
  const key = fields.find((f) => f.filter === "ssh.fingerprint")?.value;
  return others && key ? [["Same key on", <Pivot key="key" filter="ssh.fingerprint" value={key} label={counted(others, "other device")} />]] : [];
}

/** What the certificate says for itself, so that it isn't repeated among the fields. */
const inCertificate = new Set(["ssl.cert.subject.cn", "ssl.cert.issuer.cn", "ssl.cert.expired", "ssl.cert.expires"]);

function certificateFacts(certificate: Certificate): Fact[] {
  const { names, issuer, selfSigned, issued, expired } = certificate;
  return [
    [
      "Certificate for",
      names.length === 0
        ? "No name"
        : names.map((name, i) => (
            <Fragment key={name}>
              {i > 0 && ", "}
              <Pivot filter="ssl.cert.subject.cn" value={name} />
            </Fragment>
          )),
    ],
    ...(selfSigned ? [["Signed by", "Itself, so nobody else vouches for it"] satisfies Fact] : issuer ? [["Signed by", <Pivot key="issuer" filter="ssl.cert.issuer.cn" value={issuer} />] satisfies Fact] : []),
    ["Certificate", <Fragment key="until"><span className={isExpiring(certificate) ? "certificate-line__alarm" : undefined}>{shortly(certificate)}</span>{issued && !expired && <>, issued <At date={issued} /></>}</Fragment>],
  ];
}

const count = new Intl.NumberFormat("en");

/** How much toner is left and so on. Makers don't agree on what's full and what's empty in a tank for waste, so that's "about". */
function Readings({ of: { read, list } }: { of: NonNullable<Service["readings"]> }) {
  return (
    <>
      {list.map(({ kind, name, value }, i) => (
        <Fragment key={i}>
          {i > 0 && ", "}
          {kind === "pages printed" ? (
            `${count.format(value ?? 0)} ${value === 1 ? "page" : "pages"} printed`
          ) : (
            <>
              <Untrusted text={name || (kind === "waste full" ? "Waste container" : "Supplies")} /> {value === undefined ? "not empty" : kind === "waste full" ? `about ${value}% full` : `${value}%`}
            </>
          )}
        </Fragment>
      ))}
      , read <Ago date={read} words={whenWords(read)} />
    </>
  );
}
