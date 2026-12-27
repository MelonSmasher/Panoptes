import { useQuery } from "@tanstack/react-query";
import { Fragment } from "react";
import { whenWords } from "../../../parts/dates";
import { counted } from "../../../parts/words";
import { Notice } from "../../../shell/Notice";
import { Untrusted } from "../../../text/Untrusted";
import { visible } from "../../../text/untrusted";
import { useSearchApi } from "../data/context";
import { scansQuery } from "../data/queries";
import type { BusyPort, Certificate, Service } from "../data/types";
import { Ago, At } from "../parts/Ago";
import { Banner } from "../parts/Banner";
import { fieldWords, sortFields, type Group } from "../parts/fields";
import { Expiry, PageLine } from "../parts/Page";
import { Pivot } from "../parts/Pivot";
import { Thumbnail, Words, pictured } from "../parts/Screenshot";
import { As, Software, Speaks, unknown } from "../parts/ServiceHead";
import { Technologies } from "../parts/Technologies";
import { isBad } from "../results/ServiceLine";
import { Outdated, Untried } from "./Outdated";

interface Props {
  services: Service[];
  exploited?: Set<number>;
  was?: boolean;
}

const badOf = (exploited: Set<number>) => (s: Service) => exploited.has(s.port) || isBad(s);
const inOrder = (services: Service[]) => services.toSorted((a, b) => a.port - b.port || a.transport.localeCompare(b.transport) || (a.source < b.source ? -1 : 1));

/** The ports that answered or were heard on, each a way to its service. */
export function ServicePorts({ services, exploited = new Set(), was = false }: Props) {
  if (services.length === 0) return null;
  const bad = badOf(exploited);
  const sorted = inOrder(services);
  return (
    <nav aria-label="Ports">
      <Ports title={was ? "Was open" : "Open"} className={was ? "plate plate--was" : "plate"} services={sorted.filter((s) => s.source !== "passive")} bad={bad} />
      <Ports title="Announced" className="plate plate--was" services={sorted.filter((s) => s.source === "passive")} bad={bad} />
    </nav>
  );
}

/** Everything each service said. */
export function Services({ services, device, id, exploited = new Set(), was = false }: Props & { device: string; id: string }) {
  const busy = useBusy(id, !was && services.some((s) => s.source === "active" && !s.protocol));
  if (services.length === 0) {
    return (
      <Notice title="Nothing known yet">
        <p>
          Services appear once a scan finds one, or the device announces one.
        </p>
      </Notice>
    );
  }
  const bad = badOf(exploited);
  return (
    <>
      {wasCut(services) && (
        <p>
          <strong>There may be more.</strong> Panoptes keeps {mostAnnounced} announced services of a device.
        </p>
      )}
      {inOrder(services).map((service) => (
        <Details key={service.key} service={service} device={device} bad={bad(service)} busy={busy.some((b) => service.source === "active" && service.transport === "tcp" && b.port === service.port && b.ip === service.ip)} twice={isTwice(service, services)} />
      ))}
    </>
  );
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

/** A way to the first service on each port. */
function Ports({ title, className, services, bad }: { title: string; className: string; services: Service[]; bad(service: Service): boolean }) {
  if (services.length === 0) return null;
  const ports = [...Map.groupBy(services, (s) => `${s.port}/${s.transport}`)];
  return (
    <div className="ports">
      <h2>{title}</h2>
      <ul className="plates">
        {ports.map(([port, there]) => (
          <li key={port}>
            <a className={there.some(bad) ? `${className} plate--bad` : className} href={`#${there[0]!.key}`}>
              {port}
            </a>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Windows has the same file sharing on two ports. What there is to say about it is said on the one that everybody uses. */
const isTwice = (service: Service, services: Service[]): boolean =>
  service.port === 139 && service.protocol === "smb" && services.some((s) => s.port === 445 && s.protocol === "smb" && s.source === service.source && s.ip === service.ip);

function Details({ service, device, bad, busy, twice }: { service: Service; device: string; bad: boolean; busy: boolean; /** Its other port has the rest. */ twice: boolean }) {
  const { about, tls, fingerprints } = sortFields(service.fields);
  const passive = service.source === "passive";
  return (
    <section
      className={bad ? "service answer answer--bad" : "service answer"}
      id={service.key}
      aria-label={`Port ${service.port}, ${visible(service.protocol) || unknown(service)}${passive ? ", announced" : ""}`}
    >
      <h2 className="service__head">
        <span className="answer__port loud num">
          <Pivot filter="port" value={String(service.port)} />
        </span>
        <span className="service__name">
          <Software service={service} /> <Speaks service={service} /><As service={service} />
        </span>
      </h2>
      <div className="service__body">
      <p className="service__seen">
        {service.transport === "tcp" ? "" : `Over ${service.transport.toUpperCase()}. `}
        {passive ? "Overheard" : "Probed"} <Ago date={service.lastSeen} />, first <Ago date={service.firstSeen} />
        {service.ip && (
          <>
            , at <Pivot filter="ip" value={service.ip} />
          </>
        )}
      </p>
      {service.passedOn && <p><strong>Passed on by this proxy,</strong> so it may run on another machine.</p>}
      {busy && <p>It refused the last look.</p>}
      {service.noLogin && <p className="entry__alarm">Anyone who can reach it can read what's in it: it asks for no login.</p>}
      {service.protocol === "vnc" && service.screenshot && <p className="entry__alarm">Anyone on this network can see this screen: it asks for no password.</p>}
      {service.protocol === "rtsp" && service.screenshot && <p className="entry__alarm">Anyone on this network can watch this camera: it asks for no login.</p>}
      {service.page && <PageLine page={service.page} />}
      <Application service={service} />
      <Itself service={service} />
      {service.readings && <Readings of={service.readings} />}
      {service.screenshot && (
        <div className="service__shot">
          <Thumbnail screenshot={service.screenshot} port={service.port} device={device} of={pictured(service.protocol)} />
          {service.screenshot.text && <Words text={service.screenshot.text} />}
        </div>
      )}
      {!twice && <Outdated service={service} />}
      <SameKey service={service} />
      <Fields groups={about} />
      <Technologies of={[service]} />
      <Banner data={service.data} />
      {service.certificate && <CertificateDetails certificate={service.certificate} />}
      {(tls.length > 0 || fingerprints.length > 0) && (
        <details className="service__more">
          <summary>{tls.length > 0 ? "Encryption and fingerprints" : "Fingerprints"}</summary>
          <Untried service={service} />
          <Fields groups={tls.filter(({ filter }) => !inCertificate.has(filter))} />
          {fingerprints.length > 0 && <p className="service__seen">These find whatever else has the same page, key or banner.</p>}
          <Fields groups={fingerprints} />
        </details>
      )}
      </div>
    </section>
  );
}

/** What the web page belongs to. The server that serves it is the service's name. */
function Application({ service: { fields } }: { service: Service }) {
  const [name, version] = ["app", "app.version"].map((filter) => fields.find((f) => f.filter === filter)?.value);
  if (!name) return null;
  return (
    <p>
      The page belongs to <Pivot filter="app" value={name} />
      {version && (
        <>
          {" "}
          <Pivot filter="app.version" value={version} />
        </>
      )}
      .
    </p>
  );
}

/** What the device says of itself when it's asked. Nobody has checked that, and it stands with the port that said it. */
function Itself({ service: { fields } }: { service: Service }) {
  const said = (filter: string) => {
    const value = fields.find((f) => f.filter === filter)?.value;
    return value && <Pivot filter={filter} value={value} />;
  };
  const parts = (
    [
      ["made by", said("self.maker")],
      ["model", said("self.model")],
      ["serial number", said("self.serial")],
      ["firmware", said("self.firmware")],
    ] as const
  ).filter(([, value]) => value);
  if (parts.length === 0) return null;
  return (
    <p>
      The device says of itself:{" "}
      {parts.map(([what, value], i) => (
        <Fragment key={what}>
          {i > 0 && ", "}
          {what} {value}
        </Fragment>
      ))}
      .
    </p>
  );
}

const count = new Intl.NumberFormat("en");

/** How much toner is left and so on. Makers don't agree on what's full and what's empty in a tank for waste, so that's "about". */
function Readings({ of: { read, list } }: { of: NonNullable<Service["readings"]> }) {
  return (
    <p>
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
      , read <Ago date={read} words={whenWords(read)} />.
    </p>
  );
}

/** Whoever has the key of one of them can pass for the others. */
function SameKey({ service: { fields, sameKey } }: { service: Service }) {
  const key = fields.find((f) => f.filter === "ssh.fingerprint")?.value;
  if (!sameKey || !key) return null;
  return (
    <p>
      The same key is on <Pivot filter="ssh.fingerprint" value={key} label={counted(sameKey, "other device")} />.
    </p>
  );
}

function Fields({ groups }: { groups: Group[] }) {
  if (groups.length === 0) return null;
  return (
    <dl className="service__fields">
      {groups.map(({ filter, values }) => (
        <div key={filter}>
          <dt>{fieldWords(filter)}</dt>
          {values.map((value) => (
            <dd key={value}>
              <Pivot filter={filter} value={value} />
            </dd>
          ))}
        </div>
      ))}
    </dl>
  );
}

/** What the certificate says for itself, so that it isn't repeated among the fields. */
const inCertificate = new Set(["ssl.cert.subject.cn", "ssl.cert.issuer.cn", "ssl.cert.expired", "ssl.cert.expires"]);

function CertificateDetails({ certificate }: { certificate: Certificate }) {
  const { names, issuer, selfSigned } = certificate;
  return (
    <div className="service__certificate">
      <h3>Certificate</h3>
      <p>
        {names.length > 0 ? "For " : "It has no name on it"}
        {names.map((name, i) => (
          <span key={name}>
            {i > 0 && ", "}
            <Pivot filter="ssl.cert.subject.cn" value={name} />
          </span>
        ))}
        {selfSigned ? (
          ". Signed by itself, so nobody else vouches for it."
        ) : issuer ? (
          <>
            . Signed by <Pivot filter="ssl.cert.issuer.cn" value={issuer} />.
          </>
        ) : (
          "."
        )}{" "}
        <Expiry certificate={certificate} />
        {certificate.issued && !certificate.expired && (
          <>
            {" "}
            It was issued <At date={certificate.issued} />.
          </>
        )}
      </p>
    </div>
  );
}
