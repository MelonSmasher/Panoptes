import { Fragment, useContext, type ReactNode } from "react";
import { Link } from "react-router";
import { counted } from "../../../parts/words";
import type { Service } from "../data/types";
import { elsewhere } from "../parts/affected";
import { isExpiring, expiry } from "../parts/expiry";
import { Logo } from "../parts/Logo";
import { LeadsTo, NarrowsQuery, Pivot } from "../parts/Pivot";
import { protocolName, usuallyAt } from "../parts/protocols";
import { Names, sitesIn } from "../parts/ServiceHead";
import { narrow } from "../query/build";

/** Why a port is red, for those who can't see it. The device's flag says it in words. */
export const wrongWords = { exploited: `likely affected by ${elsewhere}`, login: "without a password", certificate: "with an expired certificate" };

/** A port as a plate, which finds whatever else has it open. It's solid, or hollow if it was open when somebody last saw the device. */
export function PortPlate({ port, hit = false, bad = false, was = false, small = false, label }: { port: number; hit?: boolean; bad?: boolean; was?: boolean; small?: boolean; label?: string }) {
  const query = useContext(NarrowsQuery);
  const pathOf = useContext(LeadsTo);
  const className = `plate${small ? " plate--small" : ""}${hit ? " plate--hit" : ""}${bad ? " plate--bad" : ""}${was ? " plate--was" : ""}`;
  return (
    <Link className={className} to={pathOf(narrow(query, "port", String(port)))} aria-label={label}>
      {port}
    </Link>
  );
}

/** What a service says about itself. Whether it has a vulnerability isn't in there. */
export const isBad = (service: Service): boolean => service.noLogin || service.certificate?.expired === true;

/** What a device calls itself when it announces a service. */
export const nameIn = (service: Service) => service.fields.find((f) => f.filter === "mdns.name" || f.filter === "netbios.name");

/**
 * What there is to say about a service besides its name. Nothing for one that only answered. Next to a device that's called a
 * reverse proxy already, a site with a name and a title needs no word about that.
 */
export function about(service: Service, besideProxy = false, query = ""): ReactNode[] {
  const { page, certificate, noLogin, product, protocol } = service;
  const name = nameIn(service);
  const searched = sitesIn(query, service);
  return [
    noLogin && "Answers without a password",
    ...searched.map((name) => <Fragment key={name}>Also answers to <Pivot filter="http.host" value={name} /></Fragment>),
    !service.askedAs && (service.otherSites ?? 0) > 1 && counted(service.otherSites!, "site"),
    service.askedAs && <Fragment key="as">As <Names service={service} alone={searched.length > 0} /></Fragment>,
    service.passedOn && !(besideProxy && service.askedAs && page?.title) && "Passed on by this proxy",
    page?.title && <Pivot key="title" filter="http.title" value={page.title} />,
    !page?.title && product && protocol && protocol !== "http" && protocolName(protocol) !== product && <Pivot key="protocol" filter="protocol" value={protocol} label={protocolName(protocol)} />,
    name && <Pivot key="name" filter={name.filter} value={name.value} />,
    certificate && isExpiring(certificate) && `Certificate: ${expiry(certificate).replace(/^It /, "").replace(/\.$/, "")}`,
  ].filter(Boolean) as ReactNode[];
}

/** What a service is called: its software if that's known, or else what it speaks. */
export function ServiceName({ service }: { service: Service }) {
  const { product, version, protocol, logo } = service;
  if (product) {
    return (
      <>
        <Logo of={{ logo }} boxed />
        <Pivot filter="product" value={product} />
        {version && (
          <>
            {" "}
            <Pivot filter="version" value={version} />
          </>
        )}
      </>
    );
  }
  return protocol ? <Pivot filter="protocol" value={protocol} label={protocolName(protocol)} /> : <span className="quiet">{usuallyAt(service) ? `Usually ${usuallyAt(service)}` : "Unknown"}</span>;
}
