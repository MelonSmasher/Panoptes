import type { Service } from "../data/types";
import { Logo } from "./Logo";
import { Pivot } from "./Pivot";
import { protocolName, usuallyAt } from "./protocols";

/** What to say in place of a protocol, in the middle of a sentence. */
export const unknown = (service: Service): string => {
  const usual = usuallyAt(service);
  return usual ? `usually ${usual}` : "unknown protocol";
};

/** What a service speaks, if that's known, and whether it does so over TLS. */
export function Speaks({ service }: { service: Service }) {
  const { protocol, certificate, fields } = service;
  const tls = certificate !== undefined || fields.some((f) => f.filter === "has_ssl" && f.value === "true");
  return (
    <span>
      {protocol ? <Pivot filter="protocol" value={protocol} label={protocolName(protocol)} /> : <span className="quiet">{service.product ? unknown(service) : unknown(service).replace(/^u/, "U")}</span>}
      {tls && (
        <>
          {" over "}
          <Pivot filter="has_ssl" value="true" label="TLS" />
        </>
      )}
    </span>
  );
}

/** The names that a web server was asked by, if it has no answer for its address alone. */
export const askedAs = ({ fields }: Service): string[] => fields.filter((f) => f.filter === "http.host").map((f) => f.value);

/** The first of those names, and how many more there are. */
export function Names({ of: [first, ...more] }: { of: string[] }) {
  return (
    <>
      <Pivot filter="http.host" value={first!} />
      {more.length > 0 && ` and ${more.length} more`}
    </>
  );
}

/** Ends the line that says what answers. */
export function As({ service }: { service: Service }) {
  const names = askedAs(service);
  return names.length > 0 ? <>, as <Names of={names} /></> : null;
}

/** The software behind a service, and its version. */
export function Software({ service: { product, version, logo } }: { service: Service }) {
  if (!product && !version) return null;
  return (
    <span className="service-head__software">
      <Logo of={{ logo }} boxed />
      {product && <Pivot filter="product" value={product} />} {version && <Pivot filter="version" value={version} />}
    </span>
  );
}
