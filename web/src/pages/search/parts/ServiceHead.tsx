import type { Service } from "../data/types";
import { Pivot } from "./Pivot";
import { protocolName } from "./protocols";

/** What a service speaks, if that's known, and whether it does so over TLS. */
export function Speaks({ service: { protocol, certificate, fields } }: { service: Service }) {
  const tls = certificate !== undefined || fields.some((f) => f.filter === "has_ssl" && f.value === "true");
  return (
    <span>
      {protocol ? <Pivot filter="protocol" value={protocol} label={protocolName(protocol)} /> : <span className="service-head__unknown">unknown protocol</span>}
      {tls && (
        <>
          {" over "}
          <Pivot filter="has_ssl" value="true" label="TLS" />
        </>
      )}
    </span>
  );
}

/** The software behind a service, and its version. */
export function Software({ service: { product, version } }: { service: Service }) {
  if (!product && !version) return null;
  return (
    <span className="service-head__software">
      {product && <Pivot filter="product" value={product} />} {version && <Pivot filter="version" value={version} />}
    </span>
  );
}
