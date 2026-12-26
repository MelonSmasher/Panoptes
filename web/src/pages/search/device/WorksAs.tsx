import { Fragment } from "react";
import type { Facts } from "../data/types";
import { Pivot } from "../parts/Pivot";
import { keysOf, proxies } from "../parts/reverseProxy";
import { Reasons } from "./KindOfDevice";

/** What it does for others, besides what it is: a server that's a reverse proxy stays a server. */
export function WorksAs({ proxy }: { proxy: NonNullable<Facts["reverseProxy"]> }) {
  const person = proxy.from === "person";
  const proof = proxy.reasons.length > 0 && (
    <details>
      <summary>{person ? "What Panoptes found" : "Why"}</summary>
      <Reasons reasons={proxy.reasons} namesInText />
    </details>
  );
  if (proxy.key === "no") return (
    <>
      <div className="facts__aside">
        Somebody here has said that it's no reverse proxy.
        {proof && " Panoptes still finds signs of one and keeps the warning on answers it finds were passed on."}
      </div>
      {proof}
    </>
  );
  const keys = keysOf(proxy);
  return (
    <>
      <div>
        {proxy.probably && <span className="facts__plain">Probably a </span>}
        <Pivot filter="reverse_proxy" value="yes" label={proxy.probably ? "reverse proxy" : "Reverse proxy"} />
        {keys.map((key, i) => (
          <Fragment key={key}>
            <span className="facts__plain">{i > 0 && i === keys.length - 1 ? " and " : ", "}</span>
            <Pivot filter="reverse_proxy" value={key} label={proxies[key]} />
          </Fragment>
        ))}
      </div>
      <div className="facts__aside">{"It "}{proxy.probably ? "appears to pass" : "passes"} requests on, to other machines or to other programs on this one.{person && " Somebody here has said so."}</div>
      {proof}
    </>
  );
}
