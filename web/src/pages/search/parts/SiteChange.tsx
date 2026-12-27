import { Untrusted } from "../../../text/Untrusted";
import { Pivot } from "./Pivot";

/** A web server has a site that it didn't have before, or has it no more. */
export type SiteChange = { kind: "site_changed"; ip: string; port: number; name: string; title: string; gone: boolean };

export const siteChange = ({ ip, port, name, title = "", gone = false }: { ip: string; port: number; name: string; title?: string; gone?: boolean }): SiteChange => ({ kind: "site_changed", ip, port, name, title, gone });

export function SiteChanged({ ip, port, name, title, gone }: SiteChange) {
  return (
    <>
      {gone ? "No longer has the web site " : "Has a new web site, "}
      <Pivot filter="http.host" value={name} />
      {title && <>, “<Untrusted text={title} />”,</>} at <Pivot filter="ip" value={ip} /> on port <Pivot filter="port" value={String(port)} />
    </>
  );
}
