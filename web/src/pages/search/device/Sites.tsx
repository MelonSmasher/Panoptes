import { Fragment, useEffect, useRef, useState, type Ref } from "react";
import { Link } from "react-router";
import { called, counted } from "../../../parts/words";
import { Untrusted } from "../../../text/Untrusted";
import type { Service, WebSite } from "../data/types";
import { expiry } from "../parts/expiry";
import { Pivot } from "../parts/Pivot";

/** How many are shown at first. */
const some = 12;

/** What a web server has for each of its names, what's wrong first. */
export function Sites({ service: { ip = "", port, sites: names = [] } }: { service: Service }) {
  const [all, setAll] = useState(false);
  const firstNew = useRef<HTMLAnchorElement>(null);
  // The button goes away when the list opens. Continue at the first newly shown site.
  useEffect(() => {
    if (all) firstNew.current?.focus();
  }, [all]);
  const [sites, none] = [names.filter((s) => !s.noSite), names.filter((s) => s.noSite)];
  if (names.length === 0) return null;
  const sorted = sites.toSorted((a, b) => Number(!wrongWith(a)) - Number(!wrongWith(b)) || a.name.localeCompare(b.name));
  const shown = all || sites.length <= some + 1 ? sorted : sorted.slice(0, some);
  return (
    <div className="sites">
      <h3>{sites.length ? "Sites" : "Names with errors"}</h3>
      {sites.length > 0 && (
        <ul>
          {shown.map((site, i) => (
            <Row key={site.name} site={site} ip={ip} port={port} link={all && i === some ? firstNew : undefined} />
          ))}
        </ul>
      )}
      {shown.length < sites.length && (
        <button className="button button--quiet" type="button" onClick={() => setAll(true)}>
          Show the other {sites.length - shown.length}
        </button>
      )}
      {none.length > 0 && (
        <p className="sites__none">
          {none.length > 1 ? "The proxy has no site for these, or their server doesn't answer: " : "The proxy has no site for this one, or its server doesn't answer: "}
          <Untrusted text={none.map((s) => s.name).join(", ")} />
        </p>
      )}
    </div>
  );
}

/** For the line of a port while it's closed: that there are others than the one whose title stands there, or that some have a problem. */
export function HowManySites({ of: names = [] }: { of?: WebSite[] }) {
  const sites = names.filter((s) => !s.noSite);
  const wrong = sites.filter((site) => wrongWith(site)).length;
  if (wrong > 0) return <span className="flag">{wrong < sites.length ? `${wrong} of ${counted(sites.length, "site")}` : counted(wrong, "site")} with a problem</span>;
  return sites.length > 1 ? <span className="sites__count">{counted(sites.length, "site")}</span> : null;
}

function Row({ site, ip, port, link }: { site: WebSite; ip: string; port: number; link?: Ref<HTMLAnchorElement> }) {
  const { name, status, title, leadsTo, alsoAt } = site;
  const wrong = wrongWith(site);
  return (
    <li>
      <a ref={link} href={addressOf(site, port)} target="_blank" rel="noreferrer">
        <Untrusted text={name} />
      </a>
      <div>
        {wrong && <p className="entry__alarm">{wrong}</p>}
        {leadsTo ? <p>Leads to <Untrusted text={hostOf(leadsTo)} /></p> : title ? <p><Untrusted text={title} /></p> : status === 401 && <p>Asks for a login</p>}
        {alsoAt.length > 0 && (
          <p className="sites__at">
            At <Pivot filter="ip" value={ip} />
            {alsoAt.map(({ ip, device }, i) => (
              <Fragment key={ip}>
                {i < alsoAt.length - 1 ? ", " : " and "}
                <Pivot filter="ip" value={ip} />
                {device && <>, <Link to={`/device/${encodeURIComponent(device.id)}`}><Untrusted text={called(device)} /></Link></>}
              </Fragment>
            ))}
          </p>
        )}
      </div>
    </li>
  );
}

/** The one thing that's wrong with a site, if there is one. One that asks for a login is fine. */
export function wrongWith({ status, certificateExpires, certificateForAnother }: WebSite, now = Date.now()): string | undefined {
  if (status >= 502 && status <= 504) return "The proxy answers, the site behind it doesn't";
  if (status >= 500) return `Answers with error ${status}`;
  if (certificateExpires && certificateExpires.getTime() <= now) return expiry({ expired: true, expires: certificateExpires, names: [], issuer: "", selfSigned: false }, now).replace(/^It /, "Its certificate ").replace(/\.$/, "");
  if (certificateForAnother) return "Its certificate is for another name";
  return undefined;
}

const addressOf = ({ name, secure }: WebSite, port: number) => `${secure ? "https" : "http"}://${name}${port === (secure ? 443 : 80) ? "" : `:${port}`}/`;

/** The host that an address has, or all of it: "/login" has none, and neither has "mailto:". */
const hostOf = (url: string) => (URL.canParse(url) && new URL(url).host) || url;
