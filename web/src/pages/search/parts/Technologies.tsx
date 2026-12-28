import { Fragment } from "react";
import { Untrusted } from "../../../text/Untrusted";
import type { Service, Technology } from "../data/types";
import { Logo } from "./Logo";
import { Pivot } from "./Pivot";
import "./technologies.css";

/** What a page is only built with, and last what it only fetches. Every other kind is what the page is, such as a wiki, and says the most. */
const parts = [
  "Web frameworks", "Programming languages", "Application servers", "Static site generator", "JavaScript frameworks", "UI frameworks", "JavaScript libraries", "JavaScript graphics", "Maps", "Editors",
  "Caching", "Authentication", "Security", "Analytics", "CDN", "Font scripts", "",
];

type Listed = Pick<Technology, "name" | "kind" | "logo"> & { versions: string[] };

/**
 * What the web pages of some services are made with, by kind and each once, without what the service's own line says already. Nothing if nobody
 * knows. With most, the other kinds only come once somebody asks.
 */
export function Technologies({ of, most = Infinity }: { of: Service[]; most?: number }) {
  const each = Map.groupBy(of.flatMap((s) => (s.technologies ?? []).filter((t) => !isIt(s, t))), (t) => t.name);
  if (each.size === 0) return null;
  // One service may only name the technology. Others can report different versions of it.
  const inOrder = Array.from(each, ([name, reports]): Listed => ({
    name,
    kind: reports.find((t) => t.kind)?.kind,
    logo: reports.find((t) => t.logo)?.logo,
    versions: [...new Set(reports.flatMap((t) => (t.version ? [t.version] : [])))].sort((a, b) => a.localeCompare(b, "en", { numeric: true })),
  })).sort((a, b) => a.name.localeCompare(b.name, "en"));
  const kinds = [...Map.groupBy(inOrder, (t) => t.kind ?? "")].toSorted(([a], [b]) => parts.indexOf(a) - parts.indexOf(b) || a.localeCompare(b, "en"));
  // One more takes no more room than saying so.
  const shown = kinds.length > most + 1 ? most : kinds.length;
  return (
    <>
      <Kinds of={kinds.slice(0, shown)} />
      {shown < kinds.length && (
        <details className="technologies__more">
          <summary>
            {kinds.length - shown} more<span className="visually-hidden"> kinds of web technologies</span>
          </summary>
          <Kinds of={kinds.slice(shown)} />
        </details>
      )}
    </>
  );
}

const Kinds = ({ of }: { of: [kind: string, list: Listed[]][] }) => (
  <dl className="technologies">
    {of.map(([kind, list]) => (
      <div key={kind}>
        <dt>{kind ? <Untrusted text={kind} /> : "Others"}</dt>
        <dd>
          {list.map(({ name, versions, logo }) => (
            <span key={name}>
              <Logo of={{ logo }} boxed />
              <Pivot filter="http.component" value={name} />
              {versions.map((version, i) => (
                <Fragment key={version}>
                  {i === 0 ? " " : ", "}
                  <Pivot filter="http.component_version" value={`${name} ${version}`} label={version} />
                </Fragment>
              ))}
            </span>
          ))}
        </dd>
      </div>
    ))}
  </dl>
);

/** Suppress a repeat of the software or app only if its line already accounts for the technology's version. */
export function isIt({ product, version, fields }: Service, technology: Technology): boolean {
  const same = (name?: string, release?: string) => name?.toLowerCase() === technology.name.toLowerCase() && (!technology.version || technology.version === release);
  return same(product, version) || same(fields.find((f) => f.filter === "app")?.value, fields.find((f) => f.filter === "app.version")?.value);
}
