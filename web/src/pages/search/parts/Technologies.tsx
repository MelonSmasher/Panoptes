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

/**
 * What the web pages of some services are made with, by kind and each once, without what the service's own line says already. Nothing if nobody
 * knows. With most, the other kinds only come once somebody asks.
 */
export function Technologies({ of, most = Infinity }: { of: Service[]; most?: number }) {
  const each = new Map(of.flatMap((s) => (s.technologies ?? []).filter((t) => !isIt(s, t))).map((t) => [t.name, t]));
  if (each.size === 0) return null;
  const inOrder = [...each.values()].toSorted((a, b) => a.name.localeCompare(b.name, "en"));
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

const Kinds = ({ of }: { of: [kind: string, list: Technology[]][] }) => (
  <dl className="technologies">
    {of.map(([kind, list]) => (
      <div key={kind}>
        <dt>{kind ? <Untrusted text={kind} /> : "Others"}</dt>
        <dd>
          {list.map(({ name, version, logo }) => (
            <span key={name}>
              <Logo of={{ logo }} boxed />
              <Pivot filter="http.component" value={name} />
              {version && (
                <>
                  {" "}
                  <Pivot filter="http.component_version" value={`${name} ${version}`} label={version} />
                </>
              )}
            </span>
          ))}
        </dd>
      </div>
    ))}
  </dl>
);

/** Whether a technology is the service's software itself, or what its page belongs to, as with Grafana. */
export const isIt = ({ product, fields }: Service, { name }: Technology): boolean => [product, ...fields.filter((f) => f.filter === "app").map((f) => f.value)].some((it) => it?.toLowerCase() === name.toLowerCase());
