import { Untrusted } from "../../../text/Untrusted";
import type { Service } from "../data/types";
import { Logo } from "./Logo";
import { Pivot } from "./Pivot";
import "./technologies.css";

/** What the web pages of some services are made with, by kind and each once. Nothing if nobody knows. */
export function Technologies({ of }: { of: Service[] }) {
  const each = new Map(of.flatMap((s) => s.technologies ?? []).map((t) => [t.name, t]));
  if (each.size === 0) return null;
  const inOrder = [...each.values()].toSorted((a, b) => a.name.localeCompare(b.name, "en"));
  const kinds = [...Map.groupBy(inOrder, (t) => t.kind ?? "")].toSorted(([a], [b]) => Number(a === "") - Number(b === "") || a.localeCompare(b, "en"));
  return (
    <dl className="technologies">
      {kinds.map(([kind, list]) => (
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
}
