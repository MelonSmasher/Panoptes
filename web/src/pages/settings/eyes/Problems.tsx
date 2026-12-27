import type { ReactNode } from "react";
import { counted } from "../../../parts/words";
import { visible } from "../../../text/untrusted";
import { Untrusted } from "../../../text/Untrusted";

// Some collectors repeat the same clause, with the last copy cut short.
// Keep mixed reports intact. The saved text is all we have, even when clipped.
function brief(text: string): string {
  const [first = "", copy, ...rest] = text.split("; ");
  if (!copy || (first !== copy && !first.endsWith(`: ${copy}`))) return text;
  const repeated = rest.every((part, i) =>
    part === copy || (i === rest.length - 1 && part.endsWith("...") && copy.startsWith(part.slice(0, -3))),
  );
  return repeated ? first : text;
}

export function Report({ text, name, children }: { text: string; name: string; children?: ReactNode }) {
  const shown = brief(text);
  return (
    <>
      {shown && <Untrusted text={shown} />}
      {children}
      {shown !== text && (
        <details className="more eye-report">
          <summary>Original message<span className="visually-hidden"> for {visible(name)}</span></summary>
          <p><Untrusted text={text} multiline /></p>
        </details>
      )}
    </>
  );
}

// Older reports have only text. Group this specific warning without
// extracting addresses or assuming a report corresponds to one range.
const skipped = (text: string) =>
  text.startsWith("ip_sweep fails: ") && !text.includes("; ") && text.endsWith(" didn't answer before the sweep, so the range wasn't swept");

export function Problems({ problems, name, banner }: { problems: string[]; name: string; banner?: boolean }) {
  if (!problems.length) return null;
  const groups = Map.groupBy(problems, (text) => skipped(text) ? null : text);
  const Item = banner ? "li" : "div";
  const rows = [...groups].map(([key, reports], i) => (
    <Item key={reports[0]} className={banner ? undefined : "entry__alarm"}>
      <Report text={reports[0]!} name={`${name}, problem ${i + 1}`} />
      {reports.length > 1 && (
        <details className="more eye-report">
          <summary>
            {counted(reports.length - 1, key === null ? "more IP sweep report" : "more identical report")}
            <span className="visually-hidden"> for {visible(name)}</span>
          </summary>
          {reports.slice(1).map((text, i) => <p key={i}><Untrusted text={text} multiline /></p>)}
        </details>
      )}
    </Item>
  ));
  return banner ? <ul className="problems" aria-label="Problems">{rows}</ul> : <>{rows}</>;
}
