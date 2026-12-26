import { useMemo } from "react";
import { CopyText } from "../../../parts/CopyText";
import { Untrusted } from "../../../text/Untrusted";
import type { Answer, Content } from "../data/types";
import { Json } from "./Json";

/** What came back: its status, how long it took, and all that's in it, as text. */
export function Reply({ answer }: { answer: Answer }) {
  const { status, cut, headers, tookMs } = answer;
  return (
    <section className="reply" aria-label="Answer">
      <p className="reply__status" role="status">
        <span className={status < 400 ? "plate" : "plate plate--bad"}>{status}</span> {tookMs.toLocaleString("en")} ms
      </p>
      {headers.length > 0 && (
        <ul className="mono">
          {headers.map(({ name, value }) => (
            <li key={name}>
              <Untrusted text={`${name}: ${value}`} />
            </li>
          ))}
        </ul>
      )}
      {cut && <p>Only the beginning of the file is here.</p>}
      <Shown key={answer.body} of={answer} label="The answer" />
    </section>
  );
}

/** What an answer looks like, as long as there's none. */
export function Example({ of: content }: { of: Content }) {
  return (
    <section className="reply reply--example" aria-label="Example">
      <p className="reply__status">An example</p>
      <Shown of={content} label="The example" />
    </section>
  );
}

function Shown({ of: { json, body }, label }: { of: Content; label: string }) {
  const value = useMemo(() => (json ? parsed(body) : undefined), [json, body]);
  return (
    <CopyText label={label} text={body}>
      {value === undefined ? <Untrusted text={body} multiline /> : <Json value={value} />}
    </CopyText>
  );
}

function parsed(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined; // it's shown as it is
  }
}
