import { Fragment, useMemo } from "react";
import { segments, type TextRange } from "./untrusted";
import "./untrusted.css";

interface Props {
  text: string;
  /** Ranges to point out, such as the words a search found. */
  marks?: readonly TextRange[];
  /** Keeps line breaks and tabs. */
  multiline?: boolean;
  /** For the name of a machine or a user, which can be long: it breaks after a dot or a dash, and before an @. */
  name?: boolean;
}

/**
 * Shows text that came from a device on the network. Control characters, bidirectional
 * overrides and invisible characters appear as escapes, and right-to-left text can't rearrange
 * what's around it. The text never becomes HTML.
 */
export function Untrusted({ text, marks, multiline = false, name = false }: Props) {
  const parts = useMemo(() => segments(text, marks, { multiline }), [text, marks, multiline]);
  return (
    <bdi className={multiline ? "untrusted untrusted--multiline" : "untrusted"}>
      {parts.map((part, i) => {
        const shown = part.escaped ? <span className="untrusted__escape">{part.text}</span> : name ? <Breaking text={part.text} /> : part.text;
        return part.marked ? <mark key={i}>{shown}</mark> : <span key={i}>{shown}</span>;
      })}
    </bdi>
  );
}

const Breaking = ({ text }: { text: string }) =>
  text.split(/(?<=[.\-_:])|(?=@)/).map((piece, i) => (
    <Fragment key={i}>
      {i > 0 && <wbr />}
      {piece}
    </Fragment>
  ));
