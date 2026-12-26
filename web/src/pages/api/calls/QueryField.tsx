import { useEffect, useEffectEvent, useRef } from "react";
import { Untrusted } from "../../../text/Untrusted";
import { visible } from "../../../text/untrusted";
import { useQueryEditor } from "../../search/query/useQueryEditor";

interface Props {
  name: string;
  hint: string;
  /** What's in it at first. */
  query: string;
  autoFocus: boolean;
  onChange(query: string): void;
}

/** A query like in the search bar, with the same suggestions. Enter sends the form that it's in. */
export function QueryField({ name, hint, query, autoFocus, onChange }: Props) {
  const box = useRef<HTMLDivElement>(null);
  const { field, text, focusEnd } = useQueryEditor({
    query,
    hint: "",
    label: visible(name),
    onSubmit: () => box.current?.closest("form")?.requestSubmit(),
    classes: { plain: "queryfield__plain", editor: "queryfield__editor" },
  });
  const focusAtFirst = useEffectEvent(() => autoFocus && focusEnd());
  useEffect(() => void focusAtFirst(), []);
  const changed = useEffectEvent(onChange);
  useEffect(() => changed(text), [text]);
  return (
    <div className="field queryfield">
      {/* The editor is in a tree of its own, where no label can reach it. It has its name itself. */}
      <span className="queryfield__label" aria-hidden="true" onClick={focusEnd}>
        <Untrusted text={name} />
      </span>
      <div ref={box} className="input queryfield__box">
        {field}
      </div>
      <small>
        <Untrusted text={hint} />
      </small>
    </div>
  );
}
