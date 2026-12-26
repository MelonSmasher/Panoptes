import { useState } from "react";
import { visible } from "../../../text/untrusted";

/** How many lines there are at first. The rest is folded. */
const mostLines = 45;

/** Letters of a short list that's on one line. */
const longestList = 60;

/** Whether it has parts to fold. A short list of plain values hasn't. */
function isFull(value: unknown): value is object {
  if (typeof value !== "object" || value === null || Object.keys(value).length === 0) return false;
  return !(Array.isArray(value) && value.every((v) => typeof v !== "object") && JSON.stringify(value).length <= longestList);
}

/** What's open at first: as much as fits, from the outside in, and from the top down. */
export function openAtFirst(value: unknown, most = mostLines): Set<string> {
  const open = new Set<string>();
  let lines = 0;
  for (const queue = [{ value, at: "" }]; queue.length > 0; ) {
    const next = queue.shift()!;
    if (!isFull(next.value)) continue;
    const parts = Object.entries(next.value);
    // The outermost is always open: there'd be nothing to see.
    if (next.at !== "" && lines + parts.length > most) continue;
    lines += parts.length + 1;
    open.add(next.at);
    queue.push(...parts.map(([name, part]) => ({ value: part as unknown, at: `${next.at}/${name}` })));
  }
  return open;
}

/** JSON as text, whose longer parts can be folded. Any device can have written what's in it, so none of it is ever HTML. */
export function Json({ value }: { value: unknown }) {
  const [open, setOpen] = useState(() => openAtFirst(value));
  const toggle = (at: string) =>
    setOpen((before) => {
      const after = new Set(before);
      if (!after.delete(at)) after.add(at);
      return after;
    });
  return <Part value={value} at="" open={open} toggle={toggle} last />;
}

interface PartProps {
  /** Not set in a list. */
  name?: string;
  value: unknown;
  at: string;
  open: Set<string>;
  toggle(at: string): void;
  last: boolean;
}

function Part({ name, value, at, open, toggle, last }: PartProps) {
  const label = name === undefined ? "" : `${written(name)}: `;
  const comma = last ? "" : ",";
  if (!isFull(value)) {
    return (
      <span className="json">
        {label}
        {written(value)}
        {comma}
      </span>
    );
  }
  const list = Array.isArray(value);
  const parts = Object.entries(value);
  const [start, end] = list ? "[]" : "{}";
  const isOpen = open.has(at);
  const count = `${parts.length} ${list ? (parts.length === 1 ? "item" : "items") : parts.length === 1 ? "field" : "fields"}`;
  return (
    <span className="json">
      {at === "" ? (
        start
      ) : (
        <button className="json__fold" type="button" aria-expanded={isOpen} onClick={() => toggle(at)}>
          <span className="json__sign" aria-hidden="true">
            {isOpen ? "−" : "+"}
          </span>
          {name === undefined && <span className="visually-hidden">Item {Number(at.slice(at.lastIndexOf("/") + 1)) + 1}:</span>}
          {label}
          {start}
          {!isOpen && ` ${shortly(parts) ?? count} ${end}${comma}`}
        </button>
      )}
      {isOpen && (
        <>
          <span className="json__inside">
            {parts.map(([key, part], i) => (
              <Part key={key} name={list ? undefined : key} value={part} at={`${at}/${key}`} open={open} toggle={toggle} last={i === parts.length - 1} />
            ))}
          </span>
          {end}
          {comma}
        </>
      )}
    </span>
  );
}

/** What tells something that's folded from the others in its list. */
function shortly(parts: [string, unknown][]): string | undefined {
  const known = ["name", "ip", "port", "id"].map((name) => parts.find(([n, value]) => n === name && value !== "" && !isFull(value))).find(Boolean);
  if (!known || parts.length === 1) return undefined;
  return `${written(known[0])}: ${written(known[1])}, ${parts.length - 1} more`;
}

const written = (value: unknown): string => (Array.isArray(value) ? `[${value.map(written).join(", ")}]` : visible(JSON.stringify(value)));
