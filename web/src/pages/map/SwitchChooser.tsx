import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { counted } from "../../parts/words";
import { visible } from "../../text/untrusted";
import { Untrusted } from "../../text/Untrusted";
import type { MapNode } from "./data/types";
import { isGear, kinds, nameOf } from "./view";
import "./chooser.css";

interface Props {
  /** Those that the map can start from. */
  nodes: MapNode[];
  /** The one at the top now. */
  root: MapNode;
  onChoose(node: MapNode): void;
}

const inOrder = new Intl.Collator("en", { numeric: true });

/** What's typed can be any parts of a name, in any order: "lib 2" finds sw-library-2fl-03. */
const has = (name: string, typed: string) => typed.toLowerCase().split(/\s+/).every((part) => name.toLowerCase().includes(part));

/** Which switch is at the top. A campus has a hundred, so a part of the name finds it. */
export function SwitchChooser({ nodes, root, onChoose }: Props) {
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const [open, setOpen] = useState(false);
  /** Nothing yet: then it's the name of the one at the top, and all of them are listed. */
  const [typed, setTyped] = useState<string>();
  const [active, setActive] = useState<string>();

  const all = useMemo(() => nodes.toSorted((a, b) => Number(isGear(b)) - Number(isGear(a)) || inOrder.compare(nameOf(a), nameOf(b))), [nodes]);
  const found = typed === undefined ? all : all.filter((n) => has(visible(nameOf(n)), typed.trim()));
  // Whoever types and presses Enter gets the first one.
  const current = found.find((n) => n.id === active) ?? (typed === undefined ? found.find((n) => n.id === root.id) : undefined) ?? found[0];
  const optionOf = (node: MapNode) => `${id}-${all.indexOf(node)}`;

  useEffect(() => {
    if (open) list.current?.querySelector('[data-active="true"]')?.scrollIntoView?.({ block: "nearest" });
  }, [open, current]);

  // Whoever goes on typing after a choice looks for the next one.
  useEffect(() => {
    if (document.activeElement === input.current) input.current?.select();
  }, [root.id]);

  function close() {
    setOpen(false);
    setTyped(undefined);
    setActive(undefined);
  }

  function choose(node: MapNode) {
    close();
    if (node.id !== root.id) onChoose(node);
  }

  function onKeyDown(event: KeyboardEvent) {
    const at = current ? found.indexOf(current) : -1;
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (!open) return setOpen(true);
      const next = found[(at + (event.key === "ArrowDown" ? 1 : -1) + found.length) % found.length];
      if (next) setActive(next.id);
    } else if (event.key === "Enter" && open && current) {
      event.preventDefault();
      choose(current);
    } else if (event.key === "Escape" && open) {
      // The page has other things that Escape closes, and they stay.
      event.preventDefault();
      event.stopPropagation();
      close();
    }
  }

  return (
    <div className="field chooser">
      <label htmlFor={id}>Switch</label>
      <input
        ref={input}
        id={id}
        className="input"
        role="combobox"
        aria-expanded={open}
        aria-controls={`${id}-list`}
        aria-autocomplete="list"
        aria-activedescendant={open && current ? optionOf(current) : undefined}
        autoComplete="off"
        spellCheck={false}
        autoCapitalize="off"
        autoCorrect="off"
        value={typed ?? visible(nameOf(root))}
        onFocus={() => input.current?.select()}
        onClick={() => {
          if (!open) input.current?.select();
          setOpen(true);
        }}
        onChange={(event) => {
          setTyped(event.target.value);
          setActive(undefined);
          setOpen(true);
        }}
        onKeyDown={onKeyDown}
        onBlur={close}
      />
      {/* Whoever presses the mouse here stays in the field, or it would be closed before the click. */}
      <div className="chooser__list" hidden={!open} onMouseDown={(event) => event.preventDefault()}>
        <ul ref={list} id={`${id}-list`} role="listbox" aria-label="Switches" hidden={found.length === 0}>
          {open &&
            found.map((node) => (
              <li key={node.id} id={optionOf(node)} role="option" aria-selected={node.id === root.id} data-active={node === current} onClick={() => choose(node)}>
                <Untrusted text={nameOf(node)} />
                <small>{node.stale ? "doesn't answer" : isGear(node) ? node.devices > 0 && counted(node.devices, "device") : kinds[node.kind].one.toLowerCase()}</small>
              </li>
            ))}
        </ul>
        {open && found.length === 0 && <p role="status">No switch has that in its name.</p>}
      </div>
    </div>
  );
}
