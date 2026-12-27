import { useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import "./chooser.css";

export interface Choice {
  id: string;
  says: ReactNode;
  /** What's said of it on the right. */
  note?: ReactNode;
}

interface Props {
  label: string;
  /** What the list is called, for whoever can't see it. */
  listed: string;
  /** What fits what's typed, the best first. Nothing typed yet: all of them. */
  find(typed?: string): Choice[];
  /** The one that's chosen now, and what the field says while nobody types. */
  chosen?: string;
  value?: string;
  placeholder?: string;
  /** What to say if nothing fits. */
  none: string;
  onChoose(id: string): void;
}

/** One of many. A part of its name finds it. */
export function Chooser({ label, listed, find, chosen, value = "", placeholder, none, onChoose }: Props) {
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const [open, setOpen] = useState(false);
  /** Nothing yet: then it's the name of the chosen one, and all of them are listed. */
  const [typed, setTyped] = useState<string>();
  const [active, setActive] = useState<string>();

  const found = find(typed);
  // Whoever types and presses Enter gets the first one.
  const current = found.find((c) => c.id === active) ?? (typed === undefined ? found.find((c) => c.id === chosen) : undefined) ?? found[0];
  const optionOf = (choice: Choice) => `${id}-${choice.id}`;

  const at = current?.id;
  useEffect(() => {
    if (open) list.current?.querySelector('[data-active="true"]')?.scrollIntoView?.({ block: "nearest" });
  }, [open, at]);

  // Whoever goes on typing after a choice looks for the next one.
  useEffect(() => {
    if (document.activeElement === input.current) input.current?.select();
  }, [chosen]);

  function close() {
    setOpen(false);
    setTyped(undefined);
    setActive(undefined);
  }

  function choose(choice: Choice) {
    close();
    if (choice.id !== chosen) onChoose(choice.id);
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
      <label htmlFor={id}>{label}</label>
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
        placeholder={placeholder}
        value={typed ?? value}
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
        <ul ref={list} id={`${id}-list`} role="listbox" aria-label={listed} hidden={found.length === 0}>
          {open &&
            found.map((choice) => (
              <li key={choice.id} id={optionOf(choice)} role="option" aria-selected={choice.id === chosen} data-active={choice === current} onClick={() => choose(choice)}>
                {choice.says}
                <small>{choice.note}</small>
              </li>
            ))}
        </ul>
        {open && found.length === 0 && <p role="status">{none}</p>}
      </div>
    </div>
  );
}
