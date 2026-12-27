import { useId, useState, type MouseEvent, type ReactNode } from "react";
import "./openingrow.css";

/**
 * A row that opens: with the button in it, or by pressing anywhere else on it. Links and buttons in it go on doing what they always do, and
 * whoever marks text to copy it isn't pressing anything.
 */
export function useOpeningRow(startOpen = false) {
  const id = useId();
  const [open, setOpen] = useState(startOpen);
  const toggle = () => setOpen(!open);
  return {
    open,
    /** For the row below it, with what there is to say. */
    id,
    button: { type: "button" as const, "aria-expanded": open, "aria-controls": open ? id : undefined, onClick: toggle },
    onRow(event: MouseEvent<HTMLTableRowElement>) {
      if ((event.target as Element).closest("a, button") || !window.getSelection()?.isCollapsed) return;
      toggle();
    },
  };
}

interface Props {
  /** What it's called. Its button is named after this, so there's no link in it. */
  name: ReactNode;
  /** The cells after the name, one td each. */
  cells: ReactNode;
  /** How many columns the table has, with the one of the name. */
  columns: number;
  startOpen?: boolean;
  className?: string;
  /** What it opens to. It's only there while the row is open. */
  children: ReactNode;
}

/** One line of a table, and below it what else there is to say about it, once somebody wants to know. */
export function OpeningRow({ name, cells, columns, startOpen, className, children }: Props) {
  const { open, id, button, onRow } = useOpeningRow(startOpen);
  return (
    <>
      <tr className={["opening", open && "opening--open", className].filter(Boolean).join(" ")} onClick={onRow}>
        <th scope="row">
          <button className="opening__name" {...button}>
            {name}
          </button>
        </th>
        {cells}
      </tr>
      {open && (
        <tr className="opened" id={id}>
          <td colSpan={columns}>
            <div className="opened__rest">{children}</div>
          </td>
        </tr>
      )}
    </>
  );
}
