import { useLayoutEffect, useRef, type MouseEvent } from "react";

/** Keep the reader's place when a button below the table reveals more rows. */
export function useMoreRows(count: number, loading: boolean, show: () => void) {
  const pending = useRef<{ button: HTMLButtonElement; last: Element } | null>(null);
  useLayoutEffect(() => {
    if (loading || !pending.current) return;
    const { button, last } = pending.current;
    pending.current = null;
    // A response can arrive after the reader has moved on. A removed or
    // disabled button can also leave the focus on the document itself.
    if (document.activeElement !== button && document.activeElement !== document.body) return;
    const row = last.nextElementSibling;
    const action = row?.querySelector("button:enabled") ?? row?.querySelector("a[href]");
    if (action instanceof HTMLElement) action.focus();
    else if (row instanceof HTMLElement) {
      row.tabIndex = -1;
      row.focus();
    } else button.focus();
  }, [count, loading]);

  return (event: MouseEvent<HTMLButtonElement>) => {
    const button = event.currentTarget;
    // An open detail or the far end of a cable can take an extra row.
    const last = button.parentElement?.querySelector(":scope > table > tbody")?.lastElementChild;
    pending.current = last && event.detail === 0 ? { button, last } : null;
    show();
  };
}
